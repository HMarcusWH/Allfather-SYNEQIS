"""Run the external checks across process restarts with a separate role file per run."""
from contextlib import contextmanager
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import secrets
import select
import shutil
import signal
import subprocess
import sys
import tempfile
from threading import Thread
import unittest
from urllib.parse import urlsplit


REF = Path(__file__).resolve().parents[1] / "product/exchange/reference"
if "SYNEQIS_INSTALL" in os.environ:
    REF = Path(os.environ["SYNEQIS_INSTALL"]).resolve() / "share/syneqis/reference"


@contextmanager
def receiver(state, example="reviewed", previous=None, explicit=False):
    cmd = [sys.executable, "-IB", REF / "reference_service.py", "--state", state,
           "--port", "0", "--example", example]
    if previous:
        cmd.extend(["--previous-head", previous])
    if explicit:
        profile = REF / "example-profile.json"
        cmd.extend(["--profile", profile, "--profile-sha256", sha256(profile.read_bytes()).hexdigest()])
    with subprocess.Popen(cmd, cwd=state.parent, stdout=subprocess.PIPE, stdin=subprocess.DEVNULL) as proc:
        try:
            if not select.select([proc.stdout], [], [], 10)[0]:
                raise AssertionError("reference service startup timeout")
            yield json.loads(proc.stdout.readline())
        finally:
            proc.send_signal(signal.SIGINT)
            try:
                proc.wait(5)
            except subprocess.TimeoutExpired:
                proc.kill()


class Nonconforming(BaseHTTPRequestHandler):
    """A deliberately incomplete implementation. No reference code is imported."""

    def log_message(self, *_):
        pass

    def reply(self, status, raw):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self.reply(200, self.server.document)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers["Content-Length"]))
        if self.headers["Authorization"] == "Bearer " + self.server.reviewer:
            self.reply(403, b'{"error":"OUT_OF_SCOPE"}')
        elif not json.loads(raw)["payload"]:
            self.reply(422, b'{"error":"INVALID_OBSERVATION"}')
        else:
            # A status-only test would pass. This response also checks that a
            # peer's arbitrary error content cannot leak into the report.
            self.reply(201, json.dumps(dict(authority_granted=True, detail=self.server.reviewer)).encode())


class ExternalRunner(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        # Copy only the three handover files to prove portability.
        (self.folder / "generated").mkdir()
        for name in ("conformance.py", "generated/requests.json", "generated/SYNEQIS-Reference-OpenAPI.json"):
            shutil.copyfile(REF / name, self.folder / name)

    def exercise(self, setup, phase="fresh", head=None, success=True):
        tokens = json.loads(Path(setup["local_role_file"]).read_bytes())
        cmd = [sys.executable, "-IB", self.folder / "conformance.py",
               "--port", str(urlsplit(setup["url"]).port), "--role-file", setup["local_role_file"],
               "--channel", setup["channel"], "--feed-sha256", setup["feed_sha256"], "--phase", phase]
        if head is not None:
            cmd.extend(["--expect-head", head])
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, cwd=self.folder, timeout=45)
        for token in tokens.values():
            self.assertFalse(token.encode() in proc.stdout + proc.stderr)
        self.assertEqual(proc.stderr, b"")
        result = json.loads(proc.stdout)
        self.assertEqual(proc.returncode, 0 if success else 1, result.get("failure"))
        self.assertEqual(result["result"], "PASS" if success else "FAIL")
        self.assertIs(result["authority_granted"], False)
        self.assertEqual(result["partner_assessment"], "NOT_ASSESSED")
        if not success:
            self.assertNotIn("current", result)
            self.assertNotIn("journal_sha256", result)
        return result

    def test_full_external_campaign(self):
        state = self.folder / "journal"
        head = None
        for phase, held, count in (("fresh", 0, 231), ("replay", 0, 227),
                                   ("challenged", 21, 228), ("corrected", 21, 228)):
            source = "reviewed" if not held else phase
            with self.subTest(phase=phase), receiver(state, source, head, explicit=True) as setup:
                expected = setup["journal_sha256"] if held else head
                result = self.exercise(setup, phase, expected)
                self.assertEqual((result["resources"], result["held"], result["checks"]), (37, held, count))
                self.assertEqual(len(result["receipts"]), 37)
                self.assertEqual(len(result["history"]), 2)
                current = result["current"]
                self.assertEqual(len(current), 38)
                self.assertEqual({r["receipt_sha256"] for r in current},
                                 {*result["receipts"].values(), result["history"][-1]})
                self.assertNotIn(result["history"][0], {r["receipt_sha256"] for r in current})
                if phase == "fresh":
                    first = result
                else:
                    self.assertEqual(result["history"], first["history"])
                    self.assertEqual(result["receipts"], first["receipts"])
                    self.assertEqual(result["journal_sha256"], expected)
                head = result["journal_sha256"]
            self.assertFalse(Path(setup["local_role_file"]).exists())

    def test_missing_history_and_pin_conflicts_cannot_pass_as_replay(self):
        with receiver(self.folder / "journal") as setup:
            initial = setup["journal_sha256"]
            self.assertEqual(self.exercise(setup, "replay", success=False)["checks"], 0)
            self.assertEqual(self.exercise(setup, "corrected", success=False)["checks"], 0)
            missing = self.exercise(setup, "replay", initial, success=False)
            self.assertEqual(missing["failure"]["step"], "IP-001 read")
            self.exercise(setup)
            changed = self.exercise(setup, "replay", initial, success=False)
            self.assertEqual(changed["failure"]["reason"], "journal checkpoint mismatch")
            self.assertEqual(self.exercise(setup, success=False)["failure"]["step"], "IP-001 create")

    def test_foreign_service_cannot_pass_with_status_alone(self):
        role_file = self.folder / "roles.json"
        values = {k: secrets.token_hex(32) for k in ("intake", "reviewer")}
        role_file.write_text(json.dumps(values))
        sample = json.loads((REF / "generated/requests.json").read_bytes())[0]["body"]["payload"]
        with HTTPServer(("127.0.0.1", 0), Nonconforming) as server:
            server.reviewer = values["reviewer"]
            thread = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
            thread.start()
            try:
                setup = dict(local_role_file=str(role_file), url=f"http://127.0.0.1:{server.server_port}",
                             channel=sample["channel"], feed_sha256=sample["feed_sha256"])
                role_file.chmod(0o644)
                self.assertEqual(self.exercise(setup, success=False)["checks"], 0)
                role_file.chmod(0o600)
                server.document = b'{}'
                self.assertEqual(self.exercise(setup, success=False)["failure"]["step"], "discovery")
                server.document = (REF / "generated/SYNEQIS-Reference-OpenAPI.json").read_bytes()
                result = self.exercise(setup, success=False)
                self.assertEqual(result["failure"]["step"], "IP-001 create")
                self.assertEqual(result["resources"], 0)
            finally:
                server.shutdown()
                thread.join()


if __name__ == "__main__":
    unittest.main()
