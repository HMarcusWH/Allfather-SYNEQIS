"""Exercise confirmed local evidence actions through the installed I01 service."""

from contextlib import closing, contextmanager
import hashlib
import html
import http.client
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import urlencode, urlsplit


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BIN = Path(os.environ["SYNEQIS_BIN_DIR"]).resolve()
I01_FIXTURES = ROOT / "product/evidence_governance/tests/fixtures"
SCOPE = {"source_system": "fixture-source", "tenant": "tenant-a", "workspace": "lab-b"}
AUDIENCE = "review-full"
sys.path.insert(0, str(ROOT / "tools"))
from check_n10_intake import CLOCK, policy, trust, write_new


def run(*args, **kwargs):
    return subprocess.check_output(args, timeout=90, **kwargs)


class GovernedWorkbench(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.root = Path(temporary.name)
        lib = BIN.parent / "lib"
        cls.provision = cls.root / "test-session"
        run("rustc", "--edition", "2021", HERE / "governance_test_session.rs", "-L", f"dependency={lib}",
            "--extern", f"syneqis_identity={lib / 'libsyneqis_identity.rlib'}",
            "--extern", f"syneqis_kernel={lib / 'libsyneqis_kernel.rlib'}", "-o", cls.provision)

        release = cls.root / "release"
        run(BIN / "syneqis-cli", "release-demo", "--out", release)
        group = release / "release" / AUDIENCE
        profile = cls.root / "policy.json"
        handoff = cls.root / "handoff.json"
        receipt_file = cls.root / "receipt.json"
        write_new(profile, policy(AUDIENCE))
        trust_pin = write_new(handoff, trust(AUDIENCE))
        native = run(BIN / "syneqis-verifier", "verify-n10-v1", "--audience", AUDIENCE,
                     "--bundle", group / "bundle", "--expected", group / "expected.json",
                     "--disclosure", group / "disclosure.json", "--policy", profile,
                     "--trust", handoff, "--trust-sha256", trust_pin, "--as-of", CLOCK)
        cls.receipt = json.loads(native)
        fixture_receipt = (I01_FIXTURES / "full-v1.json").read_bytes().strip()
        if native.strip() != fixture_receipt:
            raise AssertionError("Separate verifier returned a different I01 receipt.")
        receipt_file.write_bytes(fixture_receipt)
        cls.receipt_pin = hashlib.sha256(fixture_receipt).hexdigest()
        cls.inbox = cls.root / "inbox.sqlite"
        run(BIN / "syneqis-cli", "n10-intake", "--audience", AUDIENCE,
            "--bundle", group / "bundle", "--expected", group / "expected.json",
            "--policy", profile, "--trust", handoff, "--trust-sha256", trust_pin,
            "--db", cls.inbox, "--receipt", receipt_file, "--receipt-sha256", cls.receipt_pin)

    def setUp(self):
        work = tempfile.TemporaryDirectory(dir=self.root)
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)
        self.authority = self.work / "authority.sqlite"
        self.history = self.work / "governance.sqlite"
        self.config = self.work / "views.json"
        secrets = run(self.provision, self.authority, I01_FIXTURES / "authority.json").decode("ascii")
        self.submitter, self.reviewer = secrets.splitlines()
        response = self.native(self.submitter, "REGISTER", command_id="seed-case", predecessor=None,
                               reason="Declare the original admitted fixture", details={
                                   "revision": "1", "receipt": self.receipt, "receipt_sha256": self.receipt_pin,
                                   "expires_at": "2099-01-02T00:00:00.000Z",
                               })
        self.position = response["event_position"]
        config = {"version": 1, "views": [{
            "id": "case-a", "title": "Governed evidence", "model": "governance", "arguments": {
                "authority": self.authority.name, "history": self.history.name, "inbox": str(self.inbox),
                "source-system": SCOPE["source_system"], "tenant": SCOPE["tenant"], "workspace": SCOPE["workspace"],
                "case-id": "case-a", "audience": AUDIENCE,
            },
        }]}
        self.config.write_text(json.dumps(config), encoding="utf-8")

    def native(self, secret, action, **fields):
        packet = {"schema": "syneqis-i01-local-request/v1", "session": secret, "scope": SCOPE,
                  "audience": AUDIENCE, "case_id": "case-a", "action": action, **fields}
        reply = run(BIN / "syneqis-evidence-governance", self.history, self.authority, self.inbox,
                    input=json.dumps(packet).encode("utf-8"))
        self.assertNotIn(secret.encode("ascii"), reply)
        return json.loads(reply)["result"]

    @contextmanager
    def server(self, secret):
        process = subprocess.Popen([sys.executable, "-B", str(BIN / "syneqis-workbench"), "--bin-dir", str(BIN),
                                    "--views", str(self.config), "--history", str(self.work / "readbacks.sqlite"),
                                    "--governance-session-stdin"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True)
        try:
            process.stdin.write(secret + "\n")
            process.stdin.flush()
            address = urlsplit(process.stdout.readline().strip())
            self.assertEqual(address.hostname, "127.0.0.1")
            yield address
        finally:
            process.terminate()
            _, diagnostic = process.communicate(timeout=10)
            self.assertNotIn(secret, diagnostic)

    def request(self, address, path="", fields=None, *, discovery=False, origin=None):
        with closing(http.client.HTTPConnection(address.hostname, address.port, timeout=30)) as client:
            method = "GET" if fields is None else "POST"
            headers = {} if fields is None else {"Content-Type": "application/x-www-form-urlencoded"}
            if origin is not None:
                headers["Origin"] = f"http://{address.netloc}" if origin is True else origin
            target = address.path + (path if discovery else "case/case-a" + path)
            client.request(method, target,
                           body=None if fields is None else urlencode(fields), headers=headers)
            response = client.getresponse()
            body = response.read().decode("utf-8")
            self.assertNotIn(self.reviewer, body)
            self.assertNotIn(self.submitter, body)
            return response.status, body

    def field(self, body, name):
        match = re.search(f'name="{name}" value="([^"]+)"', body)
        self.assertIsNotNone(match)
        return html.unescape(match[1])

    def prepare(self, address, basis, action):
        form = {"action": action, "basis": basis, "reason": "Check the original & retained evidence."}
        if action == "REVIEW":
            form["disposition"] = "SUPPORTED_SCOPED"
        status, body = self.request(address, "/prepare", form)
        self.assertEqual(status, 200, body)
        self.assertIn(self.receipt_pin, body)
        return self.field(body, "confirmation")

    def events(self):
        return self.native(self.reviewer, "HISTORY", after=0, limit=8)["events"]

    def configure_discovery(self):
        args = {"authority": self.authority.name, "history": self.history.name, "inbox": str(self.inbox),
                "source-system": SCOPE["source_system"], "tenant": SCOPE["tenant"],
                "workspace": SCOPE["workspace"], "audience": AUDIENCE}
        alternatives = [("library", args), ("limited", {**args, "audience": "review-limited"}),
                        ("foreign", {**args, "workspace": "foreign"})]
        views = [{"id": name, "title": "Scoped evidence", "model": "evidence-discovery", "arguments": items}
                 for name, items in alternatives]
        self.config.write_text(json.dumps({"version": 1, "views": views}), encoding="utf-8")

    def test_discovered_receipt_opens_only_for_the_exact_scope_and_audience(self):
        self.configure_discovery()
        with self.server(self.reviewer) as address:
            def request(path, fields=None, origin=None):
                return self.request(address, path, fields, discovery=True, origin=origin)

            status, list_page = request("find/library")
            self.assertEqual(status, 200, list_page)
            self.assertIn("case-a", list_page)
            self.assertIn(self.receipt_pin, list_page)
            self.assertEqual(request("find/limited")[0], 403)
            self.assertEqual(request("find/foreign")[0], 403)
            selector = "case-a".encode().hex() + "-" + self.receipt_pin
            self.assertEqual(request("find/foreign/case/" + selector)[0], 403)
            self.assertEqual(request("find/limited/case/" + selector)[0], 403)
            path = "find/library/case/" + selector
            self.assertEqual(request(path.replace(self.receipt_pin, "0" * 64))[0], 409)
            status, case = request(path)
            self.assertEqual(status, 200, case)
            self.assertIn("Pinned native receipt", case)
            self.assertIn(self.receipt_pin, case)
            form = {"action": "REVIEW", "reason": "Check the discovered receipt", "disposition": "SUPPORTED_SCOPED",
                    "basis": self.field(case, "basis")}
            self.assertEqual(request(path + "/prepare", form)[0], 403)
            status, preview = request(path + "/prepare", form, origin=True)
            self.assertEqual(status, 200, preview)
            self.assertIn(self.receipt_pin, preview)
            status, recorded = request(path + "/confirm", {"confirmation": self.field(preview, "confirmation")}, origin=True)
            self.assertEqual(status, 200, recorded)
            self.assertIn("Evidence action recorded", recorded)
        events = self.events()
        self.assertEqual(len(events), 2)
        self.assertEqual(events[-1]["evidence"]["receipt_sha256"], self.receipt_pin)

    def test_confirmed_review_challenge_retry_and_stale_predecessor(self):
        with self.server(self.reviewer) as address:
            status, body = self.request(address)
            self.assertEqual(status, 200)
            self.assertIn(self.receipt_pin, body)
            basis = self.field(body, "basis")
            review = self.prepare(address, basis, "REVIEW")
            challenge = self.prepare(address, basis, "CHALLENGE")
            self.assertEqual(len(self.events()), 1)
            first = ("B" if review[0] == "A" else "A") + review[1:]
            self.assertEqual(self.request(address, "/confirm", {"confirmation": first})[0], 403)
            self.assertEqual(len(self.events()), 1)
            status, page = self.request(address, "/confirm", {"confirmation": review})
            self.assertEqual(status, 200, page)
            self.assertIn("Evidence action recorded", page)
            self.assertEqual(self.request(address, "/confirm", {"confirmation": challenge})[0], 409)
            self.assertEqual(len(self.events()), 2)
            _, latest = self.request(address)
            challenge = self.prepare(address, self.field(latest, "basis"), "CHALLENGE")
            self.assertEqual(self.request(address, "/confirm", {"confirmation": challenge})[0], 200)
            status, page = self.request(address, "/confirm", {"confirmation": review})
            self.assertEqual(status, 200, page)
            self.assertIn("Existing action read back", page)
        with self.server(self.reviewer) as address:
            status, page = self.request(address)
            self.assertEqual(status, 200)
            self.assertIn("Challenged", page)
            self.assertIn("REVIEW", page)
        original, reviewed, challenged = self.events()
        self.assertEqual(original["position"], self.position)
        self.assertEqual(reviewed["predecessor"], self.position)
        self.assertEqual(reviewed["actor"], "reviewer")
        self.assertEqual(reviewed["disposition"], "SUPPORTED_SCOPED")
        self.assertEqual(challenged["predecessor"], reviewed["position"])
        for row in (original, reviewed, challenged):
            self.assertEqual(row["evidence"]["receipt_sha256"], self.receipt_pin)

    def test_native_authority_refuses_self_review(self):
        with self.server(self.submitter) as address:
            status, body = self.request(address)
            self.assertEqual(status, 200, body)
            review = self.prepare(address, self.field(body, "basis"), "REVIEW")
            self.assertEqual(self.request(address, "/confirm", {"confirmation": review})[0], 403)
        self.assertEqual(len(self.events()), 1)
        with closing(sqlite3.connect(self.inbox.as_uri() + "?mode=ro", uri=True)) as inbox:
            self.assertEqual(inbox.execute("SELECT count(*) FROM intake_intents").fetchone()[0], 1)
            self.assertEqual(inbox.execute("SELECT count(*) FROM acknowledgements").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()
