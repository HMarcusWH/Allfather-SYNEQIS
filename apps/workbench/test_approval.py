"""Exercise the installed workbench with exact native N06 synthetic cases."""

from contextlib import closing, contextmanager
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
BIN = Path(os.environ["SYNEQIS_BIN_DIR"]).resolve()
CLI = BIN / "syneqis-cli"
WORKBENCH = BIN / "syneqis-workbench"


class ApprovalWorkbench(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        scratch = tempfile.TemporaryDirectory()
        cls.addClassCleanup(scratch.cleanup)
        cls.provision = Path(scratch.name) / "issue-session"
        lib = BIN.parent / "lib"
        subprocess.run(["rustc", "--edition", "2021", HERE / "approval_test_session.rs",
                        "-L", f"dependency={lib}", "--extern", f"syneqis_identity={lib / 'libsyneqis_identity.rlib'}",
                        "--extern", f"syneqis_kernel={lib / 'libsyneqis_kernel.rlib'}", "-o", cls.provision],
                       check=True, timeout=90)

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name) / "fixture"
        native = subprocess.check_output([CLI, "approval-pending-demo", "--out", self.root], timeout=30)
        self.cases = json.loads(native)["cases"]
        self.db = self.root / self.cases["pending-a"]["database"]
        self.approver, self.requester = subprocess.check_output([self.provision, self.db], timeout=30).decode().splitlines()
        views = [{"id": name, "title": f"Review {name}", "model": "approval", "arguments": args}
                 for name, args in self.cases.items()]
        self.config = self.root / "views.json"
        self.config.write_text(json.dumps({"version": 1, "views": views}), encoding="utf-8")

    @contextmanager
    def server(self, credential):
        process = subprocess.Popen([sys.executable, "-B", WORKBENCH, "--bin-dir", BIN,
                                    "--views", self.config, "--history", self.root / "workbench.sqlite",
                                    "--governance-session-stdin"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True)
        try:
            process.stdin.write(credential + "\n")
            process.stdin.flush()
            address = urlsplit(process.stdout.readline().strip())
            self.assertEqual(address.hostname, "127.0.0.1")
            yield address
        finally:
            process.terminate()
            _, stderr = process.communicate(timeout=10)
            self.assertNotIn(credential, stderr)

    def request(self, address, path, form=None, origin=True):
        headers = {}
        if form is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            if origin is not None:
                headers["Origin"] = f"http://{address.netloc}" if origin is True else origin
        with closing(http.client.HTTPConnection(address.hostname, address.port, timeout=30)) as client:
            client.request("GET" if form is None else "POST", address.path + path,
                           body=None if form is None else urlencode(form), headers=headers)
            response = client.getresponse()
            body = response.read().decode("utf-8")
            if response.status == 200 and "<form" in body:
                self.assertEqual(response.getheader("Referrer-Policy"), "same-origin")
            self.assertNotIn(self.approver, body)
            self.assertNotIn(self.requester, body)
            return response.status, body

    def field(self, body, name):
        match = re.search(f'name="{name}" value="([^"]+)"', body)
        self.assertIsNotNone(match, body)
        return html.unescape(match[1])

    def preview(self, address, case, operation):
        status, page = self.request(address, f"case/{case}")
        self.assertEqual(status, 200, page)
        status, preview = self.request(address, f"case/{case}/prepare",
                                       {"basis": self.field(page, "basis"), "action": operation})
        self.assertEqual(status, 200, preview)
        for key in ("proposal_sha256", "verdict_sha256", "action_sha256", "request_sha256"):
            self.assertIn(self.cases[case][key], preview)
        self.assertIn("Append a synthetic lab note", preview)
        return self.field(preview, "confirmation")

    def decisions(self):
        with closing(sqlite3.connect(f"{self.db.as_uri()}?mode=ro", uri=True)) as db:
            events = db.execute("SELECT event FROM record_ledger ORDER BY seq").fetchall()
            effects = db.execute("SELECT count(*) FROM record_effects").fetchone()[0]
        self.assertEqual(effects, 0)
        return [event for (event,) in events if event != "APPROVAL_REQUESTED"]

    def test_exact_approve_deny_replay_and_competing_confirmation(self):
        with self.server(self.approver) as address:
            status, dashboard = self.request(address, "")
            self.assertEqual(status, 200)
            self.assertIn("Synthetic approval case", dashboard)
            approved = self.preview(address, "pending-a", "APPROVE")
            stale = self.preview(address, "pending-a", "DENY")
            denied = self.preview(address, "pending-b", "DENY")
            self.assertEqual(self.decisions(), [])
            approve = {"confirmation": approved}
            for origin in (None, "null", "http://example.test"):
                self.assertEqual(self.request(address, "case/pending-a/confirm", approve, origin)[0], 403)
            self.assertEqual(self.request(address, "case/pending-b/confirm", approve)[0], 403)
            self.assertEqual(self.decisions(), [])
            status, page = self.request(address, "case/pending-a/confirm", approve)
            self.assertEqual(status, 200, page)
            self.assertIn("APPROVED", page)
            self.assertIn("Verified ledger SHA-256", page)
            self.assertEqual(self.request(address, "case/pending-a/confirm", {"confirmation": stale})[0], 409)
            status, page = self.request(address, "case/pending-a/confirm", approve)
            self.assertEqual(status, 200, page)
            self.assertIn("Existing decision read back", page)
            status, page = self.request(address, "case/pending-b/confirm", {"confirmation": denied})
            self.assertEqual(status, 200, page)
            self.assertIn("DENIED", page)
            self.assertEqual(self.decisions(), ["APPROVED", "DENIED"])
        with self.server(self.approver) as address:
            self.assertEqual(self.request(address, "case/pending-a/confirm", approve)[0], 403)
            status, page = self.request(address, "case/pending-a")
            self.assertEqual(status, 200, page)
            self.assertIn("APPROVED", page)
            self.assertNotIn("Preview approve", page)

    def test_requester_and_changed_bytes_are_refused(self):
        with self.server(self.requester) as address:
            status, page = self.request(address, "case/pending-c")
            self.assertEqual(status, 403, page)
            self.assertIn("APPROVER_NOT_INDEPENDENT", page)
        with self.server(self.approver) as address:
            command = self.preview(address, "pending-c", "APPROVE")
            (self.root / self.cases["pending-c"]["action"]).write_bytes(b"Changed synthetic bytes")
            status, page = self.request(address, "case/pending-c/confirm", {"confirmation": command})
            self.assertEqual(status, 409, page)
            self.assertIn("ACTION_PIN_MISMATCH", page)
            self.assertEqual(self.decisions(), [])


if __name__ == "__main__":
    unittest.main()
