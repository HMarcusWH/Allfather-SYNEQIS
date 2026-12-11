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

    def configure_queue(self):
        scope = self.cases["pending-a"]["scope"]
        views = [{"id": "queue", "title": "Local approvals", "model": "approval-queue",
                  "arguments": {"database": self.db.name, "scope": scope}},
                 {"id": "foreign", "title": "Foreign approvals", "model": "approval-queue",
                  "arguments": {"database": self.db.name, "scope": {**scope, "workspace": "foreign"}}}]
        self.config.write_text(json.dumps({"version": 1, "views": views}), encoding="utf-8")
        # A normal queue recovers exact approved bytes from the native journal.
        for case in self.cases.values():
            (self.root / case["action"]).unlink()

    def test_scoped_queue_reopens_exact_cases_and_never_grants_an_effect(self):
        selected = self.cases["pending-a"]
        self.configure_queue()
        with self.server(self.approver) as address:
            status, queue = self.request(address, "find/queue")
            self.assertEqual(status, 200, queue)
            for case in self.cases.values():
                self.assertIn(case["request_sha256"], queue)
                self.assertNotIn(case["action_sha256"], queue)
            self.assertEqual(self.request(address, "find/foreign")[0], 403)
            self.assertEqual(self.request(address, "find/queue?scope=foreign")[0], 404)
            self.assertEqual(self.request(address, "find/queue?after=2049")[0], 200)
            self.assertEqual(self.request(address, "find/queue?after=9007199254740992")[0], 404)
            path = f"find/queue/case/{selected['request_sha256']}"
            self.assertEqual(self.request(address, path.replace("/queue/", "/foreign/"))[0], 403)
            self.assertEqual(self.request(address, "find/queue/case/" + "0" * 64)[0], 404)
            status, page = self.request(address, path)
            self.assertEqual(status, 200, page)
            self.assertIn("Exact proposal citations", page)
            self.assertIn(selected["action_sha256"], page)
            self.assertIn("Append a synthetic lab note", page)
            form = {"action": "APPROVE", "basis": self.field(page, "basis")}
            self.assertEqual(self.request(address, path + "/prepare", form, origin=None)[0], 403)
            status, preview = self.request(address, path + "/prepare", form)
            self.assertEqual(status, 200, preview)
            self.assertIn(selected["request_sha256"], preview)
            confirm = {"confirmation": self.field(preview, "confirmation")}
            other = path.replace(selected["request_sha256"], self.cases["pending-b"]["request_sha256"])
            self.assertEqual(self.request(address, other + "/confirm", confirm)[0], 403)
            status, recorded = self.request(address, path + "/confirm", confirm)
            self.assertEqual(status, 200, recorded)
            self.assertIn("Verified ledger SHA-256", recorded)
            self.assertEqual(self.decisions(), ["APPROVED"])
            self.assertNotIn(selected["request_sha256"], self.request(address, "find/queue")[1])
            self.assertIn("Existing decision read back", self.request(address, path + "/confirm", confirm)[1])
            self.assertEqual(self.decisions(), ["APPROVED"])
        with self.server(self.requester) as address:
            status, empty = self.request(address, "find/queue")
            self.assertEqual(status, 200, empty)
            self.assertIn("No matching cases", empty)
            self.assertEqual(self.request(address, path)[0], 404)

    def test_native_queue_cursor_never_returns_raw_bytes_in_list(self):
        scope = self.cases["pending-a"]["scope"]
        request = {"schema": "syneqis-approval-queue/v1", "operation": "LIST", "session": self.approver,
                   "scope": scope, "after": 0, "limit": 1}
        returned = []
        previous = 0
        while True:
            raw = subprocess.check_output([CLI, "approval-queue", "--db", self.db],
                                          input=json.dumps(request).encode(), timeout=30)
            self.assertNotIn(self.approver.encode(), raw)
            page = json.loads(raw)
            [case] = page["cases"]
            self.assertIsNone(case["action_hex_chunks"])
            self.assertGreater(case["case"]["sequence"], previous)
            self.assertIsNone(case["evidence"])
            returned.append(case["request_sha256"])
            if page["after"] is None:
                break
            previous = request["after"] = page["after"]
        self.assertEqual(set(returned), {case["request_sha256"] for case in self.cases.values()})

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
