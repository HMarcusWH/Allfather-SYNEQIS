"""Exercise the browser read models through an installed SYNEQIS distribution."""

from contextlib import closing, contextmanager
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import urlsplit


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BIN = Path(os.environ["SYNEQIS_BIN_DIR"]).resolve()
CLI = BIN / "syneqis-cli"
INSTALLED_WORKBENCH = BIN / "syneqis-workbench"
WORKBENCH = INSTALLED_WORKBENCH if INSTALLED_WORKBENCH.is_file() else HERE / "workbench.py"
SNAPSHOT_FIXTURE = ROOT / "modules/authority/identity/tests/fixtures/evidence_read.json"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class WorkbenchTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)
        self.state = self.work / "history.sqlite"
        self.config = self.work / "views.json"
        self.record_store = self.work / "records.sqlite"
        self.ref = self.work / "ref.json"
        self.payload = self.work / "evidence.json"
        self.ref.write_text(json.dumps({
            "source_system": "demo", "tenant": "north", "workspace": "lab",
            "kind": "EVIDENCE", "native_id": "capture-1", "version": "1",
        }), encoding="utf-8")
        shutil.copyfile(SNAPSHOT_FIXTURE, self.payload)
        self.command(CLI, "record-import", "--db", self.record_store, "--identity", self.ref, "--payload", self.payload)
        pin = sha(self.payload.read_bytes())
        evidence = {"path": self.payload.name, "sha256": pin}
        record = {"db": self.record_store.name, "identity": self.ref.name}
        access = dict(record, **{"source-system": "demo", "tenant": "north", "workspace": "lab",
                                "operator": "auditor", "as-of": "2030-01-01T12:00:00.000Z",
                                "snapshot-sha256": pin})
        self.views = [
            {"id": "record", "title": "Evidence <record>", "model": "record", "arguments": record, "evidence": evidence},
            {"id": "access", "title": "Historical membership", "model": "access", "arguments": access, "evidence": evidence},
            {"id": "denied", "title": "Unknown operator", "model": "access", "arguments": dict(access, operator="unknown"), "evidence": evidence},
        ]
        self.write_views()

    def write_views(self):
        self.config.write_text(json.dumps({"version": 1, "views": self.views}), encoding="utf-8")

    def command(self, *args):
        return subprocess.check_output(args, timeout=30)

    @contextmanager
    def server(self, command=None, env=None):
        if command is None:
            command = [sys.executable, "-B", str(WORKBENCH)]
        process = subprocess.Popen([*command, "--bin-dir", str(BIN),
                                    "--views", str(self.config), "--history", str(self.state)],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        try:
            address = urlsplit(process.stdout.readline().strip())
            self.assertEqual(address.hostname, "127.0.0.1")
            yield address
        finally:
            process.terminate()
            process.communicate(timeout=10)

    def request(self, address, method, path, headers=None):
        with closing(http.client.HTTPConnection(address.hostname, address.port, timeout=30)) as client:
            client.request(method, path, headers=headers or {})
            response = client.getresponse()
            return response.status, dict(response.headers), response.read()

    def observe(self, address, view):
        status, headers, _ = self.request(address, "POST", address.path + "observe/" + view)
        self.assertEqual(status, 303)
        return headers["Location"]

    def test_standalone_startup_preserves_install_inventory(self):
        install = self.work / "install"
        executable = install / "bin/syneqis-workbench"
        executable.parent.mkdir(parents=True)
        shutil.copy2(WORKBENCH, executable)
        assets = install / "share/syneqis/workbench"
        assets.mkdir(parents=True)
        for name in ("approval.py", "governance.py", "workbench.css"):
            shutil.copyfile(HERE / name, assets / name)

        def inventory():
            return {path.relative_to(install): sha(path.read_bytes()) for path in install.rglob("*") if path.is_file()}

        before = inventory()
        environment = {key: value for key, value in os.environ.items()
                       if key not in {"PYTHONDONTWRITEBYTECODE", "PYTHONPYCACHEPREFIX"}}
        with self.server([str(executable)], env=environment) as address:
            self.assertEqual(self.request(address, "GET", address.path)[0], 200)
        self.assertEqual(inventory(), before)

    def test_native_bytes_evidence_pin_and_restart(self):
        direct = self.command(CLI, "record-inspect", "--db", self.record_store, "--identity", self.ref)
        with self.server() as address:
            _, _, body = self.request(address, "GET", address.path)
            self.assertIn(b"Evidence &lt;record&gt;", body)
            observed = self.observe(address, "record")
            _, _, body = self.request(address, "GET", observed)
            self.assertIn(sha(direct).encode(), body)
            evidence = observed.replace("/history/", "/evidence/")
            self.assertEqual(self.request(address, "GET", evidence)[0], 200)
            self.assertEqual(self.request(address, "GET", address.path, {"Host": "other.example"})[0], 404)
            self.assertEqual(self.request(address, "POST", address.path + "observe/record", {"Origin": "http://other.example"})[0], 403)
            self.payload.write_bytes(b"changed")
            self.assertEqual(self.request(address, "GET", evidence)[0], 409)
        with self.server() as address:
            _, _, body = self.request(address, "GET", address.path)
            self.assertIn(b"history/1", body)
            again = self.observe(address, "record")
            self.assertTrue(again.endswith("/history/2"))
        with closing(sqlite3.connect(self.state)) as db:
            rows = db.execute("SELECT stdout, basis_pin, evidence_pin FROM observations ORDER BY id").fetchall()
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0], rows[1])
            self.assertEqual(rows[0][0], direct)
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute("DELETE FROM observations")

    def test_failed_scope_and_unselected_history_remain_out_of_view(self):
        with self.server() as address:
            matched = self.observe(address, "access")
            denied = self.observe(address, "denied")
            self.assertIn(b"Matched", self.request(address, "GET", matched)[2])
            self.assertIn(b"Denied", self.request(address, "GET", denied)[2])
            self.assertEqual(self.request(address, "GET", denied.replace("/history/", "/evidence/"))[0], 404)
        self.views = [self.views[2]]
        self.write_views()
        with self.server() as address:
            self.assertEqual(self.request(address, "GET", address.path + "history/1")[0], 404)
            self.assertEqual(self.request(address, "GET", address.path + "history/2")[0], 200)

    def test_pinned_effect_uses_native_checkpoint(self):
        receipt = self.work / "receipt.json"
        receipt.write_bytes(self.command(BIN / "syneqis-ffbbp-check", "binary_error",
                                         ROOT / "math/ffbbp/erasing-channel.json"))
        case = self.work / "approval"
        report = json.loads(self.command(CLI, "approval-demo", "--out", case, "--evidence", receipt,
                                         "--evidence-sha256", sha(receipt.read_bytes())))
        database, snapshot = case / report["database"], self.work / "snapshot.sqlite"
        with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as src, closing(sqlite3.connect(snapshot)) as dst:
            src.backup(dst)
        arguments = {"snapshot": snapshot.name, "source-system": "demo", "tenant": "synthetic", "workspace": "council-lab",
                     "snapshot-sha256": sha(snapshot.read_bytes()), "tip-sha256": report["history"]["tip"],
                     "request-sha256": report["scenarios"]["written"]["cases"]["request"]["request_digest"],
                     "sequence": str(report["history"]["sequence"])}
        self.views = [{"id": "effect", "title": "Approved action", "model": "effect", "arguments": arguments,
                       "evidence": {"path": receipt.name, "sha256": sha(receipt.read_bytes())}}]
        self.write_views()
        with self.server() as address:
            observed = self.observe(address, "effect")
            self.assertIn(b"LOCAL_RECORD_WRITTEN", self.request(address, "GET", observed)[2])
            self.assertEqual(self.request(address, "GET", observed.replace("/history/", "/evidence/"))[0], 200)
        with closing(sqlite3.connect(self.state)) as db:
            [(raw,)] = db.execute("SELECT stdout FROM observations").fetchall()
            effect = json.loads(raw)
            self.assertEqual(effect["snapshot_sha256"], arguments["snapshot-sha256"])
            self.assertEqual(effect["effect_count"], 1)


if __name__ == "__main__":
    unittest.main()
