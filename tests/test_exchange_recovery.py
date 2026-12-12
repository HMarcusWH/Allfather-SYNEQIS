"""Reconcile a restored producer against an independently retained recipient."""
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import runpy
import sqlite3
import subprocess
import tempfile
import unittest


@unittest.skipUnless(os.environ.get("SYNEQIS_INSTALL"), "needs the staged development build")
class RestoreBehindClient(unittest.TestCase):
    def test_receipt_replay_precedes_new_work(self):
        install = Path(os.environ["SYNEQIS_INSTALL"]).resolve()
        binaries = install / "bin"
        serve = runpy.run_path(str(binaries / "syneqis-exchange-replay"))["serve"]
        pin = hashlib.sha256((install / "install-manifest.json").read_bytes()).hexdigest()

        def run(program, *args):
            result = subprocess.check_output(
                [binaries / ("syneqis-exchange-" + program), *args], timeout=90)
            return json.loads(result)

        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            estate = root / "estate"
            estate.mkdir(mode=0o700)
            state, queue = estate / "api", estate / "queue"

            def api(command, *args):
                return run("api", command, "--state", state, *args)

            def worker(command, *args):
                return run("worker", command, "--queue", queue, *args)

            def client(port, *args):
                return run("client", "--db", root / "recipient.sqlite", "--connection", "trial",
                           "--port", port, "--token-file", token, *args)

            token = root / "original.token"
            api("init", "--manifest-sha256", pin)
            api("authorize", "--tenant", "tenant-a", "--workspace", "lab-a", "--audience", "review-lab",
                "--connection", "trial", "--source", "first", "--source", "second", "--token-file", token)
            worker("init", "--api-state", state)
            for batch in ("first", "second"):
                plan = root / (batch + ".json")
                job = {"id": batch + "-job", "scenario": "allow", "withhold": []}
                plan.write_text(json.dumps({"schema": "track-a/plan/1", "jobs": [job]}))
                worker("submit", "--name", batch, "--plan", plan, "--plan-sha256",
                       hashlib.sha256(plan.read_bytes()).hexdigest())
            worker("hold", "--name", "second")
            worker("run")
            worker("stop")
            for path in estate.rglob("source.sqlite"):
                with closing(sqlite3.connect(path)) as db:
                    self.assertEqual(db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0], 0)
            backup = run("custody", "backup", "--closed", "--root", estate, "--out", root / "copy")
            # This import happened after the operator's backup.
            with serve(state) as port:
                self.assertEqual(client(port)["imported"], 1)
            self.assertEqual(api("audit")["connections"][0]["acknowledged"], 1)
            restored = root / "restored"
            result = run("custody", "restore", "--closed", "--archive", root / "copy",
                         "--sha256", backup["manifest_sha256"], "--out", restored)
            self.assertEqual(result["active_connections_revoked"], 1)
            state, queue = restored / "api", restored / "queue"
            token = root / "new.token"
            api("rotate", "--connection", "trial", "--token-file", token)
            with serve(state) as port:
                self.assertEqual(client(port)["imported"], 0)
                self.assertEqual(api("audit")["connections"][0]["pending"], 1)
                self.assertEqual(client(port, "--replay-receipts")["replayed"], 1)
                self.assertEqual(api("audit")["connections"][0]["pending"], 0)
                worker("resume")
                worker("release", "--name", "second")
                worker("run")
                self.assertEqual(client(port)["imported"], 1)
                self.assertEqual(client(port)["imported"], 0)
            current = api("audit")["connections"][0]
            self.assertEqual((current["published"], current["acknowledged"], current["pending"]), (2, 2, 0))
            api("revoke", "--connection", "trial")
