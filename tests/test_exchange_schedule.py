"""Public Track A scheduler tests. Abrupt exits preserve the normal child and queue files."""
from contextlib import closing
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


SOURCE = Path(__file__).resolve().parents[1] / "product/exchange/api/schedule.py"
BIN = Path(os.environ.get("SYNEQIS_BIN_DIR", "bin")).resolve()
WORKER = BIN / "syneqis-exchange-worker" if os.environ.get("SYNEQIS_INSTALL") else SOURCE
spec = importlib.util.spec_from_file_location("exchange_schedule", SOURCE)
worker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(worker)


class Schedule(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.queue = self.root / "queue"

    def cli(self, action, *options, expected=0):
        proc = subprocess.run([sys.executable, "-IB", WORKER, action, "--queue", self.queue, *options],
                              capture_output=True, timeout=60)
        self.assertEqual(proc.returncode, expected, proc.stderr)
        if expected in (0, 10):
            data = json.loads(proc.stdout)
            self.assertFalse(data["authority_granted"])
            self.assertEqual(data["partner_assessment"], "NOT_ASSESSED")
            return data
        self.assertFalse(proc.stdout)

    def plan(self, name="first", label="one", scenario="allow", delay=0, expected=0):
        plan = self.root / "plan.json"
        raw = json.dumps({"schema": "track-a/plan/1",
                          "jobs": [{"id": label, "scenario": scenario, "withhold": []}]}).encode()
        plan.write_bytes(raw)
        pin = hashlib.sha256(raw).hexdigest()
        self.cli("submit", "--name", name, "--plan", plan, "--plan-sha256", pin,
                 "--delay-seconds", str(delay), expected=expected)
        return pin

    def status(self, name="first"):
        return self.cli("status", "--name", name)["batches"][0]

    def test_pins_capacity_stop_and_single_writer(self):
        self.cli("init", "--capacity", "2")
        self.plan("../other", expected=1)
        self.plan(scenario="live", expected=1)
        self.plan()
        self.plan()
        self.plan(scenario="refuse", expected=1)
        self.plan("other", expected=1)
        self.plan("other", "two", "revoked")
        self.plan("excess", "three", expected=1)
        self.cli("hold", "--name", "first")
        self.cli("stop")
        self.assertTrue(self.cli("run")["stopped"])
        self.assertFalse(any((self.queue / "batches").iterdir()))
        self.cli("resume")
        fd = os.open(self.queue, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.cli("run", expected=1)
        finally:
            os.close(fd)
        self.assertEqual([x["state"] for x in self.cli("run")["batches"]], ["READY", "DONE"])
        self.cli("release", "--name", "first")
        completed = self.cli("run")
        self.assertEqual(completed, self.cli("run"))
        for item in completed["batches"]:
            self.assertEqual((item["state"], item["attempt"]), ("DONE", 1))
            inbox = self.queue / "batches" / item["name"] / "inbox.sqlite"
            with closing(sqlite3.connect(inbox)) as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM versions").fetchone(), (1,))

    def test_missing_or_changed_plan_fails_closed(self):
        self.cli("init")
        self.plan()
        (self.queue / "plans/first.json").write_text("{}")
        self.assertEqual(self.cli("run", expected=10)["alerts"], ["first"])
        self.assertEqual(self.status()["state"], "RECONCILE")
        self.assertFalse((self.queue / "batches/first").exists())

    def interrupt(self):
        self.cli("init", "--retry-seconds", "30")
        pin = self.plan()
        # Terminate only this test process after the real child completed,
        # before the scheduler commits its own completion.
        script = """
import os, runpy, sys
entry = runpy.run_path(sys.argv[1])["main"]
entry.__globals__["finish"] = lambda *args: os._exit(73)
del sys.argv[1]
entry()
"""
        proc = subprocess.run([sys.executable, "-IB", "-c", script, WORKER, "run",
                               "--queue", self.queue], timeout=60)
        self.assertEqual(proc.returncode, 73)
        self.assertEqual(self.status()["state"], "RUNNING")
        return pin

    def test_lost_completion_reconstructs_without_another_dispatch(self):
        self.interrupt()
        work = self.queue / "batches/first"
        original = (work / "one/observed.json").read_bytes()
        first_retry = self.cli("run")["batches"][0]
        self.assertEqual(first_retry["state"], "RETRY")
        self.assertEqual(self.status()["history"][0]["result"], "INTERRUPTED")
        with closing(sqlite3.connect(self.queue / "queue.sqlite")) as db:
            db.row_factory = sqlite3.Row
            with patch.object(worker, "now", return_value=first_retry["due"]):
                worker.run(self.queue, db, 1, 1, 1)
        self.assertEqual(self.status()["state"], "DONE")
        self.assertEqual((work / "one/observed.json").read_bytes(), original)
        with closing(sqlite3.connect(work / "outbox.sqlite")) as db:
            self.assertEqual(db.execute("SELECT attempts FROM versions").fetchall(), [(1,)])

    def test_uncertain_job_requires_original_observation_and_pin(self):
        pin = self.interrupt()
        work = self.queue / "batches/first"
        observation = work / "one/observed.json"
        held = self.root / "held.json"
        observation.rename(held)
        for _ in range(2):
            self.assertEqual(self.cli("run", expected=10)["alerts"], ["first"])
        self.assertEqual(self.status()["attempt"], 1)
        self.cli("release", "--name", "first", expected=1)
        args = ("reconcile", "--name", "first", "--plan-sha256")
        self.cli(*args, pin, expected=1)
        self.assertFalse(observation.exists())
        held.rename(observation)
        self.cli(*args, "0"*64, expected=1)
        self.cli(*args, pin)
        self.assertEqual(self.cli("run")["batches"][0]["state"], "DONE")

    def test_delayed_plan_lag_and_projection_retry_budget(self):
        state = self.root / "api"
        state.mkdir(mode=0o700)
        self.cli("init", "--api-state", state, "--alert-after", "5", "--max-attempts", "2")
        self.plan(delay=3600)
        pending = self.cli("run")["batches"][0]
        self.assertEqual(pending["attempt"], 0)
        with closing(sqlite3.connect(self.queue / "queue.sqlite")) as db:
            db.row_factory = sqlite3.Row
            with patch.object(worker, "now", return_value=pending["due"]+10):
                worker.run(self.queue, db, 1, 1, 1)
                with patch.object(worker, "invoke", return_value="TIMEOUT") as call:
                    worker.run(self.queue, db, 1, 1, 1)
                    self.assertEqual(call.call_args.args[0][:4], [worker.API, "sync", "--state", state])
                self.assertEqual(worker.report(db)["alerts"], ["first"])
                db.rollback()
            self.assertEqual(self.status()["phase"], "SYNC")
            with patch.object(worker, "now", return_value=pending["due"]+15):
                with patch.object(worker, "invoke", return_value="COMMAND_FAILED") as call:
                    worker.run(self.queue, db, 8, 1, 1)
                    self.assertEqual(call.call_count, 1)
        row = self.status()
        self.assertEqual(row["state"], "EXHAUSTED")
        self.assertEqual([a["phase"] for a in row["history"]], ["CAPTURE","SYNC","SYNC"])
        self.assertEqual(self.cli("run", expected=10)["alerts"], ["first"])

    def test_restored_queue_targets_the_restored_sibling_api(self):
        def command(tool, *args):
            return json.loads(subprocess.check_output([sys.executable, "-IB", tool, *args], timeout=60))

        if WORKER == SOURCE:
            api, custody = SOURCE.with_name("server.py"), SOURCE.with_name("custody.py")
            tools = self.root / "tools"
            tools.mkdir()
            (tools / "syneqis-exchange-api").symlink_to(api)
            (tools / "syneqis-track-a").symlink_to(BIN / "syneqis-track-a")
            self.enterContext(patch.dict(os.environ, SYNEQIS_BIN_DIR=str(tools), SYNEQIS_INSTALL=str(BIN.parent)))
        else:
            api, custody = BIN / "syneqis-exchange-api", BIN / "syneqis-exchange-custody"
        estate = self.root / "estate"
        estate.mkdir(mode=0o700)
        self.queue = estate / "queue"
        state = estate / "state"
        archive = self.root / "backup"
        restored = self.root / "restored"
        pin = hashlib.sha256((BIN.parent / "install-manifest.json").read_bytes()).hexdigest()
        command(api, "init", "--state", state, "--manifest-sha256", pin)
        command(api, "authorize", "--state", state, "--connection", "reader",
                "--tenant", "tenant-a", "--workspace", "lab-a", "--audience", "review-lab",
                "--source", "first", "--source", "second", "--token-file", self.root / "original-token")
        self.cli("init", "--api-state", state)
        self.plan()
        self.plan("second", "two")
        self.cli("hold", "--name", "second")
        self.cli("run")
        self.assertEqual(self.status()["state"], "DONE")
        self.cli("stop")
        for path in estate.rglob("source.sqlite"):
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0], 0)
        manifest = command(custody, "backup", "--closed", "--root", estate, "--out", archive)
        outcome = command(custody, "restore", "--closed", "--archive", archive,
                          "--out", restored, "--sha256", manifest["manifest_sha256"])
        self.assertEqual(outcome["active_connections_revoked"], 1)
        self.queue = restored / "queue"
        command(api, "rotate", "--state", restored / "state", "--connection", "reader",
                "--token-file", self.root / "new-token")
        self.cli("release", "--name", "second")
        self.cli("resume")
        self.cli("run")
        self.assertEqual(self.status("second")["state"], "DONE")
        for base, expected in ((estate, 1), (restored, 2)):
            result = command(api, "audit", "--state", base / "state")
            self.assertEqual(result["connections"][0]["published"], expected)
