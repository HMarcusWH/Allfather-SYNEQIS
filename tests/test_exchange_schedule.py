"""Public Track A scheduler tests. Abrupt exits preserve the normal child and queue files."""
from contextlib import closing
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import shutil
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

    def test_submit_exit_at_every_publication_boundary_and_closed_transfer(self):
        estate = self.root / "estate"
        estate.mkdir(mode=0o700)
        self.queue = estate / "queue"
        api, custody = BIN / "syneqis-exchange-api", BIN / "syneqis-exchange-custody"
        state, archive = estate / "api", self.root / "backup"

        def command(tool, *args):
            return json.loads(subprocess.check_output([sys.executable, "-IB", tool, *args], timeout=60))

        pin = hashlib.sha256((BIN.parent / "install-manifest.json").read_bytes()).hexdigest()
        command(api, "init", "--state", state, "--manifest-sha256", pin)
        command(api, "authorize", "--state", state, "--connection", "reader",
                "--tenant", "tenant-a", "--workspace", "lab-a", "--audience", "review-lab",
                "--source", "before", "--source", "after", "--source", "commit",
                "--token-file", self.root / "token")
        self.cli("init", "--api-state", state)
        script = """
from contextlib import contextmanager
import os,runpy,sys
entry = runpy.run_path(sys.argv[1])["main"]
g = entry.__globals__
publish, transaction, when = g["publish_plan"], g["transaction"], sys.argv[2]
def abrupt(*args):
    if when == "before": os._exit(71)
    publish(*args)
    if when == "after": os._exit(71)
@contextmanager
def interrupted(db):
    with transaction(db):
        yield
        os._exit(71)
g.update(publish_plan=abrupt, transaction=interrupted)
del sys.argv[1:3]
entry()
"""
        for name in ("before", "after", "commit"):
            plan = self.root / "plan"
            plan.write_text(json.dumps({"schema": "track-a/plan/1", "jobs": [
                {"id": name, "scenario": "allow", "withhold": []}]}))
            pin = hashlib.sha256(plan.read_bytes()).hexdigest()
            args = ["--name", name, "--plan", plan, "--plan-sha256", pin]
            result = subprocess.run([sys.executable, "-IB", "-c", script, WORKER, name,
                                     "submit", "--queue", self.queue, *args], timeout=30)
            self.assertEqual(result.returncode, 71)
            self.cli("submit", *args)
            self.cli("submit", *args)
        plans = list((self.queue / "plans").iterdir())
        self.assertEqual(len(plans), 3)
        self.assertEqual([p.stat().st_nlink for p in plans], [1, 1, 1])
        self.assertEqual([r["state"] for r in self.cli("run")["batches"]], ["DONE"] * 3)
        self.cli("stop")
        for path in estate.rglob("source.sqlite"):
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0], 0)
        manifest = command(custody, "backup", "--closed", "--root", estate, "--out", archive)
        restored = self.root / "restored"
        outcome = command(custody, "restore", "--closed", "--archive", archive,
                          "--out", restored, "--sha256", manifest["manifest_sha256"])
        self.assertEqual(outcome["track_stores"], 3)
        # Independently damage each staged copy. The queue and API must refer
        # to the same physical batch, not just some history in the estate.
        for fault in ("job", "attempt", "swap", "missing", "rename", "link"):
            with self.subTest(fault=fault):
                changed = self.root / fault
                shutil.copytree(restored, changed)
                queue = changed / "queue"
                batch = queue / "batches/before"
                if fault == "swap":
                    batch.rename(queue / "save")
                    (queue / "batches/after").rename(batch)
                    (queue / "save").rename(queue / "batches/after")
                elif fault == "missing":
                    shutil.rmtree(batch)
                elif fault == "link":
                    (self.root / "extra-link").hardlink_to(queue / "plans/before.json")
                else:
                    with closing(sqlite3.connect(queue / "queue.sqlite")) as db, db:
                        db.execute({"job": "DELETE FROM jobs WHERE id='before'",
                                    "attempt": "DELETE FROM attempts WHERE batch='before' AND phase='SYNC'",
                                    "rename": "UPDATE batches SET name='new' WHERE name='before'"}[fault])
                target = self.root / "refused"
                proc = subprocess.run([sys.executable, "-IB", custody, "backup", "--closed",
                                       "--root", changed, "--out", target], capture_output=True, timeout=60)
                self.assertEqual(proc.returncode, 20)
                self.assertFalse(target.exists())

    def test_admission_accounts_for_jobs_and_actual_closed_bytes(self):
        self.cli("init", "--capacity", "4096")
        plan = self.root / "plan"
        def submit(name, count):
            jobs = [{"id": f"{name}-{i}", "scenario": "allow", "withhold": []} for i in range(count)]
            plan.write_text(json.dumps({"schema": "track-a/plan/1", "jobs": jobs}))
            pin = hashlib.sha256(plan.read_bytes()).hexdigest()
            preview = self.cli("preflight", "--plan", plan, "--plan-sha256", pin)["proposal"]
            self.assertEqual(preview["within_recovery_budget"], name in ("a", "b", "c", "d"))
            self.assertEqual(preview["jobs"], count)
            self.assertFalse((self.queue / "plans" / (name + ".json")).exists())
            return subprocess.run([sys.executable, "-IB", WORKER, "submit", "--queue", self.queue,
                                   "--name", name, "--plan", plan, "--plan-sha256", pin],
                                  capture_output=True, timeout=30)
        for name in ("a", "b", "c", "d"):
            self.assertEqual(submit(name, 32).returncode, 0)
        budget = self.cli("status")["recovery"]
        self.assertGreater(budget["entries_remaining"], 0)
        self.assertGreater(budget["bytes_remaining"], 0)
        for name, count in (("e", 32), ("f", 1)):
            if name == "f":
                with (self.queue / "large.sqlite").open("wb") as fp:
                    fp.truncate(64 << 20)
            rejected = submit(name, count)
            self.assertEqual(rejected.returncode, 1)
            self.assertIn(b"closed recovery capacity exceeded", rejected.stderr)
            self.assertFalse((self.queue / "plans" / (name + ".json")).exists())
        self.assertEqual(len(self.cli("status")["batches"]), 4)
        self.assertFalse(any((self.queue / "batches").iterdir()))

    def test_close_interrupted_capture_never_redispatches_any_job(self):
        # The child actually captures job one. Fail before job two's ticket
        # and again while observing job two's native callback.
        script = """
import runpy,sys
entry = runpy.run_path(sys.argv[1])["main"]
g = entry.__globals__
write, observe, boundary = g["write"], g["observe"], sys.argv[2]
def interrupted(path, value):
    if boundary == "before" and path.name == "two.json":
        raise ValueError("before second reservation")
    write(path, value)
def fail_callback(store, query):
    if store.parent.name == "two" and "ATTEMPT_RESERVATION" in query:
        raise ValueError("during callback")
    return observe(store, query)
g.update(write=interrupted, observe=fail_callback)
del sys.argv[1:3]
try:
    entry()
except ValueError:
    sys.exit(71)
"""
        for boundary in ("before", "callback"):
            with self.subTest(boundary=boundary):
                estate = self.root / boundary
                estate.mkdir(mode=0o700)
                self.queue = estate / "queue"
                api = BIN / "syneqis-exchange-api"
                manifest = hashlib.sha256((BIN.parent / "install-manifest.json").read_bytes()).hexdigest()
                subprocess.run([sys.executable, "-IB", api, "init", "--state", estate / "api",
                                "--manifest-sha256", manifest], check=True, capture_output=True, timeout=60)
                self.cli("init", "--api-state", estate / "api")
                plan = self.root / "plan"
                jobs = [{"id": name, "scenario": "allow", "withhold": []}
                        for name in ("one", "two", "three")]
                plan.write_text(json.dumps({"schema": "track-a/plan/1", "jobs": jobs}))
                pin = hashlib.sha256(plan.read_bytes()).hexdigest()
                self.cli("submit", "--name", "first", "--plan", plan, "--plan-sha256", pin)
                with closing(sqlite3.connect(self.queue / "queue.sqlite")) as db:
                    db.row_factory = sqlite3.Row
                    self.assertEqual(worker.claim(self.queue, db)["attempt"], 1)
                work = self.queue / "batches/first"
                proc = subprocess.run([sys.executable, "-IB", "-c", script, BIN / "syneqis-track-a",
                                       boundary, "run", "--work", work, "--plan", plan,
                                       "--plan-sha256", pin], timeout=60)
                self.assertEqual(proc.returncode, 71)
                first = (work / "one/observed.json").read_bytes()
                self.assertEqual(self.cli("run", expected=10)["batches"][0]["state"], "RECONCILE")
                args = ["--name", "first", "--plan-sha256"]
                self.cli("close", *args, pin, expected=1)
                self.cli("stop")
                self.cli("close", *args, "0" * 64, expected=1)
                closed = self.cli("close", *args, pin)["batches"][0]
                self.assertEqual(closed["state"], "CLOSED")
                self.assertEqual([d["status"] for d in closed["closure"]["decisions"]],
                                 ["OBSERVATION_RETAINED",
                                  "UNCERTAIN_HELD" if boundary == "callback" else "NO_RESERVATION_HELD",
                                  "NO_RESERVATION_HELD"])
                self.cli("resume")
                self.cli("release", "--name", "first", expected=1)
                self.cli("reconcile", *args, pin, expected=1)
                self.assertEqual(self.cli("run", expected=10)["batches"][0]["attempt"], 1)
                self.assertEqual(first, (work / "one/observed.json").read_bytes())
                self.assertFalse((work / "three").exists())
                self.cli("stop")
                for path in estate.rglob("source.sqlite"):
                    with closing(sqlite3.connect(path)) as db:
                        self.assertEqual(db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0], 0)
                custody = BIN / "syneqis-exchange-custody"
                archive = self.root / (boundary + "-backup")
                receipt = json.loads(subprocess.check_output([sys.executable, "-IB", custody, "backup",
                    "--closed", "--root", estate, "--out", archive], timeout=60))
                self.assertEqual((receipt["closed_batches"], receipt["track_stores"]), (1, 0))
                restored = self.root / (boundary + "-restored")
                subprocess.run([sys.executable, "-IB", custody, "restore", "--closed", "--archive", archive,
                                "--out", restored, "--sha256", receipt["manifest_sha256"]],
                               check=True, capture_output=True, timeout=60)
                self.queue = restored / "queue"
                self.assertEqual(self.status()["closure"], closed["closure"])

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
