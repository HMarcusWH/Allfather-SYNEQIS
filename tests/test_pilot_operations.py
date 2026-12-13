"""Exercise the local response journal against actual monitor observations and custody."""
from contextlib import closing
import fcntl
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from test_exchange_connector import API, event
from contract import digest, encode
import custody
import store

SOURCE = API.parent / "pilot/operations.py"
PROGRAM = (Path(os.environ["SYNEQIS_INSTALL"]) / "bin/syneqis-pilot-operations"
           if "SYNEQIS_INSTALL" in os.environ else SOURCE)
BINARY = PROGRAM.parent if "SYNEQIS_INSTALL" in os.environ else os.getenv("SYNEQIS_BIN_DIR")
OPS = SimpleNamespace(**runpy.run_path(str(SOURCE)))


class PilotOperations(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.journal = self.root / "journal"
        self.journal.mkdir(mode=0o700)
        self.estate = self.root / "estate"
        self.estate.mkdir()
        self.state = self.estate / "api"
        self.token = self.root / "synthetic.token"
        self.now = int(time.time())
        self.profile = custody.recipient.digest(json.loads((custody.projection.TRACK / "profile.json").read_bytes()))
        self.manifest = digest("installation")
        if BINARY:
            path = Path(BINARY).parent / "install-manifest.json"
            self.manifest = hashlib.sha256(path.read_bytes()).hexdigest()
        store.create(self.state, self.manifest, self.profile)
        store.issue(self.state, "north", self.token, 3600, ("tenant-a", "lab-a", "review-lab", ["test"], 0))
        self.plan = dict(schema="exchange/service-plan/1", manifest_sha256=self.manifest,
                         valid_from=self.now-10, valid_until=self.now+7200,
                         connections={"north": dict(workspace="lab-a", sources=["test"])},
                         limits=dict(pending_count=50, pending_seconds=180, source_seconds=600,
                                     rotate_before_seconds=120, positions_remaining=5),
                         on_call="inbox", recovery_owner="recovery")
        self.policy = self.root / "policy"
        self.policy.write_bytes(encode(self.plan))
        self.head = "START"
        self.start = ["--state", self.state, "--poll-seconds", "120", "--acknowledge-seconds", "30",
                      "--close-seconds", "180", "--restore-seconds", "60"]

    def invoke(self, action, *args, code=10, head=None):
        command = [sys.executable, "-IB", PROGRAM, "--plan", self.policy,
                   "--plan-sha256", digest(self.plan), "--journal", self.journal, action]
        if action != "start":
            command += ["--head", self.head if head is None else head]
        result = subprocess.run([*command, *args], capture_output=True, timeout=60)
        self.assertEqual(result.returncode, code, result.stderr[:300] or result.stdout[:300])
        self.assertNotIn(self.token.read_bytes().strip(), result.stdout + result.stderr)
        if code == 20:
            self.assertFalse(result.stdout)
            self.assertNotIn(b"Traceback", result.stderr)
            return
        report = json.loads(result.stdout)
        self.assertFalse(report["authority_granted"])
        self.assertFalse(report["identities_verified"])
        self.assertEqual(report["operational_acceptance"], "UNASSESSED")
        self.assertEqual(report["notifications_sent"], 0)
        if action != "inspect-next":
            self.head = report["head"]
        return report

    def begin(self):
        report = self.invoke("start", *self.start)
        ticket, = report["incidents"]
        self.assertEqual(report["incidents"][ticket]["route"], "inbox")
        self.assertEqual(report["incidents"][ticket]["code"], "AWAITING_SOURCE")
        self.assertIn("OPEN_INCIDENTS", report["holds"])
        return ticket

    def respond(self, ticket, action, owner="inbox", code=10):
        return self.invoke(action, "--incident", ticket, "--owner", owner, "--reference", "ticket-one", code=code)

    def publish(self):
        store.publish(self.state, "test", [dict(source_id="one", tenant="tenant-a", workspace="lab-a",
                                               audience="review-lab", evidence=event()["evidence"])])

    def test_acknowledgement_and_resolution_are_distinct_from_delivery(self):
        ticket = self.begin()
        result = self.invoke("poll", "--state", self.state)
        self.assertEqual(result["incidents"][ticket]["observations"], 2)
        self.respond(ticket, "close", code=20)
        self.respond(ticket, "acknowledge", owner="recovery", code=20)
        self.respond(ticket, "acknowledge")
        self.respond(ticket, "acknowledge", code=20)
        self.respond(ticket, "close", code=20)
        self.publish()
        result = self.invoke("poll", "--state", self.state)
        self.assertIn("OPEN_INCIDENTS", result["holds"])
        result = self.respond(ticket, "close")
        self.assertNotIn("OPEN_INCIDENTS", result["holds"])
        self.assertIn("PENDING_DELIVERY", result["holds"])
        self.assertEqual(result["pending"], 1)
        self.respond(ticket, "close", code=20)
        store.hold(self.state, "test")
        result = self.invoke("poll", "--state", self.state)
        held = next(k for k, v in result["incidents"].items() if v["code"] == "HELD")
        self.respond(held, "acknowledge")
        self.publish()
        self.invoke("poll", "--state", self.state)
        self.respond(held, "close")
        store.hold(self.state, "test")
        result = self.invoke("poll", "--state", self.state)
        self.assertEqual(sum(v["code"] == "HELD" for v in result["incidents"].values()), 2)

    def test_replay_detects_tampering_lost_replies_and_rollback(self):
        first = self.begin()
        original = self.head
        before = self.root / "before"
        shutil.copytree(self.state, before)
        self.publish()
        self.invoke("poll", "--state", self.state)
        self.invoke("poll", "--state", before, code=20)
        self.invoke("poll", "--state", self.state, head=original, code=20)
        review = self.invoke("inspect-next", head=original)
        self.assertEqual(review["status"], "RECONCILE")
        self.assertEqual(review["head"], self.head)
        self.assertEqual(review["unconfirmed"]["action"], "poll")
        self.invoke("inspect-next", head="START", code=20)
        self.respond(first, "acknowledge")
        self.invoke("inspect-next", head=original, code=20)
        last = self.journal / "0003.json"
        saved = last.read_bytes()
        last.write_bytes(encode(dict(json.loads(saved), reference="rewritten")))
        self.invoke("report", code=20)
        last.unlink()
        self.invoke("report", code=20)
        last.write_bytes(saved)
        last.chmod(0o600)
        self.invoke("report")
        (self.journal / "0002.json").unlink()
        self.invoke("report", code=20)

    def test_policy_binding_clock_and_concurrent_writer(self):
        self.invoke("start", *self.start, "--close-seconds", "5", code=20)
        self.assertFalse(list(self.journal.iterdir()))
        self.begin()
        self.invoke("start", *self.start, code=20)
        fd = os.open(self.journal, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            self.invoke("poll", "--state", self.state, code=20)
        finally:
            os.close(fd)
        self.plan["on_call"] = "different"
        self.policy.write_bytes(encode(self.plan))
        self.invoke("report", code=20)
        self.assertEqual(len(list(self.journal.iterdir())), 1)

    def test_deadlines_escalate_and_history_survives_closure(self):
        self.now = int(time.time())
        with patch("time.time", return_value=self.now) as clock:
            args = SimpleNamespace(plan=self.policy, plan_sha256=digest(self.plan), journal=self.journal,
                                   action="start", state=self.state, poll_seconds=15, acknowledge_seconds=10,
                                   close_seconds=30, restore_seconds=60)
            report = OPS.execute(args)
            ticket, = report["incidents"]
            args.action, args.head = "report", report["head"]
            clock.return_value -= 1
            with self.assertRaises(ValueError):
                OPS.execute(args)
            clock.return_value = self.now+10
            self.assertIsNone(OPS.execute(args)["incidents"][ticket]["escalate_to"])
            clock.return_value = self.now+11
            self.assertEqual(OPS.execute(args)["incidents"][ticket]["escalate_to"], "recovery")
            args.action, args.incident, args.owner, args.reference = "acknowledge", ticket, "inbox", "case"
            args.head = OPS.execute(args)["head"]
            self.publish()
            args.action = "poll"
            args.head = OPS.execute(args)["head"]
            clock.return_value = self.now+31
            args.action = "close"
            with self.assertRaises(ValueError):
                OPS.execute(args)
            args.action = "poll"
            args.head = OPS.execute(args)["head"]
            args.action = "close"
            result = OPS.execute(args)
            self.assertEqual(result["incidents"][ticket]["late"], ["acknowledge", "close"])
            self.assertIn("POLL_GAP", result["holds"])
            self.assertIn("RESPONSE_LATE", result["holds"])
            args.action, args.head = "report", result["head"]
            clock.return_value = self.plan["valid_until"]
            self.assertIn("PLAN_EXPIRED", OPS.execute(args)["holds"])

    def test_clear_without_response_exercise_stays_unobserved(self):
        self.publish()
        report = self.invoke("start", *self.start)
        self.assertIn("NEED_ANOTHER_POLL", report["holds"])
        report = self.invoke("poll", "--state", self.state)
        self.assertEqual(report["incidents"], {})
        self.assertIn("RESPONSE_UNOBSERVED", report["holds"])
        self.assertIn("RESTORE_CURRENT_SAMPLE", report["holds"])
        self.assertNotIn("NEED_ANOTHER_POLL", report["holds"])

    def test_failed_rehearsal_is_retained(self):
        self.begin()
        drill = ["--archive", self.root / "absent", "--closed", "--sha256", digest("archive")]
        self.invoke("recovery", *drill, "--owner", "inbox", code=20)
        failed = self.invoke("recovery", *drill, "--owner", "recovery")
        self.assertEqual(failed["failed_recoveries"], 1)
        self.assertEqual(failed["latest_failure"]["route"], "recovery")
        self.assertIn("RESTORE_FAILED", self.invoke("report")["holds"])

    @unittest.skipUnless(BINARY, "requires installed synthetic Track A")
    def test_rehearsal_restores_a_real_archive_and_rejects_a_prior_cut(self):
        ticket = self.begin()
        self.respond(ticket, "acknowledge")
        binary = Path(BINARY)
        pilot = self.estate / "pilot"
        subprocess.run([binary / "syneqis-track-a", "demo", "--work", pilot], check=True,
                       stdout=subprocess.DEVNULL, timeout=60)
        rows = custody.projection.read_events(pilot / "inbox.sqlite", binary / "syneqis-track-a-check", self.profile)
        store.publish(self.state, "test", rows)
        with store.transaction(self.state, True) as db:
            conn = store.authenticate(db, self.token.read_text().strip())
            events = store.page(db, conn, None, 100)["items"]
            self.assertTrue(events)
            for item in events:
                store.acknowledge(db, conn, item["event_id"],
                                  dict(delivery="RECEIVED", external_id=item["event_id"],
                                       source_receipt_sha256=item["evidence"]["source_receipt_sha256"]))
        for path in pilot.glob("*/source.sqlite"):
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0], 0)
        self.invoke("poll", "--state", self.state)
        self.respond(ticket, "close")
        archive = self.root / "archive"
        backup = custody.transfer(self.estate, archive)
        drill = ["--archive", archive, "--closed", "--sha256", backup["manifest_sha256"], "--owner", "recovery"]
        before = custody.scan(self.estate, source=True)
        report = self.invoke("recovery", *drill, code=0)
        self.assertEqual(report["status"], "EXERCISED")
        self.assertEqual(report["recovery"]["receipt"]["active_connections_revoked"], 1)
        self.assertEqual(custody.scan(self.estate, source=True), before)
        self.assertEqual(self.invoke("report", code=0)["head"], report["head"])
        store.issue(self.state, "north", self.root / "fresh.token", 3600)
        self.assertIn("RESTORE_CURRENT_SAMPLE", self.invoke("poll", "--state", self.state)["holds"])
        self.assertIn("RESTORE_FAILED", self.invoke("recovery", *drill)["holds"])


if __name__ == "__main__":
    unittest.main()
