"""Operator plans cover the intended connections and retained history."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from test_exchange_connector import API, event
from contract import digest, encode
import store

sys.path.insert(0, str(API.parent / "pilot"))
import monitor

COMMAND = (Path(os.environ["SYNEQIS_INSTALL"]) / "bin/syneqis-exchange-monitor"
           if "SYNEQIS_INSTALL" in os.environ else API.parent / "pilot/monitor.py")


class Monitor(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.state = self.root / "state"
        self.now = int(time.time())
        self.clock = self.enterContext(patch("time.time", return_value=self.now))
        store.create(self.state, digest("manifest"), digest("profile"))
        store.issue(self.state, "primary", self.root / "token", 600,
                    ("tenant-a", "lab-a", "review-lab", ["src"], 0))
        self.plan = dict(schema="exchange/service-plan/1", manifest_sha256=digest("manifest"),
                         valid_from=self.now, valid_until=self.now+2000,
                         connections={"primary": dict(workspace="lab-a", sources=["src"])},
                         limits=dict(pending_count=2, pending_seconds=120, source_seconds=180,
                                     rotate_before_seconds=30, positions_remaining=5),
                         on_call="operations", recovery_owner="restore")
        self.plan_path = self.root / "plan"
        self.plan_path.write_bytes(encode(self.plan))

    def publish(self):
        store.publish(self.state, "src", [dict(source_id="one", tenant="tenant-a", workspace="lab-a",
                      audience="review-lab", evidence=event()["evidence"])])

    def codes(self):
        return {a["code"] for a in monitor.observe(self.state, self.plan, digest(self.plan))["alerts"]}

    def test_inclusive_alert_thresholds_and_expiry(self):
        self.assertEqual(self.codes(), {"AWAITING_SOURCE"})
        self.publish()
        self.assertEqual(self.codes(), set())
        self.clock.return_value += 120
        self.assertEqual(self.codes(), {"RECEIPT_LATE"})
        self.clock.return_value += 450
        self.assertEqual(self.codes(), {"RECEIPT_LATE", "SOURCE_STALE", "ROTATION_DUE"})
        self.clock.return_value += 30
        self.assertEqual(self.codes(), {"RECEIPT_LATE", "SOURCE_STALE", "INACTIVE"})
        self.clock.return_value = self.plan["valid_until"]
        with self.assertRaises(ValueError):
            self.codes()

    def test_roster_scope_capacity_and_policy(self):
        self.publish()
        self.plan["limits"].update(pending_count=1, positions_remaining=store.MAX_FEED-1)
        self.assertEqual(self.codes(), {"BACKLOG_LIMIT", "FEED_LIMIT"})
        peers = self.plan["connections"]
        peers["other"] = peers.pop("primary")
        self.assertEqual(self.codes(), {"ROSTER_MISMATCH", "CONNECTION_MISSING"})
        peers["primary"] = peers.pop("other")
        peers["primary"]["workspace"] = "lab-b"
        self.assertEqual(self.codes(), {"SCOPE_MISMATCH"})
        self.plan["limits"]["pending_count"] = True
        with self.assertRaises(ValueError):
            self.codes()

    def run_check(self, status, *args, state=None):
        p = subprocess.run([sys.executable, "-IB", COMMAND, "--state", state or self.state,
                            "--plan", self.plan_path, "--plan-sha256", digest(self.plan), *args],
                           timeout=30, capture_output=True)
        self.assertEqual(p.returncode, status, p.stderr[:400])
        self.assertNotIn((self.root / "token").read_bytes().strip(), p.stdout + p.stderr)
        if status == 20:
            self.assertFalse(p.stdout)
            self.assertNotIn(b"Traceback", p.stderr)
        return p.stdout

    def test_history_is_bound_across_receipts_and_rollback(self):
        alert = json.loads(self.run_check(10))
        self.assertEqual(alert["alerts"][0]["route"], "operations")
        self.publish()
        old = self.root / "old"
        shutil.copytree(self.state, old)
        with store.transaction(self.state, True) as db:
            c = db.execute("SELECT * FROM connections").fetchone()
            item = store._item(c, db.execute("SELECT * FROM events").fetchone())
            store.acknowledge(db, c, item["event_id"], dict(delivery="RECEIVED", external_id=item["event_id"],
                              source_receipt_sha256=item["evidence"]["source_receipt_sha256"]))
        raw = self.run_check(0)
        self.assertEqual(json.loads(raw)["connections"]["primary"]["received"], 1)
        prior = self.root / "prior"
        prior.write_bytes(raw)
        pin = hashlib.sha256(raw).hexdigest()
        args = ["--previous", prior, "--previous-sha256", pin]
        self.assertEqual(json.loads(self.run_check(0, *args))["prior_observation_sha256"], pin)
        self.run_check(20, *args, state=old)
        self.run_check(20, *args[:2])
        prior.write_bytes(raw+b" ")
        self.run_check(20, *args)
        self.plan_path.write_bytes(encode(self.plan)+b" ")
        self.run_check(20)

    def test_repeated_refresh_cannot_regress_behind_unchanged_head(self):
        self.publish()
        old = self.root / "before-refresh"
        shutil.copytree(self.state, old)
        self.clock.return_value += 15
        self.publish()
        plan_pin = digest(self.plan)
        latest = monitor.observe(self.state, self.plan, plan_pin)
        self.assertEqual(latest["audit_head"], monitor.observe(old, self.plan, plan_pin)["audit_head"])
        with self.assertRaises(ValueError):
            monitor.observe(old, self.plan, plan_pin, latest, digest(latest))

    def test_changed_source_profile_and_time_regression_fail_closed(self):
        self.publish()
        self.clock.return_value -= 1
        self.plan["valid_from"] -= 1
        with self.assertRaises(ValueError):
            self.codes()
        self.clock.return_value += 1
        with store.transaction(self.state, True) as db:
            db.execute("UPDATE metadata SET profile=?", (digest("different"),))
        with self.assertRaises(ValueError):
            self.codes()
