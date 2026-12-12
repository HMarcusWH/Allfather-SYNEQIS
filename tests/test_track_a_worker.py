"""Simulate interruption on either side of the observed execution boundary."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "product/exchange/native_evidence"
sys.path.insert(0, str(SOURCE))
import track_a as pilot


class Worker(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name) / "run"
        self.path = self.root.parent / "plan.json"
        self.job = {"id": "sample", "scenario": "allow", "withhold": []}
        self.pin = self.plan([self.job])

    def plan(self, jobs):
        raw = pilot.encode({"schema": "track-a/plan/1", "jobs": jobs})
        self.path.write_bytes(raw)
        return pilot.sha(raw)

    def invoke(self, *args):
        tool = pilot.BIN / "syneqis-track-a" if os.environ.get("SYNEQIS_INSTALL") else SOURCE / "track_a.py"
        return subprocess.run([sys.executable, "-IB", tool, *args, "--work", self.root],
                              capture_output=True, timeout=60, text=True)

    def run_pass(self):
        return pilot.run_plan(self.root, self.path, self.pin)

    def test_validate_whole_plan_before_dispatch(self):
        for other in (self.job, dict(self.job, id="../job"), dict(self.job, scenario="live"),
                      dict(self.job, id="bad", withhold=["unknown"]), dict(self.job, audience="other")):
            pin = self.plan([self.job, other])
            with self.assertRaises(ValueError):
                pilot.run_plan(self.root, self.path, pin)
        with self.assertRaises(ValueError):
            self.run_pass()
        self.assertFalse(self.root.exists())

    def test_interruption_before_observation_is_never_zero_or_redispatched(self):
        with patch.object(pilot, "invoke", side_effect=InterruptedError):
            with self.assertRaises(InterruptedError):
                self.run_pass()
        with patch.object(pilot, "invoke", side_effect=AssertionError):
            result = self.run_pass()
        self.assertFalse(result["complete"])
        self.assertEqual(result["jobs"], [{"id": "sample", "state": "RECONCILE", "calls": None}])
        run = self.invoke("run", "--plan", self.path, "--plan-sha256", self.pin)
        self.assertEqual(run.returncode, 10, run.stderr)
        self.assertEqual(json.loads(run.stdout), result)
        self.assertFalse((self.root / "inbox.sqlite").exists())

    def test_reconstruct_committed_observation_and_retry_through_lost_response(self):
        with patch.object(pilot, "reconstruct", side_effect=InterruptedError):
            with self.assertRaises(InterruptedError):
                self.run_pass()
        self.assertFalse((self.root / "sample/original.json").exists())
        transfer = pilot.recipient.transfer
        def lose_response(*args):
            def lose(*delivery):
                pilot.recipient.receive(*delivery)
                raise InterruptedError()
            return transfer(*args, transport=lose)
        with patch.object(pilot, "invoke", side_effect=AssertionError):
            with patch.object(pilot.recipient, "transfer", side_effect=lose_response):
                with self.assertRaises(InterruptedError):
                    self.run_pass()
            rows = pilot.recipient.status(self.root / "inbox.sqlite")
            restored = self.run_pass()
            self.assertEqual(restored, self.run_pass())
            self.assertTrue(restored["complete"])
            self.assertEqual(restored["jobs"][0]["ack_sha256"], rows[0]["ack_sha256"])
            self.assertEqual(rows, pilot.recipient.status(self.root / "inbox.sqlite"))
            self.assertEqual(rows[0]["receipt"]["observation"]["calls"], 1)
            self.pin = self.plan([dict(self.job, scenario="refuse")])
            with self.assertRaises(ValueError):
                self.run_pass()

    def test_modified_snapshot_stops_automatic_recovery(self):
        self.run_pass()
        (self.root / "sample/retry.json").write_bytes(b"{}")
        with self.assertRaises(ValueError):
            self.run_pass()

    def test_installed_history_and_reliance_are_separate_from_delivery(self):
        self.pin = self.plan([self.job, dict(self.job, id="hold", withhold=["review"])])
        def command(*args):
            run = self.invoke(*args)
            self.assertEqual(run.returncode, 0, run.stderr)
            return json.loads(run.stdout)
        batch = command("run", "--plan", self.path, "--plan-sha256", self.pin)
        self.assertEqual([x["intake"] for x in batch["jobs"]], ["RECEIVED", "PENDING"])
        claims = command("claims")
        self.assertEqual(len(claims["groups"]), 3)
        by_control = {v["basis"]["control"]: v for v in claims["groups"].values()}
        self.assertEqual(by_control["E015"]["disposition"], "INCOMPLETE")
        self.assertEqual(by_control["D003"]["disposition"], "UNDECIDED")
        self.assertEqual(len({m["claim"] for m in by_control["B006"]["members"]}), 2)
        row = command("status")[1]
        args = ["--id", "sample", "--ack-sha256", row["ack_sha256"], "--reason", "Synthetic review"]
        command("review", *args, "--actor", "local-assessor", "--action", "REVIEWED")
        reviewed = command("status")[1]
        command("rely", *args, "--actor", "local-reliance-owner", "--action", "RELY",
                "--review-head", reviewed["review_head"])
        self.assertEqual(command("status", "--as-of", str(reviewed["as_of"]))[1], reviewed)
        current = command("status")[1]
        self.assertEqual(current["reliance"], "LOCAL_REVIEW_ONLY")
        self.assertFalse(current["authority_granted"])
        self.assertEqual(command("run", "--plan", self.path, "--plan-sha256", self.pin), batch)
        self.assertEqual(command("status")[1], current)
        self.assertEqual(command("claims", "--as-of", "2"), claims)
        command("review", *args, "--actor", "local-assessor", "--action", "CHALLENGED",
                "--previous-review", reviewed["review_head"])
        self.assertEqual({g["disposition"] for g in command("claims")["groups"].values()}, {"HOLD"})
        self.assertEqual(self.invoke("report", "--as-of", "2").returncode, 0)


if __name__ == "__main__":
    unittest.main()
