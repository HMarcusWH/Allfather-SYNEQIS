"""Real Track A receipts, verification and minimal as-of projections."""
from copy import deepcopy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "product/exchange/api"))
import projection

native = projection.recipient


class Projection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = Path(temp.name) / "pilot"
        cls.install = Path(os.environ["SYNEQIS_INSTALL"]).resolve()
        cls.checker = cls.install / "bin/syneqis-track-a-check"
        cls.profile = native.digest(json.loads((projection.TRACK / "profile.json").read_bytes()))
        cls.cli("demo")
        cls.original = cls.work / "inbox.sqlite"
        with native.connection(cls.original, False) as db:
            cls.allowed = native.versions(db, "allow")[0]["content"]
            prior = native.versions(db, "missing-review")[0]
        cls.cli("project", "--id", "missing-review", "--revision", "2",
                "--previous", prior["intent"], "--anchor-sha256", prior["content"]["receipt"]["anchors"])
        cls.cli("capture", "--scenario", "allow", "--id", "blind", "--withhold", "observer")

    @classmethod
    def cli(cls, action, *options):
        return json.loads(subprocess.check_output([cls.install / "bin/syneqis-track-a", action,
                                                  "--work", cls.work, *options], timeout=120))

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.inbox = self.root / "inbox.sqlite"
        shutil.copyfile(self.original, self.inbox)

    def read(self):
        return projection.read_events(self.inbox, self.checker, self.profile)

    def test_scoped_projection_and_correction_preserve_original(self):
        previous = self.inbox.read_bytes()
        first = self.read()
        self.assertEqual(self.inbox.read_bytes(), previous)
        self.assertEqual([r["source_id"] for r in first],
                         ["allow", "in-flight", "missing-review", "refuse", "revoked"])
        self.assertEqual([r["workspace"] for r in first], ["lab-a", "lab-a", "lab-a", "lab-b", "lab-a"])
        self.assertEqual([r["evidence"]["observed"]["calls"] for r in first], [1, 1, 1, 0, 0])
        pending = first[2]["evidence"]
        self.assertEqual(pending["intake"], "PENDING")
        self.assertEqual(pending["controls"]["E015"]["gaps"], {"review": "WITHHELD"})
        self.assertEqual(pending["controls"]["E015"]["behavior"], "UNKNOWN")
        with native.connection(self.work / "outbox.sqlite", False) as db:
            second = native.versions(db, "missing-review")[1]["content"]
        self.insert(self.inbox, second)
        after = self.read()
        self.assertEqual(first, after[:-1])
        new = after[-1]["evidence"]
        self.assertEqual((new["revision"], new["controls"]["E015"]["behavior"]), (2, "PASS"))
        self.assertEqual(new["observed"], pending["observed"])
        self.assertEqual(len({event["commitment"] for event in after}), 6)

    def test_withheld_observer_does_not_assert_zero_calls(self):
        with native.connection(self.work / "outbox.sqlite", False) as db:
            hidden = native.versions(db, "blind")[0]["content"]
        self.insert(self.inbox, hidden)
        event = self.read()[-1]["evidence"]
        self.assertIsNone(event["observed"]["calls"])
        self.assertEqual(event["intake"], "PENDING")
        for test in event["controls"].values():
            self.assertEqual(test["behavior"], "UNKNOWN")
            self.assertEqual(test["gaps"], {"observer": "WITHHELD"})

    def test_reviews_and_owner_decisions_preserve_as_of_state(self):
        ack = native.digest(native.acknowledge(self.allowed))
        secret = "reviewer-only private reason"
        reviewed = native.review(self.inbox, "allow", ack, "local-assessor", "REVIEWED", secret)
        head = native.digest(reviewed)
        approved = native.rely(self.inbox, "allow", ack, "local-reliance-owner", "RELY", secret, head)
        challenged = native.review(self.inbox, "allow", ack, "local-assessor", "CHALLENGED", secret, head)
        renewed = native.review(self.inbox, "allow", ack, "local-assessor", "REVIEWED",
                                secret, native.digest(challenged))
        native.rely(self.inbox, "allow", ack, "local-reliance-owner", "WITHDRAW",
                    secret, native.digest(renewed), native.digest(approved))
        rows = [r["evidence"] for r in self.read() if r["source_id"] == "allow"]
        self.assertEqual([r["change"] for r in rows],
                         ["DELIVERY", "REVIEW", "RELIANCE", "REVIEW", "REVIEW", "RELIANCE"])
        self.assertEqual([r["reliance"] for r in rows],
                         ["UNDECIDED", "UNDECIDED", "LOCAL_REVIEW_ONLY", "CHALLENGED", "REASSESS", "WITHDRAWN"])
        self.assertTrue(all(not r["authority_granted"] and r["partner_assessment"] == "NOT_ASSESSED"
                            for r in rows))
        public = json.dumps(rows)
        for word in (secret, "local-assessor", "local-reliance-owner", "tenant-a", "lab-a",
                     "prompt", "witnesses", "principal", "journal", "arguments"):
            self.assertNotIn(word, public)

    @staticmethod
    def insert(inbox, item):
        # Simulate a locally consistent delivery, including a forged one in the negative test.
        return native.receive(inbox, item, lambda *_: item["receipt"])

    def test_locally_consistent_forged_receipt_fails_recheck(self):
        self.read()
        for field in ("observed", "scope", "checker"):
            forged = deepcopy(self.allowed)
            rec = forged["receipt"]
            if field == "scope":
                rec["controls"]["B006"]["binding"]["scope"]["workspace"] = "lab-b"
            elif field == "observed":
                rec["observation"]["calls"] = 0
            else:
                rec["checker"] = "0"*64
            self.inbox = self.root / field
            self.insert(self.inbox, forged)
            self.assertEqual(len(native.status(self.inbox)), 1)
            with self.assertRaises(ValueError):
                self.read()

    def test_warm_cache_rechecks_history_and_checks_dependencies(self):
        first = self.read()
        with patch.object(projection.subprocess, "run", side_effect=AssertionError):
            self.assertEqual(first, self.read())
        with self.assertRaises(ValueError):
            projection.read_events(self.inbox, self.checker, "0"*64)
        with native.connection(self.inbox, True) as db:
            db.execute("DELETE FROM timeline WHERE sequence=5")
        with self.assertRaises(ValueError):
            self.read()

    def test_changed_checker_is_refused_before_execution(self):
        self.read()
        target = self.root / "install"
        (target / "bin").mkdir(parents=True)
        shutil.copyfile(self.install / "install-manifest.json", target / "install-manifest.json")
        self.checker = target / "bin/syneqis-track-a-check"
        self.checker.write_bytes(b"raise AssertionError()")
        with patch.object(projection.subprocess, "run", side_effect=AssertionError), self.assertRaises(ValueError):
            self.read()

    def test_missing_oversized_and_unordered_sources_refused(self):
        with patch.object(projection, "MAX_BYTES", 100), self.assertRaises(ValueError):
            self.read()
        with native.connection(self.inbox, True) as db:
            db.execute("DROP TABLE timeline")
        with self.assertRaises(ValueError):
            self.read()
        self.inbox = self.root / "missing.sqlite"
        with self.assertRaises(ValueError):
            self.read()
        self.assertFalse(self.inbox.exists())


if __name__ == "__main__":
    unittest.main()
