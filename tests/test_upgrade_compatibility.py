"""Replay a real native briefing publication before and after the first valid review."""

import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BIN = Path(os.environ.get("SYNEQIS_BIN_DIR", ROOT / "target/x86_64-unknown-linux-gnu/release")).resolve()
SOURCE = ROOT / "modules/intelligence/feedback"
sys.path.insert(0, str(SOURCE))
import feedback as replay


class BriefingUpgrade(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.work = Path(tmp.name) / "feedback"
        cls.result = replay.fixture(cls.work, BIN, SOURCE / "fixtures/outcomes.json", replay_upgrade=True)
        cls.before = cls.work / "decision/publication-v9.sqlite3"
        cls.after = cls.work / "decision/authority.sqlite3"
        cls.old_pin = cls.result["publication_snapshot_sha256"]
        cls.new_pin = cls.result["decision_snapshot_sha256"]
        cls.witness = replay.document((cls.work / "native-release.json").read_bytes())
        cls.report = (cls.work / "competition-briefing.json").read_bytes()

    def test_native_migration_preserves_exact_publication_and_prior_audit_prefix(self):
        self.assertNotEqual(self.old_pin, self.new_pin)
        self.assertEqual(self.before.stat().st_mode & 0o077, 0)
        with (replay.authority_snapshot(self.before, self.old_pin, version=9) as old,
              replay.authority_snapshot(self.after, self.new_pin) as new):
            self.assertIsNone(old.execute("SELECT 1 FROM sqlite_schema WHERE name='briefing_recipient_events'").fetchone())
            self.assertEqual(new.execute(
                "SELECT command FROM briefing_recipient_events ORDER BY position"
            ).fetchall(), [("REVIEW",), ("ACTIVATE",), ("WITHDRAW",)])
            for table, order in (("record_ledger", "seq"), ("record_effects", "position"),
                                 ("release_attempts", "position"), ("release_reservations", "position"),
                                 ("release_publications", "position"), ("decision_evidence", "attached_at")):
                query = f"SELECT * FROM {table} ORDER BY {order}"
                prior = old.execute(query).fetchall()
                self.assertTrue(prior, table)
                self.assertEqual(prior, new.execute(query).fetchall(), table)
            query = "SELECT * FROM authority_evaluations ORDER BY position"
            prefix = old.execute(query).fetchall()
            self.assertEqual(prefix, new.execute(query).fetchmany(len(prefix)))
            self.assertLess(prefix[-1][0], self.witness["recipient"]["review"]["position"])

    def test_reconstruct_original_without_later_recipient_evidence(self):
        before = (self.work / "written-effect-v9.json").read_bytes()
        historical = dict(self.witness)
        del historical["recipient"]
        publication = replay.observe_release(self.before, self.old_pin, self.after.parent / "release",
                                             historical, replay.document(before), self.report, replay.SCOPE,
                                             publication_only=True)
        self.assertEqual(replay.canon(publication), (self.work / "publication-v9.json").read_bytes())
        self.assertEqual(publication["publication_sha256"], historical["publication_sha256"])
        self.assertNotIn("recipient", publication)
        with self.assertRaisesRegex(replay.Refused, "does not bind"):
            replay.bind(before, replay.sha(before), self.report, replay.sha(self.report), replay.SCOPE, publication)
        for scenario in ("written", "denied"):
            prior = replay.document((self.work / f"{scenario}-effect-v9.json").read_bytes())
            current = replay.document((self.work / f"{scenario}-effect.json").read_bytes())
            self.assertEqual(prior["snapshot_sha256"], self.old_pin)
            self.assertEqual(current, dict(prior, snapshot_sha256=self.new_pin))
            self.assertEqual(prior["tip_sha256"], historical["history"]["tip"])
        self.assertEqual(replay.sha(self.before.read_bytes()), self.old_pin)
        self.assertEqual(replay.sha(self.after.read_bytes()), self.new_pin)

    def test_refuse_crossed_pins_and_version_substitution(self):
        for path, pin, version in ((self.before, self.new_pin, 9), (self.after, self.old_pin, 10),
                                   (self.before, self.old_pin, 10), (self.after, self.new_pin, 9)):
            with self.assertRaises(replay.Refused), replay.authority_snapshot(path, pin, version=version):
                self.fail("mismatched snapshot accepted")
        # A header edit to a copy is a negative control, never a migration.
        forged = self.work / "wrong-version.sqlite3"
        forged.write_bytes(self.after.read_bytes())
        db = sqlite3.connect(forged)
        try:
            db.execute("PRAGMA user_version=9")
        finally:
            db.close()
        with self.assertRaisesRegex(replay.Refused, "inconsistent briefing authority schema"), \
                replay.authority_snapshot(forged, replay.sha(forged.read_bytes()), version=9):
            self.fail("version declaration overrode recipient history")


if __name__ == "__main__":
    unittest.main()
