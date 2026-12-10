"""Verify the installed local feedback fixture and challenge pinned history."""

import json
import os
from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest

from feedback import EVENT_KEYS, SCOPE, Basis, FeedbackStore, Refused, bind, canon, fixture, sha


class Feedback(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.path = Path(cls.temp.name) / "feedback"
        fixture_path = Path(__file__).with_name("fixtures") / "outcomes.json"
        cls.frozen = json.loads(fixture_path.read_bytes())
        cls.output = fixture(cls.path, Path(os.environ["SYNEQIS_BIN_DIR"]).resolve(), fixture_path)
        cls.store = FeedbackStore(cls.path / "feedback.sqlite3", SCOPE, cls.frozen["window"])

    def basis(self, name):
        return Basis((self.path / f"{name}-basis.json").read_bytes(),
                     (self.path / f"{name}-effect.json").read_bytes(),
                     (self.path / "competition-briefing.json").read_bytes())

    def test_exact_native_scope_and_advisory_history(self):
        self.assertEqual(self.output["feedback_records"], 4)
        self.assertEqual(self.output["latest"]["counts"], self.frozen["expected"][-1])
        self.assertEqual(self.output["release_approval"], "UNOBSERVED")
        self.assertEqual(self.output["reliance"], "UNOBSERVED")
        for scenario, effect_count in [("written", 1), ("denied", 0)]:
            basis = json.loads(self.basis(scenario).body)
            self.assertEqual(basis["effect_count"], effect_count)
            self.assertEqual(basis["report_sha256"], self.output["report_sha256"])
            self.assertEqual(len(set(basis["capture_sha256"])), 2)
            self.assertEqual(basis["release_approval"]["state"], "UNOBSERVED")
            self.assertEqual(basis["reliance"]["state"], "UNOBSERVED")
        for index, counts in enumerate(self.frozen["expected"], 1):
            report = self.store.report(index)
            self.assertEqual(report, (self.path / f"report-{index}.json").read_bytes())
            self.assertEqual(json.loads(report)["counts"], counts)
        with sqlite3.connect(self.store.path) as db:
            tail = [json.loads(body) for (body,) in db.execute(
                "SELECT body FROM feedback_events ORDER BY position"
            )]
            self.assertEqual([body["late"] for body in tail], [False, False, True, True])
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute("DELETE FROM feedback_events")
        snapshot_pin = sha((self.path / "decision" / "authority.sqlite3").read_bytes())
        self.assertEqual(snapshot_pin, self.output["decision_snapshot_sha256"])

    def test_refuses_substituted_report_and_wrong_scope(self):
        basis = self.basis("written")
        report = canon(dict(json.loads(basis.report), competitor="another-competitor"))
        with self.assertRaisesRegex(Refused, "exact briefing"):
            bind(basis.effect, sha(basis.effect), report, sha(report), SCOPE)
        with self.assertRaisesRegex(Refused, "evidence commitment"):
            bind(basis.effect, "00" * 32, basis.report, sha(basis.report), SCOPE)
        with self.assertRaisesRegex(Refused, "product scope"):
            bind(basis.effect, sha(basis.effect), basis.report, sha(basis.report),
                 dict(SCOPE, workspace="foreign"))

    def test_briefing_cites_exact_approved_native_capture_pair(self):
        capture_dir = self.path / "competition" / "native-captures"
        report = json.loads((self.path / "competition-briefing.json").read_bytes())
        first_request = None
        native_db = (capture_dir / "authority.sqlite3").as_uri() + "?mode=ro"
        with closing(sqlite3.connect(native_db, uri=True)) as db:
            for name in ("before", "after"):
                cited = report[name]
                receipt = (capture_dir / f"{name}-receipt.json").read_bytes()
                payload = (capture_dir / f"{name}-source.bin").read_bytes()
                self.assertEqual(cited["capture_sha256"], sha(receipt))
                self.assertEqual(cited["source_sha256"], sha(payload))
                ledger_rows = db.execute(
                    "SELECT c.envelope,c.payload,s.request_digest,s.supersedes,a.permission,a.reason "
                    "FROM monitor_captures c JOIN monitor_schedules s USING(request_digest) "
                    "JOIN authority_evaluations a ON a.position=c.position WHERE c.digest=?",
                    (bytes.fromhex(cited["capture_sha256"]),),
                ).fetchall()
                self.assertEqual(len(ledger_rows), 1)
                archive, source, request, predecessor, permission, disposition = ledger_rows[0]
                self.assertEqual((archive, source, predecessor), (receipt, payload, first_request))
                self.assertEqual((permission, disposition), ("evidence.read", "GRANTED"))
                self.assertEqual(json.loads(receipt)["source"], cited["reference"])
                first_request = request

    def test_refuses_unobserved_effect_claim_and_stale_correction(self):
        head = self.store.report(4)
        sample = {key: self.frozen["events"][0][key] for key in EVENT_KEYS}
        with self.assertRaisesRegex(Refused, "local effect"):
            self.store.append(self.basis("denied"), dict(sample, id="falsely-positive"))
        with self.assertRaisesRegex(Refused, "id conflict"):
            self.store.append(self.basis("written"), dict(sample, outcome="NOT_MET"))
        with self.assertRaisesRegex(Refused, "stale feedback predecessor"):
            self.store.append(self.basis("written"), dict(sample, id="stale-correction"))
        earned = self.basis("written")
        effect = canon(dict(json.loads(earned.effect), sequence=30, tip_sha256="ab" * 32))
        rebound = bind(effect, sha(effect), earned.report, sha(earned.report), SCOPE)
        with self.assertRaisesRegex(Refused, "already has an exact feedback basis"):
            self.store.append(rebound, dict(sample, id="rebound-decision"))
        self.assertEqual(self.store.report(4), head)
        with self.assertRaisesRegex(Refused, "incomplete feedback cut"):
            self.store.report(5)


if __name__ == "__main__":
    unittest.main()
