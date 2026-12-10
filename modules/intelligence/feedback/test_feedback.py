"""Verify the installed local feedback fixture and challenge pinned history."""

import json
import os
from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest

from feedback import (EVENT_KEYS, FULL, HISTORICAL_ACTIVATION, LIMITED, PUBLISHED, SCOPE, Basis,
                      FeedbackStore, Refused, bind, canon, fixture, observe_release, sha)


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
        self.assertEqual(self.output["release_approval"], PUBLISHED)
        self.assertEqual(self.output["reliance"], HISTORICAL_ACTIVATION)
        release = json.loads((self.path / "release-observation.json").read_bytes())
        for scenario, effect_count in [("written", 1), ("denied", 0)]:
            basis = json.loads(self.basis(scenario).body)
            self.assertEqual(basis["effect_count"], effect_count)
            self.assertEqual(basis["report_sha256"], self.output["report_sha256"])
            self.assertEqual(len(set(basis["capture_sha256"])), 2)
            self.assertEqual(basis["release_approval"]["state"], PUBLISHED if effect_count else "UNOBSERVED")
            self.assertEqual(basis["reliance"]["state"], HISTORICAL_ACTIVATION if effect_count else "UNOBSERVED")
            self.assertEqual(basis.get("release_observation"), release if effect_count else None)
        self.assertEqual(release["snapshot_sha256"], self.output["decision_snapshot_sha256"])
        self.assertEqual(release["recipient"]["activation"]["position"], release["recipient"]["cut"])
        self.assertGreater(release["recipient"]["withdrawal"]["position"], release["recipient"]["cut"])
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

    def test_pinned_publication_cut_and_disclosure(self):
        native = json.loads((self.path / "native-release.json").read_bytes())
        effect = json.loads(self.basis("written").effect)
        report = self.basis("written").report
        release = self.path / "decision" / "release"
        snapshot = self.path / "decision" / "authority.sqlite3"
        pin = self.output["decision_snapshot_sha256"]

        def replay(witness=native, content=report):
            return observe_release(snapshot, pin, release, witness, effect, content, SCOPE)

        expected = json.loads((self.path / "release-observation.json").read_bytes())
        self.assertEqual(replay(), expected)
        with self.assertRaisesRegex(Refused, "publication receipt pin mismatch"):
            replay(dict(native, publication_sha256="f" * 64))
        with self.assertRaisesRegex(Refused, "historical activation position"):
            replay(dict(native, recipient=dict(native["recipient"], cut=native["recipient"]["withdrawal"]["position"])))
        with self.assertRaisesRegex(Refused, "exact approved briefing"):
            replay(content=canon(dict(json.loads(report), competitor="substituted")))
        with self.assertRaisesRegex(Refused, "authority snapshot pin mismatch"):
            invalid = "e" * 64
            observe_release(snapshot, invalid, release, native, dict(effect, snapshot_sha256=invalid), report, SCOPE)

        full = release / FULL / "briefing.json"
        limited = release / LIMITED / "briefing.json"
        withheld = limited.read_bytes()
        try:
            limited.write_bytes(report)
            with self.assertRaisesRegex(Refused, "exceeded disclosure"):
                replay()
            limited.write_bytes(withheld)
            full.write_bytes(withheld)
            with self.assertRaisesRegex(Refused, "projection bytes changed"):
                replay()
        finally:
            full.write_bytes(report)
            limited.write_bytes(withheld)
        self.assertEqual(replay(), expected)

    def test_cannot_attach_publication_to_denied_case(self):
        denied = self.basis("denied")
        observed = json.loads((self.path / "release-observation.json").read_bytes())
        with self.assertRaisesRegex(Refused, "does not bind this decision"):
            bind(denied.effect, sha(denied.effect), denied.report, sha(denied.report), SCOPE, observed)

    def test_existing_unobserved_basis_replays_without_migration(self):
        written = self.basis("written")
        legacy = bind(written.effect, sha(written.effect), written.report, sha(written.report), SCOPE)
        body = json.loads(legacy.body)
        self.assertNotIn("release_observation", body)
        self.assertEqual(body["release_approval"]["state"], "UNOBSERVED")
        self.assertEqual(body["reliance"]["state"], "UNOBSERVED")
        path = self.path / "legacy-feedback.sqlite3"
        draft = FeedbackStore(path, SCOPE, self.frozen["window"])
        event = {key: self.frozen["events"][0][key] for key in EVENT_KEYS}
        self.assertEqual(draft.append(legacy, event)["position"], 1)
        reopened = FeedbackStore(path, SCOPE, self.frozen["window"])
        self.assertEqual(reopened.report(1), draft.report(1))
        with sqlite3.connect(path) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(), (1,))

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
