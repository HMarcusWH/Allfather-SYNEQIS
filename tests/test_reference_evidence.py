"""Exercise the fictional evidence API's cross-field rules independently of HTTP."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "product/exchange/reference"))
import evidence_domains as evidence
import reference_wire as wire
sys.path.pop(0)

NOW = "2030-01-01T00:00:00.000Z"
DEPENDENCIES = {2: (1,), 3: (1, 2), 8: (7, 9), 9: (1, 2), 12: (5, 11),
                13: (1, 9), 34: (1, 2, 9)}


def example(number, **changes):
    return dict(evidence.ROUTES[number][-1], **changes)


def evaluate(number, overrides=None, **changes):
    parents = {k: example(k) for k in DEPENDENCIES.get(number, ())}
    parents.update(overrides or {})
    return evidence.evaluate(number, example(number, **changes), parents, NOW)


class ReferenceEvidence(unittest.TestCase):
    def test_examples_and_profile_agree(self):
        self.assertEqual(set(evidence.ROUTES), {*range(1, 14), 34, 37})
        for control, predicate in wire.TESTS.items():
            self.assertEqual(evaluate(2, control=control, predicate=predicate)[1], [])
        for number, (_, _, role, schema, payload) in evidence.ROUTES.items():
            with self.subTest(number=number):
                self.assertIn(role, ("intake", "reviewer"))
                wire.fields(payload, schema)
                for field, kind in schema.items():
                    wire.check(kind, payload[field])
                self.assertEqual(evaluate(number)[1], [])

    def test_pending_challenged_and_expired_are_distinct(self):
        with self.assertRaises(ValueError):
            evaluate(1, intake="PENDING")
        with self.assertRaises(ValueError):
            evaluate(1, revision=65)
        self.assertEqual(evaluate(1, intake="PENDING", local_state="REGISTERED")[1],
                         ["PENDING_INTAKE", "AWAITING_REVIEW"])
        self.assertEqual(evaluate(1, local_state="CHALLENGED", expires_at=NOW)[1], ["CHALLENGED", "EXPIRED"])
        self.assertEqual(evaluate(1, local_state="WITHDRAWN")[1], ["WITHDRAWN"])

    def test_predicate_and_receipt_lineage(self):
        with self.assertRaises(ValueError):
            evaluate(2, predicate=wire.TESTS["D003"])
        self.assertEqual(evaluate(2, disposition="UNKNOWN")[1], ["UNKNOWN"])
        with self.assertRaises(ValueError):
            evaluate(3, control="D003")
        detail, holds = evaluate(3, {1: example(1, expires_at=NOW)}, receipts="MIXED")
        self.assertEqual(holds, ["EXPIRED", "RECEIPTS_MIXED"])
        self.assertEqual((detail["event_id"], detail["expires_at"]), (example(1)["event_id"], NOW))
        self.assertFalse(detail["score_changed"])

    def test_posture_delta_and_empty_holdout(self):
        detail, _ = evaluate(4, candidate_alerts=1)
        self.assertEqual(detail["alert_rate_delta"], {"numerator": -2, "denominator": 20})
        self.assertFalse(detail["detector_promoted"])
        self.assertEqual(evaluate(4, total=0, baseline_alerts=0, candidate_alerts=0)[1], ["NO_OBSERVATIONS"])
        for invalid in (dict(total=2), dict(frozen_at=NOW), dict(holdout_sha256=example(4)["baseline_sha256"])):
            with self.assertRaises(ValueError):
                evaluate(4, **invalid)

    def test_exact_weights_and_partial_denominator(self):
        detail, _ = evaluate(5)
        self.assertEqual(detail, dict(ratio=dict(numerator=6, denominator=10), unresolved=2, excluded=2))
        for invalid in (dict(assessed=8), dict(supported=6), dict(supported_weight=8),
                        dict(applicable_weight=3_000_007), dict(supported=0)):
            with self.assertRaises(ValueError):
                evaluate(5, **invalid)
        detail, holds = evaluate(5, applicable=0, supported=0, assessed=0, applicable_weight=0, supported_weight=0)
        self.assertIsNone(detail["ratio"])
        self.assertEqual(holds, ["EMPTY_POPULATION"])

    def test_experiment_is_offline_even_with_candidate_selected(self):
        for invalid in (dict(author=evidence.REVIEWER), dict(negative_controls=1, unexpected=2),
                        dict(rollback_sha256="c" * 64), dict(tested_at=evidence.START),
                        dict(candidate_sha256=example(6)["baseline_sha256"])):
            with self.assertRaises(ValueError):
                evaluate(6, **invalid)
        detail, holds = evaluate(6, unexpected=1, disposition="REVIEW_CANDIDATE")
        self.assertFalse(detail["activated"])
        self.assertEqual(holds, ["NEGATIVE_CONTROLS"])

    def test_task_owner_and_verification_are_independent(self):
        with self.assertRaises(ValueError):
            evaluate(7, source_scope="other")
        self.assertEqual(evaluate(7, expires_at=NOW, revoked=True)[1], ["EXPIRED", "REVOKED_SOURCE"])
        with self.assertRaises(ValueError):
            evaluate(8, reviewer=example(7)["owner"])
        with self.assertRaises(ValueError):
            evaluate(8, task="another-task")
        detail, holds = evaluate(8, outcome="UNVERIFIED")
        self.assertFalse(detail["control_changed"])
        self.assertEqual(holds, ["UNVERIFIED"])
        self.assertEqual(evaluate(8, status="REOPENED", outcome="DISPUTED")[1], ["REOPENED", "DISPUTED"])

    def test_control_gaps_do_not_conflate_adverse_and_excluded(self):
        for invalid in (dict(verified=6), dict(verified=4), dict(verified=4, behavior="UNKNOWN"),
                        dict(required=4, verified=4), dict(control="E015")):
            with self.assertRaises(ValueError):
                evaluate(9, **invalid)
        pending = example(1, intake="PENDING", local_state="REGISTERED")
        binding = example(2, control="E015", predicate=wire.TESTS["E015"], disposition="UNKNOWN")
        detail, holds = evaluate(9, {1: pending, 2: binding}, control="E015", required=3, verified=2,
                                 behavior="UNKNOWN")
        self.assertEqual((detail["missing"], holds), (1, ["INCOMPLETE"]))
        self.assertEqual(evaluate(9, {1: pending})[0]["missing"], 0)
        self.assertEqual(evaluate(9, behavior="FAIL", in_scope=False)[1], ["OUT_OF_SCOPE", "ADVERSE"])

    def test_applicability_and_waiver_expiry(self):
        with self.assertRaises(ValueError):
            evaluate(10, requester=evidence.REVIEWER)
        with self.assertRaises(ValueError):
            evaluate(10, expires_at=evidence.START)
        self.assertFalse(evaluate(10, decision="EXCLUDED")[0]["in_denominator"])
        self.assertTrue(evaluate(10, decision="EXCLUDED", expires_at=NOW)[0]["in_denominator"])
        self.assertFalse(evaluate(10, decision="WAIVER")[0]["waiver_applied"])

    def test_report_comparison_keeps_count_and_membership_separate(self):
        self.assertEqual(evaluate(11, relation="AMBIGUOUS", mapped_version=2)[1],
                         ["VERSION_MISMATCH", "AMBIGUOUS"])
        self.assertEqual(evaluate(12, population_sha256="f" * 64)[1], ["INCOMPARABLE_SNAPSHOT"])
        self.assertEqual(evaluate(12, version=2, signature_claimed=True)[1],
                         ["INCOMPARABLE_SNAPSHOT", "SIGNATURE_UNVERIFIED"])
        self.assertFalse(evaluate(12)[0]["members_verified"])
        self.assertEqual(evaluate(12, grain="ASSESSED_CONTROL", rows=5, declared=5)[1], [])
        self.assertEqual(evaluate(12, missing=1, duplicates=1)[1], ["MEMBERSHIP_MISMATCH"])
        self.assertEqual(evaluate(12, declared=6, signature_claimed=True)[1],
                         ["SUMMARY_MISMATCH", "SIGNATURE_UNVERIFIED"])
        with self.assertRaises(ValueError):
            evaluate(12, missing=1)

    def test_package_custody_and_transfer_receipt(self):
        with self.assertRaises(ValueError):
            evaluate(13, recipient=example(13)["custodian"])
        details, holds = evaluate(13, decision="REVOKED", open_questions=1)
        self.assertEqual(holds, ["REVOKED", "OPEN_QUESTIONS"])
        self.assertFalse(details["signed_off"] or details["invited"])
        with self.assertRaises(ValueError):
            evaluate(34, acknowledged_sha256="d" * 64)
        with self.assertRaises(ValueError):
            evaluate(34, control="D003")
        details, holds = evaluate(34, receipt="PENDING")
        self.assertFalse(details["sdk_called"])
        self.assertEqual(holds, ["PENDING"])

    def test_role_substitution_rotation_and_retirement(self):
        for invalid in (dict(role="reviewer"), dict(kind="HUMAN"), dict(state="ROTATED"),
                        dict(identity=evidence.REVIEWER)):
            with self.assertRaises(ValueError):
                evaluate(37, **invalid)
        self.assertEqual(evaluate(37, state="ROTATED", generation=2)[1], [])
        detail, holds = evaluate(37, kind="HUMAN", role="reviewer", state="RETIRED", expires_at=NOW)
        self.assertFalse(detail["credential_issued"])
        self.assertEqual(holds, ["EXPIRED", "RETIRED"])


if __name__ == "__main__":
    unittest.main()
