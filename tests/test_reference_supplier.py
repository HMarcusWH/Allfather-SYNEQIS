"""Fictional domain observations and contradictions in pinned prerequisite records."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "product/exchange/reference"))
import evidence_domains
import governance_domains
import reference_wire as wire
import supplier_domains as supplier
sys.path.pop(0)

NOW = "2030-01-01T00:00:00.000Z"
ROUTES = evidence_domains.ROUTES | governance_domains.ROUTES | supplier.ROUTES
DEPENDENCIES = {
    27: (10, 12, 15, 24, 26), 28: (3, 9, 12, 13, 14, 22), 29: (11, 19, 28),
    30: (14, 18, 19, 22, 28, 29), 31: (4, 7, 15, 29, 30), 35: (15,),
}


def example(number, **changes):
    return dict(ROUTES[number][-1], **changes)


def evaluate(number, overrides=None, **changes):
    parents = {k: example(k) for k in DEPENDENCIES.get(number, ())}
    parents.update(overrides or {})
    return supplier.evaluate(number, example(number, **changes), parents, NOW)


class SupplierDomains(unittest.TestCase):
    def test_all_examples_match_the_wire_and_their_prerequisites(self):
        self.assertEqual(set(supplier.ROUTES), {*range(27, 34), 35, 36})
        for number, (_, _, role, schema, payload) in supplier.ROUTES.items():
            with self.subTest(number=number):
                self.assertIn(role, ("intake", "reviewer"))
                wire.fields(payload, schema)
                for name, kind in schema.items():
                    wire.check(kind, payload[name])
                self.assertEqual(evaluate(number)[1], [])
        with self.assertRaises(ValueError):
            supplier.evaluate(34, {}, {}, NOW)

    def test_personnel_ambiguity_scope_and_expiry_minimize_identity(self):
        for count, reason in ((0, "EMPTY_SCOPE"), (1, "UNRESOLVED_SUBJECT"), (2, "AMBIGUOUS_IDENTITY")):
            detail, holds = evaluate(27, candidates=count, subject_state="UNKNOWN")
            self.assertEqual(detail, dict(candidates=count, personnel_decision="NONE"))
            self.assertEqual(holds, [reason])
        with self.assertRaises(ValueError):
            evaluate(27, candidates=0, subject_state="ACTIVE")
        self.assertEqual(evaluate(27, subject_state="REMOVED", expires_at=NOW, course_version=2)[1],
                         ["REMOVED_SUBJECT", "COURSE_REVISION_MISMATCH", "ASSIGNMENT_EXPIRED"])
        self.assertEqual(evaluate(27, {26: example(26, person="other")})[1], ["ASSIGNMENT_MISMATCH"])
        group = {24: example(24, recipient_kind="GROUP", recipient="group-a")}
        self.assertEqual(evaluate(27, group)[1], [])
        self.assertEqual(evaluate(27, group, group="group-b")[1], ["ASSIGNMENT_MISMATCH"])

    def test_document_presence_snooze_and_revision(self):
        for declaration in ("LINKED", "FULFILLED"):
            detail, holds = evaluate(28, declaration=declaration)
            self.assertEqual(detail, dict(declaration=declaration, sufficiency="REVIEW_REQUIRED"))
            self.assertEqual(holds, [])
        self.assertEqual(evaluate(28, observed_version=0, declaration="MISSING")[1], ["MISSING_DOCUMENT"])
        with self.assertRaises(ValueError):
            evaluate(28, observed_version=0, declaration="FULFILLED")
        self.assertEqual(evaluate(28, declaration="SNOOZED")[1], ["DECLARED_SNOOZED"])
        self.assertEqual(evaluate(28, declaration="SNOOZED", status_until=NOW)[1], ["SNOOZE_EXPIRED"])
        self.assertEqual(evaluate(28, {14: example(14, state="SUPERSEDED")}, observed_version=2,
                                  status_until=NOW)[1],
                         ["ARTIFACT_REVISION_MISMATCH", "EVIDENCE_NOT_CURRENT", "STATUS_EXPIRED"])

    def test_dependency_identity_is_per_service(self):
        first, second = evaluate(29)[0], evaluate(29, service="service-b")[0]
        self.assertEqual(first["supplier"], second["supplier"])
        self.assertNotEqual(first["service"], second["service"])
        self.assertEqual(evaluate(29, candidates=0, edge="UNKNOWN")[1],
                         ["SUPPLIER_UNOBSERVED", "DEPENDENCY_UNOBSERVED"])
        self.assertEqual(evaluate(29, candidates=2, edge="SUPERSEDED")[1],
                         ["AMBIGUOUS_SUPPLIER", "SUPERSEDED_DEPENDENCY"])
        self.assertEqual(evaluate(29, matched_version=2)[1], ["SUPPLIER_MISMATCH"])
        self.assertEqual(evaluate(29, matched_supplier="other")[1], ["SUPPLIER_MISMATCH"])

    def test_supplier_review_keeps_independent_declarations(self):
        detail, holds = evaluate(30, lifecycle="ACTIVE", risk_treatment="ACCEPTED", review_cycle=2,
                                 due_at=NOW, contract_until=NOW, dpa_present=False, dpa_until=NOW,
                                 received_questionnaire_version=0)
        self.assertEqual(detail, dict(review="DUE", declared_lifecycle="ACTIVE",
                                      declared_treatment="ACCEPTED", lifecycle_changed=False))
        self.assertEqual(holds, ["REVIEW_DUE", "CONTRACT_EXPIRED", "DPA_MISSING", "QUESTIONNAIRE_MISSING"])
        detail, holds = evaluate(30, {18: example(18, decision="PENDING")}, contract_present=False,
                                 dpa_until=NOW, questionnaire_version=2)
        self.assertEqual((detail["review"], detail["declared_lifecycle"]), ("COMPLETE", "APPROVED"))
        self.assertEqual(holds, ["CONTRACT_MISSING", "DPA_EXPIRED", "QUESTIONNAIRE_REVISION_MISMATCH",
                                 "APPROVAL_UNCONFIRMED"])
        self.assertEqual(evaluate(30, completed_cycle=0, due_at=example(30)["dpa_until"])[1], ["REVIEW_PENDING"])
        with self.assertRaises(ValueError):
            evaluate(30, completed_cycle=2)

    def test_supplier_observations_preserve_uncertainty(self):
        self.assertEqual(evaluate(31)[0]["comparison"], "STABLE")
        detail, holds = evaluate(31, current_sha256="a" * 64)
        self.assertEqual(detail, dict(comparison="CHANGED", supplier_changed=False))
        self.assertEqual(holds, ["CHANGE_REVIEW_PROPOSED"])
        refused = example(15, observation="REFUSED", fresh_until=example(15)["observed_at"],
                          source_count=0, record_count=0)
        for parent, confidence in ((example(15), "UNCERTAIN"), (example(15, fresh_until=NOW), "CONFIRMED"),
                                   (refused, "CONFIRMED")):
            detail, holds = evaluate(31, {15: parent}, confidence=confidence, current_sha256="a" * 64)
            self.assertEqual((detail["comparison"], holds), ("UNKNOWN", ["SOURCE_UNCERTAIN"]))
        with self.assertRaises(ValueError):
            evaluate(31, observed_at=example(31)["baseline_at"])

    def test_mismatched_parent_references_refuse_unrelated_observations(self):
        for number, parent, changed in (
            (27, 24, dict(assignment_version=2)), (27, 26, dict(entity="other")),
            (27, 12, dict(population_sha256="e" * 64)), (28, 12, dict(population_sha256="e" * 64)),
            (28, 13, dict(package_sha256="f" * 64)), (28, 22, dict(policy_version=2)),
            (29, 19, dict(risk="other")), (29, 11, dict(version=2)), (30, 29, dict(service_version=2)),
            (30, 28, dict(package_sha256="a" * 64)), (31, 4, dict(version=2)),
            (31, 30, dict(supplier_version=2)), (31, 29, dict(service="other")),
            (31, 15, dict(observed_at=NOW)),
            (31, 15, dict(source_id="other")), (35, 15, dict(scope="other")),
        ):
            with self.subTest(number=number, parent=parent), self.assertRaises(ValueError):
                evaluate(number, {parent: example(parent, **changed)})

    def test_technical_gate_never_advances(self):
        for result, reasons in (("PASS", ["STALE_EVIDENCE"]), ("FAIL", ["STALE_EVIDENCE", "GATE_FAILED"]),
                                ("MISSING", ["MISSING_EVIDENCE"]), ("NOT_APPLICABLE", ["NOT_APPLICABLE"])):
            detail, holds = evaluate(32, result=result, expires_at=NOW)
            self.assertEqual(detail, dict(declared_result=result, milestone="OWNER_PENDING"))
            self.assertEqual(holds, reasons)
        self.assertEqual(evaluate(32)[0]["milestone"], "OWNER_PENDING")

    def test_artifact_pins_and_audience_are_independent_of_access(self):
        self.assertFalse(evaluate(33)[0]["published"])
        self.assertEqual(evaluate(33, reviewed_artifact="other")[1], ["ARTIFACT_MISMATCH"])
        detail, holds = evaluate(33, version=2, bundle_sha256="f" * 64, audience="other",
                                 effect="DENY", effective_until=NOW, revoked=True, withdrawn=True)
        self.assertFalse(detail["published"])
        self.assertEqual(holds, ["ARTIFACT_REVISION_MISMATCH", "BUNDLE_MISMATCH", "AUDIENCE_MISMATCH",
                                 "ACCESS_DENIED", "ACCESS_NOT_CURRENT", "ACCESS_REVOKED", "ARTIFACT_WITHDRAWN"])
        self.assertEqual(evaluate(33, effective_from=NOW)[1], [])
        with self.assertRaises(ValueError):
            evaluate(33, effective_until=NOW, effective_from=NOW)

    def test_coverage_requires_receipt_and_compares_membership_separately(self):
        attempted = example(15, observation="ATTEMPTED", fresh_until=example(15)["observed_at"],
                            source_count=0, record_count=0)
        detail, holds = evaluate(35, {15: attempted})
        self.assertEqual(holds, ["COLLECTION_UNCONFIRMED"])
        self.assertIsNone(detail["observed_sources"])
        self.assertIsNone(detail["records"])
        self.assertEqual(evaluate(35, observed_inventory_sha256="e" * 64)[1], ["SOURCE_SET_MISMATCH"])
        empty = {15: example(15, expected_sources=0, record_count=0, source_count=0)}
        self.assertEqual(evaluate(35, empty)[1], ["EMPTY_SCOPE", "NO_RECORDS"])
        detail, holds = evaluate(35, {15: example(15, expected_sources=2, fresh_until=NOW)},
                                 available=False, activation="INACTIVE")
        self.assertEqual(detail["observation"], "SUCCESS")
        self.assertEqual(holds, ["UNAVAILABLE", "NOT_ACTIVE", "STALE_COLLECTION", "SOURCE_COUNT_MISMATCH"])

    def test_notification_receipt_cannot_trigger_delivery(self):
        self.assertEqual(evaluate(36)[0]["notifications_sent"], 0)
        self.assertEqual(evaluate(36, status="ATTEMPTED")[1], ["DELIVERY_UNCONFIRMED"])
        detail, holds = evaluate(36, status="FAILED", failure_code="REJECTED", audience="other")
        self.assertEqual(detail, dict(reported_status="FAILED", failure_code="REJECTED", notifications_sent=0))
        self.assertEqual(holds, ["AUDIENCE_MISMATCH", "DELIVERY_FAILED"])
        for changes in (dict(status="FAILED"), dict(failure_code="REJECTED"),
                        dict(occurred_at=example(27)["expires_at"])):
            with self.assertRaises(ValueError):
                evaluate(36, **changes)


if __name__ == "__main__":
    unittest.main()
