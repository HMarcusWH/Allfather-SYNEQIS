"""Test synthetic governance observations independently of the HTTP ledger."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "product/exchange/reference"))
import evidence_domains
import governance_domains
import reference_contract
import reference_journal
import reference_wire
sys.path.pop(0)


NOW = "2030-01-01T00:00:00.000Z"
LATER = "2030-01-01T00:00:00.001Z"
DEPENDENCIES = {
    14: (3,), 18: (7, 9, 13), 19: (5, 11, 12), 20: (14, 15, 16, 17), 21: (20,),
    22: (1, 2, 9, 14), 23: (9, 11, 12, 18), 24: (7, 8, 14), 25: (10, 18, 19),
    26: (7, 13, 18),
}


def example(number, **changes):
    module = governance_domains if number >= 14 else evidence_domains
    return dict(module.ROUTES[number][-1], **changes)


def observe(number, overrides=None, **changes):
    parents = {k: example(k) for k in DEPENDENCIES.get(number, ())}
    parents.update(overrides or {})
    return governance_domains.evaluate(number, example(number, **changes), parents, NOW)


class ReferenceGovernance(unittest.TestCase):
    def test_all_examples_conform_and_compose(self):
        self.assertEqual(set(governance_domains.ROUTES), set(range(14, 27)))
        for n, (_, _, role, schema, payload) in governance_domains.ROUTES.items():
            with self.subTest(route=n):
                self.assertIn(role, ("intake", "reviewer"))
                reference_wire.fields(payload, schema)
                for field, kind in schema.items():
                    reference_wire.check(kind, payload[field])
                self.assertEqual(observe(n)[1], [])

    def test_lifecycle_cannot_extend_source_freshness(self):
        for state in ("CHALLENGED", "WITHDRAWN", "SUPERSEDED", "REVOKED"):
            details, holds = observe(14, {3: example(3, expires_at=NOW)}, state=state)
            self.assertEqual(holds, ["EXPIRED", state])
            self.assertFalse(details["renewed"])
            self.assertEqual(details["expires_at"], NOW)
        self.assertEqual(observe(14, effective_from=LATER)[1], ["NOT_YET_VALID"])
        self.assertEqual(observe(14, effective_from=NOW)[1], [])
        with self.assertRaises(ValueError):
            observe(14, effective_from=LATER, expires_at=NOW)
        with self.assertRaises(ValueError):
            observe(14, control="D003")

    def test_only_successful_collection_has_observed_counts(self):
        for status in ("DUE", "ATTEMPTED", "REFUSED", "MISSING"):
            with self.assertRaises(ValueError):
                observe(15, observation=status)
            details, holds = observe(15, observation=status, observed_at=NOW, fresh_until=NOW,
                                     source_count=0, record_count=0)
            self.assertEqual(holds, ["COLLECTION_" + status])
            self.assertNotIn("record_count", details)
            self.assertNotIn("fresh_until", details)
        _, scheduled = observe(15, observation="DUE", due_at=LATER, observed_at=NOW, fresh_until=NOW,
                               source_count=0, record_count=0)
        self.assertEqual(scheduled, ["COLLECTION_SCHEDULED"])
        self.assertEqual(observe(15, expected_records=0, record_count=0)[1], [])

    def test_collection_validates_receipt_scope_counts_and_clock(self):
        _, holds = observe(15, expected_scope="other", expected_sources=2, record_count=4, fresh_until=NOW)
        self.assertEqual(holds, ["SCOPE_MISMATCH", "EXPIRED", "SOURCE_COUNT_MISMATCH", "RECORD_COUNT_MISMATCH"])
        self.assertIn("EMPTY_SCOPE", observe(15, expected_sources=0)[1])
        for changes in [dict(source_count=0), dict(observed_at=LATER), dict(due_at=NOW),
                        dict(observed_at=NOW, fresh_until=NOW)]:
            with self.assertRaises(ValueError):
                observe(15, **changes)

    def test_occurrences_distinguish_runs_and_retain_lineage(self):
        first, _ = observe(16)
        repeated, _ = observe(16, run="run-b", resource="resource-b", finding="finding-b")
        self.assertNotEqual(first["run"], repeated["run"])
        self.assertEqual(first["lineage"], repeated["lineage"])
        self.assertEqual(observe(16, run_confirmed=False)[1], ["UNKNOWN_RUN"])
        with self.assertRaises(ValueError):
            observe(16, case="finding-a")

    def test_reassessment_never_closes_finding(self):
        with self.assertRaises(ValueError):
            observe(17, reviewer="example-owner")
        for state in ("UNSUPPORTED", "GAP", "INCOMPLETE", "SUPERSEDED", "CHALLENGED"):
            details, holds = observe(17, test_observed=False, expires_at=NOW, disposition=state)
            self.assertEqual(holds, ["MISSING_TEST", "EXPIRED", state])
            self.assertFalse(details["finding_closed"])

    def test_review_binds_bytes_revision_and_decision(self):
        for decision in ("PENDING", "REJECTED"):
            details, holds = observe(18, reviewed_version=2, reviewer_assigned=False,
                                     decision=decision, scope_revoked=True)
            self.assertEqual(holds, ["MISSING_REVIEWER", "PROPOSAL_CHANGED", "SCOPE_REVOKED", decision])
            self.assertFalse(details["execution_granted"])
        self.assertEqual(observe(18, reviewed_sha256="b" * 64)[1], ["PROPOSAL_CHANGED"])
        for changes in (dict(reviewer="example-owner"), dict(task="wrong"), dict(audience="other")):
            with self.assertRaises(ValueError):
                observe(18, **changes)

    def test_grid_needs_evidenced_assumptions_and_treatment(self):
        details, holds = observe(19, displayed_inherent=13, displayed_residual=0)
        self.assertEqual((details["inherent"], details["residual"]), (12, 6))
        self.assertEqual(holds, ["SCORE_MISMATCH_INHERENT", "DISPLAY_UNOBSERVED_RESIDUAL"])
        self.assertFalse(details["risk_accepted"])
        for changes in (dict(formula="OTHER"), dict(assumptions_observed=False), dict(inherent_impact=0)):
            details, holds = observe(19, **changes)
            self.assertTrue(holds)
            self.assertNotIn("inherent", details)
            self.assertNotIn("residual", details)
        details, holds = observe(19, treatment_observed=False)
        self.assertEqual(holds, ["TREATMENT_UNRESOLVED"])
        self.assertIn("inherent", details)
        self.assertNotIn("residual", details)
        for changes in (dict(template="risk-a"), dict(residual_impact=6), dict(population_sha256="f" * 64)):
            with self.assertRaises(ValueError):
                observe(19, **changes)

    def test_incident_binds_distinct_identifiers_and_exact_reassessment(self):
        for changes in (dict(incident="case-a"), dict(risk="finding-a"), dict(finding_version=2),
                        dict(source_id="other")):
            with self.assertRaises(ValueError):
                observe(20, **changes)
        for field in ("finding", "finding_version", "control", "control_version"):
            with self.assertRaises(ValueError):
                observe(20, {17: example(17, **{field: 2 if field.endswith("_version") else "other"})})
        with self.assertRaises(ValueError):
            observe(20, {14: example(14, control="E015")})
        empty = {15: example(15, record_count=0, expected_records=0)}
        self.assertEqual(observe(20, empty)[1], ["MISSING_EVIDENCE"])
        details, holds = observe(20, status="CLOSURE_REQUESTED", evidence_observed=False)
        self.assertFalse(details["incident_closed"])
        self.assertEqual(holds, ["MISSING_EVIDENCE", "OWNER_CLOSURE_REQUIRED"])

    def test_notice_correction_missing_time_and_owner_disposition(self):
        details, holds = observe(21, time_basis="MISSING", proposed_disposition="UNDECIDED")
        self.assertEqual(holds, ["MISSING_AWARENESS", "REPORTABILITY_UNRESOLVED"])
        self.assertNotIn("aware_at", details)
        corrected, holds = observe(21, time_basis="OWNER_CORRECTION", awareness_version=2,
                                   proposed_disposition="NOTIFY", basis_at=NOW)
        self.assertEqual(holds, [])
        self.assertEqual(corrected["aware_at"], NOW)
        self.assertFalse(corrected["notice_sent"])
        for changes in (dict(incident="other"), dict(awareness_version=2),
                        dict(time_basis="OWNER_CORRECTION"), dict(basis_at=LATER)):
            with self.assertRaises(ValueError):
                observe(21, **changes)

    def test_policy_text_is_insufficient_retention_evidence(self):
        with self.assertRaises(ValueError):
            observe(22, {14: example(14, control="E015")})
        details, holds = observe(22, renewal_at=NOW, observed_retention="UNOBSERVED",
                                 observed_retention_days=0, approval="PENDING")
        self.assertEqual(holds, ["RENEWAL_DUE", "PENDING", "RETENTION_UNOBSERVED"])
        self.assertNotIn("observed_retention_days", details)
        self.assertEqual(observe(22, observed_retention_days=0)[1], ["RETENTION_DIFFERS"])
        for changes in (dict(effective_until=NOW), dict(observed_retention="UNOBSERVED"),
                        dict(implementation_sha256=example(22)["document_sha256"])):
            with self.assertRaises(ValueError):
                observe(22, **changes)

    def test_rule_comparisons_preserve_negative_and_failed_cases(self):
        for operation in ("AT_MOST", "AT_LEAST", "EQUALS"):
            for value in (6, 7, 8):
                actual = {"AT_MOST": value <= 7, "AT_LEAST": value >= 7, "EQUALS": value == 7}[operation]
                details, holds = observe(23, operator=operation, value=value, expected="FALSE")
                self.assertIs(details["observed"], actual)
                self.assertFalse(details["activated"])
                self.assertEqual(holds, ["PROPERTY_FAILED"] if actual else [])
        for changes in (dict(operator="OTHER"), dict(schema="OTHER"), dict(expected="MISSING"),
                        dict(input_observed=False), dict(expectation_reviewed=False)):
            details, holds = observe(23, **changes)
            self.assertTrue(holds)
            self.assertEqual(details["cases_compared"], 0)
        with self.assertRaises(ValueError):
            observe(23, obligation_version=2)

    def test_acknowledgement_needs_exact_assignment_recipient_and_policy(self):
        for key, value in dict(assignment="other", assignment_version=2, recipient="other",
                               recipient_kind="GROUP", policy="other", policy_version=2).items():
            details, holds = observe(24, **{key: value})
            self.assertEqual(holds, [key.upper() + "_MISMATCH"])
            self.assertFalse(details["grant_created"])
        for state in ("PENDING", "MISSING", "SUPERSEDED"):
            self.assertEqual(observe(24, status=state)[1], [state])
        with self.assertRaises(ValueError):
            observe(24, {8: example(8, task="other")})
        with self.assertRaises(ValueError):
            observe(24, {8: example(8, control="D003")})

    def test_exception_is_scoped_and_never_applied(self):
        details, holds = observe(25, reviewed_scope="other", justification_observed=False,
                                 compensating_observed=False, expires_at=NOW, disposition="REJECTED")
        self.assertEqual(holds, ["SCOPE_CHANGED", "MISSING_JUSTIFICATION", "MISSING_COMPENSATION",
                                 "EXPIRED", "REJECTED"])
        self.assertFalse(details["exception_applied"])
        with self.assertRaises(ValueError):
            observe(25, risk="other")

    def test_accountability_is_minimized_and_independent(self):
        for changes in (dict(entity="other"), dict(audience="other"),
                        dict(reviewer="user-a"), dict(reviewer="example-owner")):
            with self.assertRaises(ValueError):
                observe(26, **changes)
        details, holds = observe(26, effective_until=NOW, disclosure="WITHHELD")
        self.assertEqual(holds, ["EXPIRED", "DISCLOSURE_WITHHELD"])
        self.assertNotIn("person", details)
        self.assertFalse(details["grant_created"])


class GovernanceJournal(unittest.TestCase):
    def setUp(self):
        self.at = NOW
        self.journal = reference_journal.Journal(":memory:", reference_contract.sample(), clock=lambda: self.at)
        self.addCleanup(self.journal.close)
        self.records = reference_contract.examples()
        self.pins = {}
        for n in (1, 2, 3, 14, 15, 16, 17, 20, 21):
            status, view = self.journal.submit(n, self.records[n])
            self.assertEqual((status, view["holds"]), (201, []))
            self.pins[n] = view["receipt_sha256"]

    def test_retries_duplicates_and_later_runs(self):
        first = self.records[16]
        self.assertEqual(self.journal.submit(16, first)[0], 200)
        duplicate = dict(first, record_id="another")
        with self.assertRaises(reference_journal.Conflict):
            self.journal.submit(16, duplicate)
        repeated = dict(duplicate, payload=dict(first["payload"], run="run-b", finding="finding-b"))
        self.assertEqual(self.journal.submit(16, repeated)[0], 201)
        self.assertEqual(self.journal.read(16, self.pins[16])["stage"], "RECORDED")

    def test_notice_corrects_pinned_observation_and_preserves_old_basis(self):
        first = self.records[21]
        revision = dict(first, previous_sha256=self.pins[21], version=2,
                        payload=example(21, time_basis="OWNER_CORRECTION", awareness_version=3, basis_at=NOW))
        with self.assertRaises((ValueError, reference_journal.Conflict)):
            self.journal.submit(21, revision)
        revision["payload"]["awareness_version"] = 2
        _, current = self.journal.submit(21, revision)
        self.assertEqual(current["details"]["aware_at"], NOW)
        prior = self.journal.read(21, self.pins[21])
        self.assertEqual(prior["holds"], ["SUPERSEDED"])
        self.assertEqual(prior["details"]["aware_at"], first["payload"]["basis_at"])

    def test_changed_evidence_stops_reliance_on_derived_incident_and_notice(self):
        revision = dict(self.records[14], previous_sha256=self.pins[14], version=2,
                        payload=example(14, state="CHALLENGED"))
        _, updated = self.journal.submit(14, revision)
        self.assertIn("CHALLENGED", updated["holds"])
        for n in (20, 21):
            self.assertIn("IP-014_HELD", self.journal.read(n, self.pins[n])["holds"])

    def test_elapsed_time_holds_historical_incident_without_new_write(self):
        self.at = example(15)["fresh_until"]
        for n in (20, 21):
            self.assertIn("IP-015_HELD", self.journal.read(n, self.pins[n])["holds"])


if __name__ == "__main__":
    unittest.main()
