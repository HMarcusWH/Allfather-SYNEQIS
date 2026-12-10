"""Check that the bounded observer fails on omitted or substituted evidence."""

import copy
import unittest

import core_witness as witness


def results(declared):
    return {case: {"case": case, "trace_sha256": declared[case], "status": status, "code": code, "stage": stage}
            for case, (status, code, stage) in witness.TRACE_CASES.items()}


class CoreWitnessTests(unittest.TestCase):
    def test_fixed_point_has_positive_control(self):
        self.assertEqual(witness.fixed_point(), {"reachable_states": 10, "transitions": 40})

    def test_non_owner_expansion_fails_the_fixed_point(self):
        def expands(state, action):
            if action == "CHECK":
                return witness.AuthorityState(2, 2, False)
            return witness.step(state, action)

        with self.assertRaisesRegex(ValueError, "expands an existing session"):
            witness.fixed_point(expands)

    def test_coverage_requires_all_cases_and_matching_witness(self):
        declared = {case: witness.raw_sha(case.encode("ascii")) for case in witness.TRACE_CASES}
        retained = results(declared)
        self.assertEqual(len(witness.coverage(declared, retained)), 4)
        without_outcome = copy.deepcopy(retained)
        without_outcome.pop("changed_adverse_outcome")
        with self.assertRaisesRegex(ValueError, "coverage is incomplete"):
            witness.coverage(declared, without_outcome)
        substituted = copy.deepcopy(retained)
        substituted["missing_required_revision"]["trace_sha256"] = declared["changed_adverse_outcome"]
        with self.assertRaisesRegex(ValueError, "belongs to a different case"):
            witness.coverage(declared, substituted)


if __name__ == "__main__":
    unittest.main()
