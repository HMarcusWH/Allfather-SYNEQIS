"""Exercise fixed comparison semantics independently of the persistence layer."""

import unittest

from evaluate import OBSERVATION_SCHEMA, PLAN_SCHEMA, canonical, compare, encode_bytes, sha256


class FixedComparisonTest(unittest.TestCase):
    def setUp(self):
        self.plan = canonical({
            "schema": PLAN_SCHEMA, "comparison_id": "fixed-fixture", "tenant": "synthetic", "workspace": "local",
            "baseline_revision": "a" * 40, "candidate_revision": "b" * 40,
            "cases": [{"id": "check-one", "probe": "replay", "expected_exit": 0, "path": ["match"], "equals": True}],
        })

    def report(self, lane, output, exit_code=0):
        observations = {"replay": {"exit_code": exit_code, "stdout": encode_bytes(output)}} if output is not None else {}
        return canonical({"schema": OBSERVATION_SCHEMA, "plan_sha256": sha256(self.plan),
                          "revision": lane * 40, "observations": observations})

    def score(self, baseline=b'{"match":true}', candidate=b'{"match":true}', exit_code=0):
        _, score = compare({"plan": self.plan, "baseline": self.report("a", baseline),
                            "candidate": self.report("b", candidate, exit_code)})
        return score

    def test_exact_literal_and_frozen_target_are_checked(self):
        self.assertEqual(self.score()["outcome"], "PASS_FIXED_COMPARISON")
        changed = self.score(candidate=b'{"match":1}')
        self.assertEqual(changed["outcome"], "REJECTED_FIXED_COMPARISON")
        self.assertEqual(changed["cases"][0]["candidate"]["status"], "MISMATCH")

    def test_missing_and_failed_observations_are_distinct(self):
        absent = self.score(candidate=None)
        failed = self.score(candidate=b'', exit_code=20)
        self.assertEqual(absent["cases"][0]["candidate"]["status"], "UNOBSERVED")
        self.assertEqual(failed["cases"][0]["candidate"]["status"], "WRONG_EXIT")
        no_baseline = self.score(baseline=None)
        self.assertEqual(no_baseline["matched"], {"baseline": 0, "candidate": 1})
        self.assertEqual(no_baseline["outcome"], "REJECTED_FIXED_COMPARISON")

    def test_another_revision_cannot_reuse_the_observation(self):
        with self.assertRaisesRegex(ValueError, "another comparison or revision"):
            compare({"plan": self.plan, "baseline": self.report("a", None), "candidate": self.report("a", None)})


if __name__ == "__main__":
    unittest.main()
