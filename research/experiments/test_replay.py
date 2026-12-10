"""Keep archived trial outcomes distinct from replay and fixture failures."""

import copy
import unittest

from replay import PLAN_SCHEMA, check_plan, experiment_report


class ExperimentReportTest(unittest.TestCase):
    def setUp(self):
        self.trials = [{"id": "rejected", "record_sha256": "1" * 64}, {"id": "passing", "record_sha256": "2" * 64}]
        self.fixture = {"dimension": "R02-RACR", "id": "fixture", "trial": "rejected", "case": "decision",
                        "lane": "candidate", "input_sha256": "3" * 64, "source_sha256": "4" * 64, "stdout_sha256": "5" * 64}
        self.plan = {
            "schema": PLAN_SCHEMA, "experiment_id": "fixed-replay", "tenant": "synthetic", "workspace": "local",
            "comparison": {"plan_sha256": "6" * 64, "baseline_revision": "a" * 40, "candidate_revision": "b" * 40},
            "trials": self.trials, "fixtures": [self.fixture],
        }
        self.replayed = [
            {**self.trials[0], "status": "REPLAYED", "comparison": {
                "outcome": "REJECTED_FIXED_COMPARISON", "cases": [
                    {"id": "decision", "baseline": {"status": "MATCH"}, "candidate": {"status": "MISMATCH", "stdout_sha256": "5" * 64}},
                ],
            }},
            {**self.trials[1], "status": "REPLAYED", "comparison": {"outcome": "PASS_FIXED_COMPARISON", "cases": []}},
        ]

    def test_rejected_trial_replays_in_its_original_order(self):
        report = experiment_report(check_plan(self.plan), "7" * 64, self.replayed)
        self.assertTrue(report["complete_replay"])
        self.assertEqual([trial["id"] for trial in report["trials"]], ["rejected", "passing"])
        self.assertEqual(report["counts"], {"REJECTED_FIXED_COMPARISON": 1, "PASS_FIXED_COMPARISON": 1, "REPLAY_FAILED": 0})
        self.assertEqual(report["dimensions"]["R02-RACR"]["fixtures"][0]["case_status"], "MISMATCH")
        self.assertEqual(report["dimensions"]["R02-AEC"]["status"], "NOT_SELECTED")

    def test_broken_fixture_binding_has_no_participation_claim(self):
        altered = copy.deepcopy(self.plan)
        altered["fixtures"][0]["stdout_sha256"] = "8" * 64
        report = experiment_report(check_plan(altered), "7" * 64, self.replayed)
        self.assertFalse(report["complete_replay"])
        self.assertEqual(report["dimensions"]["R02-RACR"]["status"], "FIXTURE_BINDING_FAILED")
        self.assertEqual(report["counts"]["REJECTED_FIXED_COMPARISON"], 1)

    def test_duplicate_trial_commitments_cannot_change_count(self):
        self.plan["trials"].append(self.trials[0].copy())
        with self.assertRaisesRegex(ValueError, "Duplicate planned trial"):
            check_plan(self.plan)


if __name__ == "__main__":
    unittest.main()
