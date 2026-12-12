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

    def test_mixed_coverage_including_rejection_and_absence(self):
        self.plan["fixtures"].append({**self.fixture, "lane": "baseline", "stdout_sha256": None})
        self.replayed[0]["comparison"]["cases"][0]["baseline"] = {"status": "UNOBSERVED"}
        report = experiment_report(check_plan(self.plan), "7" * 64, self.replayed)
        counts = report["coverage"]
        self.assertTrue(report["complete_replay"])
        self.assertEqual(counts, report["dimensions"]["R02-RACR"]["coverage"])
        self.assertEqual((counts["bound"], counts["observed"], counts["unobserved"]), (2, 1, 1))
        self.assertFalse(counts["all_selected_observed"])
        self.assertEqual((counts["observed_failures"], counts["from_rejected_trials"]), (1, 2))
        self.assertEqual(counts["checked_observations"], 0)
        self.replayed[0] = {**self.trials[0], "status": "REPLAY_FAILED"}
        report = experiment_report(self.plan, "7" * 64, self.replayed)
        self.assertFalse(report["complete_replay"])
        self.assertEqual(report["coverage"]["unavailable"], 2)

    def test_execution_pins_duplicate_references_and_population(self):
        self.replayed[0]["execution"] = {"cases": {"decision": "fixture"}, "runner_sha256": "4" * 64,
                                         "lanes": {"candidate": {"fixture": {"input_sha256": "3" * 64}}}}
        self.plan["fixtures"].append({**self.fixture, "id": "alias"})
        counts = experiment_report(check_plan(self.plan), "7" * 64, self.replayed)["coverage"]
        self.assertEqual((counts["checked_observations"], counts["distinct_observed_cases"]), (2, 1))
        for key in ("input_sha256", "source_sha256"):
            self.plan["fixtures"] = [{**self.fixture, key: "9" * 64}]
            report = experiment_report(self.plan, "7" * 64, self.replayed)
            self.assertEqual(report["coverage"]["binding_failed"], 1)
            self.assertFalse(report["complete_replay"])
        self.plan["fixtures"] = []
        self.assertFalse(experiment_report(self.plan, "7" * 64, self.replayed)["coverage"]["all_selected_observed"])
        with self.assertRaisesRegex(ValueError, "ordered trial population"):
            experiment_report(self.plan, "7" * 64, self.replayed[::-1])

    def test_duplicate_trial_commitments_cannot_change_count(self):
        self.plan["trials"].append(self.trials[0].copy())
        with self.assertRaisesRegex(ValueError, "Duplicate planned trial"):
            check_plan(self.plan)


if __name__ == "__main__":
    unittest.main()
