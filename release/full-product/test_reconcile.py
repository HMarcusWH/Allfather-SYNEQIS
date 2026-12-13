import json
import unittest

from reconcile import reconcile, unique


class ReviewIndex(unittest.TestCase):
    def setUp(self):
        self.pin = "1" * 64
        self.release = {"revision": "a" * 40, "tree": "b" * 40, "files_sha256": {}}
        self.plan = {"schema": "syneqis-review-plan/v1", "checks": [f"x{i}" for i in range(97)],
                     "campaign": {"migration_sha256": "2" * 64, "evaluator_sha256": "3" * 64}}
        for name, size in (("facts", 286), ("regressions", 28), ("cross_records", 17)):
            self.plan["campaign"][name] = {
                str(i): {"expected_sha256": self.pin, **({"schedule": str(i % 46)} if name == "facts" else {})}
                for i in range(size)}
        self.run = {"schema": "syneqis-review-run/v1", "plan_sha256": "4" * 64, "completion_sha256": self.pin,
                    "revision": "a" * 40, "migration_sha256": "2" * 64, "evaluator_sha256": "3" * 64,
                    "checks": {}, "observations": {}}

    def apply(self):
        return reconcile(self.release, self.pin, self.plan, "4" * 64, self.run, "5" * 64)

    def test_omissions_have_no_credit(self):
        self.run["observations"]["facts"] = {
            str(i): {"observed_sha256": value, "evidence_sha256": "6" * 64}
            for i, value in enumerate([self.pin, None, "7" * 64])}
        self.run["checks"]["x0"] = {"reviewer": "example", "evidence_class": "lab",
                                    "evidence_sha256": self.pin, "decision_sha256": "8" * 64,
                                    "status": "ACCEPTED"}
        index = self.apply()
        self.assertEqual(index["groups"]["facts"]["counts"],
                         {"MATCHED": 1, "BLOCKED": 1, "MISMATCHED": 1, "UNOBSERVED": 283})
        self.assertEqual(len(index["schedules"]), 46)
        self.assertEqual(index["groups"]["cross_records"]["counts"], {"UNOBSERVED": 17})
        self.assertEqual(index["groups"]["regressions"]["counts"], {"UNOBSERVED": 28})
        self.assertEqual(index["review_counts"], {"ACCEPTED": 1, "UNASSESSED": 96})
        self.assertFalse(index["authority_granted"])
        self.assertEqual(index["qualification"], "OPEN")

    def test_no_campaign_plan(self):
        self.plan["campaign"] = None
        index = reconcile(self.release, self.pin, self.plan, "4" * 64)
        self.assertEqual(index["campaign"], "NO_PLAN")
        self.assertEqual(index["review_counts"], {"UNASSESSED": 97})

    def test_rejects_history_or_partial_expectations(self):
        for key in ("revision", "plan_sha256", "completion_sha256", "migration_sha256", "evaluator_sha256"):
            old = self.run[key]
            self.run[key] = "9" * len(old)
            with self.assertRaises(ValueError):
                self.apply()
            self.run[key] = old
        with self.assertRaises(ValueError):
            json.loads('{"x":1,"x":2}', object_pairs_hook=unique)
        self.run["observations"] = {"facts": {"unknown": {}}}
        with self.assertRaises(ValueError):
            self.apply()
        self.run["observations"].clear()
        self.plan["campaign"]["facts"].pop("0")
        with self.assertRaises(ValueError):
            self.apply()
