"""Exercise the complete local transition closure and its adverse controls."""

import json
from pathlib import Path
import unittest

from local_effect import fixed_point, rules_for


class LocalEffectModelTest(unittest.TestCase):
    def setUp(self):
        path = Path(__file__).with_name("local-effect-model.json")
        self.model = json.loads(path.read_bytes())

    def test_exact_approval_closes_the_reachable_model(self):
        self.assertEqual(fixed_point(rules_for(self.model)),
                         {"status": "FIXED_POINT_CHECKED", "states": 12, "transitions": 132, "max_effects": 1})

    def test_second_write_finds_a_concrete_counterexample(self):
        self.model["rules"].append({"from": "LOCAL_RECORD_WRITTEN", "action": "CONSUME", "guard": "ALWAYS",
                                    "to": "LOCAL_RECORD_WRITTEN", "write": 1})
        finding = fixed_point(rules_for(self.model))
        self.assertEqual(finding["reason"], "MULTIPLE_EFFECTS")
        self.assertEqual(finding["trace"], ["REQUEST", "APPROVE", "CONSUME", "CONSUME"])
        self.assertEqual(finding["state"]["effects"], 2)

    def test_disabled_writes_cannot_vacuously_pass(self):
        self.model["rules"].pop()
        self.assertEqual(fixed_point(rules_for(self.model))["reason"], "MISSING_POSITIVE_CONTROL")

    def test_withholding_cannot_leave_the_write_guard_open(self):
        self.model["rules"][-1]["guard"] = "ALWAYS"
        finding = fixed_point(rules_for(self.model))
        self.assertEqual(finding["reason"], "WRITE_WITHOUT_EXACT_CURRENT_APPROVAL")
        self.assertEqual(finding["trace"], ["REQUEST", "APPROVE", "WITHHOLD", "CONSUME"])


if __name__ == "__main__":
    unittest.main()
