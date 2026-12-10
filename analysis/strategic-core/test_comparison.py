import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent
PLAN = ROOT / "examples/plan.json"
MEASUREMENTS = ROOT / "examples/measurements.json"


def pin(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class BoundedOptionComparison(unittest.TestCase):
    def invoke(self, plan, measurements, predecessor=None, expected=None):
        args = [sys.executable, ROOT / "compare.py", plan, expected or pin(plan), measurements, pin(measurements)]
        if predecessor is not None:
            args.extend(["--predecessor", predecessor, pin(predecessor)])
        return subprocess.run(args, capture_output=True, check=False)

    def altered(self, alter_plan=lambda request: None, alter_evidence=lambda request: None, predecessor=False):
        plan = json.loads(PLAN.read_bytes())
        evidence = json.loads(MEASUREMENTS.read_bytes())
        alter_plan(plan)
        if predecessor:
            plan["predecessor_sha256"] = pin(PLAN)
        with tempfile.TemporaryDirectory() as temporary:
            changed_plan = Path(temporary) / "plan.json"
            changed_evidence = Path(temporary) / "measurements.json"
            changed_plan.write_text(json.dumps(plan))
            evidence["plan_sha256"] = pin(changed_plan)
            alter_evidence(evidence)
            changed_evidence.write_text(json.dumps(evidence))
            result = self.invoke(changed_plan, changed_evidence, PLAN if predecessor else None)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_exact_frozen_comparison_commits_original_objective(self):
        first, replay = self.invoke(PLAN, MEASUREMENTS), self.invoke(PLAN, MEASUREMENTS)
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(first.stdout, replay.stdout)
        report = json.loads(first.stdout)
        self.assertEqual(report["status"], "COMPARED")
        self.assertEqual(report["recommendation"], "chunked")
        self.assertEqual(report["basis"]["objective"], {"id": "retain-valid-records", "minimum_verified": 9})
        self.assertEqual({row["option"]: row["status"] for row in report["alternatives"]}, {
            "serial": "FEASIBLE", "chunked": "FEASIBLE", "truncated": "OUTSIDE_CONSTRAINTS",
        })

    def test_objective_or_constraint_change_requires_reopening_exact_predecessor(self):
        objective = self.altered(lambda plan: plan["objective"].update(minimum_verified=8), predecessor=True)
        constraints = self.altered(lambda plan: plan["constraints"].update(maximum_cost=4), predecessor=True)
        for result, reason in [(objective, "OBJECTIVE_CHANGED"), (constraints, "CONSTRAINTS_CHANGED")]:
            self.assertEqual(result["status"], "REOPEN_REQUIRED")
            self.assertEqual(result["gaps"], [reason])
            self.assertEqual(result["basis"]["predecessor_sha256"], pin(PLAN))
            self.assertEqual(result["previous"]["objective"]["minimum_verified"], 9)
            self.assertIsNone(result["recommendation"])

    def test_unobserved_option_or_exact_tie_does_not_choose_a_winner(self):
        missing = self.altered(alter_evidence=lambda data: data["measurements"].pop())
        self.assertEqual(missing["status"], "INCOMPLETE")
        self.assertIsNone(missing["recommendation"])
        self.assertIn({"option": "truncated", "status": "UNOBSERVED", "verified_records": None, "cost": None},
                      missing["alternatives"])
        tie = self.altered(alter_evidence=lambda data: data["measurements"][0].update(cost=5))
        self.assertEqual(tie["status"], "UNRESOLVED_TIE")
        self.assertIsNone(tie["recommendation"])

    def test_repinning_foreign_scope_never_supports_plan_and_false_pin_fails(self):
        foreign = self.altered(alter_evidence=lambda data: data["scope"].update(tenant="other-tenant"))
        self.assertEqual(foreign["status"], "COMPARISON_REFUSED")
        self.assertEqual(foreign["gaps"], ["SCOPE_SUBSTITUTED"])
        self.assertIsNone(foreign["recommendation"])
        bad_pin = self.invoke(PLAN, MEASUREMENTS, expected="00" * 32)
        self.assertEqual(bad_pin.returncode, 20)
        self.assertEqual(bad_pin.stdout, b"")


if __name__ == "__main__":
    unittest.main()
