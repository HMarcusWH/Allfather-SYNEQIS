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

    def test_choice_change_is_separate_from_measurement_and_order(self):
        changed = self.altered(lambda p: p["options"].__setitem__(2, "replacement"),
                               lambda m: m["measurements"].pop(), predecessor=True)
        self.assertEqual(changed["status"], "REOPEN_REQUIRED")
        self.assertEqual(changed["gaps"], ["OPTIONS_CHANGED"])
        self.assertEqual(changed["option_changes"], {"added": ["replacement"], "removed": ["truncated"]})
        self.assertIsNone(changed["recommendation"])
        ordered = self.altered(lambda p: p["options"].reverse(), predecessor=True)
        self.assertEqual(ordered["status"], "COMPARED")
        updated = self.altered(alter_evidence=lambda m: m["measurements"][0].update(cost=1), predecessor=True)
        self.assertEqual(updated["recommendation"], "serial")

    def test_unobserved_option_or_exact_tie_does_not_choose_a_winner(self):
        missing = self.altered(alter_evidence=lambda data: data["measurements"].pop())
        self.assertEqual(missing["status"], "INCOMPLETE")
        self.assertIsNone(missing["recommendation"])
        self.assertIn({"option": "truncated", "status": "UNOBSERVED", "verified_records": None, "cost": None},
                      missing["alternatives"])
        tie = self.altered(alter_evidence=lambda data: data["measurements"][0].update(cost=5))
        self.assertEqual(tie["status"], "UNRESOLVED_TIE")
        self.assertIsNone(tie["recommendation"])

    def test_analytical_review_keeps_each_method_outcome_and_scope(self):
        analysis = ROOT.parent
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            args = [sys.executable, "-B", analysis / "method_review.py"]

            def retain(name, report):
                path = work / name
                path.write_bytes(report)
                args.extend(["--record", path, pin(path)])

            def invoke(script, *argv, status=0):
                result = subprocess.run([sys.executable, "-B", analysis / script, *argv], capture_output=True)
                self.assertEqual(result.returncode, status, result.stderr)
                return result.stdout

            tie = self.altered(alter_evidence=lambda m: m["measurements"][0].update(cost=5))
            retain("tie", json.dumps(tie).encode())
            racr = analysis / "racr/examples/relock.json"
            retain("branch", invoke("racr/routing.py", "--request", racr, "--request-sha256", pin(racr)))
            model = json.loads((analysis / "transition-path/examples/reflecting-four-state.json").read_bytes())
            altered = work / "model.json"
            altered.write_text(json.dumps({**model, "support": "UNRESOLVED"}))
            retain("flux", invoke("transition-path/finite_chain.py", "--request", altered,
                                  "--request-sha256", pin(altered), status=10))
            model = analysis / "artificial-life/examples/model.json"
            obs = json.loads((analysis / "artificial-life/examples/observation.json").read_bytes())
            observation = work / "observation.json"
            observation.write_text(json.dumps({**obs, "trace_complete": False}))
            retain("queue", invoke("artificial-life/simulate.py", model, pin(model), observation, pin(observation)))
            retain("positive", self.invoke(PLAN, MEASUREMENTS).stdout)
            result = json.loads(subprocess.check_output(args))
            self.assertEqual(result["authority"], "NONE")
            self.assertEqual(result["execution"], "NOT_INDEPENDENTLY_OBSERVED")
            rows = result["records"]
            self.assertEqual([r["status"] for r in rows], [
                "UNRESOLVED_TIE", "BRANCH_CANDIDATE", "NA", "HOLD", "COMPARED"])
            self.assertEqual(rows[1]["branch"], "NOT_PERFORMED")
            self.assertEqual(rows[2]["reasons"], ["MODEL_SUPPORT_UNRESOLVED"])
            self.assertEqual(rows[3]["reasons"], ["OBSERVATION_INCOMPLETE"])
            for invalid in [args + args[-3:], args[:-1] + ["0" * 64]]:
                bad = subprocess.run(invalid, capture_output=True)
                self.assertEqual((bad.returncode, bad.stdout), (20, b""))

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
