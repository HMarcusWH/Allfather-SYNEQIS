import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent
MODEL = ROOT / "examples/model.json"
OBSERVATION = ROOT / "examples/observation.json"


def pin(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class SoftwareQueueAssessment(unittest.TestCase):
    def run_sample(self, observation=OBSERVATION, model_pin=None):
        return subprocess.run(
            [sys.executable, ROOT / "simulate.py", MODEL, model_pin or pin(MODEL),
             observation, pin(observation)],
            capture_output=True, check=False,
        )

    def altered(self, alter):
        data = copy.deepcopy(json.loads(OBSERVATION.read_bytes()))
        alter(data)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "observed.json"
            path.write_text(json.dumps(data))
            result = self.run_sample(path)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_exact_finite_fixture_has_repeatable_literal_trace(self):
        first, second = self.run_sample(), self.run_sample()
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(first.stdout, second.stdout)
        report = json.loads(first.stdout)
        self.assertEqual(report["status"], "FINITE_REPLAY_MATCHED")
        self.assertEqual(report["simulation"]["stop"], "HORIZON_REACHED")
        self.assertEqual(report["simulation"]["ticks"], json.loads(OBSERVATION.read_bytes())["ticks"])
        self.assertEqual(report["basis"]["observation_sha256"], pin(OBSERVATION))
        self.assertEqual(report["basis"]["assumptions"]["arrivals"], [2, 0, 4, 0])

    def test_al02_al03_substitutions_hold_even_when_resupplied_with_exact_pin(self):
        foreign = self.altered(lambda data: data["scope"].update(tenant="other-tenant"))
        changed_time = self.altered(lambda data: data["interval"].update(first_tick=3, end_tick=7))
        for result, reason in [(foreign, "SCOPE_SUBSTITUTED"), (changed_time, "INTERVAL_SUBSTITUTED")]:
            self.assertEqual(result["status"], "HOLD")
            self.assertEqual(result["gaps"], [reason])

    def test_al05_unobserved_or_observed_assistance_stays_visible(self):
        hidden_change = self.altered(lambda data: data["ticks"][0].update(remaining=0))
        self.assertEqual(hidden_change["gaps"], ["TRACE_DISAGREES"])
        absent_log = self.altered(lambda data: data.update(intervention_log_complete=False))
        self.assertEqual(absent_log["gaps"], ["INTERVENTION_LOG_INCOMPLETE"])
        known_help = self.altered(lambda data: data.update(
            interventions=[{"tick": 4, "kind": "manual-removal", "jobs": 1}],
        ))
        self.assertEqual(known_help["gaps"], ["EXTERNAL_ASSISTANCE_OBSERVED"])
        for result in (hidden_change, absent_log, known_help):
            self.assertEqual(result["status"], "HOLD")

    def test_incomplete_coverage_and_changed_detached_commitment(self):
        partial = self.altered(lambda data: data["ticks"].pop())
        self.assertEqual(partial["status"], "HOLD")
        self.assertEqual(partial["gaps"], ["OBSERVATION_INCOMPLETE"])
        result = self.run_sample(model_pin="00" * 32)
        self.assertEqual(result.returncode, 20)
        self.assertEqual(result.stdout, b"")


if __name__ == "__main__":
    unittest.main()
