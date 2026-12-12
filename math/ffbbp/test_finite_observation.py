from fractions import Fraction
from itertools import product
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import finite_observation as ff

ROOT = Path(__file__).resolve().parent
EXAMPLE = ROOT / "erasing-channel.json"


def quarter_law(count, first, second):
    return [[first, [str(count), "4"]], [second, [str(4 - count), "4"]]]


class ObservationTests(unittest.TestCase):
    def test_scalar_oracle_on_all_quarter_grid_binary_rules(self):
        for i, j, k, l in product(range(5), repeat=4):
            p, q, s, t = (Fraction(n, 4) for n in (i, j, k, l))
            req = {"left": quarter_law(i, "x", "y"), "right": quarter_law(j, "x", "y"),
                   "channel": [["y", quarter_law(l, "a", "b")], ["x", quarter_law(k, "a", "b")]]}
            channel = {"input_tv": ff.pair(abs(p - q)), "output_tv": ff.pair(abs((p - q) * (s - t))),
                       "contraction": True}
            self.assertEqual(ff.evaluate("common_channel", req), channel)
            req["labels"] = ["a", "b"]
            self.assertEqual(ff.evaluate("binary_error", req), {
                **channel, "error_left": ff.pair(1 - p * s - (1 - p) * t),
                "error_right": ff.pair(q * s + (1 - q) * t), "bound": True,
            })

    def test_disclosure_identification_against_exhaustive_enumeration(self):
        for labels in product(("seen", "withheld"), repeat=3):
            for answers in product(("approved", "denied"), repeat=3):
                rows = [{"id": f"h{i}", "visible": v, "answer": a} for i, (v, a) in enumerate(zip(labels, answers))]
                for observations in (["seen"], ["seen", "seen"], ["withheld"], ["withheld", "seen"]):
                    compatible = [r for r in rows if all(r["visible"] == x for x in observations)]
                    expected = {r["answer"] for r in compatible}
                    status = ["INCONSISTENT", "DETERMINED", "AMBIGUOUS"][len(expected)]
                    request = {"channel": "synthetic", "histories": rows, "observations": observations}
                    result = ff.receipt("identify", ff.canonical(request))["result"]
                    self.assertEqual((result["status"], result["compatible_histories"]), (status, str(len(compatible))))
                    self.assertEqual(result["answer"], expected.pop() if len(expected) == 1 else None)
        with self.assertRaisesRegex(ff.Refusal, "HISTORY"):
            ff.identify({**request, "histories": [rows[0], rows[0]]})

    def test_multilabel_partial_support_and_extreme_denominator(self):
        m = (1 << 63) - 1
        request = {"left": [["x", ["1", str(m)]], ["y", [str(m - 1), str(m)]]],
                   "right": [["y", ["1", "1"]]],
                   "channel": [["x", [["a", ["1", "2"]], ["b", ["1", "2"]]]],
                               ["y", [["c", ["1", "1"]]]]]}
        self.assertEqual(ff.evaluate("common_channel", request),
                         {"contraction": True, "input_tv": ["1", str(m)], "output_tv": ["1", str(m)]})
        with self.assertRaisesRegex(ff.Refusal, "BINARY_SUPPORT"):
            ff.evaluate("binary_error", {**request, "labels": ["a", "b"]})

    def test_malformed_laws_and_kernels(self):
        example = json.loads(EXAMPLE.read_bytes())
        for key, value, reason in [
            ("left", [], "SUPPORT_LIMIT"), ("left", [["x", ["0", "1"]]], "TOTAL"),
            ("left", [["x", ["1", "1"]]] * 2, "DUPLICATE"),
            ("left", [["x", ["-1", "1"]]], "MASS"), ("left", [["x", ["1", "0"]]], "INVALID_DOMAIN"),
            ("right", [["y", ["1", str(1 << 63)]]], "INPUT_RANGE"),
            ("right", [["y", ["01", "1"]]], "ENCODING"), ("left", [["", ["1", "1"]]], "LABEL"),
            ("channel", example["channel"][:1], "CHANNEL_DOMAIN"),
            ("channel", example["channel"] * 2, "DUPLICATE"), ("labels", ["a", "a"], "BINARY_LABELS"),
        ]:
            with self.subTest(reason=reason, value=value):
                with self.assertRaisesRegex(ff.Refusal, "^" + reason + "$"):
                    ff.evaluate("binary_error", {**example, key: value})

    def test_installed_protocol_binds_raw_input_and_refuses_edited_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            req = Path(tmp) / "input.json"
            req.write_bytes(EXAMPLE.read_bytes())
            claim = Path(tmp) / "receipt.json"
            def run(*args):
                return subprocess.run([sys.executable, ROOT / "finite_observation.py", "binary_error",
                                       req, *args], capture_output=True, check=False)
            success = run()
            self.assertEqual(success.returncode, 0, success.stderr)
            claim.write_bytes(success.stdout)
            self.assertEqual(run("--check", claim).stdout, success.stdout)
            req.write_bytes(req.read_bytes() + b" ")
            self.assertEqual(run("--check", claim).stderr.strip(), b"RECEIPT_MISMATCH")
            req.write_bytes(EXAMPLE.read_bytes())
            report = json.loads(success.stdout)
            report["result"]["error_left"] = ["0", "1"]
            claim.write_text(json.dumps(report))
            self.assertEqual(run("--check", claim).stderr.strip(), b"RECEIPT_MISMATCH")
            req.write_text('{"left":[],"left":[]}')
            self.assertEqual(run().stderr.strip(), b"DUPLICATE")
            req.write_bytes(b" " * (ff.MAX_BYTES + 1))
            self.assertEqual(run().stderr.strip(), b"BYTE_LIMIT")

if __name__ == "__main__":
    unittest.main()
