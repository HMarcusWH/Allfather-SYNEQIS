"""Optional correspondence replay against a pinned public FFBBP source checkout."""
from fractions import Fraction
from itertools import product
import json
import os
from pathlib import Path
import re
import subprocess
import unittest

import finite_observation as ff
from test_finite_observation import quarter_law


@unittest.skipUnless(os.environ.get("SYNEQIS_FFBBP_CHECKOUT"), "needs the pinned Lean checkout and packages")
class LeanObservationTests(unittest.TestCase):
    def test_original_declarations_and_all_numeric_observations(self):
        donor = Path(os.environ["SYNEQIS_FFBBP_CHECKOUT"]).resolve()

        def run(*cmd):
            result = subprocess.run(cmd, cwd=donor, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, (result.stdout + result.stderr)[-4000:])
            return result.stdout

        self.assertEqual(run("git", "rev-parse", "HEAD").strip(), ff.SHA)
        self.assertEqual(run("git", "status", "--porcelain", "--untracked-files=no"), "")
        self.assertIn("version 4.35.0,", run("lake", "env", "lean", "--version"))
        for dep in json.loads((donor / "lake-manifest.json").read_bytes())["packages"]:
            directory = donor / ".lake" / "packages" / dep["name"]
            self.assertEqual(run("git", "-C", str(directory), "rev-parse", "HEAD").strip(), dep["rev"])
            self.assertEqual(run("git", "-C", str(directory), "status", "--porcelain",
                                 "--untracked-files=no"), "")
        run("lake", "build", "+FFBBP.Foundations.BinaryDecisionBounds", "+FFBBP.Foundations.ChannelVariation")
        output = run("lake", "env", "lean", str(Path(__file__).with_name("ObservationGrid.lean").resolve()))
        for decl in ff.THEOREMS.values():
            ax = re.search(r"'" + re.escape(decl) +
                           r"' (?:does not depend on any axioms|depends on axioms: \[([^\]]*)\])", output)
            self.assertIsNotNone(ax, decl)
            allowed = {"Classical.choice", "Quot.sound", "propext"}
            self.assertLessEqual(set((ax[1] or "").replace(",", " ").split()), allowed)
        seen = set()
        for line in output.splitlines():
            if not line.startswith("observation "):
                continue
            _, i, j, k, l, *values = line.split()
            idx = tuple(map(int, (i, j, k, l)))
            self.assertNotIn(idx, seen)
            seen.add(idx)
            a, b, c, d = idx
            request = {"left": quarter_law(a, "x", "y"), "right": quarter_law(b, "x", "y"),
                       "channel": [["x", quarter_law(c, "a", "b")], ["y", quarter_law(d, "a", "b")]],
                       "labels": ["a", "b"]}
            result = ff.evaluate("binary_error", request)
            self.assertEqual([ff.pair(Fraction(v)) for v in values],
                             [result[f] for f in ("input_tv", "output_tv", "error_left", "error_right")], idx)
            self.assertTrue(result["bound"] and result["contraction"], idx)
        self.assertEqual(seen, set(product(range(5), repeat=4)))
