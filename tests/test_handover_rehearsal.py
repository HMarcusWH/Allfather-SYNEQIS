"""Exercise the documented single-command handover outside the source tree."""
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest


REF = Path(__file__).resolve().parents[1] / "product/exchange/reference"
if "SYNEQIS_INSTALL" in os.environ:
    REF = Path(os.environ["SYNEQIS_INSTALL"]).resolve() / "share/syneqis/reference"


class Rehearsal(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def invoke(self, *args, ref=REF, success=True):
        proc = subprocess.run([sys.executable, "-IB", ref / "rehearse.py", *args],
                              cwd=self.root, env=dict(os.environ, TMPDIR=str(self.root)),
                              stdin=subprocess.DEVNULL, timeout=90, capture_output=True)
        self.assertEqual(proc.stderr, b"")
        result = json.loads(proc.stdout)
        self.assertEqual(proc.returncode, 0 if success else 1, result.get("reason"))
        self.assertEqual(result["result"], "PASS" if success else "FAIL")
        self.assertEqual(result["scope"], "LOCAL_SYNTHETIC")
        self.assertIs(result["authority_granted"], False)
        self.assertIs(result["independent_qualification"], False)
        self.assertEqual(result["partner_assessment"], "NOT_ASSESSED")
        return result

    def test_rehearsal_retains_only_private_inventories_and_summary(self):
        output = self.root / "results"
        report = self.invoke("--output", output)
        self.assertEqual(list(self.root.iterdir()), [output])
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o700)
        self.assertEqual({p.name for p in output.iterdir()},
                         {"summary.json", "fresh.json", "replay.json", "challenged.json", "corrected.json"})
        for path in output.iterdir():
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(json.loads((output / "summary.json").read_bytes()), report)
        self.assertEqual((report["resources"], report["current"], report["superseded"],
                          report["conformance_checks"]), (37, 38, 1, 914))
        phases = report["phases"]
        heads = [phases[p]["journal_sha256"] for p in ("fresh", "replay", "challenged", "corrected")]
        self.assertEqual(heads[0], heads[1])
        self.assertEqual(len(set(heads)), 3)
        fresh = json.loads((output / "fresh.json").read_bytes())
        for phase, summary in phases.items():
            advanced = phase in ("challenged", "corrected")
            self.assertEqual(summary["reconciliation"], "HELD" if advanced else "MATCH")
            self.assertEqual((summary["baseline_held"], summary["held"]), (21, 22) if advanced else (0, 0))
            inventory = json.loads((output / (phase + ".json")).read_bytes())
            self.assertEqual(set(inventory), {"journal_sha256", "current"})
            self.assertEqual(inventory["journal_sha256"], summary["journal_sha256"])
            self.assertEqual(inventory["current"], fresh["current"])
            self.assertEqual(len(inventory["current"]), 38)
            for row in inventory["current"]:
                self.assertEqual(set(row), {"integration", "receipt_sha256"})
        self.invoke("--output", output, success=False)
        self.assertEqual(json.loads((output / "summary.json").read_bytes()), report)

    def test_changed_profile_stops_before_export(self):
        ref = self.root / "copy"
        shutil.copytree(REF, ref)
        with (ref / "example-profile.json").open("ab") as changed:
            changed.write(b"\n")
        result = self.invoke("--output", "refused", ref=ref, success=False)
        self.assertIn("startup refused", result["reason"])
        self.assertEqual(list(self.root.iterdir()), [ref])


if __name__ == "__main__":
    unittest.main()
