"""The source and installed reference exercises must present the same proposal."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "product/exchange/reference"


class ReferenceDistribution(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if "SYNEQIS_INSTALL" in os.environ:
            install = Path(os.environ["SYNEQIS_INSTALL"]).resolve()
            cls.reference = install / "share/syneqis/reference"
            cls.reader = install / "bin/syneqis-governed-feed"
        else:
            cls.reference = SOURCE
            cls.reader = SOURCE.parent / "api/governed_feed.py"

    def execute(self, script, *args, isolated=True):
        with tempfile.TemporaryDirectory() as tmp:
            return subprocess.check_output(
                [sys.executable, "-IB" if isolated else "-B", self.reference / script, *args],
                cwd=tmp, timeout=90, stdin=subprocess.DEVNULL)

    def test_rebuild_all_public_exports(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.execute("catalogue.py", tmp)
            expected = {"SYNEQIS-Reference-OpenAPI.json", "SYNEQIS-Endpoint-Catalogue.html",
                        "requests.json", "routes.csv"}
            self.assertEqual({p.name for p in Path(tmp).iterdir()}, expected)
            for name in expected:
                generated = (Path(tmp) / name).read_bytes()
                self.assertEqual(generated, (SOURCE / "generated" / name).read_bytes(), name)
                self.assertEqual(generated, (self.reference / "generated" / name).read_bytes(), name)

    def test_demo_and_detached_returns(self):
        result = json.loads(self.execute("demo.py"))
        self.assertEqual((result["post_routes"], result["read_routes"], result["readbacks_after_restart"]),
                         (37, 37, 111))
        returned = json.loads(self.execute("check_allfather.py", self.reader))
        self.assertEqual([row["delivery"] for row in returned], ["RECEIVED", "RECEIVED", "REFUSED"])
        self.assertEqual([row["prior_review_historical"] for row in returned], [False, True, True])
        self.assertTrue(all(row["partner_assessment"] == "NOT_ASSESSED" for row in returned))

    @unittest.skipUnless(importlib.util.find_spec("jsonschema"), "Optional Draft 2020-12 validation")
    def test_openapi_wire_shapes(self):
        self.execute("verify_contract.py", isolated=False)


if __name__ == "__main__":
    unittest.main()
