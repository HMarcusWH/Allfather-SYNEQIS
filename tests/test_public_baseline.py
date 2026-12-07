import copy
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
RECEIPT = ROOT / "build/lineage/baseline.json"
TOOL = ROOT / "tools/replay_public_baseline.py"


class PublicBaselineTests(unittest.TestCase):
    def check(self, path, mode="--check-source"):
        return subprocess.run([sys.executable, "-B", TOOL, mode, path], cwd=ROOT,
                              capture_output=True, text=True)

    def test_source_matches_git_archive(self):
        result = self.check(RECEIPT)
        self.assertEqual(result.returncode, 0, result.stderr)
        source = json.loads(RECEIPT.read_bytes())["source"]
        archive = subprocess.check_output(["git", "--no-replace-objects", "archive", "--format=tar",
                                           source["commit"]], cwd=ROOT)
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            expected = {member.name: hashlib.sha256(tar.extractfile(member).read()).hexdigest()
                        for member in tar if member.isfile()}
        self.assertEqual({f["path"]: f["sha256"] for f in source["files"]}, expected)

    def test_missing_receipt(self):
        with tempfile.TemporaryDirectory() as directory:
            for mode in ("--check-source", "--check-build"):
                with self.subTest(mode=mode):
                    result = self.check(Path(directory) / "missing.json", mode)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("missing.json", result.stderr)

    def test_changed_receipts(self):
        receipt = json.loads(RECEIPT.read_bytes())
        changes = [
            ("source", lambda r: r["source"]["files"].pop()),
            ("observations", lambda r: r["builds"].pop()),
            ("target", lambda r: r["builds"][1].update(target="other")),
            ("compiler", lambda r: r["builds"][0].update(rustc="unknown")),
            ("count", lambda r: r["builds"][0].update(cargo_test_passed=False)),
            ("artifacts", lambda r: r["builds"][1]["artifacts_sha256"].pop("syneqis-cli")),
            ("SHA-256", lambda r: r["builds"][0]["artifacts_sha256"].update({"syneqis-cli": "abc"})),
            ("differ", lambda r: r["builds"][0]["artifacts_sha256"].update({"syneqis-cli": "0"*64})),
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "edited.json"
            for reason, mutate in changes:
                with self.subTest(reason=reason):
                    edited = copy.deepcopy(receipt)
                    mutate(edited)
                    path.write_text(json.dumps(edited), encoding="utf-8")
                    result = self.check(path)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(reason, result.stderr)


if __name__ == "__main__":
    unittest.main()
