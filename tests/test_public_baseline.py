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
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
RECEIPT = ROOT / "build/lineage/baseline.json"
TOOL = ROOT / "tools/replay_public_baseline.py"
sys.path.insert(0, str(ROOT / "tools"))
import public_tests
import replay_public_baseline as replay


class BatchTests(unittest.TestCase):
    def test_inventory_preserves_paths_modes_and_duplicate_blobs(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            contents = {"empty": b"", "a\tb\nc": bytes(range(256)) * 300,
                        "same bytes": bytes(range(256)) * 300}
            for path, data in contents.items():
                (root / path).write_bytes(data)
            (root / "same bytes").chmod(0o755)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "add", "."], cwd=root, check=True)
            subprocess.run(["git", "-c", "user.name=build-test", "-c", "user.email=test@localhost",
                            "commit", "-qm", "example"], cwd=root, check=True)
            revision = replay.git(root, "rev-parse", "HEAD").decode().strip()
            with patch.object(replay, "ROOT", root):
                rows = replay.source_record(revision)["files"]
            self.assertEqual([row["path"] for row in rows], sorted(contents))
            self.assertEqual([row["mode"] for row in rows], ["100644", "100644", "100755"])
            self.assertEqual(rows[0]["git_blob"], rows[2]["git_blob"])
            for row in rows:
                self.assertEqual(row["sha256"], hashlib.sha256(contents[row["path"]]).hexdigest())

    def test_short_batch_and_unexpected_header(self):
        oid = hashlib.sha1(b"blob 3\0abc", usedforsecurity=False).hexdigest()
        good = oid.encode() + b" blob 3\nabc\n"
        self.assertEqual(replay.read_blob(io.BytesIO(good), oid), hashlib.sha256(b"abc").hexdigest())
        for data in [good[:-2], good[:-1], good.replace(b"abc\n", b"xyz\n"), good[1:],
                     good.replace(b"blob", b"tree"), good.replace(b" 3\n", b" 1\n")]:
            with self.subTest(data=data), self.assertRaises(ValueError):
                replay.read_blob(io.BytesIO(data), oid)

    def test_retention_reclaims_space_and_requires_agreement(self):
        def simulate(root, *args):
            if previous:
                self.assertFalse(previous[-1].exists())
            previous.append(root)
            directory = root / "target/linux/release"
            directory.mkdir(parents=True)
            (directory / "sample").write_bytes(b"released")
            return {"artifacts_sha256": {"sample": hashlib.sha256(b"released").hexdigest()},
                    "cargo_test_passed": 1 if root.name == "first" else second_count}

        previous = []
        with tempfile.TemporaryDirectory() as temporary, patch.object(replay, "build_once", side_effect=simulate):
            destination = Path(temporary) / "retained"
            second_count = 2
            with self.assertRaisesRegex(ValueError, "differed"):
                replay.reproduce("sha", {"target": "linux"}, ("sample",), True, destination)
            self.assertFalse(destination.exists())
            second_count = 1
            replay.reproduce("sha", {"target": "linux"}, ("sample",), True, destination)
            self.assertEqual((destination / "sample").read_bytes(), b"released")
            with self.assertRaises(FileExistsError):
                replay.reproduce("sha", {"target": "linux"}, ("sample",), True, destination)

    def test_missing_and_unrouted_public_modules_fail(self):
        modules = [Path(p) for p in public_tests.INSTALLED]
        modules += [Path(group) / "test_local.py" for group in public_tests.GROUPS]
        self.assertEqual(len(public_tests.inventory(modules)), len(modules))
        for changed in [modules + [Path("extra/test_unknown.py")], modules[1:], modules[:-1]]:
            with self.assertRaises(ValueError):
                public_tests.inventory(changed)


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
