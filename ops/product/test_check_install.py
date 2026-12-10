"""Exercise the post-staging file inventory and digest boundary."""

import json
from pathlib import Path
import tempfile
import unittest

import check_install as check


class InstallTreeTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.artifact = self.root / "bin/example"
        self.artifact.parent.mkdir()
        self.artifact.write_bytes(b"checked native artifact\n")
        self.artifact.chmod(0o755)
        self.receipt = b"independently retained two-build receipt\n"
        self.manifest = {
            "receipt_sha256": check.sha256(self.receipt),
            "files": {"bin/example": {"mode": "0755", "sha256": check.sha256(self.artifact.read_bytes())}},
        }
        self.manifest_file = self.root / check.INVENTORY
        self.manifest_file.write_text(json.dumps(self.manifest, indent=2, sort_keys=True) + "\n")

    def test_exact_inventory_accepts_only_matching_bundled_receipt(self):
        self.assertEqual(check.check_tree(self.root, self.manifest), 2)
        copy = self.root / check.RECEIPT_NAME
        copy.write_bytes(self.receipt)
        self.assertEqual(check.check_tree(self.root, self.manifest), 3)
        copy.write_bytes(b"changed receipt")
        with self.assertRaisesRegex(ValueError, "SHA-256 differs"):
            check.check_tree(self.root, self.manifest)

    def test_changed_artifact_and_rewritten_manifest_still_fail(self):
        self.artifact.write_bytes(b"changed native artifact\n")
        changed = json.loads(self.manifest_file.read_bytes())
        changed["files"]["bin/example"]["sha256"] = check.sha256(self.artifact.read_bytes())
        self.manifest_file.write_text(json.dumps(changed, indent=2, sort_keys=True) + "\n")
        with self.assertRaisesRegex(ValueError, "SHA-256 differs"):
            check.check_tree(self.root, self.manifest)

    def test_untracked_files_and_empty_directories_are_rejected(self):
        extra = self.root / "untracked"
        extra.write_bytes(b"extra")
        with self.assertRaisesRegex(ValueError, "inventory differs"):
            check.check_tree(self.root, self.manifest)
        extra.unlink()
        extra.mkdir()
        with self.assertRaisesRegex(ValueError, "Unexpected install directory"):
            check.check_tree(self.root, self.manifest)

    def test_alias_and_mode_are_rejected(self):
        self.artifact.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "mode differs"):
            check.check_tree(self.root, self.manifest)
        self.artifact.unlink()
        self.artifact.symlink_to(self.manifest_file)
        with self.assertRaisesRegex(ValueError, "Nonregular install member"):
            check.check_tree(self.root, self.manifest)


if __name__ == "__main__":
    unittest.main()
