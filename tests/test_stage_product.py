import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import stage_product as stage


def sha(data):
    return hashlib.sha256(data).hexdigest()


class ProductInstallTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.repo = self.work / "repo"
        self.repo.mkdir()
        self.git("init", "-q")
        (self.repo / "build").mkdir()
        (self.repo / stage.NOTICES).write_bytes(b"source notices\n")
        (self.repo / "checker.py").write_bytes(b"#!/usr/bin/env python3\n")
        pins = json.loads((ROOT / "build/declaration-pins.json").read_bytes())
        (self.repo / "build/declaration-pins.json").write_text(json.dumps(pins))
        manifest = {"schema": "syneqis-product-workspace/v1",
                    "release_artifacts": ["syneqis-cli", "libsyneqis_wire.rlib"],
                    "source_assets": {"bin/synthetic-check": "checker.py"}}
        (self.repo / "build/product-workspace-v1.json").write_text(json.dumps(manifest))
        self.archive = self.work / "owner-input.zip"
        self.catalogue = json.loads((ROOT / "build/packet-index.json").read_bytes())
        self.schemas = self.make_archive()
        self.git("add", ".")
        self.git("-c", "user.name=profile-test", "-c", "user.email=test@localhost",
                 "commit", "-qm", "Source inputs")
        self.revision = self.git("rev-parse", "HEAD").strip()
        self.out = self.work / "install"
        self.release = self.work / "release"
        self.release.mkdir()
        for name in manifest["release_artifacts"]:
            (self.release / name).write_text(name)
        self.patch = patch.object(stage.replay, "ROOT", self.repo)
        self.patch.start()
        self.addCleanup(self.patch.stop)
        self.receipt = self.work / "receipt.json"
        build = {"rustc": f"release: {pins['toolchain']}\ncommit-hash: {pins['rustc_commit']}\nhost: {pins['target']}",
                 "cargo": f"cargo {pins['toolchain']}", "target": pins["target"],
                 "profile": "release", "cargo_test_passed": 1,
                 "artifacts_sha256": {p.name: sha(p.read_bytes()) for p in self.release.iterdir()},
                 "source_assets_sha256": {"bin/synthetic-check": sha((self.repo / "checker.py").read_bytes())}}
        self.receipt.write_text(json.dumps({"schema": stage.replay.PRODUCT_FORMAT,
                                             "source": stage.replay.source_record(self.revision),
                                             "builds": [build, build]}))

    def git(self, *args):
        return subprocess.check_output(["git", "-C", self.repo, *args], text=True)

    def make_archive(self, reference=None):
        shared = stage.wire.SHARED
        _, names = stage.wire.release_inputs(self.catalogue)
        schemas = {}
        with ZipFile(self.archive, "w") as archive:
            for name in names:
                document = {"$id": name}
                if name != shared:
                    document["$ref"] = reference or shared
                schemas[name] = json.dumps(document).encode()
                archive.writestr(stage.wire.ARCHIVE_PREFIX + name, schemas[name])
        self.catalogue["v2_2_archive_sha256"] = sha(self.archive.read_bytes())
        (self.repo / "build/packet-index.json").write_text(json.dumps(self.catalogue))
        return schemas

    def install(self, wire_archive=None):
        return stage.install(self.revision, self.receipt, self.release, self.out, wire_archive)

    def test_stage_uses_committed_assets_and_exact_native_bytes(self):
        (self.repo / "checker.py").write_text("changed in working tree")
        (self.repo / stage.NOTICES).unlink()
        (self.release / "unrelated.d").write_text("unused")
        inventory = self.install()
        expected = {"bin/syneqis-cli": b"syneqis-cli", "lib/libsyneqis_wire.rlib": b"libsyneqis_wire.rlib",
                    "bin/synthetic-check": b"#!/usr/bin/env python3\n", stage.NOTICES: b"source notices\n"}
        self.assertNotIn("wire_archive_sha256", inventory)
        self.assertFalse((self.out / "schemas").exists())
        self.assertEqual(set(inventory["files"]), set(expected))
        self.assertEqual(inventory["receipt_sha256"], sha(self.receipt.read_bytes()))
        self.assertEqual(inventory, json.loads((self.out / stage.INVENTORY).read_bytes()))
        for rel, content in expected.items():
            path = self.out / rel
            self.assertEqual(path.read_bytes(), content)
            self.assertEqual(inventory["files"][rel]["sha256"], sha(content))
            self.assertEqual(path.stat().st_mode & 0o777, 0o755 if rel.startswith("bin/") else 0o644)

    def test_verified_owner_schemas_join_the_install_manifest(self):
        (self.repo / "build/packet-index.json").write_text("{}")
        inventory = self.install(self.archive)
        self.assertEqual(inventory, json.loads((self.out / stage.INVENTORY).read_bytes()))
        self.assertEqual(inventory["wire_archive_sha256"], sha(self.archive.read_bytes()))
        expected = {f"schemas/v1/{name}" for name in self.schemas}
        self.assertEqual({rel for rel in inventory["files"] if rel.startswith("schemas/")}, expected)
        self.assertEqual(len(expected), 15)
        for name, content in self.schemas.items():
            rel = f"schemas/v1/{name}"
            target = self.out / rel
            self.assertEqual(target.read_bytes(), content)
            self.assertEqual(target.stat().st_mode & 0o777, 0o644)
            self.assertEqual(inventory["files"][rel], {"sha256": sha(content), "mode": "0644"})
        self.assertEqual({p.name for p in self.out.iterdir()},
                         {"bin", "lib", "schemas", stage.NOTICES, stage.INVENTORY})

    def test_wire_hash_and_reference_errors_abort_the_whole_install(self):
        self.archive.write_bytes(b"wrong owner input")
        with self.assertRaisesRegex(ValueError, "SHA-256 differs"):
            self.install(self.archive)
        self.assertFalse(self.out.exists())

        self.make_archive("missing.schema.json")
        self.git("add", "build/packet-index.json")
        self.git("-c", "user.name=profile-test", "-c", "user.email=test@localhost",
                 "commit", "-qm", "Invalid synthetic schema reference")
        self.revision = self.git("rev-parse", "HEAD").strip()
        receipt = json.loads(self.receipt.read_bytes())
        receipt["source"] = stage.replay.source_record(self.revision)
        self.receipt.write_text(json.dumps(receipt))
        with self.assertRaisesRegex(ValueError, "Unresolved schema reference"):
            self.install(self.archive)
        self.assertFalse(self.out.exists())

    def test_missing_or_changed_artifact_aborts_publication(self):
        artifact = self.release / "syneqis-cli"
        artifact.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "SHA-256 differs"):
            self.install()
        self.assertFalse(self.out.exists())
        artifact.unlink()
        with self.assertRaises(FileNotFoundError):
            self.install()
        self.assertFalse(self.out.exists())

    def test_mismatched_source_hash_and_release_inventory_are_rejected(self):
        initial = self.receipt.read_bytes()
        for field in ("source", "source_assets_sha256", "artifacts_sha256"):
            with self.subTest(field=field):
                edited = json.loads(initial)
                if field == "source":
                    edited["source"]["tree"] = "0" * 40
                else:
                    for build in edited["builds"]:
                        build[field].clear()
                self.receipt.write_text(json.dumps(edited))
                with self.assertRaises(ValueError):
                    self.install()
                self.assertFalse(self.out.exists())

    def test_competing_empty_directory_at_publication_is_preserved(self):
        publish = stage.publish_directory

        def compete(staged, destination):
            destination.mkdir()
            publish(staged, destination)

        with patch.object(stage, "publish_directory", side_effect=compete):
            with self.assertRaises(FileExistsError):
                self.install()
        self.assertEqual(list(self.out.iterdir()), [])

    def test_empty_and_populated_destination_are_preserved(self):
        self.out.mkdir()
        with self.assertRaises(FileExistsError):
            self.install()
        self.assertEqual(list(self.out.iterdir()), [])
        marker = self.out / "keep"
        marker.write_bytes(b"unchanged")
        with self.assertRaises(FileExistsError):
            self.install()
        self.assertEqual(list(self.out.iterdir()), [marker])
        self.assertEqual(marker.read_bytes(), b"unchanged")


if __name__ == "__main__":
    unittest.main()
