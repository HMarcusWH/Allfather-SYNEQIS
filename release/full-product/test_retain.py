"""Synthetic tests for the private release carrier."""
from argparse import Namespace
import hashlib
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import build
import retain


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class PrivateRetention(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)
        source = self.base / "completed"
        source.mkdir(mode=0o700)
        (source / "distribution").mkdir()
        (source / "syneqis-product").mkdir()
        self.archive = source / "distribution/syneqis-dev-linux-x86_64.tar.gz"
        self.archive.write_bytes(b"synthetic distribution")
        (self.archive.parent / "archive.sha256").write_text(f"{digest(self.archive)}  {self.archive.name}\n")
        self.tree = "b" * 40
        revision = "a" * 40
        identity = {"commit": revision, "tree": self.tree}
        receipt = source / "product-build-receipt.json"
        receipt.write_text(json.dumps({"source": identity}))
        manifest = source / "syneqis-product/install-manifest.json"
        installed = json.dumps({**identity, "receipt_sha256": digest(receipt)})
        manifest.write_text(installed)
        (source / "install-observation.json").write_text(installed)
        (source / "core-replay.json").write_text(json.dumps({**identity, "manifest_sha256": digest(manifest)}))
        (source / "rfsa-review-input.json").write_text(json.dumps({
            "status": "REVIEW_INPUT_ONLY", "witness": {"revision": revision, "install_manifest_sha256": digest(manifest)}
        }))
        for name in ("installed.log", "two-build.log", "host-observation.json", "unselected.log"):
            (source / name).write_text("{}")
        self.source = source
        self.args = Namespace(out=source, restore=None, revision=revision, carrier=self.base / "release.tar",
                              completion_sha256=build.retain_completion(source, revision, self.archive),
                              archive_sha256=digest(self.archive))
        self.enterContext(patch.dict(os.environ))
        os.environ.pop("GITHUB_ACTIONS", None)

    def run_operation(self):
        with patch.object(retain, "checked_tree", return_value=self.tree):
            return retain.retain(self.args)

    def test_round_trip_deterministic_and_exclusive(self):
        first = self.run_operation()
        self.assertEqual(first["status"], "RETAINED")
        self.assertEqual(first["carrier_sha256"], digest(self.args.carrier))
        self.assertFalse(first["authority_granted"])
        with self.assertRaises(FileExistsError):
            self.run_operation()
        with tarfile.open(self.args.carrier) as archive:
            expected = set(json.loads((self.source / retain.MARKER).read_bytes())["files_sha256"]) | {retain.MARKER}
            self.assertEqual(sorted(archive.getnames()), sorted(expected))
        self.args.carrier = self.base / "second.tar"
        os.utime(self.archive, (1, 1))
        self.assertEqual(first, self.run_operation())
        self.args.out = None
        self.assertEqual(self.run_operation()["status"], "VERIFIED")
        self.args.restore = self.base / "restored"
        self.assertEqual(self.run_operation()["status"], "RESTORED")
        for name in expected:
            self.assertEqual((self.source / name).read_bytes(), (self.args.restore / name).read_bytes())
        with self.assertRaises(FileExistsError):
            self.run_operation()

    def test_dirty_checkout_wrong_pins_revision_or_tree(self):
        with patch.object(build.subprocess, "check_output", side_effect=[self.args.revision, b" M changed"]):
            with self.assertRaisesRegex(ValueError, "clean checkout"):
                retain.retain(self.args)
        for key in ("completion_sha256", "archive_sha256", "revision"):
            with patch.object(self.args, key, "0" * len(getattr(self.args, key))), self.assertRaises(ValueError):
                self.run_operation()
        self.tree = "c" * 40
        with self.assertRaises(ValueError):
            self.run_operation()
        self.assertFalse(self.args.carrier.exists())

    def test_incomplete_changed_or_aliased_source(self):
        log = self.source / "installed.log"
        log.unlink()
        with self.assertRaises(FileNotFoundError):
            self.run_operation()
        log.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            self.run_operation()
        log.unlink()
        log.symlink_to("two-build.log")
        with self.assertRaises(OSError):
            self.run_operation()
        log.unlink()
        os.link(self.source / "two-build.log", log)
        with self.assertRaises(ValueError):
            self.run_operation()
        self.assertFalse(self.args.carrier.exists())

    def test_duplicate_and_extra_member_in_marker(self):
        marker = self.source / retain.MARKER
        original = marker.read_bytes()
        changed = json.loads(original)
        changed["files_sha256"]["../untrusted"] = "a" * 64
        for raw in (b'{"schema":null,' + original[1:], json.dumps(changed).encode()):
            marker.write_bytes(raw)
            self.args.completion_sha256 = digest(marker)
            with self.assertRaises(ValueError):
                self.run_operation()
        self.assertFalse(self.args.carrier.exists())

    def test_malformed_carriers_never_publish(self):
        self.run_operation()
        self.args.out = None
        self.args.restore = self.base / "restored"
        raw = self.args.carrier.read_bytes()
        with tarfile.open(self.args.carrier) as archive:
            member = archive.getmember("two-build.log")
            other = archive.getmember("installed.log")
        for name, kind in (("../outside", tarfile.REGTYPE), ("two-build.log", tarfile.SYMTYPE),
                           ("installed.log", tarfile.REGTYPE), ("two-build.log", tarfile.LNKTYPE)):
            changed = retain.header(name, member.size)
            changed.type = kind
            self.args.carrier.write_bytes(raw[:member.offset] + changed.tobuf(tarfile.USTAR_FORMAT)
                                          + raw[member.offset_data:])
            with self.assertRaises(ValueError):
                self.run_operation()
        for malformed in (raw + raw, raw + bytes(512), raw[:-1], raw[:other.offset_data],
                          raw[:other.offset_data] + b"[]" + raw[other.offset_data + 2:]):
            self.args.carrier.write_bytes(malformed)
            with self.assertRaises(ValueError):
                self.run_operation()
        self.assertFalse(self.args.restore.exists())
        self.assertFalse((self.base / "outside").exists())

    def test_concurrent_destination_and_source_change(self):
        def competing_publish(stage, destination):
            destination.write_bytes(b"already retained")
            publish(stage, destination)

        publish = build.publish_directory
        with patch.object(build, "publish_directory", side_effect=competing_publish), self.assertRaises(FileExistsError):
            self.run_operation()
        self.assertEqual(self.args.carrier.read_bytes(), b"already retained")
        self.args.carrier.unlink()
        with patch.object(retain, "checked_tree", side_effect=[self.tree, "d" * 40]), self.assertRaises(ValueError):
            retain.retain(self.args)
        self.assertFalse(self.args.carrier.exists())

    def test_unsafe_destination_or_public_job(self):
        with patch.dict(os.environ, GITHUB_ACTIONS="true"), self.assertRaises(ValueError):
            retain.retain(self.args)
        self.base.chmod(0o755)
        with self.assertRaises(ValueError):
            self.run_operation()
        self.assertFalse(self.args.carrier.exists())


if __name__ == "__main__":
    unittest.main()
