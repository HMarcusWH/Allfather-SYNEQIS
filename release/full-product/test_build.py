import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import build


REVISION = "a" * 40


class ReleaseArchiveTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.command = build.command
        source_check = patch.object(build, "checked_source")
        source_check.start()
        self.addCleanup(source_check.stop)

    def publish(self, name, review):
        output = self.root / name
        staged = output / "syneqis-product"
        staged.mkdir(parents=True)
        staged.chmod(0o755)
        executable = staged / "command"
        executable.write_bytes(b"#!/bin/sh\nexit 0\n")
        executable.chmod(0o755)

        def verify(log, args, **options):
            if log.name != "recovery.log":
                return self.command(log, args, **options)
            self.assertFalse(list(output.glob("*.tar.gz")))
            self.assertFalse((output / "archive.sha256").exists())
            self.assertFalse((output / "distribution").exists())
            installed = args[args.index("--install") + 1] / executable.name
            self.assertEqual(installed.read_bytes(), executable.read_bytes())
            self.assertEqual(stat.S_IMODE(installed.stat().st_mode), 0o755)
            review(log, args, options["output"])

        with patch.object(build, "command", side_effect=verify):
            return build.verify_and_publish(output, staged, staged / "receipt.json", REVISION, [])

    def test_archive_ignores_shell_pack_options_and_extraction_umask(self):
        def pass_review(log, args, observation):
            observation.write_text("{}\n")

        with patch.dict(os.environ):
            for key in ("GZIP", "TAR_OPTIONS"):
                os.environ.pop(key, None)
            normal, normal_pin = self.publish("normal", pass_review)
        prior_umask = os.umask(0o077)
        try:
            with patch.dict(os.environ, {"GZIP": "-1", "TAR_OPTIONS": "--mode=0600"}):
                varied, varied_pin = self.publish("varied", pass_review)
        finally:
            os.umask(prior_umask)
        self.assertEqual(varied.read_bytes(), normal.read_bytes())
        self.assertEqual(varied_pin, normal_pin)
        self.assertEqual(varied_pin, hashlib.sha256(varied.read_bytes()).hexdigest())
        self.assertEqual((varied.parent / "archive.sha256").read_text(), f"{varied_pin}  {varied.name}\n")

    def test_interruption_never_promotes_a_partial_pair(self):
        def reviewed(log, args, observation):
            observation.write_text("{}")

        def interrupted(stage, destination):
            self.assertEqual({p.name for p in stage.iterdir()},
                             {"archive.sha256", "SYNEQIS-development-aaaaaaaa-linux-x86_64.tar.gz"})
            self.assertFalse(destination.exists())
            raise InterruptedError("interrupted publication")

        with patch.object(build, "publish_directory", side_effect=interrupted), self.assertRaises(InterruptedError):
            self.publish("interrupted", reviewed)
        self.assertFalse((self.root / "interrupted/distribution").exists())

        def compete(log, args, observation):
            observation.write_text("{}")
            (log.parent / "distribution").mkdir()

        with self.assertRaises(FileExistsError):
            self.publish("contended", compete)
        self.assertFalse(list((self.root / "contended/distribution").iterdir()))

    def test_final_sync_failure_never_yields_completion_even_when_pair_visible(self):
        def reviewed(log, args, observation):
            observation.write_text("{}")

        sync = build.sync_directory
        output = self.root / "lost-sync"

        def interrupt(directory):
            if directory == output:
                raise InterruptedError("final parent sync")
            sync(directory)

        with patch.object(build, "sync_directory", side_effect=interrupt), self.assertRaises(InterruptedError):
            self.publish("lost-sync", reviewed)
        self.assertTrue((output / "distribution/archive.sha256").is_file())
        with self.assertRaises(FileNotFoundError):
            build.verify_completion(output, REVISION, "0" * 64)
        archive, _ = self.publish("fresh", reviewed)
        fresh = archive.parent.parent
        receipt = fresh / "product-build-receipt.json"
        revision = {"commit": REVISION, "tree": "b" * 40}
        receipt.write_text(json.dumps({"source": revision}))
        installed = {**revision, "receipt_sha256": hashlib.sha256(receipt.read_bytes()).hexdigest()}
        (fresh / "install-observation.json").write_text(json.dumps(installed))
        manifest = fresh / "syneqis-product/install-manifest.json"
        manifest.write_text(json.dumps(installed))
        manifest_pin = hashlib.sha256(manifest.read_bytes()).hexdigest()
        for name in ("installed.log", "two-build.log", "host-observation.json"):
            (fresh / name).write_text("{}")
        (fresh / "core-replay.json").write_text(json.dumps({**revision, "manifest_sha256": manifest_pin}))
        (fresh / "rfsa-review-input.json").write_text(json.dumps({
            "status": "REVIEW_INPUT_ONLY", "witness": {"revision": REVISION, "install_manifest_sha256": manifest_pin}
        }))
        pin = build.retain_completion(fresh, REVISION, archive)
        self.assertEqual(build.verify_completion(fresh, REVISION, pin)["qualification"], "OPEN")
        with self.assertRaises(ValueError):
            build.verify_completion(fresh, "b" * 40, pin)
        (fresh / "core-replay.json").write_text(json.dumps({**revision, "manifest_sha256": "0" * 64}))
        with self.assertRaises(ValueError):
            build.verify_completion(fresh, REVISION, pin)

    def test_failed_install_replay_keeps_log_without_publishing(self):
        def fail_review(log, args, observation):
            log.write_text("synthetic review failure\n")
            raise subprocess.CalledProcessError(1, args)

        with self.assertRaises(subprocess.CalledProcessError):
            self.publish("failed", fail_review)
        output = self.root / "failed"
        self.assertFalse(list(output.glob("*.tar.gz")))
        self.assertFalse(list(output.glob(".syneqis-archive-*")))
        self.assertFalse((output / "distribution").exists())
        self.assertFalse((output / "archive.sha256").exists())
        self.assertEqual((output / "recovery.log").read_text(), "synthetic review failure\n")


if __name__ == "__main__":
    unittest.main()
