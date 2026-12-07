import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import warnings
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import stage_wire_schemas as schemas


class SchemaStagingTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.archive = self.root / "source.zip"
        self.destination = self.root / "v1"
        self.pin, self.names = schemas.release_inputs()
        self.files = {name: {"$id": "urn:test/" + name, "$ref": "shared.schema.json#/$defs/x~1y~0"}
                      for name in self.names}
        self.files[schemas.SHARED] = {"$id": "urn:test/" + schemas.SHARED, "$defs": {"x/y~": True}}

    def make_archive(self, duplicate=None):
        self.raw = {name: json.dumps(obj, indent=2).encode() + b"\n" for name, obj in self.files.items()}
        with ZipFile(self.archive, "w") as archive:
            for name in reversed(sorted(self.raw)):
                archive.writestr(schemas.ARCHIVE_PREFIX + name, self.raw[name])
            archive.writestr("ancillary/ignore-me.txt", b"never installed")
            if duplicate:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", UserWarning)
                    archive.writestr(schemas.ARCHIVE_PREFIX + duplicate, self.raw[duplicate])
        return hashlib.sha256(self.archive.read_bytes()).hexdigest()

    def install(self, pin):
        return schemas.install(self.archive, self.destination, pin, self.names)

    def test_complete_install_preserves_original_bytes_and_reports_their_hashes(self):
        pin = self.make_archive()
        receipt = self.install(pin)
        installed = {p.name: p.read_bytes() for p in self.destination.iterdir()}
        self.assertEqual(installed, self.raw)
        self.assertEqual(receipt, {
            "archive_sha256": pin, "resolved_refs": 14,
            "files": {n: hashlib.sha256(b).hexdigest() for n, b in installed.items()},
        })

    def test_cli_requires_the_public_pin_and_a_regular_file(self):
        def invoke():
            return subprocess.run([sys.executable, "-B", ROOT / "tools/stage_wire_schemas.py",
                                   "--archive", self.archive, "--output", self.destination],
                                  capture_output=True, timeout=5)

        original = invoke()
        self.assertNotEqual(original.returncode, 0)
        os.mkfifo(self.archive)
        self.assertIn(b"regular archive file", invoke().stderr)
        self.archive.unlink()
        self.assertNotEqual(self.make_archive(), self.pin)
        result = invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"SHA-256", result.stderr)
        self.assertFalse(self.destination.exists())

    def test_missing_or_duplicate_documents_leave_no_output(self):
        with self.assertRaisesRegex(ValueError, "Duplicate schema"):
            self.install(self.make_archive(duplicate=schemas.SHARED))
        del self.files[schemas.SHARED]
        with self.assertRaisesRegex(ValueError, "Missing schema"):
            self.install(self.make_archive())
        self.assertFalse(self.destination.exists())

    def test_refuses_wrong_id_unresolved_pointer_or_remote_reference(self):
        name = next(n for n in self.names if n != schemas.SHARED)
        original = self.files[name]
        for field, value in [("$id", "urn:test/wrong.json"), ("$ref", "shared.schema.json#/absent"),
                             ("$ref", "https://example.invalid/external.json")]:
            with self.subTest(value=value):
                self.files[name] = {**original, field: value}
                with self.assertRaises(ValueError):
                    self.install(self.make_archive())
                self.assertFalse(self.destination.exists())

    def test_empty_destination_is_preserved_and_concurrent_installs_have_one_winner(self):
        pin = self.make_archive()
        self.destination.mkdir()
        with self.assertRaises(FileExistsError):
            self.install(pin)
        self.assertEqual(list(self.destination.iterdir()), [])
        self.destination.rmdir()
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(self.install, pin) for _ in range(2)]
        self.assertCountEqual([type(f.exception()) for f in futures], [type(None), FileExistsError])
        self.assertEqual({p.name: p.read_bytes() for p in self.destination.iterdir()}, self.raw)


if __name__ == "__main__":
    unittest.main()
