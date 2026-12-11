"""Use the installed CLI and the standard SQLite backup API across separate processes."""
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from test_public_record_trace import canonical, digest, run_process


class NativeRecordProcessTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.db = root / "local ? product.sqlite"
        self.ref = root / "identity.json"
        self.payload = root / "payload"
        self.identity = {"source_system": "fixture-source", "tenant": "tenant-a", "workspace": None,
                         "kind": "REQUEST", "native_id": "mission-123", "version": "01"}
        self.reference = json.dumps(self.identity, indent=2).encode() + b"\n"
        self.ref.write_bytes(self.reference)
        self.payload.write_bytes(bytes(range(256)))

    def record(self, verb, db=None):
        args = ["--db", db or self.db, "--identity", self.ref]
        if verb == "record-import":
            args.extend(["--payload", self.payload])
        return run_process("syneqis-cli", verb, *args)

    def observed(self, result):
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        return json.loads(result.stdout)

    def test_retry_conflict_and_read_only_backup(self):
        self.assertEqual(self.observed(self.record("record-import")), {"inserted": 1, "existing": 0})
        self.assertEqual(self.observed(self.record("record-import")), {"inserted": 0, "existing": 1})
        self.payload.write_bytes(b"different")
        conflict = self.record("record-import")
        self.assertEqual((conflict.returncode, conflict.stderr.strip()), (20, b"CONFLICT"))
        restored = self.db.with_name("restored product.sqlite")
        with closing(sqlite3.connect(self.db)) as source, closing(sqlite3.connect(restored)) as target:
            source.backup(target)
        expected = {"position": 1, "source_ref": self.identity, "payload_bytes": 256,
                    "reference_digest": digest(self.reference, "sha256-raw-v1"),
                    "payload_digest": digest(bytes(range(256)), "sha256-raw-v1")}
        # The selector can use another JSON spelling of the same six-field identity.
        self.ref.write_text(json.dumps(self.identity, sort_keys=True))
        for path in [self.db, restored]:
            before = hashlib.sha256(path.read_bytes()).digest()
            self.assertEqual(self.observed(self.record("record-inspect", path)), expected)
            self.assertEqual(before, hashlib.sha256(path.read_bytes()).digest())
        self.ref.write_text(json.dumps({**self.identity, "tenant": "other"}))
        self.assertEqual(self.record("record-inspect").returncode, 20)

    def test_imports_an_existing_producer_envelope_without_reserializing_it(self):
        root = self.db.parent
        source = root / "source.sqlite"
        trace = root / "trace"
        trace.mkdir()
        self.observed(run_process(
            "syneqis-cli", "fixture", "--case", "T04-foreign-workspace", "--db", source,
            "--snapshot", root / "snapshot.json", "--trace", trace, "--release", "native-import-1",
        ))
        with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as connection:
            [(envelope,)] = connection.execute(
                "SELECT envelope FROM fixture_rows WHERE record_kind='REQUEST'"
            ).fetchall()
        identity = json.loads(envelope)["source_ref"]
        self.ref.write_bytes(canonical(identity))
        self.payload.write_bytes(envelope)
        self.assertEqual(self.observed(self.record("record-import"))["inserted"], 1)
        result = self.observed(self.record("record-inspect"))
        self.assertEqual(result["source_ref"], identity)
        self.assertEqual(result["payload_digest"], digest(envelope, "sha256-raw-v1"))
        self.assertEqual(self.observed(self.record("record-import"))["existing"], 1)

    def test_inspect_and_malformed_import_do_not_initialize_database(self):
        self.assertNotEqual(self.record("record-inspect").returncode, 0)
        self.assertFalse(self.db.exists())
        self.ref.write_bytes(b'{}')
        self.assertEqual(self.record("record-import").returncode, 20)
        self.assertFalse(self.db.exists())

    def test_pinned_checkpoint_restores_exact_history_across_processes(self):
        destination = self.db.with_name("checkpoint restore.sqlite")
        for path in (self.db, destination):
            self.observed(self.record("record-import", path))
        self.identity["version"] = "02"
        self.ref.write_bytes(json.dumps(self.identity, indent=4).encode() + b"\n")
        self.payload.write_bytes(b"corrected revision \x00")
        self.observed(self.record("record-import"))
        source_before = self.db.read_bytes()
        checkpoint = self.observed(run_process("syneqis-cli", "record-checkpoint", "--db", self.db))
        self.assertEqual(checkpoint["rows"], 2)
        self.assertEqual(checkpoint["checkpoint_digest"]["profile"], "sha256-raw-v1")
        pin = checkpoint["checkpoint_digest"]["hex"]

        def restore(database, expected):
            return run_process(
                "syneqis-cli", "record-restore", "--db", database, "--source", self.db,
                "--checkpoint-sha256", expected,
            )

        wrong = self.db.with_name("wrong pin.sqlite")
        self.assertEqual(restore(wrong, "0" * 64).returncode, 20)
        self.assertFalse(wrong.exists())
        self.assertEqual(restore(self.db, pin).returncode, 20)
        self.assertEqual(self.observed(restore(destination, pin)), {"existing": 1, "inserted": 1})
        self.assertEqual(self.observed(restore(destination, pin)), {"existing": 2, "inserted": 0})
        self.assertEqual(self.observed(run_process(
            "syneqis-cli", "record-checkpoint", "--db", destination,
        )), checkpoint)
        latest = self.observed(self.record("record-inspect", destination))
        self.assertEqual(latest["position"], 2)
        self.assertEqual(latest["reference_digest"], digest(self.ref.read_bytes(), "sha256-raw-v1"))
        self.assertEqual(latest["payload_digest"], digest(self.payload.read_bytes(), "sha256-raw-v1"))
        self.assertEqual(self.db.read_bytes(), source_before)


if __name__ == "__main__":
    unittest.main()
