"""Replay the historical M02 evidence-read predicate through the installed product CLI."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from test_public_record_trace import run_process


EXAMPLE = Path(__file__).resolve().parents[1] / "modules/authority/identity/tests/fixtures/evidence_read.json"
AT = "2030-01-01T12:00:00.000Z"


class AccessReplayProcessTest(unittest.TestCase):
    def test_pinned_operator_finding_denial_and_input_diagnostics(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            db = root / "authority.sqlite3"
            reference = {"source_system": "demo", "tenant": "north", "workspace": "lab", "kind": "EVIDENCE",
                         "native_id": "case-123", "version": "01"}
            ref = root / "capture-ref.json"
            ref.write_text(json.dumps(reference))
            # This independent pin is literal SHA-256 over the exact checked-in public sample.
            pin = "25fcccc70c8c8411008fe2f13e70c9c5cf542ef8b3791a21dcb60d6d51349f18"
            self.assertEqual(hashlib.sha256(EXAMPLE.read_bytes()).hexdigest(), pin)
            imported = run_process("syneqis-cli", "record-import", "--db", db, "--identity", ref, "--payload", EXAMPLE)
            self.assertEqual(imported.returncode, 0, imported.stderr)
            before = db.read_bytes()
            inputs = {"--db": db, "--identity": ref, "--source-system": "demo", "--tenant": "north", "--workspace": "lab",
                      "--operator": "auditor", "--as-of": AT, "--snapshot-sha256": pin}

            def replay(changes=None):
                flags = inputs | (changes or {})
                args = [part for pair in flags.items() for part in pair]
                return run_process("syneqis-cli", "inspect-access", *args)

            matched = replay()
            self.assertEqual(matched.returncode, 0, matched.stderr)
            basis = {"mode": "HISTORICAL_REPLAY", "as_of": AT, "permission": "evidence.read",
                     "snapshot_ref": reference, "snapshot_sha256": pin}
            self.assertEqual(json.loads(matched.stdout), basis | {
                "operator_id": "auditor", "finding": "MATCHED", "matched_role_ids": ["reviewer"]})
            denied = replay({"--operator": "another-operator"})
            self.assertEqual(denied.returncode, 0, denied.stderr)
            self.assertEqual(json.loads(denied.stdout), basis | {
                "operator_id": "another-operator", "finding": "DENIED", "reason_code": "IDENTITY_NOT_MAPPED"})
            for change, reason in [
                ({"--tenant": "other"}, b"SCOPE"),
                ({"--source-system": "foreign"}, b"SCOPE"),
                ({"--workspace": "other"}, b"SCOPE"),
                ({"--as-of": "2030-01-01T12:00:00.001Z"}, b"INCONSISTENT_CUT"),
                ({"--as-of": "2030-01-01"}, b"SHAPE"),
                ({"--snapshot-sha256": "1" * 64}, b"CONFLICT"),
                ({"--snapshot-sha256": pin.upper()}, b"SHAPE"),
                ({"--snapshot-sha256": "🦊" * 16}, b"SHAPE"),
            ]:
                failure = replay(change)
                self.assertEqual((failure.returncode, failure.stdout, failure.stderr.strip()), (20, b"", reason))
            missing = root / "missing.sqlite3"
            self.assertNotEqual(replay({"--db": missing}).returncode, 0)
            self.assertFalse(missing.exists())
            self.assertEqual(db.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
