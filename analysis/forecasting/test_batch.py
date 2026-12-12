"""Parity of ordered, pinned batch inspection with individual native reads."""

import copy
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from score import canonical, score, sha256


CLI = Path(os.environ.get("SYNEQIS_BIN_DIR", "target/x86_64-unknown-linux-gnu/release")).resolve() / "syneqis-cli"


def case(n, scope):
    event = f"event-{n}"
    item = {"event": event}
    for kind, field, value in (("forecast", "probability", [n % 5, 4]), ("outcome", "outcome", n % 2)):
        payload = {"schema": f"syneqis-binary-{kind}/v1", "event": event, field: value}
        ref = dict(scope, kind="EVIDENCE", native_id=f"{event}-{kind}", version="01")
        item[kind] = {"ref": ref, "payload_sha256": sha256(canonical(payload)), "payload": payload}
    return item


class ForecastBatch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name)
        cls.db = cls.root / "forecast.sqlite"
        cls.ref = cls.root / "identity"
        body = cls.root / "payload"
        scope = {"source_system": "demo", "tenant": "synthetic", "workspace": "forecast"}
        cls.plan = {"schema": "syneqis-forecast-evaluation/v1", "scope": scope,
                    "cases": [case(n, scope) for n in range(64)]}
        for phase in ("forecast", "outcome"):
            for item in cls.plan["cases"]:
                selected = item[phase]
                cls.ref.write_bytes(canonical(selected["ref"]))
                body.write_bytes(canonical(selected["payload"]))
                cls.native("record-import", "--identity", cls.ref, "--payload", body)
        cls.pin = cls.native("record-checkpoint")["checkpoint_digest"]["hex"]
        cls.plan["checkpoint_sha256"] = cls.pin

    @classmethod
    def native(cls, command, *args):
        return json.loads(subprocess.check_output([CLI, command, "--db", cls.db, *args], timeout=30))

    def test_batch_agrees_with_individual_reads_in_requested_order(self):
        selectors = [entry[phase]["ref"] for entry in self.plan["cases"][:2] for phase in ("outcome", "forecast")]
        expected = []
        for ref in selectors:
            self.ref.write_bytes(canonical(ref))
            expected.append(self.native("record-inspect", "--identity", self.ref))
        self.ref.write_bytes(canonical(selectors))
        batch = self.native("record-inspect-batch", "--identities", self.ref, "--checkpoint-sha256", self.pin)
        self.assertEqual(batch["records"], expected)
        self.assertEqual(batch["checkpoint_digest"]["hex"], self.pin)

    def test_batch_uses_canonical_identity_and_preserves_imported_reference_digest(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            ref, body, db = root / "identity", root / "payload", root / "records.sqlite"

            def native(command, *args):
                return json.loads(subprocess.check_output([CLI, command, "--db", db, *args], timeout=30))

            selectors, expected = [], []
            for item in self.plan["cases"][:2]:
                record = item["forecast"]
                identity = record["ref"]
                raw = (json.dumps(identity, indent=2) + "\n").encode() if not selectors else canonical(identity)
                ref.write_bytes(raw)
                body.write_bytes(canonical(record["payload"]))
                native("record-import", "--identity", ref, "--payload", body)
                ref.write_bytes(canonical(identity))
                row = native("record-inspect", "--identity", ref)
                self.assertEqual(row["reference_digest"]["hex"], sha256(raw))
                expected.append(row)
                selectors.append(identity)
            pin = native("record-checkpoint")["checkpoint_digest"]["hex"]
            ref.write_bytes(canonical(selectors[::-1]))
            batch = native("record-inspect-batch", "--identities", ref, "--checkpoint-sha256", pin)
            self.assertEqual(batch["records"], expected[::-1])
            self.assertEqual(batch["checkpoint_digest"]["hex"], pin)

    def test_one_invocation_preserves_chronology_and_calibration(self):
        from fractions import Fraction
        for n in (1, 16, 64):
            data = dict(self.plan, cases=self.plan["cases"][:n])
            with patch("score.subprocess.run", wraps=subprocess.run) as run:
                report = score(CLI, self.db, data, sha256(canonical(data)))
                self.assertEqual(run.call_count, 1)
            self.assertEqual(report["brier_mean"], str(sum(
                (Fraction(i % 5, 4) - i % 2) ** 2 for i in range(n)
            ) / n))
            self.assertEqual(sum(row["count"] for row in report["calibration"]), n)
            self.assertEqual([row["forecast"]["position"] for row in report["cases"]], list(range(1, n + 1)))
            self.assertEqual([row["outcome"]["position"] for row in report["cases"]], list(range(65, n + 65)))

    def test_changed_cut_missing_revision_and_repetition_are_refused(self):
        one = copy.deepcopy(self.plan["cases"][0])
        one["forecast"]["ref"]["version"] = "02"
        duplicate = [self.plan["cases"][0]] * 2
        for invalid in (dict(self.plan, checkpoint_sha256="0" * 64), dict(self.plan, cases=[one]),
                        dict(self.plan, cases=duplicate)):
            with self.assertRaises(ValueError):
                score(CLI, self.db, invalid, sha256(canonical(invalid)))
        for selectors in ([], [one["outcome"]["ref"]] * 2, [one["outcome"]["ref"]] * 129):
            self.ref.write_bytes(canonical(selectors))
            result = subprocess.run([CLI, "record-inspect-batch", "--db", self.db, "--identities", self.ref,
                                     "--checkpoint-sha256", self.pin], capture_output=True, timeout=30)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(result.stdout)
