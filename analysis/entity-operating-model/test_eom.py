"""Exercise the operating-topology consumer with native N02/N13 output."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
BIN = Path(os.environ["SYNEQIS_BIN_DIR"]).resolve()
PROGRAM = BIN / "syneqis-eom" if (BIN / "syneqis-eom").is_file() else HERE / "eom.py"
SCOPE = {"source_system": "records", "tenant": "tenant-a", "workspace": "local"}
START = "2026-01-01T00:00:00.000Z"
END = "2026-02-01T00:00:00.000Z"


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def organization(key, label):
    return {"type": "organization", "identity_key": key, "label": label}


def follows(source, destination, verb):
    return {"type": "relationship", "from": source, "to": destination, "predicate": verb}


class OperatingTopologyTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.database = self.root / "records.sqlite"
        self.expected = []
        for identity, value in (
            ("focal", organization("org-focal", "Nordväv")),
            ("runner", organization("org-runner", "Frakt")),
            ("maker", organization("org-maker", "Återbruk")),
            ("shop", organization("org-shop", "Retail")),
            ("runner-in", follows("runner", "focal", "supplies")),
            ("maker-in", follows("maker", "focal", "supplies")),
            ("shop-out", follows("focal", "shop", "delivers")),
            ("unrelated", follows("maker", "shop", "delivers")),
            ("unresolved", follows("focal", "missing-entity", "supplies")),
        ):
            self.import_record(identity, "01", value)
        self.through = len(self.expected)
        self.prefix, self.twin = self.native_cut(self.through)

    def native(self, *command):
        return subprocess.check_output(command, timeout=30)

    def import_record(self, subject, version, fact, predecessor=None):
        reference = dict(SCOPE, kind="EVIDENCE", native_id=subject, version=version)
        identity = self.root / "identity.json"
        # Raw observations retain even this independent spelling of their references.
        identity.write_text(json.dumps(reference, indent=2), encoding="utf-8")
        payload = self.root / "payload.json"
        supersedes = None
        if predecessor is not None:
            supersedes = {"position": predecessor, "payload_sha256": self.expected[predecessor - 1][2]}
        payload.write_bytes(canonical({"schema": "syneqis-history-observation/v1", "effective_at": START,
                                       "eligible": fact is not None, "value": fact, "supersedes": supersedes}))
        self.native(BIN / "syneqis-cli", "record-import", "--db", self.database, "--identity", identity,
                 "--payload", payload)
        self.expected.append((reference, sha(identity.read_bytes()), sha(payload.read_bytes())))

    def native_cut(self, through):
        native_args = [self.database, *SCOPE.values(), str(through)]
        checkpoint = json.loads(self.native(BIN / "syneqis-history", "checkpoint", *native_args))
        prefix = checkpoint["prefix_sha256"]
        twin = json.loads(self.native(BIN / "syneqis-history", "twins", *native_args, prefix, START, END))
        self.assertEqual(twin["report_sha256"], sha(canonical(twin["report"])))
        return prefix, twin

    def invoke(self, *, through=None, prefix=None, twin_pin=None, tenant=None, entity="focal", required=()):
        command = [sys.executable, "-B", PROGRAM, self.database, SCOPE["source_system"], tenant or SCOPE["tenant"],
                   SCOPE["workspace"], str(through or self.through), prefix or self.prefix, START, END,
                   twin_pin or self.twin["report_sha256"], entity]
        if PROGRAM.parent != BIN:
            command.extend(("--bin-dir", BIN))
        for relationship in required:
            command.extend(("--require-relationship", relationship))
        return subprocess.run(command, capture_output=True, timeout=30)

    def observed(self, **args):
        result = self.invoke(**args)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        packet = json.loads(result.stdout)
        self.assertEqual(packet["report_sha256"], sha(canonical(packet["report"])))
        return packet["report"]

    def refused(self, **args):
        result = self.invoke(**args)
        self.assertEqual(result.returncode, 2, result.stderr.decode())
        self.assertEqual(result.stdout, b"")
        return result.stderr.decode()

    def test_native_focal_groups_preserve_each_original_source_pin(self):
        report = self.observed(required=("shop-out",))
        self.assertEqual(report["entity"]["label"], "Nordväv")
        self.assertEqual(report["basis"]["twin_report_sha256"], self.twin["report_sha256"])
        self.assertEqual(report["basis"]["prefix_sha256"], self.prefix)
        self.assertEqual([(group["direction"], group["predicate"], group["observed_count"])
                          for group in report["operating_groups"]], [("INBOUND", "supplies", 2),
                                                                       ("OUTBOUND", "delivers", 1)])
        self.assertEqual([edge["relationship_id"] for edge in report["relationships"]],
                         ["maker-in", "runner-in", "shop-out"])
        self.assertEqual(report["scoped_holds"], [{"subject_id": "unresolved", "reason": "ENDPOINT_UNRESOLVED",
                                                 "source_positions": [9]}])
        source = {row["position"]: row for row in report["source_observations"]}
        self.assertNotIn(8, source)
        self.assertEqual(report["operating_groups"][0]["source_positions"], [1, 2, 3, 5, 6])
        for position, row in source.items():
            reference, reference_pin, payload_pin = self.expected[position - 1]
            self.assertEqual((row["reference"], row["reference_sha256"], row["payload_sha256"]),
                             (reference, reference_pin, payload_pin))
            selector = self.root / "selected-ref.json"
            selector.write_bytes(canonical(row["reference"]))
            native = json.loads(self.native(BIN / "syneqis-cli", "record-inspect", "--db", self.database,
                                         "--identity", selector))
            self.assertEqual(native["position"], position)
            self.assertEqual(native["reference_digest"]["hex"], reference_pin)
            self.assertEqual(native["payload_digest"]["hex"], payload_pin)

    def test_wrong_digest_foreign_scope_and_missing_evidence_are_refused(self):
        self.assertIn("source pins", self.refused(prefix="0" * 64))
        self.assertIn("retained digest", self.refused(twin_pin="0" * 64))
        self.assertIn("scope", self.refused(tenant="tenant-b"))
        self.assertIn("No eligible entity observation", self.refused(entity="missing-entity"))
        self.assertIn("required focal relationship", self.refused(required=("unresolved",)))
        self.assertIn("required focal relationship", self.refused(required=("unrelated",)))

    def test_later_correction_changes_new_view_and_keeps_old_cut(self):
        first = self.observed()
        self.import_record("focal", "02", organization("org-focal", "Nordväv AB"), predecessor=1)
        self.import_record("runner-in", "02", None, predecessor=5)
        self.assertEqual(self.observed(), first)
        through = len(self.expected)
        latest_prefix, latest_twin = self.native_cut(through)
        new = self.observed(through=through, prefix=latest_prefix, twin_pin=latest_twin["report_sha256"])
        self.assertEqual(new["entity"]["label"], "Nordväv AB")
        self.assertEqual(new["entity"]["source_positions"], [10])
        self.assertEqual(new["operating_groups"][0]["observed_count"], 1)
        self.assertNotIn("runner-in", {edge["relationship_id"] for edge in new["relationships"]})
        origins = {row["position"]: row for row in new["source_observations"]}
        self.assertEqual(origins[10]["supersedes"], {"position": 1, "payload_sha256": self.expected[0][2]})
        self.assertEqual(origins[1]["payload_sha256"], self.expected[0][2])
        self.assertIn({"subject_id": "runner-in", "reason": "INELIGIBLE", "source_positions": [5, 11]},
                      new["scoped_holds"])


if __name__ == "__main__":
    unittest.main()
