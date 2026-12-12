"""Pinned synthetic records for the inspect-only retention report."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CHECK = (Path(os.environ["SYNEQIS_INSTALL"]) / "bin/syneqis-retention-check"
         if os.environ.get("SYNEQIS_INSTALL") else ROOT / "product/evidence_governance/retention.py")


def pin(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Retention(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.schedule = self.root / "schedule.json"
        self.log = self.root / "log.json"
        self.scope = dict(source_system="fixture", tenant="tenant-a", workspace="lab-a", audience="local")
        self.policy = dict(schema="synthetic-retention/schedule/1", scope=self.scope,
                           document_sha256="a"*64, approval_sha256="b"*64, applicable=True,
                           effective_from="2030-01-01T00:00:00.000Z", effective_until="2030-01-04T00:00:00.000Z",
                           written_retention_days=1)

    def check(self, operations, status, code=0, *, change=None, bad_pin=False):
        self.schedule.write_text(json.dumps(self.policy))
        command = [sys.executable, "-IB", CHECK, "--schedule", self.schedule, "--schedule-sha256", pin(self.schedule)]
        if operations is not None:
            events = []
            for index, entry in enumerate(operations, 1):
                op, day, reference = (entry, 1, None) if isinstance(entry, str) else entry
                events.append(dict(position=index, operation=op, at=f"2030-01-0{day}T00:00:00.000Z",
                                   receipt_sha256=f"{index:064x}", reference=f"{reference:064x}" if reference else None))
            log = dict(schema="synthetic-retention/log/1", schedule_sha256=pin(self.schedule),
                       scope=self.scope, artifact_sha256="c"*64, cutoff="2030-01-05T00:00:00.000Z", events=events)
            if change:
                change(log)
            self.log.write_text(json.dumps(log))
            command.extend(["--observations", self.log, "--observations-sha256", "0"*64 if bad_pin else pin(self.log)])
        before = {p.name: pin(p) for p in self.root.iterdir()}
        result = subprocess.run(command, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["status"], status)
        self.assertFalse(report["authority_granted"])
        self.assertEqual(before, {p.name: pin(p) for p in self.root.iterdir()})
        return report

    def test_schedule_alone_or_missing_storage(self):
        self.assertFalse(any(self.check(None, "UNKNOWN", 10)["observed_counts"].values()))
        self.check([], "UNKNOWN", 10)
        report = self.check(["RETRIEVED"], "MISSING_EVIDENCE", 10)
        self.assertIn("STORAGE_LOG", report["gaps"])

    def test_active_hold_and_release_with_exact_authorization(self):
        first = ["STORED", "RETRIEVED", "DISCLOSURE_DENIED", "HOLD", ("DISPOSAL_REFUSED", 2, None)]
        self.check(first, "ACTIVE_HOLD")
        self.check(first + [("DISPOSED", 2, None)], "CONFLICT", 10)
        ready = first + [("CLEAR", 2, 4), ("DISPOSAL_AUTHORIZED", 2, None)]
        self.check(ready + [("DISPOSED", 2, 3)], "MISSING_EVIDENCE", 10)
        report = self.check(ready + [("DISPOSED", 2, 7)], "OBSERVED_AUTHORIZED_DISPOSAL")
        self.assertEqual(report["schedule_boundary"], "2030-01-02T00:00:00.000Z")
        self.assertFalse(report["effective_at_cutoff"])
        self.assertEqual(report["observed_counts"]["DISCLOSURE_DENIED"], 1)

    def test_window_approval_and_applicability(self):
        for day in (1, 4):
            self.check(["STORED", "CLEAR", ("DISPOSAL_AUTHORIZED", day, None),
                        ("DISPOSED", day, 3)], "CONFLICT", 10)
        events = ["STORED", "CLEAR", ("DISPOSAL_AUTHORIZED", 2, None), ("DISPOSED", 2, 3)]
        self.policy["applicable"] = False
        self.check(events, "CONFLICT", 10)
        self.policy.update(applicable=True, approval_sha256=None)
        self.check(events, "CONFLICT", 10)

    def test_wrong_cut_or_duplicate_observation_refuses(self):
        events = ["STORED", "RETRIEVED"]
        self.check(events, "REJECTED", 20, bad_pin=True)
        for change in (lambda log: log.update(scope=dict(self.scope, workspace="foreign")),
                       lambda log: log.update(schedule_sha256="0"*64),
                       lambda log: log["events"][1].update(receipt_sha256=f"{1:064x}"),
                       lambda log: log["events"][1].update(at=log["cutoff"])):
            self.check(events, "REJECTED", 20, change=change)


if __name__ == "__main__":
    unittest.main()
