"""Exercise the local renderer with installed N05/N06/N10 decisions."""

from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
INSTALL = Path(os.environ["SYNEQIS_INSTALL"]).resolve()
BIN = INSTALL / "bin"
RENDERER = BIN / "syneqis-intelligence-distribution"
if not RENDERER.exists():
    RENDERER = HERE / "render.py"
sys.path.insert(0, str(ROOT / "tools"))
import check_n10_reliance as reliance_observer
from check_n10_versioned_release import observe_versioned_release


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class DistributionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.root = Path(temporary.name)
        cls.owner = cls.root / "owner"
        cls.reliance_report = cls.root / "native-reliance-report.json"
        original = reliance_observer.execute

        def retain_native_report(argv, exit_code, **kwargs):
            if argv[1] != "n10-reliance-demo":
                return original(argv, exit_code, **kwargs)
            result = subprocess.run(argv, capture_output=True, timeout=60, check=True)
            cls.reliance_report.write_bytes(result.stdout)
            return json.loads(result.stdout)

        with patch.object(reliance_observer, "execute", side_effect=retain_native_report):
            observe_versioned_release(BIN / "syneqis-cli", cls.owner)
        snapshot = cls.owner / "observer.sqlite3"
        source = cls.owner / "source-cut.json"
        with closing(sqlite3.connect(snapshot.as_uri() + "?mode=ro", uri=True)) as observer:
            [(request, publication)] = observer.execute("""
                SELECT r.request_digest, p.digest FROM release_reservations r
                JOIN release_publications p USING(request_digest)
                JOIN decision_evidence e ON e.reference=r.source_reference
                WHERE e.payload_digest=?
            """, (bytes.fromhex(digest(source)),)).fetchall()
            sequence, tip = observer.execute("SELECT seq,digest FROM record_ledger ORDER BY seq DESC LIMIT 1").fetchone()
        cls.release = cls.owner / "v1/release"
        cls.inputs = {
            "install": INSTALL, "manifest-sha256": digest(INSTALL / "install-manifest.json"),
            "snapshot": snapshot, "snapshot-sha256": digest(snapshot), "source-cut": source,
            "request-sha256": request.hex(), "publication-sha256": publication.hex(),
            "sequence": sequence, "tip-sha256": tip.hex(),
            "plan": cls.owner / "v1/approved-plan.json", "release": cls.release,
        }
        cls.report = json.loads(cls.reliance_report.read_bytes())
        cls.observed = cls.report["observations"]["v1_historical"]
        work = cls.owner / "versioned-recipient/reliance"
        ledger = work / "reliance.sqlite3.n10-review.sqlite3"
        with closing(sqlite3.connect(ledger.as_uri() + "?mode=ro", uri=True)) as reader:
            [(basis,)] = reader.execute("SELECT basis_json FROM recipient_reliance_events WHERE authority_position=?",
                                        (cls.observed["observation"]["activation_position"],)).fetchall()
        cls.basis = cls.root / "basis.json"
        cls.basis.write_bytes(basis)
        cls.receipt = cls.owner / "versioned-recipient/review-full-v1-receipt.json"
        if not cls.receipt.is_file():
            raise AssertionError(f"No retained native recipient receipt at {cls.receipt}.")
        cls.full = {
            "reliance-report": cls.reliance_report, "reliance-report-sha256": digest(cls.reliance_report),
            "reliance-observation": "v1_historical", "reliance-cut": cls.observed["cut"],
            "reliance-basis": cls.basis, "receipt": cls.receipt,
        }

    def render(self, audience, reliance=None, **changes):
        args = {**self.inputs, "audience": audience, **(reliance or {}), **changes}
        command = [sys.executable, "-B", str(RENDERER)]
        for name, value in args.items():
            command.extend(("--" + name, str(value)))
        return subprocess.run(command, capture_output=True, timeout=30)

    def complete(self, audience, reliance=None):
        result = self.render(audience, reliance)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        return json.loads(result.stdout)

    def refused(self, audience, reliance=None, **changes):
        result = self.render(audience, reliance, **changes)
        self.assertEqual(result.returncode, 2, result.stderr.decode())
        self.assertEqual(result.stdout, b"")
        return result.stderr.decode()

    def test_exact_native_approval_and_distinct_audience_disclosure(self):
        full = self.complete("review-full", self.full)
        limited = self.complete("review-limited")
        self.assertEqual(full["approval_lineage_sha256"], limited["approval_lineage_sha256"])
        self.assertNotEqual(full["projection"], limited["projection"])
        self.assertEqual(full["reliance"]["state"], "HISTORICAL_CURRENT_SCOPED")
        self.assertEqual(full["reliance"]["cut"], self.observed["cut"])
        self.assertEqual(full["reliance"]["receipt_sha256"], digest(self.receipt))
        self.assertEqual(limited["reliance"], {"state": "UNAVAILABLE_FOR_LIMITED_COVERAGE"})
        self.assertEqual(full["coverage"], {"expected": 3, "present": 3, "withheld": 0, "missing": 0})
        self.assertEqual(limited["coverage"], {"expected": 3, "present": 1, "withheld": 2, "missing": 0})
        native = {item["identity"]["kind"]: item["payload"] for item in full["records"]}
        self.assertEqual(set(native), {"REQUEST", "CHECKPOINT", "OUTCOME"})
        self.assertEqual(native["OUTCOME"]["outcome_status"], "REFUSED")
        [item] = limited["records"]
        self.assertEqual(item["identity"]["kind"], "REQUEST")
        self.assertEqual(item["payload"], {key: native["REQUEST"][key] for key in ("request_ref", "request_digest")})
        self.assertEqual(limited["withheld_fields"], ["configuration_digest", "operation_id"])
        self.assertEqual(full, self.complete("review-full", self.full))

    def test_moved_cuts_and_cross_audience_reliance_are_refused(self):
        self.assertIn("different durable cut", self.refused(
            "review-full", self.full, **{"reliance-cut": self.observed["cut"] + 1},
        ))
        later = self.report["observations"]["v1_withdrawn"]
        self.assertIn("insufficient", self.refused(
            "review-full", self.full, **{"reliance-observation": "v1_withdrawn", "reliance-cut": later["cut"]},
        ))
        self.assertIn("needs an independently retained", self.refused("review-full"))
        self.assertIn("limited audience", self.refused("review-limited", self.full))
        self.refused("review-limited", sequence=self.inputs["sequence"] + 1)

    def test_changed_receipt_publication_and_projection_are_refused(self):
        self.refused("review-limited", **{"publication-sha256": "0" * 64})
        wrong = self.root / "changed-receipt.json"
        changed = json.loads(self.receipt.read_bytes())
        changed["receipt_id"] = "wrong"
        wrong.write_text(json.dumps(changed, sort_keys=True, separators=(",", ":")), encoding="utf-8")
        self.assertIn("receipt does not verify", self.refused("review-full", self.full, receipt=wrong))
        transplanted = self.root / "changed-release"
        shutil.copytree(self.release, transplanted)
        target = transplanted / "review-limited/bundle/manifest.json"
        target.write_bytes(target.read_bytes() + b"\n")
        self.refused("review-limited", release=transplanted)


if __name__ == "__main__":
    unittest.main()
