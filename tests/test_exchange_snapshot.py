"""All checks run over local synthetic projections and isolated stores."""
from contextlib import nullcontext
from itertools import product
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_exchange_connector import API, event
import report
import store
from contract import digest, validate_event, REVIEW, RELIANCE


class ContractParity(unittest.TestCase):
    def test_single_event_semantics(self):
        try:
            from jsonschema import Draft202012Validator
        except ImportError:
            self.skipTest("Install jsonschema for Draft 2020-12 validation")
        document = json.loads((API / "openapi.json").read_bytes())
        schema = {"$ref": "#/components/schemas/Event", "components": document["components"]}
        Draft202012Validator.check_schema(schema)
        validator = Draft202012Validator(schema)
        for change, review, reliance, state in product(
                ("DELIVERY", "REVIEW", "RELIANCE"), REVIEW, RELIANCE,
                ("pass", "failed", "pending", "observer", "partial-gap", "conflict")):
            with self.subTest(change=change, review=review, reliance=reliance, state=state):
                fields = event()["evidence"]
                fields.update(change=change, review=review, reliance=reliance,
                              supersedes=None if change == "DELIVERY" else digest("prior"))
                controls = fields["controls"]
                if state == "failed":
                    controls["B006"]["behavior"] = "FAIL"
                elif state != "pass":
                    fields["intake"] = "PENDING"
                    if state == "pending":
                        controls["E015"].update(sufficiency="INCOMPLETE", behavior="UNKNOWN",
                                                gaps={"review": "MISSING"})
                    else:
                        fields["observed"]["calls"] = None
                        for c in controls.values():
                            c.update(sufficiency="INCOMPLETE", behavior="UNKNOWN", gaps={"observer": "MISSING"})
                        if state == "partial-gap":
                            controls["B006"]["gaps"]["owner"] = "WITHHELD"
                        if state == "conflict":
                            controls["D003"]["gaps"]["observer"] = "UNVERIFIED"
                item = event(**fields)
                try:
                    validate_event(item)
                    accepted = True
                except ValueError:
                    accepted = False
                self.assertEqual(validator.is_valid(item), accepted)


class Reporting(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.state = self.root / "state"
        self.out = self.root / "report.html"
        store.create(self.state, digest("manifest"), digest("profile"))
        self.issue("primary")

    def issue(self, name, workspace="lab-a"):
        store.issue(self.state, name, self.root / name, 600,
                    ("tenant-a", workspace, "review-lab", ["src"], 0))

    def publish(self, n):
        return store.publish(self.state, "src", [
            dict(tenant="tenant-a", workspace="lab-a", audience="review-lab",
                 source_id=str(i), evidence=event()["evidence"]) for i in range(n)])

    def receive(self, start, end):
        with store.transaction(self.state, True) as db:
            c = db.execute("SELECT * FROM connections WHERE connection_id='primary'").fetchone()
            for row in db.execute("SELECT * FROM events WHERE connection_id='primary' AND position BETWEEN ? AND ?",
                                  (start, end)):
                item = store._item(c, row)
                body = dict(delivery="RECEIVED" if row["position"] % 2 else "REFUSED",
                            external_id=item["event_id"],
                            source_receipt_sha256=item["evidence"]["source_receipt_sha256"])
                store.acknowledge(db, c, item["event_id"], body)

    def test_all_receipts_count_even_when_rows_are_outside_display(self):
        now = int(store.time.time())
        with patch("store.time.time", return_value=now):
            self.publish(204)
        with patch("store.time.time", return_value=now + 10):
            self.receive(2, 204)
        with patch("store.time.time", return_value=now + 30):
            row = report.render(self.state, "primary", self.out, 30)
            self.assertEqual((row["shown"], row["received"], row["refused"], row["pending"]),
                             (200, 101, 102, 1))
            self.assertEqual(row["max_receipt_seconds"], 10)
            self.assertEqual(row["oldest_pending_seconds"], 30)
            self.assertTrue(row["receipt_alert"])
            self.assertIn("101 received · 102 refused · 1 awaiting a receipt", self.out.read_text())
            self.receive(1, 1)
            current = store.inspect(self.state, True, 30)["connections"][0]
            self.assertFalse(current["receipt_alert"])
            self.assertIsNone(current["oldest_pending_seconds"])

    def test_report_rejects_inconsistent_store_before_creating_file(self):
        self.publish(1)
        self.receive(1, 1)
        for sql in ("DELETE FROM receipts", "UPDATE receipts SET body=x'7b7d'",
                    "UPDATE audit SET detail='wrong' WHERE action='receipt'",
                    "UPDATE connections SET acked=0"):
            with self.subTest(sql=sql):
                with store.transaction(self.state, True) as db:
                    db.execute("SAVEPOINT broken")
                    db.execute(sql)
                    with patch.object(store, "transaction", return_value=nullcontext(db)):
                        with self.assertRaisesRegex(ValueError, "report refused"):
                            report.render(self.state, "primary", self.out)
                    db.execute("ROLLBACK TO broken")
                    self.assertFalse(self.out.exists())

    def test_reauthorization_catches_up_once_and_excludes_foreign_workspace(self):
        self.issue("paused")
        self.issue("other", "lab-b")
        self.publish(1)
        store.revoke(self.state, "paused")
        result = self.publish(2)
        self.assertEqual([(r["connection"], r["status"], r["owed"]) for r in result["destinations"]],
                         [("other", "EXCLUDED", 0), ("paused", "PAUSED", 1), ("primary", "PUBLISHED", 0)])
        store.issue(self.state, "paused", self.root / "renewed", 600)
        self.assertEqual(self.publish(2)["added"], 1)
        self.assertEqual(self.publish(2)["added"], 0)
        counts = store.inspect(self.state, True)["connections"]
        self.assertEqual([c["published"] for c in counts], [0, 2, 2])

    def test_capacity_refusal_preserves_last_committed_cut(self):
        with patch.object(store, "MAX_FEED", 2):
            self.publish(2)
            self.receive(1, 2)
            before = store.inspect(self.state, True)
            with self.assertRaisesRegex(ValueError, "capacity"):
                self.publish(3)
            self.assertEqual(store.inspect(self.state, True), before)
