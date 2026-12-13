"""Exercise HTTP v2 document shapes against recipient validation and server replies."""
from copy import deepcopy
from itertools import product
import json
import os
from pathlib import Path
from types import SimpleNamespace
import unittest

import test_pilot_server as fixture
from contract import digest, encode
import pilot_client as client


class PilotContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = (Path(os.environ["SYNEQIS_INSTALL"]) / "share/syneqis/exchange-api"
                if "SYNEQIS_INSTALL" in os.environ else fixture.API)
        cls.doc = json.loads((root / "pilot-openapi.json").read_bytes())

    def validator(self, name):
        try:
            from jsonschema import Draft202012Validator
        except ImportError:
            self.skipTest("Install jsonschema for Draft 2020-12 validation")
        return Draft202012Validator({"$ref": "#/components/schemas/" + name, "components": self.doc["components"]})

    def test_paths_headers_and_snapshot_choice(self):
        routes = self.doc["paths"]
        self.assertEqual(set(routes), {"/v2/evidence", "/v2/status", "/v2/evidence/{event_id}/receipt",
                                       "/v2/reviews/{execution}/{target}"})
        for route, item in routes.items():
            self.assertEqual({p["name"] for p in item["parameters"] if p["in"] == "header" and p["required"]},
                             {"X-Feed-SHA256", "X-Mapping-SHA256"})
            op = item["put" if "{" in route else "get"]
            self.assertEqual(set(op["responses"]["200"]["headers"]),
                             {"X-Feed-SHA256", "X-Mapping-SHA256", "X-Pilot-Role"})
        plan = client.pilot.example(fixture.fixture(), "2000-01-01T00:00:00.000Z")
        self.assertEqual(plan["target"]["interface"], "offline-feed-v2")
        with self.assertRaises(ValueError):
            fixture.pilot_store.Snapshot(encode(fixture.fixture()), encode(plan))

    def test_receipt_review_status_and_ack(self):
        feed = fixture.fixture()
        received = client.wire.receipt(feed, feed["events"][-1], "RECEIVED")
        refused = dict(received, delivery="REFUSED")
        receipt = self.validator("Receipt")
        self.assertTrue(receipt.is_valid(received))
        self.assertTrue(receipt.is_valid(refused))
        self.assertFalse(receipt.is_valid(dict(received, authority_granted=0)))
        self.assertFalse(receipt.is_valid(dict(received, excess=True)))
        ack = dict(client.LIMITS, record_sha256=digest(received))
        self.assertTrue(self.validator("Acknowledgement").is_valid(ack))
        args = SimpleNamespace(target="fictional-e015", execution=digest("demo"),
                               disposition="UNKNOWN", feed_sha256=digest(feed), mapping_sha256=digest("plan"),
                               recipient="peer-a", workspace="lab-a")
        plan = client.pilot.example(feed, "2000-01-01T00:00:00.000Z", "loopback-feed-v2")
        rows, by_id, _ = client.comparison(feed, plan, args, {"deliveries":["RECEIVED"] * 3}, 3)
        review = client.declare(args, feed, plan, rows, by_id)
        self.assertTrue(self.validator("Review").is_valid(review))
        review["decisions"][0]["receipts"] = [refused]
        self.assertFalse(self.validator("Review").is_valid(review))
        status = dict(
            client.LIMITS, receipts=[digest(received)], reviews=[], declaration_count=0, declaration_head=digest([]))
        self.assertTrue(self.validator("Status").is_valid(status))

    def test_scoped_evidence_combinations(self):
        validator = self.validator("Feed")
        scope = SimpleNamespace(workspace="lab-a", recipient="peer-a")
        accepted = rejected = 0
        for view, outcome, intake, gap in product(("CONTROLS","OBSERVATION"),
                ("omitted", "observed", "absent"), ("RECEIVED","PENDING"),
                ("none", "observer", "review", "extra-role", "partial", "spurious")):
            feed = deepcopy(fixture.fixture())
            feed["view"] = view
            event = feed["events"][0]
            feed["events"] = [event]
            evidence = event["evidence"]
            evidence["intake"] = intake
            if gap == "extra-role":
                feed["required_witnesses"]["B006"].append("review")
            if outcome != "omitted":
                evidence["observed"] = dict(calls=None if outcome == "absent" else 1,
                                            reason="EXECUTION_ADMITTED", outcome="ACCEPTED")
            for code, row in evidence["controls"].items():
                role = "review" if gap in ("review","extra-role","spurious") else "observer"
                if ((gap in ("observer","review","extra-role") and role in feed["required_witnesses"][code])
                        or (gap in ("partial","spurious") and code == "B006")):
                    row.update(sufficiency="INCOMPLETE", gaps={role:"MISSING"}, behavior="UNKNOWN")
            del event["event_id"]
            event["event_id"] = digest([digest({k:v for k,v in feed.items() if k!="events"}), 1, event])
            try:
                client.wire.validate(feed, scope)
                valid = True
                accepted += 1
            except ValueError:
                valid = False
                rejected += 1
            with self.subTest(view=view, outcome=outcome, intake=intake, gap=gap):
                self.assertEqual(validator.is_valid(feed), valid)
        self.assertEqual((accepted, rejected), (8, 64))
