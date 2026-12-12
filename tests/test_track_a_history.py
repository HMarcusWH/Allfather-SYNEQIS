"""Committed local positions join delivery, assessor and reliance-owner histories."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "product/exchange/native_evidence"))
import recipient
import track_a as pilot


class History(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            first = pilot.start(root, "allow", "allow", [])
            second = pilot.project(root, "allow", ["review"], 2, first["intent"], first["anchors"])
            pilot.project(root, "allow", [], 3, second["intent"], first["anchors"])
            with recipient.connection(root / "outbox.sqlite", False) as db:
                cls.items = [r["content"] for r in recipient.versions(db, "allow")]

    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.inbox = Path(work.name) / "inbox.sqlite"
        self.pin = recipient.digest(self.deliver(1))

    def deliver(self, revision):
        return recipient.receive(self.inbox, self.items[revision-1], pilot.check)

    def assess(self, action, previous=None):
        event = recipient.review(self.inbox, "allow", self.pin, "local-assessor", action,
                                 "Checked locally", previous)
        return recipient.digest(event)

    def decide(self, head, previous=None, action="RELY", actor="local-reliance-owner", reason="Local review"):
        event = recipient.rely(self.inbox, "allow", self.pin, actor, action, reason, head, previous)
        return recipient.digest(event)

    def row(self, position=None):
        return recipient.status(self.inbox, position)[-1]

    def test_challenge_and_new_review_require_a_new_owner_decision(self):
        self.assertEqual(recipient.status(self.inbox, 0), [])
        for bad in (-1, 2, True, 0.5, "1"):
            with self.assertRaises(ValueError):
                recipient.status(self.inbox, bad)
        with self.assertRaises(ValueError):
            self.decide(None)
        first = self.assess("REVIEWED")
        for args in ({"actor": "local-assessor"}, {"action": "WITHDRAW"}, {"reason": ""}):
            with self.assertRaises(ValueError):
                self.decide(first, **args)
        owner = self.decide(first)
        before = self.row()
        self.assertEqual(before["as_of"], 3)
        self.assertEqual([e["actor"] for e in before["timeline"]],
                         ["local-transfer", "local-assessor", "local-reliance-owner"])
        challenge = self.assess("CHALLENGED", first)
        self.assertEqual(self.decide(first), owner)  # Lost response never reinstates reliance.
        self.assertEqual(self.row()["reliance"], "CHALLENGED")
        with self.assertRaises(ValueError):
            self.decide(challenge, owner)
        renewed = self.assess("REVIEWED", challenge)
        for review, prior in [(first, owner), (renewed, None)]:
            with self.assertRaises(ValueError):
                self.decide(review, prior)
        approved = self.decide(renewed, owner)
        withdrawn = self.decide(renewed, approved, "WITHDRAW")
        self.assertEqual(self.decide(renewed, approved, "WITHDRAW"), withdrawn)
        with self.assertRaises(ValueError):
            self.decide(renewed, withdrawn)
        self.assertEqual(self.row(3), before)
        self.assertEqual([self.row(p)["reliance"] for p in range(1, 8)],
                         ["UNDECIDED", "UNDECIDED", "LOCAL_REVIEW_ONLY", "CHALLENGED",
                          "REASSESS", "LOCAL_REVIEW_ONLY", "WITHDRAWN"])
        self.assertEqual(self.row()["review"], "REVIEWED")
        self.assertEqual(self.row()["receipt"], before["receipt"])
        self.assertFalse(self.row()["authority_granted"])
        self.assertEqual(self.row()["receipt"]["partner_assessment"], "NOT_ASSESSED")
        self.assertIn("Reliance LOCAL_REVIEW_ONLY", recipient.render(self.inbox, 3))
        self.assertNotIn("WITHDRAWN", recipient.render(self.inbox, 3))

    def test_delayed_second_delivery_and_assessor_withdrawal(self):
        head = self.assess("REVIEWED")
        self.decide(head)
        before = self.row()
        with self.assertRaises(ValueError):
            self.deliver(3)
        self.assertEqual(self.row(), before)
        self.assess("WITHDRAWN", head)
        self.assertEqual(self.row()["reliance"], "WITHDRAWN")
        second = self.deliver(2)
        self.assertEqual(second["intake"], "PENDING")
        third = self.deliver(3)
        self.assertEqual(self.deliver(2), second)
        self.assertEqual(self.row(3), before)
        self.assertEqual(self.row(4)["reliance"], "WITHDRAWN")
        self.assertEqual(self.row(5)["revision"], 2)
        self.assertEqual(self.row(6)["ack_sha256"], recipient.digest(third))
        self.assertEqual([r["reliance"] for r in recipient.status(self.inbox)],
                         ["SUPERSEDED", "SUPERSEDED", "UNDECIDED"])
        with self.assertRaises(ValueError):
            self.decide(head)
        self.pin = recipient.digest(third)
        self.decide(self.assess("REVIEWED"))
        self.assertEqual(self.row()["reliance"], "LOCAL_REVIEW_ONLY")

    def test_adverse_complete_result_cannot_support_reliance(self):
        self.inbox = self.inbox.with_name("adverse.sqlite")
        item = deepcopy(self.items[0])
        observer = item["packet"]["witnesses"]["observer"]
        observer["retry"] = observer["first"]
        item["anchors"] = pilot.attest(item["packet"])
        item["receipt"] = pilot.check(item["packet"], item["anchors"])
        self.pin = recipient.digest(recipient.receive(self.inbox, item, pilot.check))
        head = self.assess("REVIEWED")
        with self.assertRaises(ValueError):
            self.decide(head)
        self.assertEqual(self.row()["reliance"], "UNDECIDED")

    def test_concurrent_owner_updates_and_deleted_decision_fail_closed(self):
        head = self.assess("REVIEWED")

        def attempt(reason):
            try:
                return self.decide(head, reason=reason)
            except ValueError:
                return None

        with ThreadPoolExecutor(2) as pool:
            outcomes = list(pool.map(attempt, ["one", "two"]))
        self.assertEqual(outcomes.count(None), 1)
        self.assertIn(self.row()["reliance_head"], outcomes)
        with recipient.connection(self.inbox, True) as db:
            db.execute("DELETE FROM timeline WHERE sequence=3")
        with self.assertRaises(ValueError):
            self.row()
        with self.assertRaises(ValueError):
            self.assess("CHALLENGED", head)

    def test_legacy_baseline_survives_first_write_without_retiming(self):
        head = self.assess("REVIEWED")
        old = self.inbox.with_name("old.sqlite")
        with recipient.connection(self.inbox, False) as db, recipient.connection(old, True) as legacy:
            legacy.executemany("INSERT INTO versions VALUES (?,?,?,?,?,?)", db.execute("SELECT * FROM versions"))
            legacy.executemany("INSERT INTO reviews VALUES (?,?,?,?)", db.execute("SELECT * FROM reviews"))
        self.inbox = old
        before = self.row()
        self.assertEqual(before["as_of"], 0)
        self.assertEqual([e["position"] for e in before["timeline"]], [0, 0])
        self.assertEqual(before["review_head"], head)
        self.decide(head)
        self.assertEqual(self.row(0), before)
        self.assertEqual(self.row()["as_of"], 1)
        self.assertEqual(self.row()["reliance"], "LOCAL_REVIEW_ONLY")
        with recipient.connection(old, True) as db:
            raw, = db.execute("SELECT event FROM timeline WHERE sequence=3").fetchone()
            changed = json.loads(raw)
            changed["record"]["review"] = "0"*64
            db.execute("UPDATE timeline SET event=?, commitment=? WHERE sequence=3",
                       (recipient.encode(changed), recipient.digest(changed)))
        with self.assertRaises(ValueError):
            self.row()


if __name__ == "__main__":
    unittest.main()
