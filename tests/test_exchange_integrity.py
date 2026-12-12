"""Verify immutable connection scope and the separate review and owner histories."""
from contextlib import closing
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_exchange_connector import Transport, event
import connector
import store
from contract import digest


def update(prior, change, review, reliance):
    evidence = dict(prior["evidence"], change=change, review=review, reliance=reliance,
                    supersedes=prior["event_id"])
    return {"event_id": digest(evidence), "evidence": evidence}


class DecisionHistory(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.delivery = event()
        self.review = update(self.delivery, "REVIEW", "REVIEWED", "UNDECIDED")
        self.rely = update(self.review, "RELIANCE", "REVIEWED", "LOCAL_REVIEW_ONLY")

    def refuse(self, *events):
        transport = Transport(events)
        path = self.root / "inbox"
        with self.assertRaises(ValueError):
            connector.sync(transport, path, "alpha")
        self.assertFalse(transport.receipts)
        with closing(sqlite3.connect(path)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM inbox").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT count(*) FROM progress").fetchone()[0], 0)

    def test_review_cannot_create_or_renew_reliance(self):
        for action in ("CHALLENGED", "REVIEWED"):
            self.refuse(self.delivery, update(self.delivery, "REVIEW", action, "LOCAL_REVIEW_ONLY"))
        self.refuse(self.delivery, update(self.delivery, "REVIEW", "REVIEWED", "REASSESS"))
        self.refuse(self.delivery, self.review, update(self.review, "RELIANCE", "REVIEWED", "WITHDRAWN"))
        self.refuse(self.delivery, self.review, self.rely,
                    update(self.rely, "REVIEW", "REVIEWED", "UNDECIDED"))

    def test_pending_or_failed_controls(self):
        controls = event()["evidence"]["controls"]
        controls["E015"]["behavior"] = "FAIL"
        failed = event(controls=controls)
        reviewed = update(failed, "REVIEW", "REVIEWED", "UNDECIDED")
        self.refuse(failed, reviewed, update(reviewed, "RELIANCE", "REVIEWED", "LOCAL_REVIEW_ONLY"))
        controls["E015"].update(behavior="UNKNOWN", sufficiency="INCOMPLETE", gaps={"review": "MISSING"})
        pending = event(controls=controls, intake="PENDING")
        self.refuse(pending, update(pending, "REVIEW", "REVIEWED", "UNDECIDED"))

    def test_challenge_and_new_owner_decision_across_pages(self):
        challenge = update(self.rely, "REVIEW", "CHALLENGED", "CHALLENGED")
        reviewed = update(challenge, "REVIEW", "REVIEWED", "REASSESS")
        renewed = update(reviewed, "RELIANCE", "REVIEWED", "LOCAL_REVIEW_ONLY")
        withdrawn = update(renewed, "RELIANCE", "REVIEWED", "WITHDRAWN")
        recheck = update(withdrawn, "REVIEW", "REVIEWED", "WITHDRAWN")
        history = [self.delivery, self.review, self.rely, challenge, reviewed, renewed, withdrawn, recheck]
        self.refuse(*history, update(recheck, "RELIANCE", "REVIEWED", "LOCAL_REVIEW_ONLY"))
        result = connector.sync(Transport(history), self.root / "accepted", "alpha", limit=1)
        self.assertEqual(result["imported"], len(history))

    def test_review_withdrawal_and_supersession(self):
        withdrawn = update(self.rely, "REVIEW", "WITHDRAWN", "WITHDRAWN")
        history = [self.delivery, self.review, self.rely, withdrawn]
        self.refuse(*history, update(withdrawn, "REVIEW", "REVIEWED", "REASSESS"))
        # A separate owner withdrawal may follow a review withdrawal exactly once.
        stop = update(withdrawn, "RELIANCE", "WITHDRAWN", "WITHDRAWN")
        self.refuse(*history, stop, update(stop, "RELIANCE", "WITHDRAWN", "WITHDRAWN"))
        self.assertEqual(connector.sync(Transport(history + [stop]), self.root / "valid", "alpha")["imported"], 5)
        self.refuse(self.delivery, event(prior=self.delivery, revision=2), self.review)


class ConnectionIntegrity(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.state = self.root / "state"
        store.create(self.state, digest("manifest"), digest("profile"))
        store.issue(self.state, "trial", self.root / "token", 600,
                    ("tenant-a", "lab-a", "review-lab", ["pilot", "other"], 300))
        self.token = (self.root / "token").read_text().strip()
        self.rows = [dict(tenant="tenant-a", workspace="lab-a", audience="review-lab",
                          source_id="example", evidence=event()["evidence"])]
        store.publish(self.state, "pilot", self.rows)
        self.assertTrue(store.inspect(self.state, True)["verified"])

    def blocked(self):
        with self.assertRaises(ValueError):
            store.inspect(self.state, True)
        with store.transaction(self.state) as db, self.assertRaises(ValueError):
            store.authenticate(db, self.token)
        with self.assertRaises(ValueError):
            store.publish(self.state, "pilot", self.rows)

    def test_scope_and_sources_remain_bound_across_rotation(self):
        store.issue(self.state, "trial", self.root / "rotated", 3600)
        self.token = (self.root / "rotated").read_text().strip()
        self.assertTrue(store.inspect(self.state, True)["verified"])
        with store.transaction(self.state, True) as db:
            db.execute("UPDATE connections SET workspace='lab-b'")
        self.blocked()
        with self.assertRaises(ValueError):
            store.issue(self.state, "trial", self.root / "new", 600)
        self.assertFalse((self.root / "new").exists())
        with store.transaction(self.state, True) as db:
            db.execute("UPDATE connections SET workspace='lab-a'")
            db.execute("UPDATE grants SET source='replacement' WHERE source='other'")
        self.blocked()

    def test_revocation_cannot_disappear_by_changing_only_the_live_row(self):
        store.revoke(self.state, "trial")
        with store.transaction(self.state, True) as db:
            db.execute("UPDATE connections SET revoked=0")
        self.blocked()
