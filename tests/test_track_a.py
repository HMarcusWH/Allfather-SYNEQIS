"""Public installed execution profile and lost-reply regressions."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1] / "product/exchange/native_evidence"
sys.path.insert(0, str(SOURCE))
import track_a as pilot
import recipient as inbox
import check as checker


class Pilot(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name) / "demo"
        command = pilot.BIN / "syneqis-track-a" if os.environ.get("SYNEQIS_INSTALL") else SOURCE / "track_a.py"
        run = subprocess.run([sys.executable, "-IB", command, "demo", "--work", cls.root],
                             capture_output=True, check=True, timeout=120)
        cls.results = {r["case"]: r for r in json.loads(run.stdout)}
        cls.profile = checker.read(SOURCE / "profile.json")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.outbox, self.inbox = self.work / "outbox.sqlite", self.work / "inbox.sqlite"
        self.packet = checker.read(self.root / "allow/packet-1.json")
        self.anchors = checker.read(self.root / "allow/anchors.json")

    def publish(self, revision=1, previous=None, withheld=()):
        return pilot.publish(self.work, self.packet, self.anchors, self.profile,
                             withheld, revision, previous)[0]

    def test_control_results_and_binding_are_scoped(self):
        for label, calls, spent, result in [
            ("allow", 1, 1, "ACCEPTED"), ("refuse", 0, 0, "REFUSED"),
            ("revoked", 0, 0, "REFUSED"), ("in-flight", 1, 1, "REFUSED"),
        ]:
            row = self.results[label]
            self.assertEqual(row["controls"], dict.fromkeys(["B006", "D003", "E015"], "PASS"))
            self.assertEqual([row["observed"][k] for k in ["calls", "spent", "outcome"]], [calls, spent, result])
            self.assertEqual(row["partner_assessment"], "NOT_ASSESSED")
        self.assertEqual(self.results["missing-review"]["controls"],
                         {"B006": "PASS", "D003": "PASS", "E015": "UNKNOWN"})
        rec = checker.read(self.root / "allow/receipt-1.json")
        self.assertEqual(len({c["claim"] for c in rec["controls"].values()}), 3)
        self.assertFalse(rec["authority_granted"])
        self.assertEqual(rec["retention"], "UNOBSERVED")
        self.assertIn("Authority at dispatch", (self.root / "review.html").read_text())
        self.assertIn("Scheduled grant expiry " + self.profile["valid_until"], (self.root / "review.html").read_text())

    def test_source_prepare_is_create_only(self):
        store = self.root / "allow/source.sqlite"
        before = store.read_bytes()
        with self.assertRaises(subprocess.CalledProcessError):
            pilot.native("fixture-prepare", "--case", "T01-allowed", "--db", store)
        self.assertEqual(before, store.read_bytes())

    def test_absence_does_not_prove_zero(self):
        for name in ("grant", "owner", "lifecycle", "observer", "ledger"):
            p = deepcopy(self.packet)
            del p["witnesses"][name]
            report = pilot.check(p, self.anchors)
            self.assertEqual(report["intake"], "PENDING")
            self.assertEqual(report["controls"]["B006"]["gaps"], {name: "MISSING"})
            self.assertEqual(report["controls"]["D003"]["behavior"], "UNKNOWN")
            if name == "observer":
                self.assertIsNone(report["observation"]["calls"])
        del self.anchors["roots"]["observer"]
        self.assertEqual(pilot.check(self.packet, self.anchors)["source_witnesses"]["observer"], "UNVERIFIED")

    def test_changed_evidence_scope_policy_and_chain_refused(self):
        def changed(p, a):
            with self.assertRaises(ValueError):
                pilot.check(p, a)
        for key in ("configuration", "arguments", "operation", "principal", "workspace", "prompt"):
            p = deepcopy(self.packet)
            p["request"][key] = "changed"
            changed(p, pilot.attest(p))
        changed(dict(self.packet, id="other"), self.anchors)
        changed(dict(self.packet, profile="a"*64), self.anchors)
        p = deepcopy(self.packet)
        p["witnesses"]["ledger"][1]["previous"] = "0"*64
        changed(p, pilot.attest(p))
        p = deepcopy(self.packet)
        p["journal"]["records"][0]["payload"]["decision"] = "REFUSE"
        changed(p, self.anchors)
        changed(p, pilot.attest(p))
        p = deepcopy(self.packet)
        p["witnesses"]["review"]["reviewer"] = "OP-1"
        changed(p, pilot.attest(p))

    def test_complete_adverse_observation_does_not_become_a_pass(self):
        observer = self.packet["witnesses"]["observer"]
        observer["retry"] = observer["first"]
        result = pilot.check(self.packet, pilot.attest(self.packet))
        self.assertEqual(result["intake"], "RECEIVED")
        self.assertEqual(result["observation"]["calls"], 2)
        self.assertEqual(result["controls"]["D003"]["behavior"], "FAIL")
        anchors = pilot.attest(self.packet)
        del anchors["roots"]["observer"]
        incomplete = pilot.check(self.packet, anchors)
        self.assertEqual(incomplete["controls"]["E015"]["behavior"], "UNKNOWN")
        self.assertNotEqual(incomplete["controls"]["E015"]["claim"], result["controls"]["E015"]["claim"])
        observer["first"] = []
        moved = pilot.check(self.packet, pilot.attest(self.packet))
        self.assertEqual(moved["controls"]["E015"]["behavior"], "FAIL")
        del self.packet["witnesses"]["observer"]
        self.packet["withheld"] = ["observer"]
        self.assertEqual(pilot.check(self.packet, anchors)["controls"]["E015"]["behavior"], "UNKNOWN")

    def test_lost_reply_and_two_concurrent_retries(self):
        intent = self.publish()
        def lost(*args):
            inbox.receive(*args)
            raise TimeoutError("lost reply")
        with self.assertRaises(TimeoutError):
            inbox.transfer(self.outbox, self.inbox, pilot.check, lost)
        first = inbox.status(self.inbox)
        self.assertEqual(first[0]["intent"], intent)
        def upgraded(*args):
            self.fail("exact duplicate invoked a changed checker")
        with ThreadPoolExecutor(2) as pool:
            list(pool.map(lambda _: inbox.transfer(self.outbox, self.inbox, upgraded), range(2)))
        self.assertEqual(first, inbox.status(self.inbox))
        self.assertEqual(inbox.transfer(self.outbox, self.inbox, pilot.check), [])

    def test_interrupted_first_transaction_reopens_only_an_empty_inbox(self):
        intent = self.publish()
        with self.assertRaises(InterruptedError):
            with inbox.connection(self.inbox, True):
                raise InterruptedError()
        self.assertTrue(self.inbox.exists())
        other = self.work / "other.sqlite"
        db = sqlite3.connect(other)
        db.execute("CREATE TABLE unrelated(n INTEGER)")
        db.close()
        with self.assertRaises(ValueError):
            inbox.transfer(self.outbox, other, pilot.check)
        self.assertEqual([x["intent"] for x in inbox.transfer(self.outbox, self.inbox, pilot.check)], [intent])
        self.assertEqual(inbox.transfer(self.outbox, self.inbox, pilot.check), [])
        self.assertEqual([r["intent"] for r in inbox.status(self.inbox)], [intent])

    def test_project_recovers_from_source_cut_and_committed_outbox(self):
        source = self.work / "allow"
        source.mkdir()
        original = (self.root / "allow/original.json").read_bytes()
        (source / "original.json").write_bytes(original)
        pin = inbox.digest(self.anchors)
        with self.assertRaises(ValueError):
            pilot.project(self.work, "allow", [], 1, None, "f"*64)
        self.assertFalse(self.outbox.exists())
        first = pilot.project(self.work, "allow", [], 1, None, pin)
        copies = {name: (source / name).read_bytes() for name in
                  ("anchors.json", "receipt-1.json", "packet-1.json")}
        for name in copies:
            (source / name).unlink()
        self.assertEqual(first, pilot.project(self.work, "allow", [], 1, None, pin))
        self.assertEqual(copies, {name: (source / name).read_bytes() for name in copies})
        self.assertEqual((source / "original.json").read_bytes(), original)
        self.assertEqual(len(inbox.transfer(self.outbox, self.inbox, pilot.check)), 1)
        self.assertEqual(inbox.transfer(self.outbox, self.inbox, pilot.check), [])

    def test_recipient_rejects_relabelled_withdrawal_and_unexpected_fields(self):
        intent = self.publish()
        with inbox.connection(self.outbox, False) as db:
            item = inbox.versions(db, "allow")[0]["content"]
        with self.assertRaises(ValueError):
            inbox.receive(self.inbox, dict(item, extra="undeclared"), pilot.check)
        ack = inbox.receive(self.inbox, item, pilot.check)
        inbox.review(self.inbox, "allow", inbox.digest(ack), "local-assessor", "WITHDRAWN", "disputed")
        with self.assertRaises(ValueError):
            inbox.receive(self.inbox, dict(item, revision=2, previous=intent), pilot.check)
        rows = inbox.status(self.inbox)
        self.assertEqual([(r["review"], r["superseded"]) for r in rows], [("WITHDRAWN", False)])

    def test_withheld_review_still_requires_well_formed_commitments(self):
        del self.packet["witnesses"]["review"]
        self.packet["withheld"] = ["review"]
        self.anchors["roots"]["review"] = "invalid"
        with self.assertRaises(ValueError):
            pilot.check(self.packet, self.anchors)

    def test_correction_chain_with_stale_reviews_and_withdrawal(self):
        prior = self.publish(withheld=["review"])
        inbox.transfer(self.outbox, self.inbox, pilot.check)
        def review(pin, action, actor="local-assessor", prior=None):
            return inbox.review(self.inbox, "allow", pin, actor, action, "review <example>", prior)
        pin = inbox.status(self.inbox)[0]["ack_sha256"]
        with self.assertRaises(ValueError):
            review(pin, "REVIEWED")
        with self.assertRaises(ValueError):
            self.publish(3, prior)
        with self.assertRaises(ValueError):
            self.publish(2, "f"*64)
        second = self.publish(2, prior)
        self.assertEqual(second, self.publish(2, prior))
        with self.assertRaises(ValueError):
            self.publish(2, prior, ["owner"])
        inbox.transfer(self.outbox, self.inbox, pilot.check)
        with self.assertRaises(ValueError):
            review(pin, "REVIEWED")
        new = inbox.status(self.inbox)[1]["ack_sha256"]
        with self.assertRaises(ValueError):
            review(new, "REVIEWED", "local-transfer")
        first = review(new, "REVIEWED")
        head = review(new, "CHALLENGED", prior=inbox.digest(first))
        self.assertEqual(review(new, "REVIEWED"), first)
        self.assertEqual(inbox.status(self.inbox)[1]["review"], "CHALLENGED")
        with self.assertRaises(ValueError):
            review(new, "WITHDRAWN", prior=inbox.digest(first))
        end = review(new, "WITHDRAWN", prior=inbox.digest(head))
        with self.assertRaises(ValueError):
            review(new, "REVIEWED", prior=inbox.digest(end))
        self.publish(3, second, ["grant"])
        with inbox.connection(self.outbox, False) as db:
            third = inbox.versions(db, "allow")[2]["content"]
        with self.assertRaises(ValueError):
            inbox.receive(self.work/"other.sqlite", third, pilot.check)
        inbox.transfer(self.outbox, self.inbox, pilot.check)
        rows = inbox.status(self.inbox)
        self.assertEqual([r["superseded"] for r in rows], [True, True, False])
        self.assertEqual([r["review"] for r in rows], ["OPEN", "WITHDRAWN", "OPEN"])
        self.assertNotIn("grant", rows[2]["trace"])
        self.assertNotIn("<example>", inbox.render(self.inbox))
        self.assertFalse(rows[-1]["receipt"]["authority_granted"])

    def test_inbox_rechecks_disclosure_and_receipt(self):
        self.publish()
        with inbox.connection(self.outbox, False) as db:
            item = inbox.versions(db, "allow")[0]["content"]
        for key in ("service", "audience", "destination"):
            with self.assertRaises(ValueError):
                inbox.receive(self.inbox, dict(item, **{key: "retired"}), pilot.check)
        item["receipt"]["controls"]["B006"]["binding"]["control"] = "E015"
        with self.assertRaises(ValueError):
            inbox.receive(self.inbox, item, pilot.check)
        self.assertFalse(self.inbox.exists())


if __name__ == "__main__":
    unittest.main()
