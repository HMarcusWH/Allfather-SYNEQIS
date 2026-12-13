"""Synthetic endpoint acceptance tests, independent of any partner service."""
import copy
import hashlib
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "product/exchange/reference"))
import demo
from reference_contract import DEPS, PATHS, ROUTES, examples, label, openapi, sample
from reference_journal import Conflict, Journal, Unavailable
from reference_wire import Feed, canonical, decode, digest
sys.path.pop(0)

AT = "2030-01-02T00:00:00.000Z"


def build_feed(data):
    raw = canonical(data)
    return Feed(raw, hashlib.sha256(raw).hexdigest(), "lab-a", "peer-a")


def amended(entry, **new_fields):
    return dict(entry, payload=dict(entry["payload"], **new_fields))


class Endpoints(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.file = Path(temp.name) / "log.sqlite"
        self.rows = examples()
        self.clock = AT

    def start(self, name="reviewed", checkpoint=None):
        j = Journal(self.file, sample(name), checkpoint, clock=lambda: self.clock)
        self.addCleanup(j.close)
        return j

    def test_all_proposed_operations(self):
        out = demo.exercise()
        self.assertEqual((out["post_routes"], out["read_routes"], out["readbacks_after_restart"]), (37, 37, 111))
        self.assertEqual((out["held_after_challenge"], out["unaffected"]), (21, 16))
        self.assertEqual(set(ROUTES), set(range(1, 38)))
        self.assertEqual(len(PATHS), 37)
        schema = openapi()
        ids = [op["operationId"] for path in schema["paths"].values() for op in path.values()]
        self.assertEqual(len(ids), 75)
        self.assertEqual(len(set(ids)), len(ids))

    def test_http_shape_and_scope(self):
        with demo.session(self.file) as server:
            def post(expected, body=self.rows[1], **headers):
                demo.verify(server, expected, n=1, entry=body, headers=headers)
            post(401, Authorization="")
            post(403, **{"X-Pilot-Channel": "0" * 64})
            post(409, **{"X-Feed-SHA256": "0" * 64})
            post(415, **{"Content-Type": "text/plain"})
            post(400, b'{"x":1,"x":1}')
            post(400, b'{"x":0.0}')
            post(400, b'{')
            post(413, b"x" * 16385)
            post(422, dict(self.rows[1], version=True))
            post(422, dict(self.rows[1], extra="test"))
            post(409, amended(self.rows[1], revision=2))
            self.assertEqual(server.journal.size, 1)
            view = demo.verify(server, 201, n=1, entry=self.rows[1])
            demo.verify(server, 404, n=4, pin=view["receipt_sha256"])
            post(409, amended(self.rows[1], delivery="REFUSED"))
            self.assertEqual(server.journal.size, 2)

    def test_every_dependency_has_a_pin(self):
        journal = self.start()
        for n, row in self.rows.items():
            for key in DEPS.get(n, ()):
                before = journal.tip
                with self.subTest(n=n, key=key):
                    deps = row["dependencies"].copy()
                    del deps[label(key)]
                    with self.assertRaises(ValueError):
                        journal.submit(n, dict(row, dependencies=deps))
                    deps[label(key)] = "a" * 64
                    with self.assertRaises(Conflict):
                        journal.submit(n, dict(row, dependencies=deps))
                    self.assertEqual(before, journal.tip)
            journal.submit(n, row)

    def test_correction_is_immutable_and_supersedes_dependents(self):
        journal = self.start()
        originals = {n: journal.submit(n, row)[1] for n, row in self.rows.items()}
        pin = originals[2]["receipt_sha256"]
        with self.assertRaises(Conflict):
            journal.submit(2, amended(self.rows[2], disposition="UNKNOWN"))
        update = dict(amended(self.rows[2], disposition="ADVERSE"), version=2, previous_sha256=pin)
        changed = journal.submit(2, update)[1]
        self.assertEqual(changed["holds"], ["ADVERSE"])
        self.assertEqual(changed["details"]["declaration"]["disposition"], "ADVERSE")
        replay, out = journal.submit(2, self.rows[2])
        self.assertEqual((replay, out["holds"]), (200, ["SUPERSEDED"]))
        self.assertNotIn("declaration", out["details"])
        for n in (3, 9, 13, 18, 27, 31):
            self.assertIn("IP-002_HELD", journal.read(n, originals[n]["receipt_sha256"])["holds"])
        with self.assertRaises(Conflict):
            journal.submit(9, dict(self.rows[9], record_id="stale"))
        with self.assertRaises(Conflict):
            journal.submit(2, dict(update, version=3))

    def test_inconsistent_branch_of_same_case(self):
        journal = self.start()
        for n, entry in self.rows.items():
            if n == 22:
                break
            journal.submit(n, entry)
        with self.assertRaises(Conflict):
            journal.submit(2, dict(amended(self.rows[2], disposition="ADVERSE"), record_id="alternate"))
        alternate_row = dict(amended(self.rows[2], control="E015", predicate="activity-history/v1"),
                             record_id="second-control")
        alternate = journal.submit(2, alternate_row)[1]
        deps = {**self.rows[22]["dependencies"], "IP-002": alternate["receipt_sha256"]}
        with self.assertRaises(Conflict):
            journal.submit(22, dict(self.rows[22], dependencies=deps))

    def test_bind_review_and_counts_to_source(self):
        journal = self.start()
        journal.submit(1, self.rows[1])
        for field in ({"reviewer": "another"}, {"version": 2}, {"predicate": "activity-history/v1"}):
            with self.assertRaises(ValueError):
                journal.submit(2, amended(self.rows[2], **field))
        journal.submit(2, self.rows[2])
        for field in ({"required": 6, "verified": 6}, {"behavior": "FAIL"}, {"control": "E015"}):
            with self.assertRaises(ValueError):
                journal.submit(9, amended(self.rows[9], **field))

    def test_held_delivery_produces_no_declaration(self):
        journal = self.start()
        first = journal.submit(1, amended(self.rows[1], delivery="REFUSED"))[1]
        self.assertEqual(first["holds"], ["DELIVERY_REFUSED"])
        current = first["receipt_sha256"]
        row = dict(self.rows[2], dependencies={"IP-001": current})
        review = journal.submit(2, row)[1]
        self.assertEqual(review["holds"], ["IP-001_HELD"])
        self.assertNotIn("declaration", review["details"])
        with self.assertRaises(Conflict):
            journal.submit(1, dict(self.rows[1], previous_sha256=current, version=2))

    def test_expiration_and_clock(self):
        journal = self.start()
        journal.submit(1, self.rows[1])
        review = journal.submit(2, self.rows[2])[1]
        self.clock = "2099-01-01T00:00:00.000Z"
        expired = journal.read(2, review["receipt_sha256"])
        self.assertEqual(expired["holds"], ["IP-001_HELD"])
        self.assertNotIn("declaration", expired["details"])
        self.clock = "2098-01-01T00:00:00.000Z"
        with self.assertRaises(Unavailable):
            journal.read(2, review["receipt_sha256"])

    def test_history_cannot_rewind_or_lose_a_commit(self):
        journal = self.start()
        earlier = journal.tip
        journal.submit(1, self.rows[1])
        latest = journal.tip
        journal.close()
        with self.assertRaises(Conflict):
            self.start(checkpoint=earlier)
        updated = self.start("challenged", latest)
        updated.close()
        with self.assertRaises(Conflict):
            self.start("reviewed")
        with sqlite3.connect(self.file) as db:
            db.execute("DELETE FROM log WHERE seq=3")
        db.close()
        with self.assertRaises(Unavailable):
            self.start()

    def test_stale_writer_and_changed_bytes(self):
        first = self.start()
        second = self.start()
        first.submit(1, self.rows[1])
        with self.assertRaises(Unavailable):
            second.submit(1, self.rows[1])
        first.close()
        second.close()
        with sqlite3.connect(self.file) as db:
            db.execute("UPDATE log SET data=? WHERE seq=2", (b"{}",))
        db.close()
        with self.assertRaises(Conflict):
            self.start()

    def test_wire_correspondence_and_gaps(self):
        original = sample()
        for workspace, recipient, pin in (("lab-b", "peer-a", original.pin),
                                          ("lab-a", "peer-b", original.pin),
                                          ("lab-a", "peer-a", "0"*64)):
            with self.assertRaises(ValueError):
                Feed(original.raw, pin, workspace, recipient)
        source = decode(original.raw)
        source["events"][-1]["change"] = "WITHDRAWN"
        with self.assertRaises(ValueError):
            build_feed(source)
        source = decode(sample("corrected").raw)
        event = source["events"][-1]
        event["evidence"]["controls"]["B006"].update(behavior="PASS", gaps={}, sufficiency="SUFFICIENT")
        event.pop("event_id")
        event["event_id"] = digest([digest(original.header), len(source["events"]), event])
        with self.assertRaises(ValueError):
            build_feed(source)

    def sibling_source(self, behavior):
        source = decode(sample().raw)
        header = digest(sample().header)
        sibling = copy.deepcopy(source["events"])
        previous = None
        for i, event in enumerate(sibling):
            event.pop("event_id")
            event.update(case="d"*64, previous=previous, basis=digest(i))
            if not i:
                event["evidence"]["controls"]["B006"]["behavior"] = behavior
            previous = digest([header, i+4, event])
            event["event_id"] = previous
            source["events"].append(event)
        return source

    def test_document_must_match_report_requirement_and_control(self):
        journal = self.start()
        for n, entry in self.rows.items():
            if n == 28:
                break
            journal.submit(n, entry)
        for updates in (dict(requirement="other"), dict(requirement_version=45)):
            with self.assertRaises(ValueError):
                journal.submit(28, amended(self.rows[28], **updates))
        self.assertEqual(journal.submit(28, self.rows[28])[1]["stage"], "RECORDED")

    def test_review_requires_all_alias_receipts_and_respects_refusals(self):
        source = self.sibling_source("PASS")
        feed = build_feed(source)
        case, peer = feed.latest
        journal = Journal(self.file, feed, clock=lambda: AT)
        self.addCleanup(journal.close)
        first = dict(self.rows[1], payload=feed.reference(case, "RECEIVED"))
        primary = journal.submit(1, first)[1]
        self.assertIn("SIBLING_PENDING", primary["holds"])
        review = dict(self.rows[2], dependencies={"IP-001": primary["receipt_sha256"]})
        with self.assertRaises(Conflict):
            journal.submit(2, review)
        refused = dict(self.rows[1], record_id="other-case", payload=feed.reference(peer, "REFUSED"))
        refused_pin = journal.submit(1, refused)[1]["receipt_sha256"]
        blocked = journal.submit(2, review)[1]
        self.assertEqual(blocked["stage"], "HELD")
        self.assertNotIn("declaration", blocked["details"])
        journal.close()

        # A further review of the refused revision cannot erase its refusal.
        again = dict(case=peer, change="REVIEWED", revision=1, basis=digest("review"),
                     previous=feed.latest[peer]["event_id"])
        source["events"].append(dict(again, event_id=digest([digest(feed.header), 7, again])))
        advanced = build_feed(source)
        new = Journal(self.file, advanced, clock=lambda: AT)
        self.addCleanup(new.close)
        received = dict(refused, payload=advanced.reference(peer, "RECEIVED"),
                        previous_sha256=refused_pin, version=2)
        self.assertIn("DELIVERY_REFUSED", new.submit(1, received)[1]["holds"])
        new.close()

        # A newly delivered, reviewed source revision gets its own decision.
        event_id = advanced.latest[peer]["event_id"]
        for i, event in enumerate(source["events"][3:6], 8):
            change = dict(event, revision=2, previous=event_id, basis=digest(i))
            del change["event_id"]
            event_id = digest([digest(feed.header), i, change])
            source["events"].append(dict(change, event_id=event_id))
        corrected = build_feed(source)
        final = Journal(self.file, corrected, clock=lambda: AT)
        self.addCleanup(final.close)
        fresh = dict(received, payload=corrected.reference(peer, "RECEIVED"), version=3,
                     previous_sha256=final.heads[1, "other-case"])
        self.assertEqual(final.submit(1, fresh)[1]["stage"], "RECORDED")
        self.assertNotIn("declaration", final.read(2, blocked["receipt_sha256"])["details"])

    def test_sibling_challenge_and_disagreement(self):
        source = self.sibling_source("FAIL")
        header = digest(sample().header)
        previous = source["events"][-1]["event_id"]
        feed = build_feed(source)
        case = source["events"][0]["case"]
        self.assertEqual(feed.execution_holds(case), ["CONFLICTING_EVIDENCE"])
        extra = dict(case="d"*64, change="CHALLENGED", previous=previous, basis=digest(4), revision=1)
        source["events"].append(dict(extra, event_id=digest([header, 7, extra])))
        feed = build_feed(source)
        with self.assertRaises(Conflict):
            j = Journal(self.file, feed, clock=lambda: AT)
            self.addCleanup(j.close)
            j.submit(1, self.rows[1])
        current = dict(self.rows[1], payload=feed.reference(case, "RECEIVED"))
        self.assertEqual(j.submit(1, current)[1]["holds"], ["CONFLICTING_EVIDENCE", "EXECUTION_NOT_FULLY_REVIEWED", "SIBLING_PENDING"])


if __name__ == "__main__":
    unittest.main()
