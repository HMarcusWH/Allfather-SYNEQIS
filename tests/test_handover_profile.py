"""Profile boundaries, historical admission and restart of the recipient exercise."""
from contextlib import closing
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

REF = Path(__file__).resolve().parents[1] / "product/exchange/reference"
sys.path.insert(0, str(REF))
from integration_profile import load_profile, parse_profile
from reference_contract import examples, sample
from reference_journal import Conflict, Journal, migrate_profile
from reference_wire import Feed, canonical, decode, digest
sys.path.pop(0)


def profile_for(doc, feed):
    raw = canonical(doc)
    return parse_profile(raw, sha256(raw).hexdigest(), feed)


def amended(entry, **payload):
    return dict(entry, payload=dict(entry["payload"], **payload))


class ProfileTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "observations.sqlite"
        self.dest = self.path.with_name("copy.sqlite")
        self.feed = sample()
        self.rows = examples()
        example = REF / "example-profile.json"
        self.profile = load_profile(example, sha256(example.read_bytes()).hexdigest(), self.feed)
        self.doc = decode(self.profile.raw)

    def test_bad_pin_duplicate_key_and_unexpected_fields(self):
        with self.assertRaises(ValueError):
            load_profile(REF / "example-profile.json", "0" * 64, self.feed)
        for raw in (self.profile.raw + b" " * 16384, b'{"version":1,' + self.profile.raw[1:]):
            with self.assertRaises(ValueError):
                parse_profile(raw, sha256(raw).hexdigest(), self.feed)
        for changes in (dict(version=True), dict(version=0), dict(schema="other"), dict(extra=True),
                        dict(controls={}), dict(controls={"F123": {}}), dict(scope="invalid alias"),
                        dict(review_targets=["example-reviewer"]), dict(intake=self.doc["auditor"]),
                        dict(review_targets=["deputy"] * 2)):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                profile_for(dict(self.doc, **changes), self.feed)

    def test_feed_scope_mappings_and_witnesses_must_agree(self):
        for key in self.doc["feed"]:
            altered = dict(self.doc["feed"], **{key: True if key == "version" else "other"})
            with self.subTest(field=key), self.assertRaises(ValueError):
                profile_for(dict(self.doc, feed=altered), self.feed)
        for changes in (dict(predicate="activity-history/v1"), dict(required_witnesses=["ledger"]),
                        dict(required_witnesses=["grant", "ledger", "lifecycle", "observer", "owner", "review"]),
                        dict(requirement="binding-requirement"), dict(certification_control="history-control")):
            cfg = deepcopy(self.doc)
            cfg["controls"]["B006"].update(changes)
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                profile_for(cfg, self.feed)
        with self.assertRaises(TypeError):
            self.profile.mapping["controls"]["B006"]["predicate"] = "changed"

    def test_explicit_profile_enforces_scope_across_resources(self):
        changes = {
            2: {"reviewer": "deputy"}, 4: {"scope": "other"}, 5: {"version": 7},
            6: {"evaluator": "deputy"}, 7: {"scope": "other", "source_scope": "other"},
            11: {"requirement": "binding-requirement"}, 13: {"recipient": "other-auditor"},
            15: {"expected_scope": "other"}, 16: {"control_version": 2},
            25: {"requested_scope": "other"}, 32: {"requirement": "requirement-b"},
            33: {"audience": "other", "allowed_audience": "other"}, 37: {"identity": "other"},
        }
        with closing(Journal(self.path, self.feed, profile=self.profile)) as journal:
            for n, row in self.rows.items():
                if n in changes:
                    with self.subTest(number=n), self.assertRaises(ValueError):
                        journal.submit(n, amended(row, **changes[n]))
                self.assertEqual(journal.submit(n, row)[0], 201)
            self.assertEqual(len(journal.heads), 37)
            head = journal.tip
        with closing(Journal(self.path, sample("challenged"), head, profile=self.profile)) as journal:
            self.assertNotEqual(head, journal.tip)
            self.assertEqual(journal.read(2, journal.heads[2, "example-002"])["stage"], "HELD")

    def test_custom_scope_reviewer_mapping_and_control_subset(self):
        cfg = dict(self.doc, reviewer="alice", scope="lab-b-review", intake="receiver",
                   controls={"D003": dict(self.doc["controls"]["D003"], requirement="custom")})
        profile = profile_for(cfg, self.feed)
        with closing(Journal(self.path, self.feed, profile=profile)) as journal:
            journal.submit(1, self.rows[1])
            with self.assertRaises(ValueError):
                journal.submit(2, amended(self.rows[2], reviewer="alice"))
            review = amended(self.rows[2], reviewer="alice", control="D003", predicate="tool-binding-and-spend/v1")
            self.assertEqual(journal.submit(2, review)[1]["details"]["declaration"]["reviewer"], "alice")
            self.assertEqual(journal.submit(11, amended(self.rows[11], control="D003", requirement="custom"))[0], 201)
            mapping = amended(self.rows[37], scope=cfg["scope"], reviewer="alice", identity="receiver")
            self.assertEqual(journal.submit(37, mapping)[0], 201)
            with self.assertRaises(ValueError):
                journal.submit(6, self.rows[6])
            self.assertEqual(journal.submit(6, amended(self.rows[6], evaluator="alice"))[0], 201)

    def test_more_required_witnesses_need_matching_versioned_evidence(self):
        # Rebuild event IDs for a synthetic, stricter feed header.
        header = decode(self.feed.raw)
        events = header.pop("events")
        header["version"] = 2
        header["required_witnesses"]["B006"].append("review")
        previous = None
        for index, event in enumerate(events, 1):
            del event["event_id"]
            event["previous"] = previous
            event["event_id"] = previous = digest([digest(header), index, event])
        raw = canonical(dict(header, events=events))
        feed = Feed(raw, sha256(raw).hexdigest(), "lab-a", "peer-a")
        cfg = self.doc
        cfg["feed"]["version"] = 2
        with self.assertRaises(ValueError):
            profile_for(cfg, feed)
        cfg["controls"]["B006"]["required_witnesses"].append("review")
        with closing(Journal(self.path, feed, profile=profile_for(cfg, feed))) as journal:
            evidence = dict(self.rows[1], payload=feed.reference(next(iter(feed.latest)), "RECEIVED"))
            first = journal.submit(1, evidence)[1]["receipt_sha256"]
            review = dict(amended(self.rows[2], version=2), dependencies={"IP-001": first})
            second = journal.submit(2, review)[1]["receipt_sha256"]
            coverage = dict(self.rows[9], dependencies={"IP-001": first, "IP-002": second})
            with self.assertRaises(ValueError):
                journal.submit(9, coverage)
            self.assertEqual(journal.submit(9, amended(coverage, verified=6, required=6))[0], 201)

    def test_profile_pin_required_on_restart_and_covered_by_chain(self):
        with closing(Journal(self.path, self.feed, profile=self.profile)) as journal:
            head = journal.tip
        # A reserialization is a different file, even with equivalent JSON.
        for profile in (None, profile_for(self.doc, self.feed)):
            with self.assertRaises(Conflict):
                Journal(self.path, self.feed, head, profile=profile)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE log SET source=? WHERE seq=1", ("a" * 64,))
        with self.assertRaises(Conflict):
            Journal(self.path, self.feed, head, profile=self.profile)

    def test_legacy_and_additive_migrations_preserve_history(self):
        with closing(Journal(self.path, self.feed)) as legacy:
            receipts = {n: legacy.submit(n, entry)[1]["receipt_sha256"] for n, entry in self.rows.items()}
            head = legacy.tip
        original = self.path.read_bytes()
        with self.assertRaises(Conflict):
            Journal(self.path, self.feed, head, profile=self.profile)
        migrated = migrate_profile(self.path, self.dest, self.feed, head, None, self.profile)
        self.assertEqual(self.path.read_bytes(), original)
        self.assertNotEqual(migrated, head)
        human = dict(amended(self.rows[37], identity="new-deputy", role="reviewer", kind="HUMAN"), record_id="new")
        with closing(Journal(self.dest, self.feed, migrated, profile=self.profile)) as prior:
            with self.assertRaises(ValueError):
                prior.submit(37, human)
        cfg = dict(self.doc, version=2, review_targets=["example-deputy", "new-deputy"])
        updated = profile_for(cfg, self.feed)
        new_path = self.path.with_name("v2.sqlite")
        new_head = migrate_profile(self.dest, new_path, self.feed, migrated, self.profile, updated)
        with closing(Journal(new_path, self.feed, new_head, profile=updated)) as journal:
            for n, pin in receipts.items():
                self.assertEqual(journal.read(n, pin)["record"], self.rows[n])
                self.assertEqual(journal.submit(n, self.rows[n])[0], 200)
            self.assertEqual(journal.submit(37, human)[0], 201)

    def test_copy_requires_matching_source_checkpoint_and_compatible_version(self):
        with closing(Journal(self.path, self.feed, profile=self.profile)) as journal:
            stale = journal.tip
            journal.submit(4, self.rows[4])
            current = journal.tip
        original = self.path.read_bytes()
        updated = profile_for(dict(self.doc, version=2), self.feed)
        for changes in (dict(version=1), dict(version=3), dict(scope="other"),
                        dict(review_targets=[]), dict(reviewer="other")):
            cfg = dict(self.doc, version=2)
            cfg.update(changes)
            with self.subTest(changes=changes), self.assertRaises(Conflict):
                migrate_profile(self.path, self.dest, self.feed, current, self.profile, profile_for(cfg, self.feed))
        for feed, head, old in ((self.feed, None, self.profile), (self.feed, stale, self.profile),
                                (self.feed, current, None), (sample("challenged"), current, self.profile)):
            with self.assertRaises((ValueError, Conflict)):
                migrate_profile(self.path, self.dest, feed, head, old, updated)
        self.assertFalse(self.dest.exists())
        self.dest.write_bytes(b"preserve")
        with self.assertRaises(FileExistsError):
            migrate_profile(self.path, self.dest, self.feed, current, self.profile, updated)
        self.assertEqual(self.dest.read_bytes(), b"preserve")
        self.assertEqual(self.path.read_bytes(), original)

    def test_legacy_adoption_checks_superseded_rows_too(self):
        with closing(Journal(self.path, self.feed)) as legacy:
            stale = legacy.submit(4, amended(self.rows[4], scope="other"))[1]["receipt_sha256"]
            legacy.submit(4, dict(self.rows[4], version=2, previous_sha256=stale))
            head = legacy.tip
        with self.assertRaises(ValueError):
            migrate_profile(self.path, self.dest, self.feed, head, None, self.profile)
        self.assertFalse(self.dest.exists())


if __name__ == "__main__":
    unittest.main()
