"""Coordinated closed recovery keeps source, projections and receipts together."""

from contextlib import closing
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

API = Path(__file__).resolve().parents[1] / "product/exchange/api"
sys.path.insert(0, str(API))
import custody


class ExchangeCustody(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.template = Path(temp.name) / "estate"
        cls.template.mkdir()
        state = cls.template / "api"
        install = Path(os.environ["SYNEQIS_INSTALL"]).resolve()
        cls.token = Path(temp.name) / "first.token"
        profile = custody.recipient.digest(json.loads((custody.projection.TRACK / "profile.json").read_bytes()))
        custody.store.create(state, "0"*64, profile)
        scope = ("tenant-a", "lab-a", "review-lab", ["test"], 0)
        custody.store.issue(state, "a", cls.token, 3600, scope)
        custody.store.issue(state, "b", cls.token.with_name("second.token"), 3600, scope)
        custody.store.revoke(state, "b")
        binary = install / "bin"
        pilot = cls.template / "pilot"
        subprocess.run([binary / "syneqis-track-a", "demo", "--work", pilot], check=True,
                       stdout=subprocess.DEVNULL, timeout=60)
        events = custody.projection.read_events(pilot / "inbox.sqlite", binary / "syneqis-track-a-check", profile)
        custody.store.publish(state, "test", events)
        with custody.store.transaction(state, True) as db:
            conn = custody.store.authenticate(db, cls.token.read_text().strip())
            event, = custody.store.page(db, conn, None, 1)["items"]
            receipt = {"delivery": "RECEIVED", "external_id": "sample",
                       "source_receipt_sha256": event["evidence"]["source_receipt_sha256"]}
            cls.ack = custody.store.acknowledge(db, conn, event["event_id"], receipt)
        for store in pilot.glob("*/source.sqlite"):
            with closing(sqlite3.connect(store)) as db:
                if db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0] != 0:
                    raise RuntimeError("source busy")

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.live, self.backup, self.restored = [root / n for n in ("estate", "archive", "restored")]
        # The real template includes transient callback FIFOs. A copy for negative
        # tests needs only its regular files and directory structure.
        self.live.mkdir()
        custody.scan(self.template, self.live, source=True)

    def test_round_trip_requires_separate_rotation(self):
        before = custody.scan(self.template, source=True)
        summary = custody.transfer(self.template, self.backup)
        self.assertEqual(custody.scan(self.template, source=True), before)
        self.assertEqual(custody.scan(self.backup / "estate"), before)
        self.assertFalse(any(f.is_fifo() for f in self.backup.rglob("*")))
        result = custody.transfer(self.backup, self.restored, pin=summary["manifest_sha256"])
        self.assertEqual(result["track_stores"], 1)
        self.assertEqual(result["active_connections_revoked"], 1)
        self.assertFalse(result["authority_granted"])
        recovered = custody.scan(self.restored)
        self.assertEqual(recovered["api/exchange.sqlite"], result["restored_exchange_sha256"])
        self.assertEqual(recovered, {**before, "api/exchange.sqlite": result["restored_exchange_sha256"]})
        with custody.database(self.restored / "api/exchange.sqlite") as db:
            self.assertEqual(db.execute("SELECT sum(revoked) FROM connections").fetchone(), (2,))
            self.assertEqual(db.execute("SELECT receipt_id FROM receipts").fetchone(), (self.ack["receipt_id"],))
        state = self.restored / "api"
        with custody.store.transaction(state) as db, self.assertRaises(custody.store.Problem):
            custody.store.authenticate(db, self.token.read_text().strip())
        fresh = self.restored.parent / "fresh.token"
        custody.store.issue(state, "a", fresh, 3600)
        with custody.store.transaction(state) as db:
            connection = custody.store.authenticate(db, fresh.read_text().strip())
            item, = custody.store.page(db, connection, None, 1)["items"]
            self.assertEqual(item["event_id"], self.ack["event_id"])
        self.assertEqual(custody.scan(self.backup / "estate"), before)
        with self.assertRaises(ValueError):
            custody.transfer(self.backup, self.restored, pin=summary["manifest_sha256"])

    def test_wrong_pin_modified_files_missing_items_and_forged_cut(self):
        pin = custody.transfer(self.live, self.backup)["manifest_sha256"]
        def rejected(value):
            with self.assertRaises(ValueError):
                custody.transfer(self.backup, self.restored, pin=value)
            self.assertFalse(self.restored.exists())
        rejected("0"*64)
        packet = self.backup / "estate/pilot/allow/packet-1.json"
        raw = packet.read_bytes()
        packet.unlink()
        rejected(pin)
        packet.write_bytes(raw + b" ")
        rejected(pin)
        packet.write_bytes(raw)
        manifest = self.backup / "manifest.json"
        doc = json.loads(manifest.read_bytes())
        doc["cut"]["tracks"]["pilot/outbox.sqlite"]["position"] += 1
        forged = custody.recipient.encode(doc)
        manifest.write_bytes(forged)
        rejected(custody.recipient.digest(doc))

    def test_retained_observation_must_match_source_witnesses(self):
        source = self.live / "pilot/revoked/observed.json"
        original = source.read_bytes()
        for path, replacement in [
                (("label",), "other"),
                (("scenario",), "allow"),
                (("profile",), "0"*64),
                (("facts", "incoming_request", "workspace"), "other"),
                (("facts", "scope", "tenant"), "other"),
                (("facts", "synthetic_source_review_id"), "another-review"),
                (("lifecycle", 0, "state", "attempt_cap"), 42),
                (("lifecycle", 1, "boundary"), "IN_CALLBACK")]:
            with self.subTest(path=path):
                record = json.loads(original)
                field = record
                for key in path[:-1]:
                    field = field[key]
                field[path[-1]] = replacement
                source.write_bytes(custody.recipient.encode(record))
                with self.assertRaises(ValueError):
                    custody.transfer(self.live, self.backup)
                self.assertFalse(self.backup.exists())
        source.write_bytes(original)
        self.assertEqual(custody.transfer(self.live, self.backup)["track_stores"], 1)

    def test_closed_scope_and_destination_guards(self):
        with self.assertRaises(ValueError):
            custody.transfer(self.live, self.live / "inside")
        original = self.live / "pilot/allow/packet-1.json"
        for name, create in [
            ("source.sqlite-shm", lambda p: p.touch()),
            ("source.sqlite-wal", lambda p: p.touch()),
            ("token.txt", lambda p: p.write_text("example")),
            ("original.json", lambda p: p.write_text(self.token.read_text())),
            ("other.json", lambda p: p.symlink_to(original)),
            ("expected.json", lambda p: p.hardlink_to(original)),
            ("source.sqlite", lambda p: os.mkfifo(p)),
            ("child", lambda p: p.symlink_to(original.parent, target_is_directory=True)),
        ]:
            path = self.live / name
            create(path)
            with self.assertRaises(ValueError):
                custody.transfer(self.live, self.backup)
            self.assertFalse(self.backup.exists())
            path.unlink()
        with patch.object(custody, "TOTAL_LIMIT", 1), self.assertRaises(ValueError):
            custody.transfer(self.live, self.backup)
        with patch.object(custody, "ENTRY_LIMIT", 2), self.assertRaises(ValueError):
            custody.transfer(self.live, self.backup)
        self.assertFalse(self.backup.exists())

    def test_incomplete_or_unrecognized_stores(self):
        api = self.live / "api/exchange.sqlite"
        with closing(sqlite3.connect(api)) as db:
            db.execute("PRAGMA application_id=1")
        with self.assertRaises(ValueError):
            custody.transfer(self.live, self.backup)
        shutil.copyfile(self.template / "api/exchange.sqlite", api)
        with closing(sqlite3.connect(self.live / "pilot/outbox.sqlite")) as db, db:
            db.execute("UPDATE versions SET ack=NULL WHERE subject='allow'")
        with self.assertRaises(ValueError):
            custody.transfer(self.live, self.backup)
        self.assertFalse(self.backup.exists())

    def test_api_cut_and_schedule_must_agree(self):
        api = self.live / "api/exchange.sqlite"
        with closing(sqlite3.connect(api)) as db, db:
            db.execute("UPDATE sources SET head=?", ("0"*64,))
        with self.assertRaises(ValueError):
            custody.transfer(self.live, self.backup)
        shutil.copyfile(self.template / "api/exchange.sqlite", api)
        queue = self.live / "queue"
        queue.mkdir()
        with closing(sqlite3.connect(queue / "queue.sqlite")) as db, db:
            db.executescript("""
                CREATE TABLE settings(stopped INTEGER, api_state TEXT);
                INSERT INTO settings VALUES (0,'../api');
                CREATE TABLE batches(name TEXT, pin TEXT, state TEXT);
            """)
        with self.assertRaises(ValueError):
            custody.transfer(self.live, self.backup)
        with closing(sqlite3.connect(queue / "queue.sqlite")) as db, db:
            db.execute("UPDATE settings SET stopped=1")
        self.assertEqual(custody.transfer(self.live, self.backup)["track_stores"], 1)

    def test_competing_publication_never_replaces_destination(self):
        publish = custody.publish_directory
        def race(stage, destination):
            destination.mkdir()
            publish(stage, destination)
        with patch.object(custody, "publish_directory", race), self.assertRaises(FileExistsError):
            custody.transfer(self.live, self.backup)
        self.assertEqual(list(self.backup.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
