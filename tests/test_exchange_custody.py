"""Coordinated closed recovery keeps source, projections and receipts together."""

from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import shutil
import runpy
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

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
        # A stopped bit on a partial imitation of the queue is insufficient.
        with self.assertRaises(ValueError):
            custody.transfer(self.live, self.backup)
        shutil.rmtree(queue)
        worker = runpy.run_path(str(custody.WORKER))
        worker["init"](queue, api.parent, **{k: v[0] for k, v in worker["LIMITS"].items()})
        with closing(sqlite3.connect(queue / "queue.sqlite")) as db, db:
            db.execute("UPDATE settings SET stopped=1")
        self.assertEqual(custody.transfer(self.live, self.backup)["track_stores"], 1)

    def test_client_and_server_cuts_and_missing_required_consumer(self):
        state = self.live / "api"
        client = self.live / "reader.sqlite"
        self.live.chmod(0o700)
        peer = self.live.parent / "reader.token"
        scope = ("tenant-a", "lab-a", "review-lab", ["test"], 0)
        custody.store.issue(state, "reader", peer, 3600, scope)
        with custody.database(state / "exchange.sqlite") as db:
            profile, = db.execute("SELECT profile FROM metadata").fetchone()
        checker = Path(os.environ["SYNEQIS_INSTALL"]) / "bin/syneqis-track-a-check"
        rows = custody.projection.read_events(self.live / "pilot/inbox.sqlite", checker, profile)
        custody.store.publish(state, "test", rows)
        prior = self.live.parent / "prior"
        shutil.copyfile(state / "exchange.sqlite", prior)
        class LocalService:
            lose_reply = True

            def request(self, method, route, payload=None):
                with custody.store.transaction(state, method == "PUT") as db:
                    conn = custody.store.authenticate(db, peer.read_text().strip())
                    if method == "GET":
                        args = parse_qs(urlsplit(route).query)
                        return "reader", custody.store.page(db, conn, args.get("cursor", [None])[0],
                                                           int(args["limit"][0]))
                    ack = custody.store.acknowledge(db, conn, route.split("/")[-2],
                                                    custody.store.decode(payload))
                if self.lose_reply:
                    raise ConnectionError
                return "reader", ack

        def refused():
            with self.assertRaises(ValueError):
                custody.transfer(self.live, self.backup, required_clients=["reader"])
            self.assertFalse(self.backup.exists())

        refused()
        service = LocalService()
        with self.assertRaises(ConnectionError):
            custody.connector.sync(service, client, "reader")
        refused()  # server receipt ahead of the confirmed consumer prefix
        service.lose_reply = False
        custody.connector.sync(service, client, "reader")
        current = self.live.parent / "current"
        shutil.copyfile(state / "exchange.sqlite", current)
        shutil.copyfile(prior, state / "exchange.sqlite")
        refused()  # consumer ahead of the restored service
        shutil.copyfile(current, state / "exchange.sqlite")
        copy = self.live.parent / "intact"
        shutil.copyfile(client, copy)
        with closing(sqlite3.connect(client)) as db, db:
            db.execute("DELETE FROM inbox WHERE seq=(SELECT MAX(seq) FROM inbox)")
        refused()
        shutil.copyfile(copy, client)
        summary = custody.transfer(self.live, self.backup, required_clients=["reader"])
        self.assertEqual(summary["client_stores"], 1)
        recovered = custody.transfer(self.backup, self.restored, pin=summary["manifest_sha256"],
                                     required_clients=["reader"])
        self.assertEqual(recovered["client_stores"], 1)
        self.assertEqual(client.read_bytes(), (self.restored / client.name).read_bytes())

    def test_detached_n22_snapshot_is_exercised_in_the_same_cut(self):
        install = Path(os.environ["SYNEQIS_INSTALL"]).resolve()
        binary = install / "bin"

        def command(*args):
            return json.loads(subprocess.check_output(args, timeout=90))

        # Select an actual local installation, distinct from the zero-pin unit fixture.
        state = self.live / "api"
        shutil.rmtree(state)
        manifest = hashlib.sha256((install / "install-manifest.json").read_bytes()).hexdigest()
        api = binary / "syneqis-exchange-api"
        command(api, "init", "--state", state, "--manifest-sha256", manifest)
        command(api, "authorize", "--state", state, "--connection", "reader",
                "--tenant", "tenant-a", "--workspace", "lab-a", "--audience", "review-lab",
                "--source", "test", "--token-file", self.live.parent / "token")
        command(api, "sync", "--state", state, "--source", "test", "--inbox", self.live / "pilot/inbox.sqlite")
        fixture = self.live.parent / "demo"
        demo = command(binary / "syneqis-cli", "adaptation-demo", "--out", fixture)
        source = fixture / "authority.sqlite3"
        with closing(sqlite3.connect(source)) as db:
            seq, tip = db.execute("SELECT seq,digest FROM record_ledger ORDER BY seq DESC LIMIT 1").fetchone()
        checkpoint = self.live.parent / "checkpoint.json"
        checkpoint.write_bytes(custody.recipient.encode({"schema": "syneqis-authority-recovery-checkpoint/v1",
            "scope": {"source_system": "demo", "tenant": "synthetic", "workspace": "council-lab"},
            "slot": "briefing", "selection_head_sha256": demo["rollback_sha256"],
            "decision_sequence": seq, "decision_tip_sha256": tip.hex()}))
        captured = command(binary / "syneqis-authority-recovery", "snapshot", "--install", install,
                           "--manifest-sha256", manifest, "--database", source, "--checkpoint", checkpoint,
                           "--checkpoint-sha256", hashlib.sha256(checkpoint.read_bytes()).hexdigest(),
                           "--out", self.live / "authority")
        pin = captured["receipt_sha256"]
        for wrong in (None, "0" * 64):
            with self.assertRaises(ValueError):
                custody.transfer(self.live, self.backup, authority_pin=wrong)
            self.assertFalse(self.backup.exists())
        receipt = custody.transfer(self.live, self.backup, authority_pin=pin)
        self.assertEqual(receipt["authority"]["snapshot_sha256"], captured["snapshot_sha256"])
        with self.assertRaises(ValueError):
            custody.transfer(self.backup, self.restored, pin=receipt["manifest_sha256"], authority_pin="0" * 64)
        self.assertFalse(self.restored.exists())
        replay = custody.transfer(self.backup, self.restored, pin=receipt["manifest_sha256"], authority_pin=pin)
        self.assertEqual(receipt["authority"], replay["authority"])
        self.assertFalse(any(self.restored.rglob("authority.sqlite3")))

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
