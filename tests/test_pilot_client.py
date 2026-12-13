"""Exercise the installed client and server, including restart and interrupted returns."""
from contextlib import contextmanager
from pathlib import Path
import json
import os
import secrets
import select
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest

import test_pilot_server as fixture
from contract import digest, encode
import pilot_client as client

BIN = Path(os.environ["SYNEQIS_INSTALL"]) / "bin" if "SYNEQIS_INSTALL" in os.environ else None
CLIENT = BIN / "syneqis-pilot-client" if BIN else fixture.API / "pilot_client.py"
SERVER = BIN / "syneqis-pilot-server" if BIN else fixture.API / "pilot_server.py"


class RoundTrip(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.feed = fixture.fixture()
        self.file = self.root / "feed"
        self.mapping = self.root / "mapping"
        self.state = self.root / "service"
        self.db = self.root / "client.sqlite"
        self.plan = client.pilot.example(self.feed, "2000-01-01T00:00:00.000Z", "loopback-feed-v2")
        self.mapping.write_bytes(encode(self.plan))
        self.intake, self.reviewer = self.root / "intake", self.root / "reviewer"
        for token in (self.intake, self.reviewer):
            token.write_text(secrets.token_hex(32) + "\n")
            token.chmod(0o600)
        self.review = ["--execution", digest("demo"), "--target", "fictional-e015",
                       "--disposition", "ADVERSE"]

    @contextmanager
    def serving(self):
        self.file.write_bytes(encode(self.feed))
        self.common = ["--recipient", "peer-a", "--workspace", "lab-a", "--feed-sha256", digest(self.feed),
                       "--mapping", self.mapping, "--mapping-sha256", digest(self.plan)]
        cmd = [sys.executable, "-IB", SERVER, "serve", "--port", "0", "--state", self.state, "--feed",
               self.file, "--intake-token", self.intake, "--reviewer-token", self.reviewer, *self.common]
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
            try:
                self.assertTrue(select.select([process.stdout], [], [], 10)[0])
                line = process.stdout.readline()
                if not line:
                    self.fail(process.stderr.read(500))
                self.port = json.loads(line)["port"]
                yield
            finally:
                process.terminate()
                process.wait(5)

    def call(self, action, *extra, token=None, error=False):
        args = [sys.executable, "-IB", CLIENT, action, "--db", self.db, *self.common, *extra]
        if action != "inspect":
            key = token or (self.reviewer if action == "review" else self.intake)
            args.extend(["--port", str(self.port), "--token-file", key])
        result = subprocess.run(args, capture_output=True, timeout=20)
        for key in (self.intake, self.reviewer):
            self.assertNotIn(key.read_bytes().strip(), result.stdout + result.stderr)
        self.assertEqual(result.returncode, 20 if error else 0, result.stderr[:400])
        if error:
            self.assertFalse(result.stdout)
            self.assertNotIn(b"Traceback", result.stderr)
            return
        doc = json.loads(result.stdout)
        self.assertEqual(doc["partner_assessment"], "NOT_ASSESSED")
        self.assertIs(doc["authority_granted"], False)
        return doc

    def test_history_held_after_challenge_until_fresh_review(self):
        with self.serving():
            self.call("sync", token=self.reviewer, error=True)
            first = self.call("sync")
            self.assertEqual((first["confirmed"], first["held"]), (3, 0))
            self.call("review", *self.review, token=self.intake, error=True)
            reply = self.call("review", *self.review, "--checkpoint-sha256", first["checkpoint_sha256"])
            self.assertEqual(reply["comparisons"][-1]["declaration"]["disposition"], "ADVERSE")
            self.assertEqual(reply["checkpoint_sha256"], self.call("review", *self.review)["checkpoint_sha256"])
            self.call("review", *self.review[:-1], "SUPPORTED", error=True)
            self.call("sync", "--checkpoint-sha256", first["checkpoint_sha256"], error=True)
        self.assertFalse(self.call("inspect")["online_check"])
        fixture.append(self.feed, "CHALLENGED")
        with self.serving():
            self.call("review", *self.review, error=True)
            challenged = self.call("sync")
            self.assertEqual((challenged["held"], challenged["earlier_declarations"]), (3, 1))
            self.assertTrue(all("declaration" not in r for r in challenged["comparisons"]))
            self.call("review", *self.review, error=True)
        for change in ("DELIVERY", "REGISTERED", "REVIEWED"):
            fixture.append(self.feed, change)
        with self.serving():
            new = self.call("sync")
            self.assertEqual((new["executions"], new["confirmed"], new["held"]), (1, 7, 0))
            self.assertTrue(all("declaration" not in r for r in new["comparisons"]))
            self.call("review", *self.review[:-1], "UNKNOWN")

    def test_terminal_refusal_preserved_across_retry_and_multiple_cases(self):
        for action in ("DELIVERY", "REGISTERED", "REVIEWED"):
            fixture.append(self.feed, action, case="alias")
        with self.serving():
            self.call("sync", "--refuse-event", digest("other"), error=True)
            result = self.call("sync", "--refuse-event", self.feed["events"][0]["event_id"])
            self.assertEqual((result["confirmed"], result["held"], result["executions"]), (6, 3, 1))
            self.assertEqual(self.call("sync")["refused"], 1)
            self.call("sync", "--refuse-event", self.feed["events"][1]["event_id"], error=True)
            self.call("review", *self.review, error=True)

    def test_both_lost_replies_recover_and_history_loss_stops_sync(self):
        with self.serving():
            args = SimpleNamespace(action="sync", db=self.db, feed_sha256=digest(self.feed),
                                   mapping=self.mapping, mapping_sha256=digest(self.plan),
                                   workspace="lab-a", recipient="peer-a", refuse_event=[],
                                   checkpoint_sha256=None, token_file=self.intake, port=self.port)
            def lose_one():
                transport = client.Transport(args)
                original = transport.send

                def lost(*params):
                    original(*params)
                    raise ConnectionError("lost")
                transport.send = lost
                with self.assertRaises(ConnectionError):
                    client.run(args, transport)
            lose_one()
            pending = self.call("inspect")
            self.assertEqual((pending["pending"], pending["held"]), (3, 3))
            self.assertTrue(all("PENDING_RECEIPTS" in r["holds"] for r in pending["comparisons"]))
            self.assertEqual(self.call("sync")["pending"], 0)
            args.action, args.token_file = "review", self.reviewer
            args.target, args.execution, args.disposition = self.review[3], self.review[1], self.review[5]
            lose_one()
            self.assertEqual(self.call("inspect")["unconfirmed_declarations"], 1)
            self.assertEqual(self.call("review", *self.review)["unconfirmed_declarations"], 0)
            self.db.rename(self.root / "old")
            self.call("sync", error=True)
        self.state.rename(self.root / "preserved")
        (self.root / "old").replace(self.db)
        with self.serving():
            self.call("sync", error=True)
            with sqlite3.connect(self.db) as db:
                db.execute("UPDATE inbox SET confirmed=0")
            db.close()
            self.call("inspect", error=True)
            self.call("sync", error=True)

    def test_track_a_source_through_correction_and_refusal(self):
        import test_governed_feed as governed
        channel = governed.GovernedFeed()
        self.addCleanup(channel.doCleanups)
        channel.setUp()
        original = channel.prepare()

        def publish(name):
            self.feed = json.loads(channel.publish(name)[1].read_bytes())

        publish("reviewed")
        self.plan = client.pilot.example(self.feed, "2000-01-01T00:00:00.000Z", "loopback-feed-v2")
        self.mapping.write_bytes(encode(self.plan))
        with self.serving():
            rows = self.call("sync")["comparisons"]
            self.review[1] = rows[0]["execution"]
            self.call("review", *self.review)
        source = channel.source
        source.govern("reviewer", "CHALLENGED", governed.fixture.profiles.digest(channel.review))
        publish("challenged")
        with self.serving():
            self.assertTrue(all("CHALLENGED" in r["holds"] for r in self.call("sync")["comparisons"]))
        source.command("project", "--id", "one", "--revision", "2", "--previous", original["intent"],
                       "--anchor-sha256", original["anchors"], "--withhold", "observer")
        source.command("deliver")
        publish("corrected")
        with self.serving():
            result = self.call("sync", "--refuse-event", self.feed["events"][-1]["event_id"])
            self.assertEqual((result["confirmed"], result["refused"], result["held"]), (5, 1, 3))
            self.assertTrue(all("INCOMPLETE" in r["holds"] for r in result["comparisons"]))
            self.call("review", *self.review, error=True)

    def test_lost_review_across_append_and_restoration_without_review(self):
        with self.serving():
            self.call("sync")
        before = self.root / "earlier"
        shutil.copytree(self.state, before)
        with self.serving():
            args = SimpleNamespace(action="review", db=self.db, feed_sha256=digest(self.feed),
                                   mapping=self.mapping, mapping_sha256=digest(self.plan),
                                   workspace="lab-a", recipient="peer-a", target=self.review[3],
                                   execution=self.review[1], disposition=self.review[5],
                                   checkpoint_sha256=None, token_file=self.reviewer, port=self.port)
            transport = client.Transport(args)
            send = transport.send

            def interrupted(*params):
                send(*params)
                raise ConnectionError

            transport.send = interrupted
            with self.assertRaises(ConnectionError):
                client.run(args, transport)
        fixture.append(self.feed, "CHALLENGED")
        with self.serving():
            current = self.call("sync")
            self.assertEqual((current["earlier_declarations"], current["unconfirmed_declarations"]), (1, 0))
        self.state.rename(self.root / "latest")
        before.rename(self.state)
        # Even restoring all receipts cannot repair a missing earlier review.
        with self.serving():
            transport = client.Transport(SimpleNamespace(port=self.port, action="sync", token_file=self.intake,
                feed_sha256=digest(self.feed), mapping_sha256=digest(self.plan)))
            last = self.feed["events"][-1]
            transport.send("/v2/evidence/" + last["event_id"] + "/receipt",
                           client.wire.receipt(self.feed, last, "RECEIVED"))
        fixture.append(self.feed, "DELIVERY")
        with self.serving():
            self.call("sync", error=True)
