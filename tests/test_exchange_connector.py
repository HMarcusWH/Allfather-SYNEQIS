"""Loopback connector contract, lineage, import boundary and replay tests."""
from contextlib import closing, redirect_stderr, redirect_stdout
import io
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

API = Path(__file__).resolve().parents[1] / "product/exchange/api"
sys.path.insert(0, str(API))
import connector
from contract import decode, digest, encode, validate_event, validate_page, validate_receipt


def event(*, prior=None, revision=1, **overrides):
    tests = {"B006": "effective-authority/v1", "D003": "tool-binding-and-spend/v1",
             "E015": "activity-history/v1"}
    ev = dict(schema="allfather.evidence.v1", catalogue="AIUC-1-LOCAL-PILOT-1",
              change="DELIVERY", revision=revision, case_id=digest("case"),
              observed=dict(calls=1, outcome="ACCEPTED", reason="EXECUTION_ADMITTED"),
              controls={code: dict(test=test, behavior="PASS", gaps={}, sufficiency="SUFFICIENT")
                        for code, test in tests.items()},
              intake="RECEIVED", source_receipt_sha256=digest(["receipt", revision]),
              retention="UNOBSERVED", review="OPEN", reliance="UNDECIDED",
              partner_assessment="NOT_ASSESSED", authority_granted=False,
              supersedes=prior and prior["event_id"])
    ev.update(overrides)
    return dict(event_id=digest(ev), evidence=ev)


class Transport:
    """One stable synthetic connection. Simulate lost replies after acceptance."""
    def __init__(self, events):
        self.events = events
        self.receipts = {}
        self.connection = "alpha"
        self.fail_once = False
        self.wrong_digest = False

    def request(self, method, route, payload=None):
        if method == "GET":
            args = parse_qs(urlsplit(route).query)
            cursors = [digest([self.connection, n]) for n in range(len(self.events) + 1)]
            start = cursors.index(args.get("cursor", [cursors[0]])[0])
            end = min(start + int(args["limit"][0]), len(self.events))
            return self.connection, dict(items=self.events[start:end], next_cursor=cursors[end],
                                         has_more=end < len(self.events))
        event_id = route.split("/")[-2]
        request = validate_receipt(decode(payload))
        if self.receipts.setdefault(event_id, payload) != payload:
            raise AssertionError("Changed retry")
        if self.fail_once:
            self.fail_once = False
            raise ConnectionError
        pin = "0"*64 if self.wrong_digest else digest([self.connection, event_id, request])
        return self.connection, dict(event_id=event_id, receipt_id=pin, delivery="RECEIVED",
                                     partner_assessment="NOT_ASSESSED", authority_granted=False)


class Connector(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.root / "consumer.sqlite"
        self.original = event()
        self.review = event(prior=self.original, change="REVIEW", review="REVIEWED")
        self.correction = event(prior=self.review, revision=2)
        self.server = Transport([self.original, self.review, self.correction])

    def pull(self, **kw):
        return connector.sync(self.server, self.path, "alpha", **kw)

    def rows(self):
        with closing(sqlite3.connect(self.path)) as db:
            return (db.execute("SELECT count(*),count(ack) FROM inbox").fetchone(),
                    db.execute("SELECT count(*) FROM progress").fetchone()[0])

    def _snapshot(self):
        with closing(sqlite3.connect(self.path)) as db:
            return [db.execute("SELECT * FROM inbox ORDER BY seq").fetchall(),
                    db.execute("SELECT * FROM progress ORDER BY connection").fetchall()]

    def replay(self, **kw):
        return connector.replay_receipts(self.server, self.path, "alpha", **kw)

    def test_receipt_recovery_is_bounded_and_preserves_poll_cursor(self):
        self.pull()
        snapshot = self._snapshot()
        original = self.server.receipts.copy()
        self.server.receipts.clear()
        self.assertEqual(self.pull()["processed"], 0)
        self.assertFalse(self.server.receipts)
        self.assertEqual(self.replay(limit=2, max_pages=1),
                         {"replayed": 2, "pages": 1, "has_more": True})
        self.assertEqual(self.replay(limit=1), {"replayed": 1, "pages": 1, "has_more": False})
        self.assertEqual(self.server.receipts, original)
        self.assertEqual(self._snapshot(), snapshot)
        self.assertEqual(self.pull()["processed"], 0)

    def test_replay_retries_lost_reply_and_rejects_bad_commitment(self):
        self.pull()
        snapshot = self._snapshot()
        self.server.receipts.clear()
        self.server.fail_once = True
        with self.assertRaises(ConnectionError):
            self.replay()
        self.server.wrong_digest = True
        with self.assertRaises(ValueError):
            self.replay()
        self.server.wrong_digest = False
        self.assertEqual(self.replay()["replayed"], 3)
        self.assertEqual(self._snapshot(), snapshot)

    def test_replay_does_not_send_receipts_across_connection_or_history(self):
        self.pull()
        self.server.receipts.clear()
        self.server.connection = "wrong"
        with self.assertRaises(ValueError):
            self.replay()
        self.server.connection = "alpha"
        self.server.events[2] = event(prior=self.review, revision=2, source_receipt_sha256=digest("wrong"))
        with self.assertRaises(ValueError):
            self.replay()
        self.assertFalse(self.server.receipts)
        self.server.events[2] = self.correction
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE inbox SET ack=? WHERE seq=2", (b"{}",))
        with self.assertRaises(ValueError):
            self.replay()
        self.assertFalse(self.server.receipts)

    def test_replay_excludes_pending_and_new_events(self):
        self.pull(limit=2, max_pages=1)
        self.server.fail_once = True
        with self.assertRaises(ConnectionError):
            self.pull()
        self.assertEqual(self.rows(), ((3, 2), 1))
        self.server.receipts.clear()
        self.assertEqual(self.replay()["replayed"], 2)
        self.assertNotIn(self.correction["event_id"], self.server.receipts)
        self.assertEqual(self.pull()["processed"], 1)

    def test_replay_resumes_after_partial_rate_limit_with_smaller_page(self):
        self.pull()
        self.server.receipts.clear()
        request = self.server.request
        sent = []

        def limited(method, route, payload=None):
            if method == "PUT":
                sent.append(route)
                if len(sent) == 3:
                    raise connector.Rejected(429, "3")
            return request(method, route, payload)

        self.server.request = limited
        with self.assertRaises(connector.Rejected):
            self.replay()
        self.assertEqual(self.replay(limit=1)["replayed"], 1)
        self.assertEqual(sent.count(sent[0]), 1)
        self.assertEqual(sent.count(sent[1]), 1)
        self.assertEqual(sent[2], sent[3])
        self.assertEqual(self.replay(limit=1, max_pages=1)["replayed"], 1)
        self.assertEqual(self.replay(restart=True)["replayed"], 3)

    def test_cli_receipt_recovery(self):
        self.pull()
        self.server.receipts.clear()
        args = ["exchange-client", "--token-file", str(self.root / "secret"), "--db", str(self.path),
                "--connection", "alpha", "--replay-receipts", "--limit", "2", "--max-pages", "1"]
        out = io.StringIO()
        with patch.object(sys, "argv", args), patch.object(connector.os, "umask"), redirect_stdout(out):
            with patch.object(connector, "Loopback", return_value=self.server):
                self.assertEqual(connector.main(), 0)
        self.assertEqual(decode(out.getvalue().encode()), {"replayed": 2, "pages": 1, "has_more": True})
        self.assertEqual(self.replay()["replayed"], 1)

    def test_replay_requires_preexisting_inbox(self):
        with self.assertRaises(FileNotFoundError):
            self.replay()
        self.assertFalse(self.path.exists())

    def test_partial_pages_and_correction_after_review(self):
        self.assertEqual(self.pull(limit=2, max_pages=1),
                         {"processed": 2, "imported": 2, "pages": 1, "has_more": True})
        self.assertEqual(self.pull()["processed"], 1)
        self.assertEqual(self.pull()["processed"], 0)
        self.assertEqual(self.rows(), ((3, 3), 1))

    def test_lost_reply_and_reopen_with_new_page_size(self):
        self.server.fail_once = True
        with self.assertRaises(ConnectionError):
            self.pull()
        self.assertEqual(self.rows(), ((3, 0), 0))
        self.assertEqual(self.pull(limit=1), {"processed": 3, "imported": 0, "pages": 3, "has_more": False})
        self.assertEqual(self.rows(), ((3, 3), 1))
        self.assertEqual(len(self.server.receipts), 3)

    def test_partial_rate_limit_retains_ack_but_not_page_cursor(self):
        request = self.server.request
        sent = []

        def limited(method, route, payload=None):
            if method == "PUT":
                sent.append(route)
                if len(sent) == 2:
                    raise connector.Rejected(429, "3")
            return request(method, route, payload)

        self.server.request = limited
        with self.assertRaises(connector.Rejected):
            self.pull()
        self.assertEqual(self.rows(), ((3, 1), 0))
        self.assertEqual(self.pull()["imported"], 0)
        self.assertEqual(sent.count(sent[0]), 1)
        self.assertEqual(sent[1], sent[2])
        self.assertEqual(self.rows(), ((3, 3), 1))

    def test_wrong_ack_does_not_checkpoint(self):
        self.server.wrong_digest = True
        with self.assertRaises(ValueError):
            self.pull()
        self.assertEqual(self.rows(), ((3, 0), 0))
        self.server.wrong_digest = False
        self.assertEqual(self.pull()["imported"], 0)
        self.assertEqual(self.rows(), ((3, 3), 1))

    def test_changed_observation_or_broken_ancestry_aborts_entire_page(self):
        wrong = event(prior=self.review, change="RELIANCE", review="REVIEWED",
                      reliance="LOCAL_REVIEW_ONLY", source_receipt_sha256=digest("replacement"))
        for last in (wrong, event(prior=self.original, revision=2), event(prior=self.review, revision=3),
                     event(prior=self.review, revision=2, case_id=digest("other"))):
            self.server.events = [self.original, self.review, last]
            with self.assertRaises(ValueError):
                self.pull()
            self.assertEqual(self.rows(), ((0, 0), 0))
            self.assertFalse(self.server.receipts)

    def test_mismatched_response_connection(self):
        self.server.connection = "beta"
        with self.assertRaises(ValueError):
            self.pull()
        self.assertEqual(self.rows(), ((0, 0), 0))

    def test_stale_poll_cannot_regress_cursor(self):
        original = self.server.request

        def race(*args):
            response = original(*args)
            if args[0] == "GET":
                self.server.request = original
                self.pull()
            return response

        self.server.request = race
        with self.assertRaises(ValueError):
            self.pull(limit=1)
        self.assertEqual(self.pull()["processed"], 0)
        self.assertEqual(self.rows(), ((3, 3), 1))

    def test_closed_contract_and_exact_types(self):
        altered = event()
        altered["evidence"]["case_id"] = digest("changed")
        for item in (altered, event(revision=True), event(authority_granted=0), event(extra="value"),
                     event(intake="PENDING"), event(controls={}), event(partner_assessment="APPROVED")):
            with self.assertRaises(ValueError):
                validate_event(item)
        for entries in ([], [self.original, self.original]):
            with self.assertRaises(ValueError):
                validate_page(dict(items=entries, next_cursor=digest("cursor"), has_more=True))
        for raw in (b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":0.0}'):
            with self.assertRaises(ValueError):
                decode(raw)

    def test_observer_gap_is_unknown_not_zero(self):
        ev = self.original["evidence"]
        ev["observed"]["calls"] = None
        ev["intake"] = "PENDING"
        for c in ev["controls"].values():
            c.update(gaps={"observer": "WITHHELD"}, behavior="UNKNOWN", sufficiency="INCOMPLETE")
        validate_event(dict(event_id=digest(ev), evidence=ev))
        ev["observed"]["calls"] = 0
        with self.assertRaises(ValueError):
            validate_event(dict(event_id=digest(ev), evidence=ev))

    def test_public_credentials_or_database_rejected(self):
        token = self.root / "token"
        token.write_text("a"*64+"\n")
        token.chmod(0o644)
        with self.assertRaises(ValueError):
            connector._token(token)
        token.chmod(0o600)
        self.assertEqual(connector._token(token), "a"*64)
        self.path.touch()
        self.path.chmod(0o644)
        with self.assertRaises(ValueError):
            self.pull()

    def test_cli_redacts_error_and_preserves_retry_delay(self):
        args = ["exchange-client", "--token-file", str(self.root / "secret"), "--db", str(self.path),
                "--connection", "alpha"]
        out, err = io.StringIO(), io.StringIO()
        with patch.object(sys, "argv", args), patch.object(connector.os, "umask"), redirect_stdout(out), redirect_stderr(err):
            with patch.object(connector.Loopback, "request", side_effect=connector.Rejected(429, "10")):
                self.assertEqual(connector.main(), 10)
            with patch.object(connector.Loopback, "request", side_effect=ValueError("private payload")):
                self.assertEqual(connector.main(), 20)
        self.assertEqual(out.getvalue(), "")
        self.assertNotIn("private", err.getvalue())
        self.assertNotIn("secret", err.getvalue())
        self.assertEqual(decode(err.getvalue().splitlines()[0].encode()), {"http_status": 429, "retry_after": 10})
