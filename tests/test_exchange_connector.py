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
        return self.connection, dict(event_id=event_id, receipt_id=pin, delivery=request["delivery"],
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

    def test_pending_page_rejects_rollback_reorder_and_replacement_at_each_put(self):
        history = [event(case_id=digest(i)) for i in range(3)]
        for failed in range(3):
            for page_limit in (1, 2, 100):
                with self.subTest(failed=failed, page_limit=page_limit):
                    self.path = self.root / f"inbox-{failed}-{page_limit}"
                    self.server = Transport(history)
                    request = self.server.request

                    def interrupt(method, route, payload=None):
                        result = request(method, route, payload)
                        if method == "PUT" and len(self.server.receipts) == failed + 1:
                            raise ConnectionError
                        return result

                    self.server.request = interrupt
                    with self.assertRaises(ConnectionError):
                        self.pull()
                    self.server.request = request
                    self.server.receipts.clear()
                    self.server.events = history[:failed]
                    if failed:
                        recovery = self.replay()
                        self.assertEqual(recovery["replayed"], failed)
                        self.assertEqual(recovery["pending"], 3 - failed)
                        self.assertTrue(recovery["resume_poll"])
                    else:
                        with self.assertRaisesRegex(connector.RecoveryError, "IMPORT_REQUIRES_SYNC"):
                            self.replay()
                    receipts = self.server.receipts.copy()
                    replacement = event(case_id=digest(failed), source_receipt_sha256=digest("changed"))
                    for fork in (history[:failed], history[:failed] + [replacement] + history[failed+1:],
                                 history[:failed] + [event(case_id=digest("later"))] + history[failed+1:]):
                        self.server.events = fork
                        with self.assertRaisesRegex(connector.RecoveryError, "SOURCE_(BEHIND|HISTORY)"):
                            self.pull(limit=page_limit)
                        self.assertEqual(receipts, self.server.receipts)
                        checked = connector.inspect_history(self.path, "alpha")
                        self.assertLessEqual(checked["consumed"], failed)
                        self.assertEqual(checked["pending"], 3 - failed)
                    self.server.events = history
                    self.assertEqual(self.pull(limit=page_limit)["imported"], 0)
                    self.assertEqual(self.rows(), ((3, 3), 1))
                    self.assertEqual(len(self.server.receipts), 3)

    def test_pending_page_order_bound_to_existing_poll_cursor(self):
        history = [event(case_id=digest(i)) for i in range(4)]
        self.server.events = history
        self.pull(limit=1, max_pages=1)
        self.server.fail_once = True
        with self.assertRaises(ConnectionError):
            self.pull()
        saved = self._snapshot()
        self.server.receipts.clear()
        self.assertEqual(self.replay()["replayed"], 1)
        for fork in (history[:1], history[:1] + history[1:][::-1], [history[0], history[2]]):
            self.server.events = fork
            with self.assertRaises(connector.RecoveryError):
                self.pull(limit=1)
            self.assertEqual(self._snapshot(), saved)
            self.assertEqual(list(self.server.receipts), [history[0]["event_id"]])
        self.server.events = history + [event(case_id=digest("new"))]
        self.assertEqual(self.pull(limit=100, max_pages=1),
                         {"processed": 3, "imported": 0, "pages": 1, "has_more": True})
        self.assertEqual(self.pull()["imported"], 1)

    def test_any_missing_or_altered_row_blocks_both_passes_before_network(self):
        self.pull()
        intact = self.path.read_bytes()
        mutations = ["DELETE FROM inbox WHERE seq=?", "UPDATE inbox SET ack=NULL WHERE seq=?",
                     "UPDATE inbox SET case_id='x' WHERE seq=?", "UPDATE inbox SET evidence=x'03' WHERE seq=?",
                     "UPDATE inbox SET receipt=x'04' WHERE seq=?", "UPDATE inbox SET revision=5 WHERE seq=?"]
        for sql in mutations:
            for seq in (1, 2, 3):
                with self.subTest(sql=sql, seq=seq):
                    self.path.write_bytes(intact)
                    with closing(sqlite3.connect(self.path)) as db, db:
                        db.execute(sql, (seq,))
                    with patch.object(self.server, "request", side_effect=AssertionError("network access")):
                        for action in (self.replay, self.pull):
                            with self.assertRaisesRegex(connector.RecoveryError, "CHECKPOINT_MISMATCH"):
                                action(limit=1)
        self.path.write_bytes(intact)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE progress SET cursor=?", (digest(["alpha", 1]),))
        for action in (self.replay, self.pull):
            with self.assertRaisesRegex(connector.RecoveryError, "CHECKPOINT_MISMATCH"):
                action()

    def test_replay_checkpoint_is_bound_and_poll_waits_for_replay(self):
        self.pull()
        self.replay(limit=1, max_pages=1)
        with self.assertRaisesRegex(connector.RecoveryError, "REPLAY_INCOMPLETE"):
            self.pull()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE receipt_replay SET target=2")
        with self.assertRaisesRegex(connector.RecoveryError, "CHECKPOINT_MISMATCH"):
            self.replay()

    def test_unconfirmed_unknown_empty_and_unsealed_inboxes_are_distinct(self):
        self.server.events = []
        self.pull()
        self.assertEqual(self.replay(), {"replayed": 0, "pages": 0, "has_more": False})
        with self.assertRaisesRegex(connector.RecoveryError, "UNKNOWN_CONNECTION"):
            connector.replay_receipts(self.server, self.path, "beta")
        self.server.events = [self.original]
        self.server.fail_once = True
        with self.assertRaises(ConnectionError):
            self.pull()
        with self.assertRaisesRegex(connector.RecoveryError, "IMPORT_REQUIRES_SYNC"):
            self.replay()
        self.assertEqual(connector.inspect_history(self.path, "alpha")["pending"], 1)
        self.pull()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("PRAGMA user_version=0")
        saved = self.path.read_bytes()
        for action in (self.pull, self.replay):
            with self.assertRaisesRegex(connector.RecoveryError, "UNSEALED_INBOX"):
                action()
        self.assertEqual(saved, self.path.read_bytes())

    def test_inspect_is_offline_read_only_and_scoped_to_one_connection(self):
        self.pull(limit=1, max_pages=1)
        peer = Transport([self.original])
        peer.connection = "beta"
        connector.sync(peer, self.path, "beta")
        self.pull()
        original = self.path.read_bytes()
        args = ["client", "--inspect", "--connection", "alpha", "--db", str(self.path)]
        out = io.StringIO()
        with patch.object(sys, "argv", args), patch.object(connector.os, "umask"), redirect_stdout(out):
            with patch.object(connector, "Loopback", side_effect=AssertionError("network access")):
                self.assertEqual(connector.main(), 0)
        status = decode(out.getvalue().encode())
        self.assertEqual((status["imported"], status["consumed"], status["confirmed"]), (3, 3, 3))
        self.assertEqual(status["pending"], 0)
        self.assertRegex(status["checkpoint_sha256"], "^[0-9a-f]{64}$")
        self.assertEqual(connector.inspect_history(self.path, "beta")["imported"], 1)
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(self.replay(limit=1)["replayed"], 3)

    def test_invalid_recipient_decision_aborts_import_before_send(self):
        for delivery, external in (("ACCEPT", "ok"), ("REFUSED", "bad identifier"), ("RECEIVED", "")):
            with self.assertRaises(ValueError):
                self.pull(decide=lambda name, item: (delivery, external))
            self.assertFalse(self.server.receipts)
            self.assertEqual(self.rows(), ((0, 0), 0))

    def test_loopback_mixed_dispositions_survive_each_lost_reply_and_replay(self):
        import server
        import store
        import threading

        state, token = self.root / "service", self.root / "token"
        store.create(state, digest("manifest"), digest("profile"))
        store.issue(state, "alpha", token, 600, ("tenant-a", "lab-a", "review-lab", ["source"], 300))
        rows = [dict(tenant="tenant-a", workspace="lab-a", audience="review-lab",
                     source_id=label, evidence=event()["evidence"]) for label in ("first", "second")]
        store.publish(state, "source", rows)
        http = server.Exchange(state, 0, 100)
        worker = threading.Thread(target=http.serve_forever, args=(0.01,), daemon=True)
        worker.start()
        self.addCleanup(http.server_close)
        self.addCleanup(worker.join, 5)
        self.addCleanup(http.shutdown)
        self.server = connector.Loopback(token, http.server_port)
        request = self.server.request
        seen, calls = {}, []

        def interrupt(method, route, payload=None):
            response = request(method, route, payload)
            if method == "PUT":
                if route not in seen:
                    seen[route] = (payload, response)
                    raise ConnectionError
                self.assertEqual(seen[route], (payload, response))
            return response

        def decide(connection, item):
            self.assertEqual(connection, "alpha")
            calls.append(item["event_id"])
            return ("RECEIVED", "arrival-1") if len(calls) == 1 else ("REFUSED", "decline-2")

        self.server.request = interrupt
        for _ in range(2):
            with self.assertRaises(ConnectionError):
                self.pull(decide=decide)
        self.assertEqual(self.pull()["imported"], 0)
        self.assertEqual(len(calls), 2)
        self.assertEqual(self.replay()["replayed"], 2)
        self.assertEqual([decode(raw)["delivery"] for raw, _ in seen.values()], ["RECEIVED", "REFUSED"])
        self.assertEqual([decode(raw)["external_id"] for raw, _ in seen.values()], ["arrival-1", "decline-2"])
        for route, (raw, (_, ack)) in seen.items():
            self.assertIs(ack["authority_granted"], False)
            self.assertEqual(ack["partner_assessment"], "NOT_ASSESSED")
            other = "REFUSED" if ack["delivery"] == "RECEIVED" else "RECEIVED"
            with self.assertRaises(connector.Rejected) as error:
                request("PUT", route, encode(dict(decode(raw), delivery=other)))
            self.assertEqual(error.exception.status, 409)
        self.assertTrue(store.inspect(state, True)["verified"])

    def test_pinned_decisions_require_full_page_before_first_put(self):
        table = self.root / "import.json"
        first, second, third = [item["event_id"] for item in self.server.events]
        record = dict(schema="exchange/import-decisions/1", connection="alpha",
                      decisions={first: "RECEIVED", second: "REFUSED"})
        table.write_bytes(encode(record))
        with self.assertRaises(ValueError):
            connector.decision_table(table, "0"*64, "alpha")
        with self.assertRaises(ValueError):
            connector.decision_table(table, digest(record), "beta")
        with self.assertRaisesRegex(connector.RecoveryError, "DECISION_REQUIRED"):
            self.pull(decide=connector.decision_table(table, digest(record), "alpha"))
        self.assertEqual(self.rows(), ((0, 0), 0))
        self.assertFalse(self.server.receipts)
        record["decisions"][third] = "RECEIVED"
        table.write_bytes(encode(record))
        with patch.object(connector, "Loopback", return_value=self.server), patch.object(
                sys, "argv", ["client", "--connection", "alpha", "--db", str(self.path),
                              "--token-file", str(self.root / "unused"), "--decisions", str(table),
                              "--decisions-sha256", digest(record)]), patch.object(
                connector.os, "umask"), redirect_stdout(io.StringIO()):
            self.assertEqual(connector.main(), 0)
        self.assertEqual(decode(self.server.receipts[second])["delivery"], "REFUSED")
        self.assertEqual(self.replay()["replayed"], 3)

    def test_bounded_503_codes_only_and_saved_cursor_retained(self):
        from email.message import Message
        from unittest.mock import Mock

        self.pull(limit=1, max_pages=1)
        saved = self._snapshot()
        token = self.root / "token"
        token.write_text("a" * 64)
        token.chmod(0o600)
        args = ["exchange-client", "--token-file", str(token), "--db", str(self.path), "--connection", "alpha"]
        codes = ["SOURCE_REQUIRES_SYNC", "RECEIPT_REQUIRES_RECOVERY", "STORE_UNAVAILABLE"]
        cases = [(encode({"error": code}), code) for code in codes]
        cases.extend([(encode({"error": "private"}), None),
                      (encode({"error": codes[0], "extra": "private"}), None),
                      (b'{"error":"SOURCE_REQUIRES_SYNC","error":"private"}', None),
                      (encode({"error": codes[0]}) + b' ' * 300, None)])
        for raw, known in cases:
            headers = Message()
            headers["Content-Type"] = "application/json"
            headers["Retry-After"] = "5"
            headers["Content-Length"] = str(len(raw))
            response = Mock(status=503, headers=headers, getheader=headers.get, read=io.BytesIO(raw).read)
            err = io.StringIO()
            with patch.object(sys, "argv", args), patch.object(connector.os, "umask"), redirect_stderr(err):
                with patch.object(connector, "HTTPConnection") as transport:
                    transport.return_value.getresponse.return_value = response
                    self.assertEqual(connector.main(), 10)
            expected = {"http_status": 503, "retry_after": 5}
            if known:
                expected["error"] = known
            self.assertEqual(decode(err.getvalue().encode()), expected)
            self.assertEqual(self._snapshot(), saved)
