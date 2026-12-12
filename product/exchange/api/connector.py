#!/usr/bin/env python3
"""Pull a bounded number of synthetic evidence pages and confirm durable import."""
import argparse
from contextlib import closing
from http.client import HTTPConnection, HTTPException
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
from urllib.parse import urlencode

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE.parent / "share/syneqis/exchange-api" if HERE.name == "bin" else HERE))
from contract import decode, digest, encode, require, validate_ack, validate_event, validate_page, validate_transition


def _private(info):
    require(info.st_uid == os.geteuid() and info.st_mode & 0o077 == 0)
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)


def _token(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as file:
        _private(os.fstat(file.fileno()))
        data = file.read(66)
    require(re.fullmatch(b"[0-9a-f]{64}\n?", data))
    return data[:64].decode("ascii")


class Rejected(Exception):
    """Report only status and a bounded retry delay, never HTTP response content."""
    def __init__(self, status, delay):
        self.status = status
        self.retry_after = int(delay) if re.fullmatch("[0-9]{1,6}", delay or "") else None
        super().__init__("Exchange request declined")


class Loopback:
    """One direct local request per call, without proxies or redirects."""
    def __init__(self, token_file, port=8787):
        require(type(port) is int and 1 <= port <= 65535)
        self.token_file = token_file
        self.port = port

    def request(self, method, route, payload=None):
        headers = {"Authorization": "Bearer " + _token(self.token_file), "Accept": "application/json",
                   "Host": f"127.0.0.1:{self.port}"}
        if payload is not None:
            headers["Content-Type"] = "application/json"
        with closing(HTTPConnection("127.0.0.1", self.port, timeout=10)) as client:
            client.request(method, route, body=payload, headers=headers)
            response = client.getresponse()
            if response.status != 200:
                raise Rejected(response.status, response.getheader("Retry-After"))
            require(response.headers.get_content_type() == "application/json")
            limit = 512 * 1024 if method == "GET" else 2048
            raw = response.read(limit + 1)
            require(len(raw) <= limit)
            if response.getheader("Content-Length") is not None:
                require(response.getheader("Content-Length") == str(len(raw)))
            return response.getheader("X-Allfather-Connection"), decode(raw)


def _open(path, *, existing=False):
    parent = path.parent.lstat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.geteuid() and parent.st_mode & 0o077 == 0)
    fd = os.open(path, (0 if existing else os.O_CREAT) | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        _private(os.fstat(fd))
    finally:
        os.close(fd)
    for suffix in ("-journal", "-wal", "-shm"):
        try:
            _private(Path(str(path) + suffix).lstat())
        except FileNotFoundError:
            pass
    return sqlite3.connect(path.resolve(strict=True).as_uri() + "?mode=rw", uri=True, timeout=5)


def _initialize(db, *, existing=False):
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA synchronous=FULL")
    with db:
        db.execute("BEGIN IMMEDIATE")
        app, = db.execute("PRAGMA application_id").fetchone()
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
        if app == 0 and not tables and not existing:
            db.execute("PRAGMA application_id=0x53594331")
            db.execute("""CREATE TABLE inbox(
                seq INTEGER PRIMARY KEY, connection TEXT NOT NULL, event_id TEXT NOT NULL,
                case_id TEXT NOT NULL, revision INTEGER NOT NULL, evidence BLOB NOT NULL,
                ack BLOB, UNIQUE(connection,event_id)) STRICT""")
            db.execute("CREATE INDEX case_history ON inbox(connection,case_id,revision,seq)")
            db.execute("CREATE TABLE progress(connection TEXT PRIMARY KEY, cursor TEXT NOT NULL) STRICT")
        else:
            require(app == 0x53594331 and tables - {"receipt_replay"} == {"inbox", "progress"})
        if existing:
            db.execute("""CREATE TABLE IF NOT EXISTS receipt_replay(
                connection TEXT PRIMARY KEY, cursor TEXT, completed INTEGER NOT NULL,
                confirmed INTEGER NOT NULL, target INTEGER NOT NULL) STRICT""")


def _cursor(db, connection):
    row = db.execute("SELECT cursor FROM progress WHERE connection=?", (connection,)).fetchone()
    if row is not None:
        require(re.fullmatch("[0-9a-f]{64}", row[0]))
        return row[0]
    return None


def _decision(db, connection, previous):
    """A challenge or review withdrawal can mask a prior owner decision."""
    state = previous["reliance"]
    if state == "UNDECIDED":
        return None
    if state in ("LOCAL_REVIEW_ONLY", "REASSESS"):
        return "LOCAL_REVIEW_ONLY"
    if state == "WITHDRAWN" and previous["review"] != "WITHDRAWN":
        return "WITHDRAWN"
    case, rev = previous["case_id"], previous["revision"]
    expected = digest(previous)
    for event_id, raw in db.execute("""SELECT event_id,evidence FROM inbox
            WHERE connection=? AND case_id=? AND revision=? ORDER BY seq DESC""", (connection, case, rev)):
        ev = decode(raw)
        validate_event({"event_id": event_id, "evidence": ev})
        require(event_id == expected and ev["case_id"] == case and ev["revision"] == rev)
        if ev["change"] == "RELIANCE":
            return ev["reliance"]
        if ev["change"] == "DELIVERY":
            return None
        expected = ev["supersedes"]
    raise ValueError("Incomplete decision history")


def _import(db, connection, item):
    event, ev = item["event_id"], item["evidence"]
    raw = encode(ev)
    stored = db.execute("SELECT evidence FROM inbox WHERE connection=? AND event_id=?",
                        (connection, event)).fetchone()
    if stored:
        require(stored[0] == raw)
        return 0
    case, rev = ev["case_id"], ev["revision"]
    delivery = ev["change"] == "DELIVERY"
    latest, = db.execute("SELECT coalesce(max(revision),0) FROM inbox WHERE connection=? AND case_id=?",
                         (connection, case)).fetchone()
    require(rev == (latest + 1 if delivery else latest))
    prior = db.execute("""SELECT event_id,evidence FROM inbox WHERE connection=? AND case_id=? AND revision=?
                          ORDER BY seq DESC LIMIT 1""", (connection, case, rev-1 if delivery else rev)).fetchone()
    if prior is None:
        require(delivery and rev == 1 and ev["supersedes"] is None)
    else:
        previous = decode(prior[1])
        validate_event({"event_id": prior[0], "evidence": previous})
        require(previous["case_id"] == case and previous["revision"] == (rev-1 if delivery else rev))
        require(ev["supersedes"] == prior[0])
        if not delivery:
            validate_transition(previous, ev, _decision(db, connection, previous))
    db.execute("INSERT INTO inbox(connection,event_id,case_id,revision,evidence) VALUES(?,?,?,?,?)",
               (connection, event, case, rev, raw))
    return 1


def _receipt(connection, item):
    event = item["event_id"]
    receipt = {"delivery": "RECEIVED", "external_id": event,
               "source_receipt_sha256": item["evidence"]["source_receipt_sha256"]}
    expected = encode({"event_id": event, "receipt_id": digest([connection, event, receipt]),
                       "delivery": "RECEIVED", "partner_assessment": "NOT_ASSESSED", "authority_granted": False})
    return encode(receipt), expected


def _send(transport, connection, event, body, expected):
    name, ack = transport.request("PUT", f"/v1/evidence/{event}/receipt", body)
    require(name == connection and encode(validate_ack(ack)) == expected)


def _confirm(db, transport, connection, item, cursor):
    event = item["event_id"]
    body, expected = _receipt(connection, item)
    row = db.execute("SELECT ack FROM inbox WHERE connection=? AND event_id=?", (connection, event)).fetchone()
    require(row is not None)
    if row[0] is not None:
        require(row[0] == expected)
        return
    _send(transport, connection, event, body, expected)
    with db:
        db.execute("BEGIN IMMEDIATE")
        require(_cursor(db, connection) == cursor)
        result = db.execute("""UPDATE inbox SET ack=? WHERE connection=? AND event_id=?
                               AND (ack IS NULL OR ack=?)""", (expected, connection, event, expected))
        require(result.rowcount == 1)


def _bounds(connection, limit, max_pages):
    require(isinstance(connection, str) and re.fullmatch("[a-z][a-z0-9-]{0,47}", connection))
    require(type(limit) is int and 1 <= limit <= 100 and type(max_pages) is int and 1 <= max_pages <= 256)


def _page(transport, connection, cursor, limit):
    query = {"limit": limit}
    if cursor:
        query["cursor"] = cursor
    name, page = transport.request("GET", "/v1/evidence?" + urlencode(query))
    require(name == connection)
    validate_page(page)
    require(len(page["items"]) <= limit)
    if cursor:
        require(bool(page["items"]) == (page["next_cursor"] != cursor))
    return page


def sync(transport, database, connection, *, limit=20, max_pages=64):
    """Import before confirming. Advance the cursor only after every verified response."""
    _bounds(connection, limit, max_pages)
    with closing(_open(Path(database))) as db:
        _initialize(db)
        cursor = _cursor(db, connection)
        processed = imported = 0
        for pages in range(1, max_pages + 1):
            page = _page(transport, connection, cursor, limit)
            items = page["items"]
            with db:
                db.execute("BEGIN IMMEDIATE")
                require(_cursor(db, connection) == cursor)
                for item in items:
                    imported += _import(db, connection, item)
            # Even a failed or uncertain PUT leaves a durable inbox row and the
            # old cursor. Retrying uses the same event ID and identical body.
            # Keep each verified acknowledgement, so rate-limited retries can
            # progress even when a full page exceeds one request budget.
            for item in items:
                _confirm(db, transport, connection, item, cursor)
            with db:
                db.execute("BEGIN IMMEDIATE")
                require(_cursor(db, connection) == cursor)
                cursor = page["next_cursor"]
                db.execute("""INSERT INTO progress VALUES (?,?)
                              ON CONFLICT(connection) DO UPDATE SET cursor=excluded.cursor""", (connection, cursor))
            processed += len(items)
            if not page["has_more"]:
                break
        return {"processed": processed, "imported": imported, "pages": pages, "has_more": page["has_more"]}


def _replay_position(db, connection):
    return db.execute("""SELECT cursor,completed,confirmed,target FROM receipt_replay
                         WHERE connection=?""", (connection,)).fetchone()


def replay_receipts(transport, database, connection, *, limit=20, max_pages=64, restart=False):
    """Restore the server's receipt prefix without changing the saved inbox or poll cursor."""
    _bounds(connection, limit, max_pages)
    with closing(_open(Path(database), existing=True)) as db:
        _initialize(db, existing=True)
        with db:
            db.execute("BEGIN IMMEDIATE")
            if restart:
                db.execute("DELETE FROM receipt_replay WHERE connection=?", (connection,))
            position = _replay_position(db, connection)
            if not position:
                target, = db.execute("""SELECT max(seq) FROM inbox WHERE connection=?
                                        AND ack IS NOT NULL""", (connection,)).fetchone()
                if target is None:
                    require(_cursor(db, connection) is not None)
                    return {"replayed": 0, "pages": 0, "has_more": False}
                position = (None, 0, 0, target)
                db.execute("INSERT INTO receipt_replay VALUES (?,?,?,?,?)", (connection, *position))
        cursor, completed, confirmed, target = position
        require(0 <= completed <= confirmed <= target and completed < target)
        require(cursor is None if completed == 0 else re.fullmatch("[0-9a-f]{64}", cursor or ""))
        replayed = 0
        for pages in range(1, max_pages + 1):
            # A restored server must expose the same authorized events in order.
            # Never transfer stored bytes to a different connection or a fork.
            rows = db.execute("""SELECT seq,event_id,case_id,revision,evidence,ack FROM inbox
                                 WHERE connection=? AND seq>? AND seq<=? ORDER BY seq LIMIT ?""",
                              (connection, completed, target, limit)).fetchall()
            require(rows and (len(rows) == limit or rows[-1][0] == target))
            page = _page(transport, connection, cursor, len(rows))
            require(len(page["items"]) == len(rows) and (rows[-1][0] == target or page["has_more"]))
            pending = []
            for item, (seq, event, case, rev, raw, ack) in zip(page["items"], rows, strict=True):
                ev = item["evidence"]
                require(item["event_id"] == event and ev["case_id"] == case and
                        ev["revision"] == rev and encode(ev) == raw)
                body, expected = _receipt(connection, item)
                require(ack == expected)
                if seq > confirmed:
                    pending.append((seq, event, body, expected))
            for seq, event, body, expected in pending:
                _send(transport, connection, event, body, expected)
                with db:
                    db.execute("BEGIN IMMEDIATE")
                    require(_replay_position(db, connection) == position)
                    db.execute("UPDATE receipt_replay SET confirmed=? WHERE connection=?", (seq, connection))
                    confirmed = seq
                    position = (cursor, completed, confirmed, target)
                replayed += 1
            cursor, completed = page["next_cursor"], rows[-1][0]
            with db:
                db.execute("BEGIN IMMEDIATE")
                require(_replay_position(db, connection) == position)
                if completed == target:
                    db.execute("DELETE FROM receipt_replay WHERE connection=?", (connection,))
                    break
                db.execute("UPDATE receipt_replay SET cursor=?,completed=? WHERE connection=?",
                           (cursor, completed, connection))
                position = (cursor, completed, confirmed, target)
        return {"replayed": replayed, "pages": pages, "has_more": completed < target}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--connection", required=True)
    parser.add_argument("--token-file", type=Path, required=True)
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--limit", type=int, default=20)
    parser.add_argument("--max-pages", type=int, default=64)
    parser.add_argument("--replay-receipts", action="store_true", help="restore previously confirmed receipts")
    parser.add_argument("--restart-replay", action="store_true", help="restart an incomplete recovery pass")
    args = parser.parse_args()
    if args.restart_replay and not args.replay_receipts:
        parser.error("--restart-replay requires --replay-receipts")
    os.umask(0o077)
    try:
        require(args.token_file.resolve() not in {Path(str(args.db.resolve()) + suffix)
                                                 for suffix in ("", "-journal", "-shm", "-wal")})
        client = Loopback(args.token_file, args.port)
        if args.replay_receipts:
            result = replay_receipts(client, args.db, args.connection, limit=args.limit,
                                     max_pages=args.max_pages, restart=args.restart_replay)
        else:
            result = sync(client, args.db, args.connection, limit=args.limit, max_pages=args.max_pages)
    except Rejected as exc:
        print(json.dumps({"http_status": exc.status, "retry_after": exc.retry_after}), file=sys.stderr)
        return 10 if exc.status in (429, 503) else 20
    except (OSError, sqlite3.Error, HTTPException, ValueError, RuntimeError):
        print('{"error":"SYNC_INCOMPLETE"}', file=sys.stderr)
        return 20
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
