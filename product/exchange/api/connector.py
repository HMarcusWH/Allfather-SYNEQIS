#!/usr/bin/env python3
"""Pull a bounded number of synthetic evidence pages and confirm durable import."""
import argparse
from collections import namedtuple
from contextlib import closing
import hashlib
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
from contract import (decode, digest, encode, require, validate_ack, validate_event,
                      validate_page, validate_receipt, validate_transition)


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
    """Expose only known status/code pairs, never the raw HTTP response."""
    TEMPORARY = ("SOURCE_REQUIRES_SYNC", "RECEIPT_REQUIRES_RECOVERY", "STORE_UNAVAILABLE")

    def __init__(self, status, delay, code=None):
        self.status = status
        self.retry_after = int(delay) if re.fullmatch("[0-9]{1,6}", delay or "") else None
        self.code = code if status == 503 and code in self.TEMPORARY else None
        super().__init__("Exchange request declined")


def _rejected(response):
    code = None
    if response.status == 503 and response.headers.get_content_type() == "application/json":
        try:
            raw = response.read(257)
            if len(raw) <= 256 and response.getheader("Content-Length") == str(len(raw)):
                body = decode(raw)
                if type(body) is dict and body.keys() == {"error"}:
                    code = body["error"]
        except (OSError, HTTPException, ValueError):
            pass
    return Rejected(response.status, response.getheader("Retry-After"), code)


class RecoveryError(ValueError):
    """A local interruption, divergent feed or inconsistent consumer history."""
    def __init__(self, code, *, pending=None):
        super().__init__(code)
        self.code = code
        self.pending = pending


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
                raise _rejected(response)
            require(response.headers.get_content_type() == "application/json")
            limit = 512 * 1024 if method == "GET" else 2048
            raw = response.read(limit + 1)
            require(len(raw) <= limit)
            if response.getheader("Content-Length") is not None:
                require(response.getheader("Content-Length") == str(len(raw)))
            return response.getheader("X-Allfather-Connection"), decode(raw)


def _open(path, *, existing=False, readonly=False):
    parent = path.parent.lstat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.geteuid() and parent.st_mode & 0o077 == 0)
    flags = os.O_RDONLY if readonly else os.O_RDWR | (0 if existing else os.O_CREAT)
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        _private(os.fstat(fd))
    finally:
        os.close(fd)
    for suffix in ("-journal", "-wal", "-shm"):
        try:
            _private(Path(str(path) + suffix).lstat())
        except FileNotFoundError:
            pass
    mode = "ro" if readonly else "rw"
    return sqlite3.connect(path.resolve(strict=True).as_uri() + "?mode=" + mode, uri=True, timeout=5)


def _schema(db):
    require(db.execute("PRAGMA application_id").fetchone()[0] == 0x53594331)
    if db.execute("PRAGMA user_version").fetchone()[0] != 2:
        raise RecoveryError("UNSEALED_INBOX")
    require({r[0] for r in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")} ==
            {"inbox", "progress", "cuts", "receipt_replay"})


def _initialize(db, *, existing=False):
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA synchronous=FULL")
    with db:
        db.execute("BEGIN IMMEDIATE")
        app, = db.execute("PRAGMA application_id").fetchone()
        if app == 0 and not existing and not db.execute("SELECT 1 FROM sqlite_schema").fetchone():
            db.execute("PRAGMA application_id=0x53594331")
            db.execute("PRAGMA user_version=2")
            db.execute("""CREATE TABLE inbox(
                seq INTEGER PRIMARY KEY, connection TEXT NOT NULL, event_id TEXT NOT NULL,
                case_id TEXT NOT NULL, revision INTEGER NOT NULL, evidence BLOB NOT NULL,
                ack BLOB, receipt BLOB NOT NULL, UNIQUE(connection,event_id)) STRICT""")
            db.execute("CREATE INDEX case_history ON inbox(connection,case_id,revision,seq)")
            db.execute("CREATE INDEX import_history ON inbox(connection,seq)")
            db.execute("CREATE TABLE progress(connection TEXT PRIMARY KEY, cursor TEXT NOT NULL) STRICT")
            db.execute("""CREATE TABLE cuts(
                connection TEXT PRIMARY KEY, consumed INTEGER NOT NULL, imported INTEGER NOT NULL,
                confirmed INTEGER NOT NULL, entries TEXT, acks TEXT, pending_cursor TEXT,
                seal TEXT NOT NULL) STRICT""")
            db.execute("""CREATE TABLE receipt_replay(
                connection TEXT PRIMARY KEY, cursor TEXT, completed INTEGER NOT NULL,
                confirmed INTEGER NOT NULL, target INTEGER NOT NULL, seal TEXT NOT NULL) STRICT""")
        _schema(db)


# The poll cursor covers consumed events. A single imported page may be ahead
# of it, including acknowledgements saved just before an interruption.
_Cut = namedtuple("_Cut", "cursor consumed imported confirmed entries acks pending_cursor")
_EMPTY = _Cut(None, 0, 0, 0, None, None, None)


def _entry(head, seq, event, case, rev, evidence, receipt):
    return digest([head, seq, event, case, rev, hashlib.sha256(evidence).hexdigest(),
                   hashlib.sha256(receipt).hexdigest()])


def _ack(head, seq, ack):
    return digest([head, seq, hashlib.sha256(ack).hexdigest()])


def _save(db, connection, cut):
    db.execute("INSERT OR REPLACE INTO cuts VALUES (?,?,?,?,?,?,?,?)",
               (connection, *cut[1:], digest([connection, cut])))


def _history(db, connection, *, allow_new=False):
    row = db.execute("""SELECT p.cursor,c.consumed,c.imported,c.confirmed,c.entries,c.acks,
                        c.pending_cursor,c.seal FROM cuts c LEFT JOIN progress p USING(connection)
                        WHERE c.connection=?""", (connection,)).fetchone()
    if row is None:
        for table in ("inbox", "progress", "receipt_replay"):
            require(not db.execute(f"SELECT 1 FROM {table} WHERE connection=?", (connection,)).fetchone())
        if allow_new:
            return _EMPTY
        raise RecoveryError("UNKNOWN_CONNECTION")
    cut = _Cut(*row[:-1])
    require(row[-1] == digest([connection, cut]))
    require(0 <= cut.consumed <= cut.confirmed <= cut.imported <= cut.consumed + 100)
    require((cut.pending_cursor is not None) == (cut.imported > cut.consumed))
    require(cut.cursor is not None or (cut.consumed == 0 and cut.imported > 0))
    for cursor in (cut.cursor, cut.pending_cursor):
        require(cursor is None or re.fullmatch("[0-9a-f]{64}", cursor))
    entries = acks = None
    imported = confirmed = 0
    for seq, event, case, rev, evidence, receipt, ack in db.execute(
            """SELECT seq,event_id,case_id,revision,evidence,receipt,ack
               FROM inbox WHERE connection=? ORDER BY seq""", (connection,)):
        entries = _entry(entries, seq, event, case, rev, evidence, receipt)
        imported += 1
        if ack is not None:
            confirmed += 1
            require(confirmed == imported)
            acks = _ack(acks, seq, ack)
    require((imported, confirmed, entries, acks) == (cut.imported, cut.confirmed, cut.entries, cut.acks))
    _replay_position(db, connection, cut)
    return cut


def verify_history(db, connection, *, allow_new=False):
    """Check one connection in the caller's SQLite snapshot without changing it."""
    _bounds(connection, 1, 1)
    try:
        _schema(db)
        return _history(db, connection, allow_new=allow_new)
    except RecoveryError:
        raise
    except (ValueError, TypeError, sqlite3.DatabaseError):
        raise RecoveryError("CHECKPOINT_MISMATCH") from None


def inspect_history(database, connection):
    """Inspect a stopped recipient using only a read-only SQLite connection."""
    with closing(_open(Path(database), readonly=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("BEGIN")
        cut = verify_history(db, connection)
        return {"imported": cut.imported, "confirmed": cut.confirmed, "consumed": cut.consumed,
                "pending": cut.imported - cut.confirmed, "checkpoint_sha256": digest([connection, cut]),
                "replay_in_progress": _replay_position(db, connection, cut) is not None}


def _version(db):
    return db.execute("PRAGMA data_version").fetchone()[0]


def _resume(db, version):
    # Never adopt another writer's history after our initial full validation.
    db.execute("BEGIN IMMEDIATE")
    if _version(db) != version:
        raise RecoveryError("CHECKPOINT_CHANGED")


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


def _import(db, connection, item, cut, decide):
    event, ev = item["event_id"], item["evidence"]
    raw = encode(ev)
    # Retries are reconciled separately against the retained ordered page.
    # A previously imported event at any new position is an invalid feed.
    require(not db.execute("SELECT 1 FROM inbox WHERE connection=? AND event_id=?",
                           (connection, event)).fetchone())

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
    disposition, external = ("RECEIVED", event) if decide is None else decide(connection, decode(encode(item)))
    receipt = validate_receipt({"delivery": disposition, "external_id": external,
                                "source_receipt_sha256": ev["source_receipt_sha256"]})
    body = encode(receipt)
    seq = db.execute("""INSERT INTO inbox(connection,event_id,case_id,revision,evidence,receipt)
                        VALUES(?,?,?,?,?,?)""", (connection, event, case, rev, raw, body)).lastrowid
    return cut._replace(imported=cut.imported + 1,
                        entries=_entry(cut.entries, seq, event, case, rev, raw, body))


def _expected(connection, item, body):
    receipt = validate_receipt(decode(body))
    require(receipt["source_receipt_sha256"] == item["evidence"]["source_receipt_sha256"])
    event = item["event_id"]
    return encode({"event_id": event, "receipt_id": digest([connection, event, receipt]),
                   "delivery": receipt["delivery"], "partner_assessment": "NOT_ASSESSED",
                   "authority_granted": False})


def _send(transport, connection, event, body, expected):
    name, ack = transport.request("PUT", f"/v1/evidence/{event}/receipt", body)
    require(name == connection and encode(validate_ack(ack)) == expected)


def _confirm(db, transport, connection, item, cut, version):
    event = item["event_id"]
    with db:
        _resume(db, version)
        seq, body, ack = db.execute("""SELECT seq,receipt,ack FROM inbox
                                      WHERE connection=? AND event_id=?""", (connection, event)).fetchone()
    expected = _expected(connection, item, body)
    if ack is not None:
        require(ack == expected)
        return cut
    _send(transport, connection, event, body, expected)
    with db:
        _resume(db, version)
        require(db.execute("UPDATE inbox SET ack=? WHERE seq=? AND ack IS NULL",
                           (expected, seq)).rowcount == 1)
        cut = cut._replace(confirmed=cut.confirmed + 1, acks=_ack(cut.acks, seq, expected))
        _save(db, connection, cut)
    return cut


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


def _match_pending(db, connection, cut, page, limit):
    """Compare the retry to the next positions, even if its page size changed."""
    remaining = cut.imported - cut.consumed
    items = page["items"]
    if len(items) < limit or (remaining > limit and not page["has_more"]):
        raise RecoveryError("SOURCE_BEHIND_INBOX", pending=remaining)
    rows = db.execute("""SELECT event_id,evidence FROM inbox WHERE connection=?
                         ORDER BY seq DESC LIMIT ?""", (connection, remaining)).fetchall()
    expected = list(reversed(rows))[:limit]
    if (any(item["event_id"] != event or encode(item["evidence"]) != raw
            for item, (event, raw) in zip(items, expected, strict=True)) or
            (remaining == limit and page["next_cursor"] != cut.pending_cursor)):
        raise RecoveryError("SOURCE_HISTORY_MISMATCH", pending=remaining)


def sync(transport, database, connection, *, limit=20, max_pages=64, decide=None):
    """Import before confirming. A decision hook returns (delivery, external_id) once per new item."""
    _bounds(connection, limit, max_pages)
    with closing(_open(Path(database))) as db:
        _initialize(db)
        with db:
            db.execute("BEGIN IMMEDIATE")
            version = _version(db)
            cut = verify_history(db, connection, allow_new=True)
            if _replay_position(db, connection, cut):
                raise RecoveryError("REPLAY_INCOMPLETE")
        processed = imported = 0
        for pages in range(1, max_pages + 1):
            remaining = cut.imported - cut.consumed
            size = min(limit, remaining) if remaining else limit
            page = _page(transport, connection, cut.cursor, size)
            items = page["items"]
            with db:
                _resume(db, version)
                if remaining:
                    _match_pending(db, connection, cut, page, size)
                elif items:
                    for item in items:
                        cut = _import(db, connection, item, cut, decide)
                    imported += len(items)
                    cut = cut._replace(pending_cursor=page["next_cursor"])
                    _save(db, connection, cut)
            for item in items:
                cut = _confirm(db, transport, connection, item, cut, version)
            with db:
                _resume(db, version)
                consumed = cut.consumed + len(items)
                require(consumed <= cut.confirmed)
                cut = cut._replace(cursor=page["next_cursor"], consumed=consumed,
                                   pending_cursor=cut.pending_cursor if consumed < cut.imported else None)
                db.execute("INSERT OR REPLACE INTO progress VALUES (?,?)", (connection, cut.cursor))
                _save(db, connection, cut)
            processed += len(items)
            if not page["has_more"]:
                break
        return {"processed": processed, "imported": imported, "pages": pages, "has_more": page["has_more"]}


def _replay_position(db, connection, cut):
    row = db.execute("""SELECT cursor,completed,confirmed,target,seal FROM receipt_replay
                        WHERE connection=?""", (connection,)).fetchone()
    if row:
        cursor, completed, confirmed, target, seal = row
        require(seal == digest([connection, cut, row[:-1]]))
        require(0 <= completed <= confirmed <= target and completed < target)
        require(cursor is None if completed == 0 else re.fullmatch("[0-9a-f]{64}", cursor or ""))
        return row[:-1]


def _save_replay(db, connection, cut, position):
    db.execute("INSERT OR REPLACE INTO receipt_replay VALUES (?,?,?,?,?,?)",
               (connection, *position, digest([connection, cut, position])))


def replay_receipts(transport, database, connection, *, limit=20, max_pages=64, restart=False):
    """Restore only the confirmed prefix of a fully verified consumer history."""
    _bounds(connection, limit, max_pages)
    with closing(_open(Path(database), existing=True)) as db:
        _initialize(db, existing=True)
        with db:
            db.execute("BEGIN IMMEDIATE")
            version = _version(db)
            cut = verify_history(db, connection)
            if not cut.confirmed:
                if cut.imported:
                    raise RecoveryError("IMPORT_REQUIRES_SYNC", pending=cut.imported)
                return {"replayed": 0, "pages": 0, "has_more": False}
            target, = db.execute("""SELECT seq FROM inbox WHERE connection=?
                                    ORDER BY seq LIMIT 1 OFFSET ?""", (connection, cut.confirmed - 1)).fetchone()
            position = _replay_position(db, connection, cut)
            if restart or not position:
                position = (None, 0, 0, target)
                _save_replay(db, connection, cut, position)
        cursor, completed, confirmed, saved_target = position
        require(saved_target == target)
        replayed = 0
        for pages in range(1, max_pages + 1):
            rows = db.execute("""SELECT seq,event_id,evidence,receipt,ack FROM inbox
                                 WHERE connection=? AND seq>? AND seq<=? ORDER BY seq LIMIT ?""",
                              (connection, completed, target, limit)).fetchall()
            require(rows and (len(rows) == limit or rows[-1][0] == target))
            page = _page(transport, connection, cursor, len(rows))
            require(len(page["items"]) == len(rows) and (rows[-1][0] == target or page["has_more"]))
            pending = []
            for item, (seq, event, raw, body, ack) in zip(page["items"], rows, strict=True):
                require(item["event_id"] == event and encode(item["evidence"]) == raw)
                expected = _expected(connection, item, body)
                require(ack == expected)
                if seq > confirmed:
                    pending.append((seq, event, body, expected))
            with db:
                _resume(db, version)
            for seq, event, body, expected in pending:
                _send(transport, connection, event, body, expected)
                with db:
                    _resume(db, version)
                    confirmed = seq
                    _save_replay(db, connection, cut, (cursor, completed, confirmed, target))
                replayed += 1
            cursor, completed = page["next_cursor"], rows[-1][0]
            with db:
                _resume(db, version)
                if completed == target:
                    db.execute("DELETE FROM receipt_replay WHERE connection=?", (connection,))
                    break
                _save_replay(db, connection, cut, (cursor, completed, confirmed, target))
        result = {"replayed": replayed, "pages": pages, "has_more": completed < target}
        if cut.imported != cut.consumed:
            result.update(pending=cut.imported - cut.confirmed, resume_poll=True)
        return result


def decision_table(path, pin, connection):
    """An explicit intake policy must cover every newly imported event on a page."""
    require(re.fullmatch("[0-9a-f]{64}", pin))
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode))
        raw = stream.read((1 << 20) + 1)
    require(len(raw) <= 1 << 20 and hashlib.sha256(raw).hexdigest() == pin)
    table = decode(raw)
    require(isinstance(table, dict) and set(table) == {"schema", "connection", "decisions"} and
            table["schema"] == "exchange/import-decisions/1" and table["connection"] == connection)
    decisions = table["decisions"]
    require(isinstance(decisions, dict) and decisions)
    for event, delivery in decisions.items():
        require(re.fullmatch("[0-9a-f]{64}", event) and delivery in ("RECEIVED", "REFUSED"))

    def decide(name, item):
        event = item["event_id"]
        if name != connection or event not in decisions:
            raise RecoveryError("DECISION_REQUIRED")
        return decisions[event], event

    return decide


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--connection", required=True)
    parser.add_argument("--token-file", type=Path)
    parser.add_argument("--decisions", type=Path, help="pinned delivery decisions for new imports")
    parser.add_argument("--decisions-sha256")
    parser.add_argument("--inspect", action="store_true", help="verify a closed inbox without network access")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--limit", type=int, default=20)
    parser.add_argument("--max-pages", type=int, default=64)
    parser.add_argument("--replay-receipts", action="store_true", help="restore previously confirmed receipts")
    parser.add_argument("--restart-replay", action="store_true", help="restart an incomplete recovery pass")
    args = parser.parse_args()
    if (args.decisions is None) != (args.decisions_sha256 is None):
        parser.error("supply --decisions and --decisions-sha256 together")
    if args.decisions and (args.inspect or args.replay_receipts):
        parser.error("--decisions applies only to new imports")
    if args.restart_replay and not args.replay_receipts:
        parser.error("--restart-replay requires --replay-receipts")
    if args.inspect and (args.token_file or args.replay_receipts):
        parser.error("--inspect is offline and requires only --db and --connection")
    if not args.inspect and not args.token_file:
        parser.error("--token-file required for network operations")
    os.umask(0o077)
    try:
        if args.inspect:
            print(json.dumps(inspect_history(args.db, args.connection), sort_keys=True))
            return 0
        require(args.token_file.resolve() not in {Path(str(args.db.resolve()) + suffix)
                                                 for suffix in ("", "-journal", "-shm", "-wal")})
        client = Loopback(args.token_file, args.port)
        if args.replay_receipts:
            result = replay_receipts(client, args.db, args.connection, limit=args.limit,
                                     max_pages=args.max_pages, restart=args.restart_replay)
        else:
            decide = decision_table(args.decisions, args.decisions_sha256, args.connection) if args.decisions else None
            result = sync(client, args.db, args.connection, limit=args.limit, max_pages=args.max_pages, decide=decide)
    except Rejected as exc:
        result = {"http_status": exc.status, "retry_after": exc.retry_after}
        if exc.code:
            result["error"] = exc.code
        print(json.dumps(result), file=sys.stderr)
        return 10 if exc.status in (429, 503) else 20
    except RecoveryError as exc:
        result = {"error": exc.code}
        if exc.pending is not None:
            result["pending"] = exc.pending
        print(json.dumps(result), file=sys.stderr)
        return 10 if exc.code == "IMPORT_REQUIRES_SYNC" else 20
    except (OSError, sqlite3.Error, HTTPException, ValueError, RuntimeError):
        print('{"error":"SYNC_INCOMPLETE"}', file=sys.stderr)
        return 20
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
