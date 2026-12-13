"""Private local exchange. Only verified projections may enter this store."""
from contextlib import closing, contextmanager
import hashlib
import hmac
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import time

from contract import decode, digest, encode, validate_ack, validate_event, validate_receipt

APP_ID = 1095127896
SLUG = r"[a-z][a-z0-9-]{0,47}"
HEX = r"[a-f0-9]{64}"
MAX_FEED = 65_536
SCHEMA = """
CREATE TABLE metadata(manifest TEXT NOT NULL, profile TEXT NOT NULL) STRICT;
CREATE TABLE connections(
    connection_id TEXT PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL, seed TEXT UNIQUE NOT NULL,
    revoked INTEGER NOT NULL CHECK(revoked IN(0,1)), expires_at INTEGER NOT NULL,
    tenant TEXT NOT NULL, workspace TEXT NOT NULL, audience TEXT NOT NULL,
    max_age INTEGER NOT NULL, published INTEGER NOT NULL DEFAULT 0,
    acked INTEGER NOT NULL DEFAULT 0) STRICT;
CREATE TABLE sources(
    name TEXT PRIMARY KEY, size INTEGER NOT NULL, head TEXT NOT NULL,
    checked INTEGER NOT NULL, held INTEGER NOT NULL CHECK(held IN(0,1))) STRICT;
CREATE TABLE grants(
    connection_id TEXT REFERENCES connections, source TEXT NOT NULL,
    processed INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(connection_id,source)) STRICT;
CREATE TABLE events(
    connection_id TEXT NOT NULL, position INTEGER NOT NULL, source TEXT NOT NULL,
    ordinal INTEGER NOT NULL, event_id TEXT NOT NULL, cursor TEXT NOT NULL,
    body BLOB NOT NULL, created INTEGER NOT NULL, PRIMARY KEY(connection_id,position),
    UNIQUE(connection_id,event_id), UNIQUE(connection_id,cursor), UNIQUE(connection_id,source,ordinal),
    FOREIGN KEY(connection_id,source) REFERENCES grants(connection_id,source)) STRICT;
CREATE TABLE receipts(
    connection_id TEXT NOT NULL, event_id TEXT NOT NULL, receipt_id TEXT NOT NULL,
    body BLOB NOT NULL, created INTEGER NOT NULL, PRIMARY KEY(connection_id,event_id),
    FOREIGN KEY(connection_id,event_id) REFERENCES events(connection_id,event_id)) STRICT;
CREATE TABLE audit(
    seq INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL,
    action TEXT NOT NULL, subject TEXT NOT NULL, detail TEXT NOT NULL, head TEXT NOT NULL) STRICT;
CREATE INDEX source_witness ON audit(subject,seq) WHERE action='sync';
CREATE UNIQUE INDEX receipt_witness ON audit(subject) WHERE action='receipt';
CREATE UNIQUE INDEX scope_witness ON audit(subject) WHERE action='scope';
CREATE INDEX credential_witness ON audit(subject,seq) WHERE action IN ('authorize','rotate','revoke');
CREATE INDEX restore_witness ON audit(seq) WHERE action='restore';
"""


class Problem(Exception):
    def __init__(self, status, code):
        super().__init__(code)
        self.status, self.code = status, code


def check(condition, message):
    if not condition:
        raise ValueError(message)


def slug(value):
    check(re.fullmatch(SLUG, value), "Expected a lowercase connection or source name")
    return value


def private(path, directory=False):
    st = path.lstat()
    right_type = stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode) and st.st_nlink == 1
    check(right_type and st.st_uid == os.geteuid() and st.st_mode & 0o077 == 0,
          "Use private owner-only directories and unlinked regular files")


def create(state, manifest, profile):
    state.mkdir(mode=0o700)
    path = state / "exchange.sqlite"
    with closing(sqlite3.connect(path)) as db:
        path.chmod(0o600)
        db.executescript(f"PRAGMA application_id={APP_ID}; PRAGMA user_version=1;" + SCHEMA)
        db.execute("INSERT INTO metadata VALUES (?,?)", (manifest, profile))
        log(db, "initialize", "exchange", [manifest, profile])
        db.commit()


@contextmanager
def transaction(state, write=False):
    private(state, True)
    path = state / "exchange.sqlite"
    private(path)
    uri = path.resolve().as_uri() + ("?mode=rw" if write else "?mode=ro")
    with closing(sqlite3.connect(uri, timeout=2, uri=True, isolation_level=None)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        check(db.execute("PRAGMA application_id").fetchone()[0] == APP_ID and
              db.execute("PRAGMA user_version").fetchone()[0] == 1, "Unknown exchange database")
        yield db
        db.commit()


def log(db, action, subject, detail):
    prev = db.execute("SELECT seq,head FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
    n, prior = prev if prev else (0, None)
    at = int(time.time())
    pin = digest(detail)
    head = digest([prior, n+1, at, action, subject, pin])
    db.execute("INSERT INTO audit VALUES(NULL,?,?,?,?,?)", (at, action, subject, pin, head))


def keyed(conn, *parts):
    return hmac.digest(bytes.fromhex(conn["seed"]), encode(parts), "sha256").hex()


def secret_hash(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def _scope(db, conn):
    name = conn["connection_id"]
    sources = [r[0] for r in db.execute("SELECT source FROM grants WHERE connection_id=? ORDER BY source", (name,))]
    return [name, conn["seed"], conn["tenant"], conn["workspace"], conn["audience"], sources, conn["max_age"]]


def _check_scope(db, conn):
    name = conn["connection_id"]
    witness = db.execute("SELECT detail FROM audit WHERE subject=? AND action='scope'", (name,)).fetchone()
    check(witness and witness[0] == digest(_scope(db, conn)), "Connection scope mismatch")


def _check_connection(db, conn):
    _check_scope(db, conn)
    if conn["revoked"]:
        return
    name = conn["connection_id"]
    grant = db.execute("""SELECT seq,action,detail FROM audit
                          WHERE subject=? AND action IN ('authorize','rotate','revoke')
                          ORDER BY seq DESC LIMIT 1""", (name,)).fetchone()
    restored, = db.execute("SELECT coalesce(max(seq),0) FROM audit WHERE action='restore'").fetchone()
    check(grant and grant["seq"] > restored and grant["action"] != "revoke"
          and grant["detail"] == digest([name, conn["token_hash"], conn["expires_at"]]),
          "Connection credential mismatch")


def issue(state, name, target, ttl, scope=None):
    slug(name)
    check(60 <= ttl <= 31_536_000, "TTL must be between 60 seconds and one year")
    private(target.parent, True)
    check(not target.resolve().is_relative_to(state.resolve()), "Keep tokens outside API state")
    token = secrets.token_hex(32)
    expires = int(time.time()) + ttl
    with transaction(state, True) as db:
        if scope is None:
            conn = db.execute("SELECT * FROM connections WHERE connection_id=?", (name,)).fetchone()
            check(conn, "Unknown connection")
            _check_scope(db, conn)
            db.execute("UPDATE connections SET token_hash=?,expires_at=?,revoked=0 WHERE connection_id=?",
                       (secret_hash(token), expires, name))
        else:
            tenant, workspace, audience, sources, age = scope
            check(tenant == "tenant-a" and workspace in ("lab-a", "lab-b") and audience == "review-lab",
                  "Unsupported Track A scope")
            check(0 <= age <= 31_536_000 and 1 <= len(sources) <= 128 and len(set(sources)) == len(sources),
                  "Invalid age or source list")
            check(db.execute("SELECT count(*) FROM connections").fetchone()[0] < 128, "Connection limit")
            db.execute("INSERT INTO connections VALUES (?,?,?,0,?,?,?,?,?,0,0)",
                       (name, secret_hash(token), secrets.token_hex(32), expires, tenant, workspace, audience, age))
            db.executemany("INSERT INTO grants(connection_id,source) VALUES (?,?)",
                           [(name, slug(s)) for s in sources])
            conn = db.execute("SELECT * FROM connections WHERE connection_id=?", (name,)).fetchone()
            log(db, "scope", name, _scope(db, conn))
        # Never overwrite the previous token file. An interrupted rotation can
        # leave an unused file, but cannot activate a credential before commit.
        with os.fdopen(os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as file:
            file.write((token+"\n").encode())
            file.flush()
            os.fsync(file.fileno())
        log(db, "rotate" if scope is None else "authorize", name, [name, secret_hash(token), expires])
    return {"connection": name, "expires_at": expires}


def revoke(state, name):
    with transaction(state, True) as db:
        changed = db.execute("UPDATE connections SET revoked=1 WHERE connection_id=?", (slug(name),))
        check(changed.rowcount == 1, "Unknown connection")
        log(db, "revoke", name, [])
    return {"connection": name, "revoked": True}


def authenticate(db, token):
    if not re.fullmatch(HEX, token):
        raise Problem(401, "INVALID_CONNECTION")
    conn = db.execute("SELECT * FROM connections WHERE token_hash=? AND revoked=0 AND expires_at>?",
                      (secret_hash(token), int(time.time()))).fetchone()
    if conn is None:
        raise Problem(401, "INVALID_CONNECTION")
    _check_connection(db, conn)
    return conn


def hold(state, source):
    with transaction(state, True) as db:
        changed = db.execute("UPDATE sources SET held=1 WHERE name=? AND held=0", (source,))
        if changed.rowcount:
            log(db, "hold", source, [])


def _events(conn, source, rows):
    heads = {}
    for ordinal, row in enumerate(rows, 1):
        if any(conn[k] != row[k] for k in ("workspace", "tenant", "audience")):
            continue
        alias = keyed(conn, "case", source, row["source_id"])
        ev = row["evidence"]
        revision = ev["revision"]
        prior = heads.get((alias, revision - (ev["change"] == "DELIVERY")))
        check((prior is None) == (revision == 1 and ev["change"] == "DELIVERY"), "Broken revision chain")
        projected = dict(ev, case_id=alias, supersedes=prior)
        event_id = digest(projected)
        heads[alias, revision] = event_id
        yield ordinal, validate_event(dict(event_id=event_id, evidence=projected))


def publish(state, source, rows):
    """Atomically advance a source and its eligible feeds. No partner calls."""
    slug(source)
    check(1 <= len(rows) <= 4096, "Invalid source length")
    now = int(time.time())
    with transaction(state, True) as db:
        old = db.execute("SELECT size,head FROM sources WHERE name=?", (source,)).fetchone()
        witness = db.execute("SELECT detail FROM audit WHERE subject=? AND action='sync' ORDER BY seq DESC LIMIT 1",
                             (source,)).fetchone()
        check(bool(old)==bool(witness) and (not old or witness[0]==digest([old["head"],old["size"]])),
              "Missing or inconsistent source checkpoint")
        if old:
            check(len(rows) >= old["size"] and digest(rows[:old["size"]]) == old["head"],
                  "Source history changed or shortened")
        peers = db.execute("""SELECT c.*,g.processed FROM connections c JOIN grants g USING(connection_id)
                            WHERE g.source=? ORDER BY c.connection_id""", (source,)).fetchall()
        check(any(not c["revoked"] and c["expires_at"] > now for c in peers),
              "No active connection for this source")
        head = digest(rows)
        added = 0
        destinations = []
        for conn in peers:
            _check_connection(db, conn)
            name = conn["connection_id"]
            active = not conn["revoked"] and conn["expires_at"] > now
            start = conn["published"]
            position = start
            through = conn["processed"]
            check(0 <= through <= (old["size"] if old else 0), "Invalid destination checkpoint")
            # Bind a retry to the actual projected prefix. In particular a
            # bumped processed counter cannot silently skip a missing event.
            previous = iter(db.execute("""SELECT * FROM events WHERE connection_id=? AND source=?
                                          AND position<=? ORDER BY ordinal""", (name, source, start)))
            eligible = owed = 0
            for ordinal, item in _events(conn, source, rows):
                eligible += 1
                if ordinal <= through:
                    prior = next(previous, None)
                    check(prior and prior["ordinal"] == ordinal and _item(conn, prior) == item,
                          "Destination history mismatch")
                    continue
                if not active:
                    owed += 1
                    continue
                position += 1
                check(position <= MAX_FEED, "Feed capacity reached")
                cursor = keyed(conn, "cursor", position, item["event_id"])
                db.execute("INSERT INTO events VALUES (?,?,?,?,?,?,?,?)",
                           (name, position, source, ordinal, item["event_id"], cursor, encode(item), now))
                added += 1
            check(next(previous, None) is None, "Unexpected destination history")
            if active:
                db.execute("UPDATE connections SET published=? WHERE connection_id=?", (position, name))
                db.execute("UPDATE grants SET processed=? WHERE connection_id=? AND source=?",
                           (len(rows), name, source))
            destinations.append(dict(connection=name, active=active, eligible=eligible, owed=owed,
                                     processed=len(rows) if active else through, added=position-start,
                                     status="EXCLUDED" if not eligible else "PAUSED" if not active
                                     else "PUBLISHED" if position > start else "CURRENT"))
        db.execute("""INSERT INTO sources VALUES (?,?,?,?,0) ON CONFLICT(name) DO UPDATE SET
                    size=excluded.size, head=excluded.head, checked=excluded.checked, held=0""",
                   (source, len(rows), head, now))
        if not old or old["head"] != head or added:
            log(db, "sync", source, [head, len(rows)])
        return {"sources": db.execute("SELECT count(*) FROM sources").fetchone()[0],
                "added": added, "events": len(rows), "source_head": head, "destinations": destinations}


def _item(conn, row):
    item = validate_event(decode(row["body"]))
    check(item["event_id"] == row["event_id"] and
          row["cursor"] == keyed(conn, "cursor", row["position"], row["event_id"]),
          "Invalid event commitment")
    return item


def page(db, conn, cursor, limit):
    name = conn["connection_id"]
    lag = db.execute("""SELECT 1 FROM grants g LEFT JOIN sources s ON g.source=s.name
        WHERE g.connection_id=? AND ((g.processed>0 AND s.name IS NULL) OR s.held OR s.size!=g.processed OR (? > 0 AND (s.checked IS NULL OR s.checked<=?))) LIMIT 1""",
        (name, conn["max_age"], int(time.time())-conn["max_age"])).fetchone()
    if lag:
        raise Problem(503, "SOURCE_REQUIRES_SYNC")
    initial = keyed(conn, "cursor", 0)
    position = 0
    if cursor is not None and cursor != initial:
        row = db.execute("SELECT * FROM events WHERE connection_id=? AND cursor=?", (name, cursor)).fetchone()
        if not row:
            raise Problem(400, "INVALID_CURSOR")
        _item(conn, row)
        position = row["position"]
    rows = db.execute("""SELECT * FROM events WHERE connection_id=? AND position>?
                         ORDER BY position LIMIT ?""", (name, position, limit)).fetchall()
    check(len(rows) == min(limit, conn["published"]-position)
          and all(r["position"] == position+i for i,r in enumerate(rows,1)), "Broken feed sequence")
    return dict(items=[_item(conn, r) for r in rows],
                next_cursor=rows[-1]["cursor"] if rows else cursor or initial,
                has_more=position + len(rows) < conn["published"])


def acknowledge(db, conn, event_id, receipt):
    name = conn["connection_id"]
    row = db.execute("SELECT * FROM events WHERE connection_id=? AND event_id=?", (name, event_id)).fetchone()
    if row is None:
        raise Problem(404, "NOT_FOUND")
    if _item(conn, row)["evidence"]["source_receipt_sha256"] != receipt["source_receipt_sha256"]:
        raise Problem(409, "EVIDENCE_MISMATCH")
    pin = digest([name, event_id, receipt])
    raw = encode(receipt)
    old = db.execute("SELECT body,receipt_id FROM receipts WHERE connection_id=? AND event_id=?",
                     (name,event_id)).fetchone()
    witness = db.execute("SELECT detail FROM audit WHERE action='receipt' AND subject=?", (event_id,)).fetchone()
    if bool(old) != bool(witness) or (old and witness[0] != digest(old["receipt_id"])):
        raise Problem(503, "RECEIPT_REQUIRES_RECOVERY")
    if old:
        if old["body"] != raw or old["receipt_id"] != pin:
            raise Problem(409, "RECEIPT_CONFLICT")
    else:
        db.execute("INSERT INTO receipts VALUES (?,?,?,?,?)", (name,event_id,pin,raw,int(time.time())))
        db.execute("UPDATE connections SET acked=acked+1 WHERE connection_id=?", (name,))
        log(db, "receipt", event_id, pin)
    return validate_ack(dict(event_id=event_id, receipt_id=pin, delivery=receipt["delivery"],
                             partner_assessment="NOT_ASSESSED", authority_granted=False))


def inspect(state, verify=False, receipt_alert=None):
    with transaction(state) as db:
        return snapshot(db, verify, int(time.time()), receipt_alert)


def snapshot(db, verify, now, receipt_alert=None):
    """Keep summaries and any subsequent detail reads in the caller's transaction."""
    check(receipt_alert is None or type(receipt_alert) is int and 1 <= receipt_alert <= 31_536_000,
          "Receipt alert threshold must be between one second and one year")
    if verify:
        check(db.execute("PRAGMA integrity_check").fetchone()[0]=="ok" and
              db.execute("PRAGMA foreign_key_check").fetchone() is None, "Exchange integrity failure")
        head = None
        witnesses, cuts, scopes = {}, {}, set()
        n = 0
        for row in db.execute("SELECT * FROM audit ORDER BY seq"):
            n += 1
            if row["action"] == "receipt":
                witnesses[row["subject"]] = row["detail"]
            if row["action"] == "sync":
                cuts[row["subject"]] = row["detail"]
            if row["action"] == "scope":
                scopes.add(row["subject"])
            head = digest([head,n,row["at"],row["action"],row["subject"],row["detail"]])
            check(row["head"] == head and row["seq"] == n, "Audit mismatch")
        check(db.execute("SELECT seq FROM sqlite_sequence WHERE name='audit'").fetchone()[0] == n,
              "Audit length mismatch")
    summaries = []
    for c in db.execute("SELECT * FROM connections ORDER BY connection_id"):
        name = c["connection_id"]
        if verify:
            _check_connection(db, c)
            scopes.discard(name)
            count = acked = received = 0
            oldest = longest = None
            for event in db.execute("SELECT * FROM events WHERE connection_id=? ORDER BY position",(name,)):
                count += 1
                item = _item(c,event)
                check(count == event["position"], "Feed gap")
                r = db.execute("SELECT * FROM receipts WHERE connection_id=? AND event_id=?",
                               (name,event["event_id"])).fetchone()
                if r:
                    acked += 1
                    body = validate_receipt(decode(r["body"]))
                    received += body["delivery"] == "RECEIVED"
                    check(r["created"] >= event["created"], "Receipt predates publication")
                    longest = max(longest or 0, r["created"] - event["created"])
                    check(witnesses.pop(event["event_id"], None) == digest(r["receipt_id"]) and
                          r["receipt_id"] == digest([name,event["event_id"],body]) and
                          body["source_receipt_sha256"] == item["evidence"]["source_receipt_sha256"],
                          "Receipt mismatch")
                else:
                    oldest = max(oldest or 0, now - event["created"])
            check((count,acked) == (c["published"],c["acked"]), "Counts differ")
        summary = dict(connection=name, active=not c["revoked"] and c["expires_at"]>now,
                       expires_at=c["expires_at"], published=c["published"],
                       acknowledged=c["acked"], pending=c["published"]-c["acked"],
                       remaining_capacity=MAX_FEED-c["published"])
        if verify:
            summary.update(received=received, refused=acked-received, pending=count-acked,
                           oldest_pending_seconds=oldest, max_receipt_seconds=longest,
                           alert_after_seconds=receipt_alert,
                           receipt_alert=None if receipt_alert is None else
                           oldest is not None and oldest >= receipt_alert)
        summary["sources"] = [dict(row) for row in db.execute("""
            SELECT g.source, g.processed, s.size AS available,
                   CASE WHEN s.held THEN 'HELD' WHEN s.size IS NULL THEN 'AWAITING_SOURCE'
                        WHEN g.processed < s.size THEN 'REFRESH_REQUIRED'
                        WHEN NOT EXISTS(SELECT 1 FROM events e WHERE e.connection_id=g.connection_id
                                        AND e.source=g.source) THEN 'EXCLUDED'
                        ELSE 'CURRENT' END AS status
            FROM grants g LEFT JOIN sources s ON g.source=s.name
            WHERE g.connection_id=? ORDER BY g.source""", (name,))]
        summaries.append(summary)
    if verify:
        check(not witnesses, "Missing recorded receipt")
        check(not scopes, "Missing recorded connection")
        check(cuts == {s["name"]:digest([s["head"],s["size"]]) for s in db.execute("SELECT * FROM sources")},
              "Source checkpoint mismatch")
        check(not db.execute("""SELECT 1 FROM grants g LEFT JOIN sources s ON g.source=s.name
                               WHERE g.processed<0 OR g.processed>coalesce(s.size,0) LIMIT 1""").fetchone(),
              "Grant exceeds verified source")
    row = db.execute("SELECT head FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
    return dict(audit_head=row[0], verified=verify, connections=summaries,
                sources=[dict(s) for s in db.execute("SELECT * FROM sources ORDER BY name")])
