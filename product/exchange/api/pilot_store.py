"""Append-only returns for a single, separately pinned synthetic recipient."""
from contextlib import closing, contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import os
from pathlib import Path
import runpy
import sqlite3
import stat
import tempfile
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
CHECK = (HERE.parents[2] / "bin/syneqis-pilot-check" if HERE.name == "exchange-api"
         else HERE.parent / "pilot/check.py")
pilot = SimpleNamespace(**runpy.run_path(str(CHECK)))
wire = pilot.wire
from atomic_publish import publish_directory
from contract import decode, digest, encode, require

LIMITS = dict(authority_granted=False, partner_assessment="NOT_ASSESSED")
INVALID = (ValueError, KeyError, TypeError, IndexError, AttributeError, OverflowError, RecursionError)
DATABASE = "pilot.sqlite"
SCHEMA = """
PRAGMA application_id=1398361650;
PRAGMA user_version=1;
CREATE TABLE checkpoint(
  id INTEGER PRIMARY KEY CHECK(id=1), feed BLOB NOT NULL, mapping BLOB NOT NULL,
  position INTEGER NOT NULL, head TEXT NOT NULL
) STRICT;
CREATE TABLE history(
  position INTEGER PRIMARY KEY, at TEXT NOT NULL, kind TEXT NOT NULL,
  body BLOB NOT NULL, head TEXT NOT NULL
) STRICT;
"""


class Problem(Exception):
    def __init__(self, status, code):
        super().__init__(code)
        self.status, self.code = status, code


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path, maximum, secret=False):
    require(path.resolve(strict=True) == path.absolute())
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
        if secret:
            require(info.st_uid == os.geteuid() and info.st_mode & 0o077 == 0)
        raw = stream.read(maximum + 1)
        require(0 < len(raw) <= maximum)
        return raw


class Snapshot:
    """The exact public bytes are immutable for the lifetime of one server."""
    def __init__(self, raw, mapping, scope=None):
        require(0 < len(raw) <= wire.MAX_SIZE and 0 < len(mapping) <= 65536)
        self.raw, self.mapping = raw, mapping
        self.feed_pin, self.mapping_pin = sha(raw), sha(mapping)
        self.feed, self.plan = decode(raw), decode(mapping)
        if scope is None:
            scope = SimpleNamespace(workspace=self.feed["workspace"], recipient=self.feed["recipient"])
        wire.label(scope.recipient)
        require(scope.workspace in wire.TARGETS)
        self.events = self.feed["events"]
        self.by_id = wire.validate(self.feed, scope)[2]
        pilot.validate(self.plan, self.feed)
        require(self.plan["target"]["interface"] == "loopback-feed-v2")
        self.start = self.plan["valid_from"]
        self.end = min(self.plan["valid_until"], self.feed["expires_at"])
        require(self.start < self.end)
        # Event IDs commit to each event, its position and the entire header.
        # Also bind every earlier case when checking a historical feed cut.
        self.prefix = [None]
        for event in self.events:
            self.prefix.append(digest([self.prefix[-1], event["event_id"]]))

    def cut(self):
        return dict(feed_sha256=self.feed_pin, mapping_sha256=self.mapping_pin,
                    count=len(self.events), prefix=self.prefix[-1])


class Ledger:
    """Reconstruct all past decisions before permitting new requests."""
    def __init__(self, db, snapshot):
        self.db, self.snapshot = db, snapshot
        self.position, self.head, self.at = 0, None, ""
        self.count, self.feed_pin = 0, None
        self.current, self.evidence = {}, {}
        self.receipts, self.reviews = {}, {}
        self.refused, self.keys = set(), {}
        self.review_count = 0
        self.declaration_head = digest([])
        self.credentials = None
        self.version = db.execute("PRAGMA data_version").fetchone()[0]
        self.path = Path(db.execute("PRAGMA database_list").fetchone()[2])
        self.file = self.path.lstat()

    def validate_clock(self, at):
        if not (self.at <= at and self.snapshot.start <= at < self.snapshot.end):
            raise Problem(403, "OUTSIDE_WINDOW")

    def status(self):
        return dict(receipts=list(self.receipts.values()), reviews=sorted(self.reviews.values()),
                    declaration_count=self.review_count, declaration_head=self.declaration_head, **LIMITS)

    def summary(self):
        return dict(schema="track-a/pilot-audit/1", position=self.position, head=self.head,
                    last_write=self.at, feed_sha256=self.feed_pin, mapping_sha256=self.snapshot.mapping_pin,
                    events=self.count, pending=self.count - len(self.receipts), receipts=len(self.receipts),
                    refused=len(self.refused), declaration_count=self.review_count,
                    declaration_head=self.declaration_head,
                    declarations_at_latest_cut=len(self.reviews), **LIMITS)

    def apply(self, kind, body):
        """Validate against the preceding state. False denotes an exact retry."""
        snap = self.snapshot
        if kind == "snapshot":
            wire.fields(body, "feed_sha256 mapping_sha256 count prefix")
            wire.pin(body["feed_sha256"])
            n = body["count"]
            require(type(n) is int and self.count < n <= len(snap.events)
                    and body["prefix"] == snap.prefix[n] and body["mapping_sha256"] == snap.mapping_pin)
            for event in snap.events[self.count:n]:
                self.current[event["case"]] = event
                if event["change"] == "DELIVERY":
                    self.evidence[event["case"]] = event["evidence"]
            self.count, self.feed_pin = n, body["feed_sha256"]
            self.reviews.clear()
        elif kind == "roles":
            wire.fields(body, "intake reviewer")
            require(self.count and body["intake"] != body["reviewer"])
            if self.credentials == body:
                return False
            for role, fingerprint in body.items():
                wire.pin(fingerprint)
                # A retired credential cannot be reassigned or reactivated.
                require(fingerprint not in self.keys or self.credentials[role] == fingerprint)
            self.keys.update({v: k for k, v in body.items()})
            self.credentials = body
        elif kind == "receipt":
            require(self.credentials)
            event = body["event_id"]
            require(encode(body) == encode(wire.receipt(snap.feed, snap.by_id[event], body["delivery"])))
            if event in self.receipts:
                if self.receipts[event] != digest(body):
                    raise Problem(409, "RECEIPT_CONFLICT")
                return False
            index = len(self.receipts)
            if index >= self.count or snap.events[index]["event_id"] != event:
                raise Problem(409, "OUT_OF_ORDER")
            self.receipts[event] = digest(body)
            if body["delivery"] == "REFUSED":
                self.refused.add(event)
        elif kind == "review":
            require(self.credentials and isinstance(body["decisions"], list) and len(body["decisions"]) == 1)
            if len(self.receipts) != self.count:
                raise Problem(409, "PENDING_RECEIPTS")
            decision = body["decisions"][0]
            key = (decision["execution"], decision["target"])
            rows = list(pilot.comparisons(snap.plan["controls"], self.current, self.evidence, True))
            result = dict(comparisons=rows, mapping_sha256=snap.mapping_pin, feed_sha256=self.feed_pin)
            try:
                pilot.compare_return(body, result, snap.plan, snap.feed, snap.by_id)
            except INVALID:
                raise Problem(409, "INELIGIBLE_REVIEW") from None
            for receipt in decision["receipts"]:
                event = receipt["event_id"]
                if self.receipts.get(event) != digest(receipt):
                    raise Problem(409, "IMPORT_MISMATCH")
                # Refusal of the delivery, registration or any intervening
                # decision on that revision cannot be hidden by its last row.
                current = snap.by_id[event]
                while True:
                    if current["event_id"] in self.refused:
                        raise Problem(409, "REFUSED_REVISION")
                    if current["change"] == "DELIVERY":
                        break
                    current = snap.by_id[current["previous"]]
            if key in self.reviews:
                if self.reviews[key] != digest(body):
                    raise Problem(409, "REVIEW_CONFLICT")
                return False
            self.reviews[key] = digest(body)
            self.review_count += 1
            self.declaration_head = digest([self.declaration_head, self.reviews[key]])
        else:
            raise ValueError("Unexpected history entry")
        return True

    def advance(self, at, kind, body):
        self.validate_clock(wire.timestamp(at))
        if not self.apply(kind, body):
            return False
        self.position += 1
        self.at = at
        self.head = digest([self.head, self.position, at, kind, body])
        return True

    def unchanged(self):
        info = self.path.lstat()
        require(os.path.samestat(self.file, info) and info.st_nlink == 1 and info.st_mode & 0o077 == 0)
        require(self.db.execute("PRAGMA data_version").fetchone()[0] == self.version)

    def write(self, kind, body):
        self.batch([(kind, body)])

    def batch(self, operations):
        """A credential change and an extended snapshot commit together."""
        # Any failed database operation requires restart and a fresh replay.
        try:
            with self.db:
                self.db.execute("BEGIN IMMEDIATE")
                self.unchanged()
                for kind, body in operations:
                    if not self.advance(now(), kind, body):
                        continue
                    self.db.execute("INSERT INTO history VALUES(?,?,?,?,?)",
                                    (self.position, self.at, kind, encode(body), self.head))
                    if kind == "snapshot":
                        self.db.execute("INSERT OR REPLACE INTO checkpoint VALUES(1,?,?,?,?)",
                                        (self.snapshot.raw, self.snapshot.mapping, self.position, self.head))
                    else:
                        self.db.execute("UPDATE checkpoint SET position=?,head=?", (self.position, self.head))
        except sqlite3.Error:
            self.version = None
            raise

    @classmethod
    def replay(cls, db):
        require(db.execute("PRAGMA application_id").fetchone() == (1398361650,)
                and db.execute("PRAGMA user_version").fetchone() == (1,)
                and db.execute("PRAGMA quick_check").fetchall() == [("ok",)])
        (raw, mapping, position, head), = db.execute("SELECT feed,mapping,position,head FROM checkpoint")
        ledger = cls(db, Snapshot(raw, mapping))
        for index, at, kind, data, expected in db.execute("SELECT * FROM history ORDER BY position"):
            body = decode(data)
            require(encode(body) == data and ledger.advance(at, kind, body))
            require(index == ledger.position and expected == ledger.head)
        require(ledger.credentials and ledger.position == position and ledger.head == head
                and ledger.count == len(ledger.snapshot.events) and ledger.feed_pin == ledger.snapshot.feed_pin)
        return ledger


def initialize(state, snapshot, credentials):
    with tempfile.TemporaryDirectory(dir=state.parent) as tmp:
        stage = Path(tmp) / "state"
        stage.mkdir(mode=0o700)
        path = stage / DATABASE
        with closing(sqlite3.connect(path)) as db:
            path.chmod(0o600)
            db.executescript(SCHEMA)
            ledger = Ledger(db, snapshot)
            ledger.batch([("snapshot", snapshot.cut()), ("roles", credentials)])
        wire.sync(stage)
        publish_directory(stage, state)
        wire.sync(state.parent)


@contextmanager
def opened(state, snapshot=None, credentials=None, previous_head=None):
    """Never recreate a missing database inside an existing custody root."""
    require(state.absolute() == state.resolve())
    if previous_head is not None:
        wire.pin(previous_head)
        require(state.exists())
    if snapshot and not state.exists():
        require(previous_head is None)
        initialize(state, snapshot, credentials)
    info = state.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and info.st_mode & 0o077 == 0)
    fd = os.open(state, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        path = state / DATABASE
        require(set(state.iterdir()) <= {path, state / (DATABASE + "-journal")})
        for item in state.iterdir():
            info = item.lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                    and info.st_uid == os.geteuid() and info.st_mode & 0o077 == 0)
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=rw", uri=True, timeout=1)) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA synchronous=FULL")
            db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 5 << 20)
            ledger = Ledger.replay(db)
            require(previous_head is None or previous_head == ledger.head)
            if snapshot:
                require(snapshot.mapping == ledger.snapshot.mapping)
                ledger.validate_clock(now())
                operations = []
                if snapshot.feed_pin != ledger.feed_pin:
                    require(len(snapshot.events) > ledger.count
                            and snapshot.prefix[ledger.count] == ledger.snapshot.prefix[-1])
                    ledger.snapshot = snapshot
                    operations.append(("snapshot", snapshot.cut()))
                ledger.batch([*operations, ("roles", credentials)])
            yield ledger
    finally:
        os.close(fd)
