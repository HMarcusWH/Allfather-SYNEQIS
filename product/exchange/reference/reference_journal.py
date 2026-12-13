"""Single-writer synthetic receipt journal, reconstructed and checked at startup."""
from contextlib import closing
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory

from integration_profile import parse_profile
from reference_contract import DEPS, HANDLERS, label, receipt, validate
from reference_wire import Feed, canonical, check, decode, digest, now, require

LIMIT = 4096
PROFILE = -1


class Conflict(Exception):
    pass


class Unavailable(Exception):
    pass


def consistent(ok):
    if not ok:
        raise Conflict("Conflicting history")


@dataclass(frozen=True)
class Observation:
    number: int
    entry: dict
    ancestors: dict

    @property
    def key(self):
        return self.number, self.entry["record_id"]

    @property
    def payload(self):
        return self.entry["payload"]


class Journal:
    """Each write is checked against exactly one feed, then committed before acknowledgement."""

    def __init__(self, path, feed, checkpoint=None, clock=now, profile=None):
        self.clock, self.feed, self.profile = clock, None, None
        self.rows, self.heads, self.owners = {}, {}, {}
        self.refused = set()
        self.tip, self.size, self.last = "0"*64, 0, ""
        self.last_seen = ""
        self.db = sqlite3.connect(path, timeout=2, check_same_thread=False)
        try:
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("CREATE TABLE IF NOT EXISTS log(seq INTEGER PRIMARY KEY, kind INTEGER,"
                            " at TEXT, source TEXT, data BLOB, pin TEXT)")
            self.db.execute("CREATE TABLE IF NOT EXISTS tip(id INTEGER PRIMARY KEY CHECK(id=1), pin TEXT)")
            with self.db:
                self.db.execute("BEGIN IMMEDIATE")
                for seq, n, at, source, raw, pin in self.db.execute("SELECT * FROM log ORDER BY seq"):
                    check("time", at)
                    consistent(seq == self.size + 1 and seq <= LIMIT and at >= self.last)
                    consistent(pin == self.hash_event(n, at, source, raw))
                    if n == PROFILE:
                        self.profile = self.binding(raw, source, feed)
                    elif n == 0:
                        resumed = Feed(raw, source, feed.header["workspace"], feed.header["recipient"])
                        consistent(self.feed is None or resumed.follows(self.feed))
                        self.feed = resumed
                    else:
                        consistent(self.feed and self.feed.pin == source and n in HANDLERS)
                        entry = decode(raw)
                        key = receipt(self.feed.channel, n, entry)
                        consistent(key not in self.rows)
                        self.install(key, self.prepare(n, entry, at))
                    self.size, self.tip, self.last = seq, pin, at
                self.check_tip()
                if checkpoint is not None:
                    consistent(checkpoint == self.tip)
                if self.size:
                    consistent(self.feed and self.profile == profile)
                elif profile is not None:
                    self.profile = self.binding(profile.raw, profile.pin, feed)
                    self.append(PROFILE, self.instant(), self.profile.pin, self.profile.raw)
                if self.feed is None or feed.pin != self.feed.pin:
                    consistent(self.feed is None or feed.follows(self.feed))
                    self.append(0, self.instant(), feed.pin, feed.raw)
                    self.feed = feed
                self.instant()
        except BaseException:
            self.db.close()
            raise

    def close(self):
        self.db.close()

    def binding(self, raw, pin, feed):
        updated = parse_profile(raw, pin, feed)
        if self.size:
            consistent(self.feed is not None)
            if self.profile is None:
                # Legacy journals can adopt an explicit v1 mapping only if
                # every prior record (including superseded ones) still fits.
                consistent(updated.version == 1)
                for row in self.rows.values():
                    updated.validate(row.number, row.payload)
            else:
                consistent(updated.extends(self.profile))
        return updated

    def check_tip(self):
        expected = [(self.tip,)] if self.size else []
        if self.db.execute("SELECT pin FROM tip").fetchall() != expected:
            raise Unavailable("Changed journal")

    def instant(self):
        at = self.clock()
        check("time", at)
        if at < max(self.last, self.last_seen):
            raise Unavailable("Clock moved behind recorded history")
        self.last_seen = at
        return at

    def hash_event(self, number, at, source, raw):
        return digest([self.tip, self.size + 1, number, at, source, sha256(raw).hexdigest()])

    def append(self, number, at, source, raw):
        if self.size >= LIMIT:
            raise Unavailable("Local journal full")
        pin = self.hash_event(number, at, source, raw)
        self.db.execute("INSERT INTO log VALUES(?,?,?,?,?,?)",
                        (self.size + 1, number, at, source, raw, pin))
        self.db.execute("INSERT OR REPLACE INTO tip VALUES(1,?)", (pin,))
        self.size, self.tip, self.last = self.size + 1, pin, at

    def prepare(self, n, entry, at):
        validate(n, entry)
        p = entry["payload"]
        previous = self.heads.get((n, entry["record_id"]))
        consistent(previous == entry["previous_sha256"])
        old = self.rows[previous] if previous else None
        consistent(entry["version"] == (old.entry["version"] + 1 if old else 1))
        ancestors = {}
        for k in DEPS.get(n, ()):
            pin = entry["dependencies"][label(k)]
            row = self.rows.get(pin)
            consistent(row and row.number == k)
            for ancestor, key in {**row.ancestors, k: pin}.items():
                consistent(ancestors.setdefault(ancestor, key) == key)
                consistent(self.heads[self.rows[key].key] == key)
        if 1 in ancestors:
            consistent(self.rows[ancestors[1]].payload["feed_sha256"] == self.feed.pin)
            if old:
                consistent(self.rows[old.ancestors[1]].payload["case"] == self.rows[ancestors[1]].payload["case"])
        if self.profile is not None:
            self.profile.validate(n, p)
        else:
            for name in ("reviewer", "evaluator"):
                if name in p:
                    require(p[name] == "example-reviewer")
        if n == 1:
            consistent(p["case"] in self.feed.latest and p == self.feed.reference(p["case"], p["delivery"]))
            if old and old.payload["event_id"] == p["event_id"]:
                consistent(p["delivery"] == old.payload["delivery"])
        if n == 2:
            # A saved review must never activate later just because a missing
            # sibling receipt arrived. Wait for all decisions before review.
            source = self.rows[ancestors[1]].payload
            consistent("SIBLING_PENDING" not in self.delivery_holds(source))
            require(p["version"] == self.feed.header["version"] and p["edition"] == self.feed.header["edition"]
                    and p["predicate"] == self.feed.header["tests"][p["control"]])
        if n == 9:
            case = self.rows[ancestors[1]].payload["case"]
            fact = self.feed.cases[case]["controls"][p["control"]]
            count = len(self.feed.header["required_witnesses"][p["control"]])
            require(p["behavior"] == fact["behavior"] and p["required"] == count
                    and p["verified"] == count - len(fact["gaps"]))
        if n == 21:
            require(p["awareness_version"] == entry["version"])
        if n == 28:
            # The report comparison (IP-012) pins the framework link (IP-011).
            link = self.rows[ancestors[11]].payload
            require(p["requirement"] == link["requirement"] and p["requirement_version"] == link["version"]
                    and self.rows[ancestors[9]].payload["control"] == link["control"])
        row = Observation(n, entry, ancestors)
        identity = self.identity(row)
        if identity:
            consistent(self.owners.get(identity, entry["record_id"]) == entry["record_id"])
            consistent(not old or self.identity(old) == identity)
        if n in (2, 3, 9, 34) and old:
            consistent(p["control"] == old.payload["control"])
        self.evaluate(row, at)
        return row

    def identity(self, row):
        n, p = row.number, row.payload
        if n in (2, 9):
            return n, self.rows[row.ancestors[1]].payload["case"], p["control"]
        keys = {1: ("case",), 16: ("run", "occurrence"), 21: ("incident",)}.get(n)
        return (n, *(p[k] for k in keys)) if keys else None

    def install(self, key, row):
        self.rows[key] = row
        self.heads[row.key] = key
        identity = self.identity(row)
        if identity:
            self.owners[identity] = row.entry["record_id"]

        if row.number == 1 and row.payload["delivery"] == "REFUSED":
            self.refused.add((row.payload["case"], row.payload["revision"]))

    def delivery_holds(self, source):
        """All aliases for an execution must have current, unrefused deliveries."""
        reasons = set()
        for case, evidence in self.feed.cases.items():
            if evidence["execution"] != source["execution"]:
                continue
            current = self.feed.latest[case]
            if (case, current["revision"]) in self.refused:
                reasons.add("DELIVERY_REFUSED")
            if case == source["case"]:
                continue
            owner = self.owners.get((1, case))
            pin = self.heads.get((1, owner))
            if pin is None or self.rows[pin].payload["event_id"] != current["event_id"]:
                reasons.add("SIBLING_PENDING")
        return reasons

    def evaluate(self, row, at):
        n, p = row.number, row.payload
        parents = {k: self.rows[row.ancestors[k]].payload for k in DEPS.get(n, ())}
        details, holds = HANDLERS[n](n, p, parents, at)
        if n == 1:
            if p["feed_sha256"] != self.feed.pin:
                holds.append("SOURCE_ADVANCED")
            holds.extend(self.feed.execution_holds(p["case"]))
            holds.extend(self.delivery_holds(p))
        if n == 2:
            behavior = self.feed.cases[parents[1]["case"]]["controls"][p["control"]]["behavior"]
            if p["disposition"] == "SUPPORTED" and behavior != "PASS":
                holds.append("SOURCE_DOES_NOT_SUPPORT")
        return details, holds

    @staticmethod
    def delivery(p):
        return dict(schema="track-a/delivery-return/2", channel=p["channel"], event_id=p["event_id"],
                    delivery=p["delivery"], authority_granted=False, partner_assessment="NOT_ASSESSED")

    def view(self, n, pin, at):
        row = self.rows.get(pin)
        if not row or row.number != n:
            raise LookupError
        details, reasons = self.evaluate(row, at)
        if self.heads[row.key] != pin:
            reasons.append("SUPERSEDED")
        for k, parent in row.ancestors.items():
            prior = self.rows[parent]
            if self.heads[prior.key] != parent or self.evaluate(prior, at)[1]:
                reasons.append(label(k) + "_HELD")
        if n == 1:
            returned = self.delivery(row.payload)
            details.update(delivery_return=returned, delivery_sha256=digest(returned))
        if n == 2 and set(reasons) <= {"UNKNOWN", "ADVERSE"}:
            source = self.rows[row.ancestors[1]].payload
            declaration = dict(schema="track-a/declared-disposition/2", event_id=source["event_id"],
                               receipt_sha256=digest(self.delivery(source)),
                               **{k: row.payload[k] for k in ("reviewer", "control", "disposition")})
            details.update(declaration=declaration, declaration_sha256=digest(declaration))
        return dict(integration=label(n), receipt_sha256=pin, record=row.entry,
                    stage="HELD" if reasons else "RECORDED", holds=sorted(set(reasons)),
                    evaluated_at=at, details=details, journal_sha256=self.tip,
                    effect="REFERENCE_ONLY", authority_granted=False, partner_assessment="NOT_ASSESSED")

    def read(self, n, pin):
        self.check_tip()
        return self.view(n, pin, self.instant())

    def submit(self, n, entry):
        at = self.instant()
        pin = receipt(self.feed.channel, n, entry)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            self.check_tip()
            if pin in self.rows:
                return 200, self.view(n, pin, at)
            row = self.prepare(n, entry, at)
            self.append(n, at, self.feed.pin, canonical(entry))
        self.install(pin, row)
        return 201, self.view(n, pin, at)


def migrate_profile(source, destination, feed, checkpoint, old_profile, new_profile):
    """Rehearse an additive profile change offline. Publish a new, replayed copy only."""
    check("sha256", checkpoint)
    require(new_profile is not None)
    source, destination = Path(source), Path(destination)
    require(source.is_file() and not source.is_symlink())
    require(not destination.parent.is_symlink() and not destination.parent.stat().st_mode & 0o077)
    with TemporaryDirectory(dir=destination.parent) as temp:
        candidate = Path(temp) / "candidate.sqlite"
        candidate.touch(mode=0o600, exist_ok=False)
        with closing(sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True, timeout=2)) as src:
            src.execute("BEGIN")
            consistent(src.execute("SELECT pin FROM tip").fetchall() == [(checkpoint,)])
            with closing(sqlite3.connect(candidate)) as dst:
                src.backup(dst)
            with closing(Journal(candidate, feed, checkpoint, profile=old_profile)) as journal:
                # Do not combine a feed advance with a mapping change.
                consistent(journal.tip == checkpoint)
                updated = journal.binding(new_profile.raw, new_profile.pin, feed)
                with journal.db:
                    journal.append(PROFILE, journal.instant(), updated.pin, updated.raw)
                head = journal.tip
            with closing(Journal(candidate, feed, head, profile=new_profile)) as verified:
                consistent(verified.tip == head)
            # Publish on the same filesystem without replacing another journal.
            os.link(candidate, destination)
            return head
