#!/usr/bin/env python3
"""Reconcile synthetic outcome feedback against an exact local decision and report."""

import argparse
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys


FIXTURE_PIN = "056a8861c324c2f852c4f09b90bf72069793eb29210144db495639c59a1bf3d1"
MAX_BYTES = 32_768
MAX_SNAPSHOT = 128 << 20
MAX_EVENTS = 128
OUTCOMES = ("MET", "NOT_MET", "DISPUTED", "UNOBSERVED")
SCOPE = {"source_system": "demo", "tenant": "synthetic", "workspace": "council-lab"}
EVENT_KEYS = {"id", "predecessor", "outcome", "observed_at", "received_at"}
APP_ID = 0x53594E46
FULL = "review-full"
LIMITED = "review-limited"
PUBLISHED = "OBSERVED_LOCAL_PUBLICATION"
HISTORICAL_ACTIVATION = "HISTORICAL_ACTIVATION_OBSERVED"
RECIPIENT_PERMISSIONS = {
    "review": "recipient.review.full",
    "activation": "recipient.reliance.activate.full",
    "withdrawal": "recipient.reliance.withdraw.full",
}
RECIPIENT_COMMANDS = {"review": "REVIEW", "activation": "ACTIVATE", "withdrawal": "WITHDRAW"}
TABLES = {
    "feedback_basis": """CREATE TABLE feedback_basis (
        digest TEXT PRIMARY KEY NOT NULL CHECK(length(digest)=64),
        request TEXT NOT NULL UNIQUE CHECK(length(request)=64),
        body BLOB NOT NULL CHECK(length(body) BETWEEN 1 AND 32768),
        effect BLOB NOT NULL CHECK(length(effect) BETWEEN 1 AND 32768),
        report BLOB NOT NULL CHECK(length(report) BETWEEN 1 AND 32768)) STRICT""",
    "feedback_contract": """CREATE TABLE feedback_contract (
        id INTEGER PRIMARY KEY CHECK(id=1),
        body BLOB NOT NULL CHECK(length(body) BETWEEN 1 AND 32768)) STRICT""",
    "feedback_events": """CREATE TABLE feedback_events (
        position INTEGER PRIMARY KEY, digest TEXT NOT NULL UNIQUE CHECK(length(digest)=64),
        event_id TEXT NOT NULL UNIQUE,
        basis TEXT NOT NULL REFERENCES feedback_basis(digest),
        predecessor TEXT UNIQUE REFERENCES feedback_events(digest), body BLOB NOT NULL
        CHECK(length(body) BETWEEN 1 AND 32768)) STRICT""",
}
SCHEMA = dict(TABLES)
for table in TABLES:
    for action in ("UPDATE", "DELETE"):
        trigger = f"{table}_no_{action.lower()}"
        SCHEMA[trigger] = (f"CREATE TRIGGER {trigger} BEFORE {action} ON {table} "
                           "BEGIN SELECT RAISE(ABORT,'immutable feedback'); END")


class Refused(ValueError):
    """A local feedback commitment or transition was refused."""


def need(condition, reason):
    if not condition:
        raise Refused(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def digest(value):
    need(type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value), "invalid digest")
    return value


def canon(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode()


def pairs(values):
    output = dict(values)
    need(len(output) == len(values), "duplicate document keys")
    return output


def document(raw, *, canonical=True):
    need(type(raw) is bytes and 0 < len(raw) <= MAX_BYTES, "invalid document size")
    value = json.loads(raw, object_pairs_hook=pairs)
    need(type(value) is dict and (not canonical or canon(value) == raw), "invalid document encoding")
    return value


def parse_time(value):
    need(type(value) is str and re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z", value
    ), "invalid measurement timestamp")
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ")


def eligible_scope(value, scope):
    need(all(value.get(key) == id_ for key, id_ in scope.items()), "wrong product scope")


@dataclass(frozen=True)
class Basis:
    body: bytes
    effect: bytes
    report: bytes

    @property
    def digest(self):
        return sha(self.body)


def bound_release(observation, effect, report_pin, scope):
    expected = dict(scope, schema="syneqis-local-briefing-release-observation/v1",
                    request_sha256=effect["request_sha256"], snapshot_sha256=effect["snapshot_sha256"],
                    action_sha256=effect["action_sha256"], report_sha256=report_pin,
                    audience=FULL)
    keys = {"publication_sha256", "effect_position", "reservation_position", "publication_position", "recipient"}
    need(type(observation) is dict and set(observation) == expected.keys() | keys and effect["effect_count"] == 1
         and all(observation[key] == value for key, value in expected.items()),
         "release observation does not bind this decision and briefing")
    recipient = observation["recipient"]
    need(type(recipient) is dict and set(recipient) == RECIPIENT_PERMISSIONS.keys() | {"cut"},
         "unsupported recipient cut")
    positions = [observation[key] for key in ("effect_position", "reservation_position", "publication_position")]
    for event in RECIPIENT_PERMISSIONS:
        value = recipient[event]
        need(type(value) is dict and set(value) == {"position", "digest"}, "unsupported recipient event")
        positions.append(value["position"])
        digest(value["digest"])
    need(all(type(position) is int and position > 0 for position in positions)
         and positions == sorted(set(positions)) and type(recipient["cut"]) is int
         and recipient["cut"] == recipient["activation"]["position"], "invalid historical reliance cut")
    publication = {"state": PUBLISHED, "audience": FULL,
                   "publication_sha256": digest(observation["publication_sha256"]),
                   "position": observation["publication_position"]}
    reliance = {"state": HISTORICAL_ACTIVATION, "audience": FULL, "cut": recipient["cut"],
                "activation_sha256": recipient["activation"]["digest"],
                "withdrawal_sha256": recipient["withdrawal"]["digest"]}
    return publication, reliance


def bind(effect_bytes, effect_pin, report_bytes, report_pin, scope, release_observation=None):
    """Bind the independently retained N08 observation to the exact N12 citation."""
    need(sha(effect_bytes) == digest(effect_pin) and sha(report_bytes) == digest(report_pin),
         "evidence commitment mismatch")
    effect, report = document(effect_bytes), document(report_bytes)
    eligible_scope(effect, scope)
    eligible_scope(report, scope)
    need(effect["schema"] == "syneqis-effect-observation/v1"
         and report["schema"] == "syneqis-competition-briefing-input/v1"
         and report["status"] == "AWAITING_ADJUDICATION", "unsupported evidence profile")
    need(effect["evidence_sha256"] == [report_pin], "decision did not cite the exact briefing")
    allowed = {"LOCAL_RECORD_WRITTEN", "APPROVAL_REQUESTED", "APPROVED", "DENIED", "APPROVAL_REVOKED"}
    state, count = effect["state"], effect["effect_count"]
    need(state in allowed and type(count) is int and count == int(state == "LOCAL_RECORD_WRITTEN"),
         "effect count disagrees with decision state")
    need(effect["effect_sha256"] == (effect["action_sha256"] if count else None), "effect digest mismatch")
    need(type(effect["sequence"]) is int and 1 <= effect["sequence"] <= 4096,
         "invalid decision checkpoint")
    for key in ("request_sha256", "proposal_sha256", "verdict_sha256", "action_sha256",
                "tip_sha256", "snapshot_sha256"):
        digest(effect[key])
    capture_pair = []
    for key in ("before", "after"):
        capture = report[key]
        need(set(capture) == {"capture_sha256", "source_sha256", "reference"},
             "incomplete competition source commitment")
        eligible_scope(capture["reference"], scope)
        need(capture["reference"]["kind"] == "EVIDENCE", "wrong evidence kind")
        digest(capture["source_sha256"])
        capture_pair.append(digest(capture["capture_sha256"]))
    need(len(set(capture_pair)) == 2, "competition cut repeats a capture")
    body = {
        "schema": "syneqis-local-feedback-basis/v1",
        "scope": scope,
        "report_sha256": report_pin,
        "capture_sha256": capture_pair,
        "effect_observation_sha256": effect_pin,
        "decision_request_sha256": effect["request_sha256"],
        "decision_proposal_sha256": effect["proposal_sha256"],
        "decision_verdict_sha256": effect["verdict_sha256"],
        "decision_checkpoint": {
            "sequence": effect["sequence"],
            "tip_sha256": effect["tip_sha256"],
            "snapshot_sha256": effect["snapshot_sha256"],
        },
        "effect_count": count,
        "effect_sha256": effect["effect_sha256"],
        "decision_state": state,
        "release_approval": {"state": "UNOBSERVED", "reason": "N10_REPORT_RELEASE_UNBOUND"},
        "reliance": {"state": "UNOBSERVED", "reason": "N10_RECIPIENT_RELIANCE_UNBOUND"},
    }
    if release_observation is not None:
        publication, reliance = bound_release(release_observation, effect, report_pin, scope)
        body.update(release_approval=publication, reliance=reliance,
                    release_observation=release_observation)
    return Basis(canon(body), effect_bytes, report_bytes)


@contextmanager
def transaction(db, statement="BEGIN IMMEDIATE"):
    db.execute(statement)
    try:
        yield
        db.execute("COMMIT")
    except Exception:
        db.execute("ROLLBACK")
        raise


class FeedbackStore:
    def __init__(self, path, scope, window):
        need(set(scope) == set(SCOPE) and all(type(value) is str and re.fullmatch(
            r"[A-Za-z0-9._-]{1,128}", value
        ) for value in scope.values()), "invalid feedback scope")
        need(set(window) == {"start", "end"}, "invalid measurement window")
        duration = parse_time(window["end"]) - parse_time(window["start"])
        need(0 < duration.total_seconds() <= 366 * 86_400, "invalid measurement window")
        self.path = Path(path)
        self.scope = dict(scope)
        self.window = dict(window)
        self.contract = canon({"scope": self.scope, "window": self.window,
                               "owner": "local-feedback-observer",
                               "source": "FROZEN_LOCAL_OUTCOME_FIXTURES",
                               "impact": "ADVISORY_ONLY"})
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            need(stat.S_ISREG(self.path.lstat().st_mode), "invalid feedback store")
        else:
            os.close(fd)
        with closing(self.connect()) as db, transaction(db):
            app = db.execute("PRAGMA application_id").fetchone()[0]
            version = db.execute("PRAGMA user_version").fetchone()[0]
            schema = dict(db.execute(
                "SELECT name,substr(sql,1,4096) FROM sqlite_schema WHERE substr(name,1,7) != 'sqlite_'",
            ))
            if app == 0 and version == 0 and not schema:
                for sql in SCHEMA.values():
                    db.execute(sql)
                db.execute("INSERT INTO feedback_contract VALUES(1,?)", (self.contract,))
                db.execute("PRAGMA application_id=0x53594E46")
                db.execute("PRAGMA user_version=1")
            else:
                need((app, version) == (APP_ID, 1) and schema == SCHEMA, "unsupported feedback store")
                need(db.execute("SELECT id,body FROM feedback_contract").fetchall() == [(1, self.contract)],
                     "feedback contract changed")

    def connect(self):
        db = sqlite3.connect(self.path, isolation_level=None, timeout=10)
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        return db

    def verify_basis(self, basis):
        expected = document(basis.body)
        checked = bind(basis.effect, expected["effect_observation_sha256"],
                       basis.report, expected["report_sha256"], self.scope,
                       expected.get("release_observation"))
        need(checked == basis, "feedback basis changed")
        return expected

    def event(self, basis_id, effect_count, value):
        need(set(value) == EVENT_KEYS, "invalid feedback event fields")
        need(type(value["id"]) is str and re.fullmatch(r"[A-Za-z0-9._-]{1,128}", value["id"]),
             "invalid feedback id")
        need(value["outcome"] in OUTCOMES, "invalid feedback outcome")
        need(effect_count == 1 or value["outcome"] in ("DISPUTED", "UNOBSERVED"),
             "measured outcome requires an observed local effect")
        observed, received = parse_time(value["observed_at"]), parse_time(value["received_at"])
        start, end = parse_time(self.window["start"]), parse_time(self.window["end"])
        need(start <= observed < end and observed <= received, "feedback time outside its window")
        if value["predecessor"] is not None:
            digest(value["predecessor"])
        return dict(value, schema="syneqis-local-feedback-event/v1", basis_sha256=basis_id,
                    contract_sha256=sha(self.contract), late=received >= end)

    def append(self, basis, value):
        checked = self.verify_basis(basis)
        event = self.event(basis.digest, checked["effect_count"], value)
        body = canon(event)
        pin = sha(body)
        with closing(self.connect()) as db, transaction(db):
            previous = db.execute("SELECT request,body,effect,report FROM feedback_basis WHERE digest=?",
                                  (basis.digest,)).fetchone()
            request = checked["decision_request_sha256"]
            if previous is None:
                need(db.execute("SELECT 1 FROM feedback_basis WHERE request=?", (request,)).fetchone()
                     is None, "decision already has an exact feedback basis")
                db.execute("INSERT INTO feedback_basis VALUES(?,?,?,?,?)",
                           (basis.digest, request, basis.body, basis.effect, basis.report))
            else:
                need(previous == (request, basis.body, basis.effect, basis.report),
                     "feedback basis conflict")
            existing = db.execute("SELECT position,digest,body FROM feedback_events WHERE event_id=?",
                                  (event["id"],)).fetchone()
            if existing is not None:
                need(existing[1:] == (pin, body), "feedback id conflict")
                return {"position": existing[0], "event_sha256": pin, "replayed": True}
            head = db.execute("SELECT digest,body FROM feedback_events WHERE basis=? "
                              "ORDER BY position DESC LIMIT 1", (basis.digest,)).fetchone()
            need(event["predecessor"] == (head[0] if head else None), "stale feedback predecessor")
            if head:
                predecessor = document(head[1])
                need(event["observed_at"] == predecessor["observed_at"]
                     and event["received_at"] >= predecessor["received_at"],
                     "correction changed measurement identity or arrived out of order")
            need(db.execute("SELECT count(*) FROM feedback_events").fetchone()[0] < MAX_EVENTS,
                 "feedback event limit reached")
            result = db.execute(
                "INSERT INTO feedback_events(digest,event_id,basis,predecessor,body) VALUES(?,?,?,?,?)",
                (pin, event["id"], basis.digest, event["predecessor"], body),
            )
            return {"position": result.lastrowid, "event_sha256": pin, "replayed": False}

    def report(self, through):
        need(type(through) is int and 0 <= through <= MAX_EVENTS, "invalid feedback cut")
        with closing(self.connect()) as db, transaction(db, "BEGIN"):
            rows = db.execute(
                "SELECT f.position,f.digest,f.event_id,f.basis,f.predecessor,f.body,"
                "b.request,b.body,b.effect,b.report "
                "FROM feedback_events f JOIN feedback_basis b ON f.basis=b.digest "
                "WHERE f.position<=? ORDER BY f.position LIMIT ?", (through, MAX_EVENTS + 1),
            ).fetchall()
            need(len(rows) == through, "incomplete feedback cut")
            heads, commitments, verified = {}, [], {}
            for expected_position, row in enumerate(rows, 1):
                position, pin, event_id, basis_id, predecessor, body, request, basis, effect, report = row
                need(position == expected_position and sha(body) == pin and sha(basis) == basis_id,
                     "feedback cut digest or sequence mismatch")
                existing = verified.get(basis_id)
                if existing is None:
                    checked = self.verify_basis(Basis(basis, effect, report))
                    need(checked["decision_request_sha256"] == request, "feedback decision pin changed")
                    verified[basis_id] = checked["effect_count"]
                parsed = document(body)
                fields = {key: parsed[key] for key in EVENT_KEYS}
                need(canon(self.event(basis_id, verified[basis_id], fields)) == body
                     and parsed["id"] == event_id and parsed["predecessor"] == predecessor,
                     "feedback event disagrees with stored commitment")
                prior = heads.get(basis_id)
                need(predecessor == (prior[0] if prior else None),
                     "feedback history predecessor mismatch")
                if prior:
                    need(prior[1]["observed_at"] == parsed["observed_at"]
                         and prior[1]["received_at"] <= parsed["received_at"],
                         "feedback history measurement changed")
                commitments.append(pin)
                heads[basis_id] = (pin, parsed)
        counts = dict.fromkeys(OUTCOMES, 0)
        for _, event in heads.values():
            counts[event["outcome"]] += 1
        return canon({
            "schema": "syneqis-local-feedback-report/v1",
            "contract_sha256": sha(self.contract),
            "through": through,
            "event_sha256": commitments,
            "heads": {basis: pin for basis, (pin, _) in heads.items()},
            "counts": counts,
            "impact": "ADVISORY_ONLY",
        })


def fixture_path(program):
    return (program.parent / "fixtures" / "outcomes.json" if program.name == "feedback.py"
            else program.parent.parent / "share" / "syneqis" / "feedback" / "outcomes.json")


def run_tool(directory, command, *args):
    run = subprocess.run([directory / command, *args], env={}, cwd=directory,
                         check=True, capture_output=True, timeout=60)
    return run.stdout.removesuffix(b"\n")


def file_hash(stream, bound):
    hasher = hashlib.sha256()
    remaining = bound
    while remaining:
        chunk = stream.read(min(remaining, 1 << 20))
        need(chunk, "incomplete authority snapshot")
        hasher.update(chunk)
        remaining -= len(chunk)
    return hasher.hexdigest()


@contextmanager
def authority_snapshot(path, expected_pin, *, version=10):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        need(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= MAX_SNAPSHOT,
             "authority snapshot size or type is unsupported")
        for suffix in ("-wal", "-journal"):
            sidecar = path.with_name(path.name + suffix)
            if os.path.lexists(sidecar):
                need(sidecar.lstat().st_size == 0, "authority snapshot still has a journal")
        need(file_hash(stream, info.st_size) == digest(expected_pin), "authority snapshot pin mismatch")
        uri = f"file:/proc/self/fd/{stream.fileno()}?mode=ro&immutable=1"
        with closing(sqlite3.connect(uri, uri=True)) as db:
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 2 << 20)
            budget = iter(range(10_000))
            db.set_progress_handler(lambda: int(next(budget, None) is None), 1000)
            need(db.execute("PRAGMA application_id").fetchone() == (0x53594E41,)
                 and version in (9, 10) and db.execute("PRAGMA user_version").fetchone() == (version,),
                 "unsupported briefing authority snapshot")
            tables = {name: (kind, strict) for _, name, kind, _, _, strict in db.execute("PRAGMA main.table_list")}
            required = ("release_reservations", "release_publications", "release_attempts",
                        "monitor_occurrences", "monitor_occurrence_attempts", "adaptation_candidates",
                        "adaptation_assessments", "adaptation_selections", "adaptation_attempts")
            need(all(tables.get(name) == ("table", 1) for name in required)
                 and tables.get("briefing_recipient_events") == (("table", 1) if version == 10 else None),
                 "inconsistent briefing authority schema")
            yield db
        final = os.fstat(stream.fileno())
        need(os.path.samestat(final, path.lstat())
             and (info.st_size, info.st_mtime_ns, info.st_ctime_ns) ==
                 (final.st_size, final.st_mtime_ns, final.st_ctime_ns),
             "authority snapshot changed during replay")


@contextmanager
def audience_directory(path, parent_fd=None):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
    try:
        yield fd
    finally:
        os.close(fd)


def projection_bytes(directory, audience):
    with audience_directory(directory) as release:
        need(set(os.listdir(release)) == {FULL, LIMITED}, "release audience inventory mismatch")
        with audience_directory(audience, release) as parent:
            name = "briefing.json"
            need(os.listdir(parent) == [name], "briefing projection inventory mismatch")
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            with os.fdopen(os.open(name, flags, dir_fd=parent), "rb") as stream:
                info = os.fstat(stream.fileno())
                need(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= MAX_BYTES,
                     "briefing projection size or type is unsupported")
                raw = stream.read(MAX_BYTES + 1)
                need(len(raw) == info.st_size, "briefing projection changed during replay")
                return raw


def exactly_one(db, sql, args, description):
    found = db.execute(sql + " LIMIT 2", args).fetchall()
    need(len(found) == 1, f"missing or ambiguous {description}")
    return found[0]


def historical_authority(db, position, actor, permission, scope):
    fields = exactly_one(db, "SELECT e.actor,e.permission,e.reason,e.source_system,e.tenant,e.workspace,"
        "e.session_id,e.generation,e.policy_digest,e.evaluated_at,s.actor,s.generation,s.issued_at,s.expires_at,"
        "r.revoked_at FROM authority_evaluations e JOIN authority_sessions s USING(session_id) "
        "JOIN authority_policies p ON p.generation=e.generation AND p.digest=e.policy_digest "
        "LEFT JOIN authority_revocations r USING(session_id) WHERE e.position=?", (position,), "authority evaluation")
    need(fields[:6] == (actor, permission, "GRANTED", scope["source_system"], scope["tenant"], scope["workspace"])
         and fields[10:12] == (actor, fields[7]), "native authority does not bind this event")
    at, issued, expiry = map(parse_time, (fields[9], fields[12], fields[13]))
    need(issued <= at < expiry and (fields[14] is None or at <= parse_time(fields[14])),
         "native authority session was outside its interval")
    return fields[6:9]


def observe_recipient(db, request, receipt, report_pin, cut, scope, actors):
    need(type(cut) is dict and set(cut) == RECIPIENT_PERMISSIONS.keys() | {"cut"},
         "unsupported historical recipient cut")
    events = db.execute("SELECT position,command,actor,predecessor,envelope,digest FROM briefing_recipient_events "
                        "WHERE request_digest=? ORDER BY position LIMIT 4", (request,)).fetchall()
    need(len(events) == len(RECIPIENT_PERMISSIONS), "incomplete recipient event history")
    observed = {}
    prior, last = None, receipt["publication_position"]
    for (event, permission), (position, command, actor, predecessor, body, pin) in zip(
        RECIPIENT_PERMISSIONS.items(), events, strict=True
    ):
        need(type(position) is int and last < position and command == RECIPIENT_COMMANDS[event]
             and actor not in actors and predecessor == prior and isinstance(pin, bytes)
             and len(pin) == 32 and sha(body) == pin.hex(), "recipient event lineage mismatch")
        expected = dict(scope, schema="syneqis-local-briefing-recipient-event/v1", command=command,
                        actor=actor, audience=FULL, authority_position=position,
                        release_request_sha256=request.hex(), publication_sha256=sha(canon(receipt)),
                        action_sha256=receipt["action_sha256"], report_sha256=report_pin,
                        projection_sha256=report_pin, predecessor_sha256=prior.hex() if prior else None)
        need(body == canon(expected), "recipient event binding mismatch")
        historical_authority(db, position, actor, permission, scope)
        observed[event] = {"position": position, "digest": pin.hex()}
        need(canon(cut[event]) == canon(observed[event]), "retained recipient event pin mismatch")
        prior, last = pin, position
    need(type(cut["cut"]) is int and cut["cut"] == observed["activation"]["position"],
         "retained cut is not the historical activation position")
    return dict(observed, cut=cut["cut"])


def observe_release(snapshot, snapshot_pin, release, native, effect, report, scope, *, publication_only=False):
    """Replay a v9 publication alone or a v10 publication with a distinct recipient cut."""
    if publication_only:
        need(digest(native["publication_snapshot_sha256"]) == snapshot_pin, "prior publication pin mismatch")
    report_pin = sha(report)
    request, action_pin = digest(effect["request_sha256"]), digest(effect["action_sha256"])
    need(scope == SCOPE and native["mode"] == "LOCAL_BRIEFING_RELEASE_DEMO"
         and native["database"] == "authority.sqlite3", "unsupported briefing release witness")
    eligible_scope(effect, scope)
    eligible_scope(document(report), scope)
    need(native["source_cut_sha256"] == report_pin and effect["evidence_sha256"] == [report_pin]
         and effect["snapshot_sha256"] == snapshot_pin and native["request_sha256"] == request
         and native["action_sha256"] == action_pin and effect["effect_count"] == 1
         and native["history"] == {"sequence": effect["sequence"], "tip": effect["tip_sha256"]}
         and effect["state"] == "LOCAL_RECORD_WRITTEN" and effect["effect_sha256"] == action_pin,
         "release witness does not bind the exact approved briefing")
    denied = digest(native["denied_request_sha256"])
    need(denied != request, "release approval and denial identities overlap")
    request_key = bytes.fromhex(request)
    withheld = canon({"schema": "syneqis-local-briefing-projection/v1",
                      "scope": dict(scope, audience=LIMITED), "status": "WITHHELD_BY_POLICY"})
    full, limited = projection_bytes(release, FULL), projection_bytes(release, LIMITED)
    need(full == report and limited == withheld, "briefing projection bytes changed or exceeded disclosure")
    action_bytes = canon(dict(scope, schema="syneqis-local-briefing-release-plan/v1",
        operation="M20_LOCAL_BRIEFING_PROJECTION", source_cut_sha256=report_pin,
        audiences=[{"audience": audience, "projection_sha256": sha(content)}
                   for audience, content in ((FULL, full), (LIMITED, limited))]))
    need(sha(action_bytes) == action_pin, "audience projections differ from approved action")
    with authority_snapshot(snapshot, snapshot_pin, version=9 if publication_only else 10) as db:
        row = exactly_one(db, "SELECT q.action,q.action_digest,q.actor,q.position,d.actor,d.position,d.decision,"
            "e.payload,e.payload_digest,e.position,r.action_digest,r.source_reference,r.owner,r.destination,"
            "r.position,r.effect_position,p.position,p.envelope,p.digest,c.reference,c.payload_digest,s.payload,"
            "s.payload_digest,s.attached_at,l.event,l.seq FROM record_requests q "
            "JOIN record_decisions d USING(request_digest) JOIN record_effects e USING(request_digest) "
            "JOIN release_reservations r USING(request_digest) JOIN release_publications p USING(request_digest) "
            "JOIN decision_citations c USING(proposal_id) JOIN decision_evidence s "
            "ON s.reference=c.reference AND s.mission_id=c.mission_id "
            "JOIN record_ledger l ON l.position=e.position AND l.request_digest=q.request_digest "
            "WHERE q.request_digest=?", (request_key,), "native release")
        (approved, approved_pin, requester, requested_at, signer, signed_at, decision, payload, payload_pin,
         effect_at, release_pin, source_reference, publisher, destination, reserved_at, reserved_effect,
         published_at, envelope, publication_pin, citation, citation_pin, source, source_pin, source_at,
         ledger_event, sequence) = row
        need(approved == payload == action_bytes and approved_pin == payload_pin == release_pin == bytes.fromhex(action_pin)
             and requester == publisher and requester != signer and decision == "APPROVED"
             and source_at < requested_at < signed_at < effect_at < reserved_at < published_at
             and effect_at == reserved_effect and destination == str(release.resolve(strict=True))
             and ledger_event == "LOCAL_RECORD_WRITTEN" and 1 <= sequence <= effect["sequence"],
             "publication does not follow exact approval and reservation")
        reference = document(citation)
        eligible_scope(reference, scope)
        need(reference["kind"] == "EVIDENCE" and source_reference == citation and source == report
             and citation_pin == source_pin == bytes.fromhex(report_pin), "published source citation mismatch")
        publication = dict(scope, schema="syneqis-local-publication-receipt/v1", actor=publisher,
                           request_sha256=request, action_sha256=action_pin, effect_position=effect_at,
                           reservation_position=reserved_at, publication_position=published_at)
        need(envelope == canon(publication) and sha(envelope) == digest(native["publication_sha256"])
             and publication_pin == bytes.fromhex(native["publication_sha256"]), "publication receipt pin mismatch")
        consumer = historical_authority(db, effect_at, publisher, "approval.consume_local_record", scope)
        for position, operation, status, receipt_pin in (
            (reserved_at, "RESERVE", {"RELEASE_RESERVED"}, None),
            (published_at, "PUBLISH", {"RELEASE_PUBLISHED", "RELEASE_RECOVERED"}, publication_pin),
        ):
            attempt = exactly_one(db, "SELECT command,request_digest,action_digest,reason,receipt_digest "
                                  "FROM release_attempts WHERE position=?", (position,), "native release attempt")
            need(attempt[:3] == (operation, request_key, approved_pin) and attempt[3] in status
                 and attempt[4] == receipt_pin, "release attempt does not bind publication")
            need(historical_authority(db, position, publisher, "release.publish_local", scope) == consumer,
                 "publication authority session differs from native consumption")
        tables = ("release_reservations", "release_publications")
        if not publication_only:
            tables += ("briefing_recipient_events",)
        for table in tables:
            need(db.execute(f"SELECT 1 FROM {table} WHERE request_digest=?", (bytes.fromhex(denied),)).fetchone() is None,
                 "denied briefing has a native publication or recipient record")
        common = dict(scope, request_sha256=request, snapshot_sha256=snapshot_pin, action_sha256=action_pin,
                      report_sha256=report_pin, audience=FULL, publication_sha256=native["publication_sha256"],
                      effect_position=effect_at, reservation_position=reserved_at, publication_position=published_at)
        if publication_only:
            return dict(common, schema="syneqis-local-briefing-publication-observation/v1")
        observed = observe_recipient(db, request_key, publication, report_pin, native["recipient"], scope,
                                     {requester, signer})
    return dict(common, schema="syneqis-local-briefing-release-observation/v1", recipient=observed)


def check_effect(binaries, snapshot, snapshot_pin, native, request):
    return run_tool(binaries, "syneqis-effect-check", "--snapshot", snapshot,
                    "--snapshot-sha256", snapshot_pin,
                    "--source-system", SCOPE["source_system"], "--tenant", SCOPE["tenant"],
                    "--workspace", SCOPE["workspace"], "--request-sha256", request,
                    "--sequence", str(native["history"]["sequence"]),
                    "--tip-sha256", native["history"]["tip"])


def fixture(directory, binaries, frozen, *, replay_upgrade=False):
    frozen_bytes = frozen.read_bytes()
    need(sha(frozen_bytes) == FIXTURE_PIN, "frozen outcome fixture changed")
    plan = document(frozen_bytes, canonical=False)
    directory.mkdir(mode=0o700)
    report = run_tool(binaries, "syneqis-competition", "--out", directory / "competition", "--native")
    report_pin = sha(report)
    n12 = directory / "competition-briefing.json"
    n12.write_bytes(report)
    decision = directory / "decision"
    options = ["--retain-publication-snapshot"] if replay_upgrade else []
    native_bytes = run_tool(binaries, "syneqis-cli", "briefing-release-demo", *options, "--out", decision,
                            "--evidence", n12, "--evidence-sha256", report_pin)
    native = document(native_bytes)
    (directory / "native-release.json").write_bytes(native_bytes)
    snapshot = decision / "authority.sqlite3"
    with snapshot.open("rb") as stream:
        snapshot_pin = hashlib.file_digest(stream, "sha256").hexdigest()
    bases = {}
    for scenario, request_key, state in (("written", "request_sha256", "LOCAL_RECORD_WRITTEN"),
                                         ("denied", "denied_request_sha256", "DENIED")):
        request = native[request_key]
        effect = check_effect(binaries, snapshot, snapshot_pin, native, request)
        observed = document(effect)
        need(observed["state"] == state and observed["request_sha256"] == request,
             "native approval case has the wrong outcome or request")
        release_observation = None
        if scenario == "written":
            release_observation = observe_release(snapshot, snapshot_pin, decision / "release", native,
                                                  observed, report, SCOPE)
            (directory / "release-observation.json").write_bytes(canon(release_observation))
        if replay_upgrade:
            prior = decision / "publication-v9.sqlite3"
            pin = digest(native["publication_snapshot_sha256"])
            need(pin != snapshot_pin, "upgrade did not produce a distinct snapshot")
            before = check_effect(binaries, prior, pin, native, request)
            need(before == canon(dict(observed, snapshot_sha256=pin)), "approval history changed across upgrade")
            (directory / f"{scenario}-effect-v9.json").write_bytes(before)
            if scenario == "written":
                publication = observe_release(prior, pin, decision / "release", native,
                                              document(before), report, SCOPE, publication_only=True)
                expected = dict(release_observation, snapshot_sha256=pin,
                                schema="syneqis-local-briefing-publication-observation/v1")
                del expected["recipient"]
                need(expected == publication, "publication changed across upgrade")
                (directory / "publication-v9.json").write_bytes(canon(publication))
        basis = bind(effect, sha(effect), report, report_pin, SCOPE, release_observation)
        bases[scenario] = basis
        (directory / f"{scenario}-basis.json").write_bytes(basis.body)
        (directory / f"{scenario}-effect.json").write_bytes(effect)
    store = FeedbackStore(directory / "feedback.sqlite3", SCOPE, plan["window"])
    pins, reports = {}, []
    for case, expected in zip(plan["events"], plan["expected"], strict=True):
        event = {key: case[key] for key in EVENT_KEYS}
        event["predecessor"] = pins.get(event["predecessor"])
        basis = bases[case["request"]]
        receipt = store.append(basis, event)
        pins[event["id"]] = receipt["event_sha256"]
        reopened = FeedbackStore(store.path, SCOPE, plan["window"])
        need(reopened.append(basis, event) == dict(receipt, replayed=True), "feedback retry changed")
        aggregate = reopened.report(receipt["position"])
        need(document(aggregate)["counts"] == expected, "frozen feedback aggregate differs")
        reports.append(aggregate)
        (directory / f"report-{receipt['position']}.json").write_bytes(aggregate)
    for index, original in enumerate(reports, 1):
        need(store.report(index) == original, "later feedback rewrote an earlier cut")
    need(sha(snapshot.read_bytes()) == snapshot_pin, "feedback changed the decision snapshot")
    extra = {}
    if replay_upgrade:
        pin = native["publication_snapshot_sha256"]
        need(sha((decision / "publication-v9.sqlite3").read_bytes()) == pin, "prior publication snapshot changed")
        extra["publication_snapshot_sha256"] = pin
    return {**extra, "schema": "syneqis-local-feedback-fixture-result/v1", "report_sha256": report_pin,
            "decision_snapshot_sha256": snapshot_pin, "feedback_records": len(reports),
            "latest": document(reports[-1]),
            "release_approval": PUBLISHED, "reliance": HISTORICAL_ACTIVATION}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--replay-upgrade", action="store_true",
                        help="retain the v9 publication and replay it alongside the upgraded v10 recipient history")
    args = parser.parse_args()
    program = Path(__file__).resolve()
    try:
        result = fixture(args.out.absolute(), program.parent, fixture_path(program), replay_upgrade=args.replay_upgrade)
    except (ValueError, KeyError, TypeError, OSError, sqlite3.Error, subprocess.SubprocessError) as error:
        print("Feedback fixture refused:", error, file=sys.stderr)
        return 1
    print(canon(result).decode())
    return 0


if __name__ == "__main__":
    sys.exit(main())
