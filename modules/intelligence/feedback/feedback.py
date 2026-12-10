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
MAX_EVENTS = 128
OUTCOMES = ("MET", "NOT_MET", "DISPUTED", "UNOBSERVED")
SCOPE = {"source_system": "demo", "tenant": "synthetic", "workspace": "council-lab"}
EVENT_KEYS = {"id", "predecessor", "outcome", "observed_at", "received_at"}
APP_ID = 0x53594E46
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


def bind(effect_bytes, effect_pin, report_bytes, report_pin, scope):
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
    body = canon({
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
    })
    return Basis(body, effect_bytes, report_bytes)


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
                       basis.report, expected["report_sha256"], self.scope)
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


def fixture(directory, binaries, frozen):
    frozen_bytes = frozen.read_bytes()
    need(sha(frozen_bytes) == FIXTURE_PIN, "frozen outcome fixture changed")
    plan = document(frozen_bytes, canonical=False)
    directory.mkdir(mode=0o700)
    report = run_tool(binaries, "syneqis-competition", "--out", directory / "competition", "--native")
    report_pin = sha(report)
    n12 = directory / "competition-briefing.json"
    n12.write_bytes(report)
    native = document(run_tool(binaries, "syneqis-cli", "approval-demo", "--out",
                               directory / "decision", "--evidence", n12,
                               "--evidence-sha256", report_pin))
    snapshot = directory / "decision" / "authority.sqlite3"
    snapshot_pin = sha(snapshot.read_bytes())
    bases = {}
    for scenario in ("written", "denied"):
        request = native["scenarios"][scenario]["cases"]["request"]["request_digest"]
        effect = run_tool(binaries, "syneqis-effect-check", "--snapshot", snapshot,
                          "--snapshot-sha256", snapshot_pin,
                          "--source-system", SCOPE["source_system"], "--tenant", SCOPE["tenant"],
                          "--workspace", SCOPE["workspace"], "--request-sha256", request,
                          "--sequence", str(native["history"]["sequence"]),
                          "--tip-sha256", native["history"]["tip"])
        basis = bind(effect, sha(effect), report, report_pin, SCOPE)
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
    return {"schema": "syneqis-local-feedback-fixture-result/v1", "report_sha256": report_pin,
            "decision_snapshot_sha256": snapshot_pin, "feedback_records": len(reports),
            "latest": document(reports[-1]),
            "release_approval": "UNOBSERVED", "reliance": "UNOBSERVED"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    program = Path(__file__).resolve()
    try:
        result = fixture(args.out.absolute(), program.parent, fixture_path(program))
    except (ValueError, KeyError, TypeError, OSError, sqlite3.Error, subprocess.SubprocessError) as error:
        print("Feedback fixture refused:", error, file=sys.stderr)
        return 1
    print(canon(result).decode())
    return 0


if __name__ == "__main__":
    sys.exit(main())
