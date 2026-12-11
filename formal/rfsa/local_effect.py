#!/usr/bin/env python3
"""Check a finite exact-approval model and link it to a pinned local observation."""

import argparse
from collections import deque
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
from typing import NamedTuple


MODEL_SCHEMA = "syneqis-rfsa-local-effect-model/v1"
PLAN_SCHEMA = "syneqis-rfsa-local-effect-observation-plan/v1"
REPORT_SCHEMA = "syneqis-rfsa-local-effect-check/v1"
PHASES = {"NEW", "APPROVAL_REQUESTED", "APPROVED", "DENIED", "APPROVAL_REVOKED", "LOCAL_RECORD_WRITTEN"}
ACTIONS = ("REQUEST", "APPROVE", "APPROVE_SELF", "APPROVE_WRONG_ACTION", "APPROVE_WRONG_SCOPE", "DENY", "REVOKE",
           "WITHHOLD", "CONSUME", "CONSUME_WRONG_ACTION", "CONSUME_WRONG_SCOPE")
SCOPE = {"source_system": "demo", "tenant": "synthetic", "workspace": "council-lab"}


class Attempt(NamedTuple):
    command: str
    reason: str
    actor: str
    action: str
    ledger_entry: bool


REQUEST = Attempt("REQUEST", "APPROVAL_REQUESTED", "producer", "REQUEST", True)
APPROVE = Attempt("APPROVE", "APPROVED", "human", "APPROVE", True)
CASES = {
    "written": (
        REQUEST,
        Attempt("APPROVE", "APPROVER_NOT_INDEPENDENT", "producer", "APPROVE_SELF", False),
        Attempt("CONSUME", "APPROVAL_REQUIRED", "producer", "CONSUME", False),
        Attempt("APPROVE", "ACTION_NOT_PROPOSED", "human", "APPROVE_WRONG_ACTION", False),
        Attempt("APPROVE", "SCOPE_MISMATCH", "human", "APPROVE_WRONG_SCOPE", False),
        APPROVE,
        Attempt("CONSUME", "LOCAL_RECORD_WRITTEN", "producer", "CONSUME", True),
        Attempt("CONSUME", "ALREADY_RECORDED", "producer", "CONSUME", True),
    ),
    "denied": (REQUEST, Attempt("DENY", "DENIED", "human", "DENY", True),
               Attempt("CONSUME", "APPROVAL_DENIED", "producer", "CONSUME", False)),
    "revoked": (REQUEST, APPROVE, Attempt("REVOKE", "APPROVAL_REVOKED", "human", "REVOKE", True),
                Attempt("CONSUME", "APPROVAL_REVOKED", "producer", "CONSUME", False)),
    "withheld": (REQUEST, APPROVE, Attempt("CONSUME", "STALE_VERDICT_BASIS", "producer", "CONSUME", False)),
    "wrong_workspace": (REQUEST, APPROVE, Attempt("CONSUME", "SCOPE_MISMATCH", "producer", "CONSUME_WRONG_SCOPE", False)),
}


class State(NamedTuple):
    phase: str
    evidence_current: bool
    effects: int


INITIAL = State("NEW", True, 0)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def fields(value, names):
    require(isinstance(value, dict) and value.keys() == set(names.split()), "Unexpected document fields")


def digest(value):
    require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value), "Invalid SHA-256 digest")
    return value


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate JSON key")
        result[key] = value
    return result


def parse(data):
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique_keys)


def open_regular(path):
    stream = os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb")
    if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
        stream.close()
        raise ValueError(f"Not a regular file: {path.name}")
    return stream


def pinned_document(path, expected):
    with open_regular(path) as stream:
        data = stream.read((128 << 10) + 1)
    require(len(data) <= (128 << 10) and hashlib.sha256(data).hexdigest() == digest(expected),
            f"Document exceeds bound or SHA-256 differs: {path.name}")
    return parse(data)


def rules_for(model):
    fields(model, "schema initial rules")
    require(model["schema"] == MODEL_SCHEMA and model["initial"] == INITIAL.phase, "Unexpected model profile")
    require(isinstance(model["rules"], list) and 1 <= len(model["rules"]) <= 64, "Invalid transition rule count")
    result = {}
    for rule in model["rules"]:
        fields(rule, "from action guard to write")
        require(rule["from"] in PHASES and rule["to"] in PHASES and rule["action"] in ACTIONS
                and rule["action"] != "WITHHOLD", "Invalid transition rule")
        require(rule["guard"] in ("ALWAYS", "CURRENT_EVIDENCE") and type(rule["write"]) is int and rule["write"] in (0, 1),
                "Invalid transition guard or write count")
        key = (rule["from"], rule["action"])
        require(key not in result, "Ambiguous transition rule")
        result[key] = rule
    return result


def step(rules, state, action):
    if action == "WITHHOLD":
        return state._replace(evidence_current=False)
    rule = rules.get((state.phase, action))
    if rule is None or rule["guard"] == "CURRENT_EVIDENCE" and not state.evidence_current:
        return state
    return State(rule["to"], state.evidence_current, state.effects + rule["write"])


def fixed_point(rules):
    work = deque([(INITIAL, ())])
    states = {INITIAL}
    transitions = 0
    while work:
        state, trace = work.popleft()
        for action in ACTIONS:
            after = step(rules, state, action)
            transitions += 1
            if after.effects > 1:
                reason = "MULTIPLE_EFFECTS"
            elif (after.phase == "APPROVED" and state.phase != "APPROVED"
                  and (state.phase != "APPROVAL_REQUESTED" or action != "APPROVE" or not state.evidence_current)):
                reason = "INVALID_APPROVAL_TRANSITION"
            elif after.effects > state.effects and (state.phase != "APPROVED" or not state.evidence_current or action != "CONSUME"):
                reason = "WRITE_WITHOUT_EXACT_CURRENT_APPROVAL"
            elif (after.effects == 1) != (after.phase == "LOCAL_RECORD_WRITTEN"):
                reason = "LEDGER_EFFECT_DISAGREES"
            elif after not in states:
                work.append((after, trace + (action,)))
                states.add(after)
                continue
            else:
                continue
            return {"status": "COUNTEREXAMPLE", "reason": reason, "trace": list(trace + (action,)), "state": after._asdict()}
    terminal = step(rules, step(rules, step(rules, INITIAL, "REQUEST"), "APPROVE"), "CONSUME")
    if terminal.effects != 1:
        return {"status": "COUNTEREXAMPLE", "reason": "MISSING_POSITIVE_CONTROL", "trace": ["REQUEST", "APPROVE", "CONSUME"]}
    return {"status": "FIXED_POINT_CHECKED", "states": len(states), "transitions": transitions, "max_effects": 1}


def observation_plan(raw, model_pin):
    fields(raw, "schema model_sha256 install_manifest_sha256 revision snapshot_sha256 scope sequence tip_sha256 requests")
    require(raw["schema"] == PLAN_SCHEMA and raw["model_sha256"] == model_pin, "Observation plan uses another model")
    require(raw["scope"] == SCOPE and type(raw["sequence"]) is int and raw["sequence"] == 12, "Unexpected approval-demo scope or ledger count")
    require(isinstance(raw["revision"], str) and re.fullmatch(r"[0-9a-f]{40}", raw["revision"]), "Invalid product revision")
    for field in ("install_manifest_sha256", "snapshot_sha256", "tip_sha256"):
        digest(raw[field])
    requests = raw["requests"]
    require(isinstance(requests, dict) and requests.keys() == CASES.keys(), "Observation plan must name all five cases")
    seen = set()
    for request in requests.values():
        fields(request, "request_sha256 action_sha256")
        pin = digest(request["request_sha256"])
        require(pin not in seen, "Request identity reused in two cases")
        seen.add(pin)
        digest(request["action_sha256"])
    return raw


def installed_checker(plan):
    directory = Path(__file__).resolve().parent
    manifest = pinned_document(directory.parent / "install-manifest.json", plan["install_manifest_sha256"])
    require(manifest.get("schema") == "syneqis-development-install/v1" and manifest.get("commit") == plan["revision"],
            "Installed revision differs from the observation plan")
    for name in ("syneqis-cli", "syneqis-effect-check"):
        with open_regular(directory / name) as stream:
            actual = hashlib.file_digest(stream, "sha256").hexdigest()
        require(actual == digest(manifest["files"]["bin/" + name]["sha256"]), f"Installed file SHA-256 differs: {name}")
    return directory / "syneqis-effect-check"


def effect_observation(checker, snapshot, plan, request, state):
    args = (checker, "--snapshot", snapshot, "--snapshot-sha256", plan["snapshot_sha256"],
            "--source-system", SCOPE["source_system"], "--tenant", SCOPE["tenant"], "--workspace", SCOPE["workspace"],
            "--request-sha256", request["request_sha256"], "--sequence", str(plan["sequence"]), "--tip-sha256", plan["tip_sha256"])
    result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=30,
                            env={"PATH": os.defpath, "LC_ALL": "C"}, check=False)
    require(result.returncode == 0, "Independent installed effect observation refused: " + result.stderr.decode(errors="replace").strip())
    actual = parse(result.stdout)
    expected = {**SCOPE, **request, "schema": "syneqis-effect-observation/v1", "snapshot_sha256": plan["snapshot_sha256"],
                "sequence": plan["sequence"], "tip_sha256": plan["tip_sha256"], "state": state.phase, "effect_count": state.effects,
                "effect_sha256": request["action_sha256"] if state.effects else None}
    require(isinstance(actual, dict) and all(type(actual.get(key)) is type(value) and actual.get(key) == value
                                             for key, value in expected.items()), "Observed effect disagrees with model or witness")
    return actual


def observe_attempts(db, name, request):
    expected = CASES[name]
    rows = db.execute("""
        SELECT t.position, t.command, t.reason, t.entry_seq, t.request_digest, t.action_digest,
               t.presented_digest, a.actor, a.source_system, a.tenant, a.workspace
          FROM record_attempts t JOIN authority_evaluations a ON a.position=t.position
         WHERE t.proposal_id=? ORDER BY t.position LIMIT ?
    """, (name, len(expected) + 1)).fetchall()
    require(len(rows) == len(expected), f"Unexpected attempt count: {name}")
    action_pin = bytes.fromhex(request["action_sha256"])
    request_pin = bytes.fromhex(request["request_sha256"])
    for row, attempt in zip(rows, expected):
        _, command, reason, sequence, identity, action, presented, actor, system, tenant, workspace = row
        scope = "another-lab" if attempt.reason == "SCOPE_MISMATCH" else SCOPE["workspace"]
        require((command, reason, actor, system, tenant, workspace)
                == (attempt.command, attempt.reason, attempt.actor, SCOPE["source_system"], SCOPE["tenant"], scope)
                and (sequence is not None) == attempt.ledger_entry
                and identity == (None if command == "REQUEST" else request_pin)
                and action == presented and (action == action_pin) == (reason != "ACTION_NOT_PROPOSED"),
                f"Attempt differs from fixture: {name}/{attempt.reason}")
    if name == "written":
        require(rows[-2][3] == rows[-1][3], "Exact retry did not reuse the original ledger position")
    if name == "withheld":
        restriction = db.execute("""
            SELECT d.restricted_at, d.restriction FROM decision_citations c
            JOIN decision_restrictions d ON d.reference=c.reference WHERE c.proposal_id=? LIMIT 2
        """, (name,)).fetchall()
        require(len(restriction) == 1 and restriction[0][1] == "WITHHELD" and rows[-2][0] < restriction[0][0] < rows[-1][0],
                "Withheld evidence was not observed between approval and consumption")
    return [row[2] for row in rows]


def observe(rules, snapshot, plan):
    checker = installed_checker(plan)
    observations = []
    with open_regular(snapshot) as stream:
        details = os.fstat(stream.fileno())
        require(0 < details.st_size <= 128 << 20 and hashlib.file_digest(stream, "sha256").hexdigest() == plan["snapshot_sha256"],
                "Snapshot size or SHA-256 differs")
        uri = f"file:/proc/self/fd/{stream.fileno()}?mode=ro&immutable=1"
        with closing(sqlite3.connect(uri, uri=True)) as db:
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            for name, attempts in CASES.items():
                request = plan["requests"][name]
                trace = [attempt.action for attempt in attempts]
                if name == "withheld":
                    trace.insert(-1, "WITHHOLD")
                state = INITIAL
                for action in trace:
                    state = step(rules, state, action)
                require(state.effects == int(name == "written"), f"Model does not preserve the fixture control: {name}")
                observed = effect_observation(checker, snapshot, plan, request, state)
                reasons = observe_attempts(db, name, request)
                observations.append({"case": name, "trace": trace, "model_state": state._asdict(),
                                     "observed": observed, "attempt_reasons": reasons})
            require(db.execute("SELECT count(*) FROM record_effects").fetchone() == (1,), "Unexpected local sink inventory")
        final = os.fstat(stream.fileno())
        require(os.path.samestat(final, snapshot.lstat()) and final.st_mtime_ns == details.st_mtime_ns
                and final.st_ctime_ns == details.st_ctime_ns and final.st_size == details.st_size,
                "Snapshot changed during comparison")
    return observations


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="operation", required=True)
    model = commands.add_parser("model", help="check the complete reachable finite model")
    runtime = commands.add_parser("observe", help="also compare a pinned local approval-demo snapshot")
    for command in (model, runtime):
        command.add_argument("--model", type=Path, required=True)
        command.add_argument("--model-sha256", type=digest, required=True)
    runtime.add_argument("--plan", type=Path, required=True)
    runtime.add_argument("--plan-sha256", type=digest, required=True)
    runtime.add_argument("--snapshot", type=Path, required=True)
    args = parser.parse_args()
    try:
        rules = rules_for(pinned_document(args.model, args.model_sha256))
        result = fixed_point(rules)
        report = {"schema": REPORT_SCHEMA, "model_sha256": args.model_sha256, "model": result}
        if args.operation == "observe" and result["status"] == "FIXED_POINT_CHECKED":
            plan = observation_plan(pinned_document(args.plan, args.plan_sha256), args.model_sha256)
            report.update(observation_plan_sha256=args.plan_sha256, revision=plan["revision"],
                          snapshot_sha256=plan["snapshot_sha256"], observations=observe(rules, args.snapshot, plan))
    except (OSError, ValueError, KeyError, TypeError, RecursionError, sqlite3.Error, subprocess.SubprocessError) as error:
        parser.exit(20, f"{error}\n")
    print(json.dumps(report, sort_keys=True, allow_nan=False))
    return 0 if result["status"] == "FIXED_POINT_CHECKED" else 10


if __name__ == "__main__":
    raise SystemExit(main())
