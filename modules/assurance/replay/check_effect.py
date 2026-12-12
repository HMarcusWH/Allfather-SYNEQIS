#!/usr/bin/env python3
"""Independently observe one local record in an offline authority snapshot.

The caller controls custody of the completed, immutable snapshot and obtains the
scope, request digest and ledger checkpoint through an independent channel. This
reader checks retained records. It does not establish host custody, completeness
beyond the checkpoint, live authorization, or effects outside the SQLite sink.
"""
import argparse
import contextlib
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys


MAX_SEQUENCE = 4096
SEGMENT_SIZE = 256
MAX_FILE = 128 << 20
MAX_DOCUMENT = 128 << 10
GENESIS = hashlib.sha256(b"syneqis-synthetic-decision-ledger/v1/genesis").hexdigest()
EVENTS = {
    "APPROVAL_REQUESTED": ("REQUEST", "approval.request_local_record"),
    "APPROVED": ("APPROVE", "approval.decide_exact_artifact"),
    "DENIED": ("DENY", "approval.decide_exact_artifact"),
    "APPROVAL_REVOKED": ("REVOKE", "approval.revoke_local_record"),
    "LOCAL_RECORD_WRITTEN": ("CONSUME", "approval.consume_local_record"),
}
NEXT = {
    None: {"APPROVAL_REQUESTED"},
    "APPROVAL_REQUESTED": {"APPROVED", "DENIED"},
    "APPROVED": {"LOCAL_RECORD_WRITTEN", "APPROVAL_REVOKED"},
}
PROFILES = {
    "RESEARCH_NOTE": ("evidence_catalogue", "read", "OBSERVE", "INTERNAL_RESEARCH_NOTE"),
    "REPLAY_ASSESSMENT": ("replay_catalogue", "inspect", "ANALYZE", "REPLAY_TEST_ASSESSMENT"),
}
PROFILE_KEYS = ("tool", "operation", "action_class", "output")
TABLES = set("""authority_evaluations capability_agents capability_checks decision_missions decision_activations
decision_evidence decision_restrictions decision_proposals decision_citations adjudication_sessions
adjudication_assessments adjudication_results adjudication_verdicts adjudication_policy_history
adjudication_policy_proposals record_requests record_decisions record_revocations record_ledger
record_effects record_attempts""".split())


class Refusal(ValueError):
    pass


def need(ok, why):
    if not ok:
        raise Refusal(why)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(raw):
    need(type(raw) is bytes and len(raw) == 32, "invalid stored digest")
    return raw.hex()


def digest_text(value):
    need(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value), "invalid SHA-256")
    return bytes.fromhex(value)


def canon(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode()


def members(pairs):
    obj = dict(pairs)
    need(len(obj) == len(pairs) and all(k.isascii() for k in obj), "invalid JSON keys")
    return obj


def no_float(_):
    raise Refusal("unsupported JSON number")


def document(raw, canonical=True):
    need(type(raw) is bytes and len(raw) <= MAX_DOCUMENT, "invalid document length")
    obj = json.loads(raw.decode(), object_pairs_hook=members, parse_float=no_float,
                     parse_constant=no_float)
    need(type(obj) is dict and (not canonical or canon(obj) == raw), "invalid document encoding")
    return obj


def envelope(row, data="envelope", digest="digest"):
    need(sha(row[data]) == pin(row[digest]), "record digest mismatch")
    return document(row[data])


def fields(obj, expected, exact=False):
    need((not exact or set(obj.keys()) == set(expected)) and
         all(k in obj.keys() and obj[k] == v and type(obj[k]) is type(v)
             for k, v in expected.items()), "record fields disagree")


def one(db, sql, args, optional=False):
    rows = db.execute(sql + " LIMIT 2", args).fetchall()
    if not rows and optional:
        return None
    need(len(rows) == 1, "missing or ambiguous record")
    return rows[0]


def authority(db, scope, position, actor, permission):
    row = one(db, "SELECT actor,permission,reason,evaluated_at,source_system,tenant,workspace "
                  "FROM authority_evaluations WHERE position=?", (position,))
    fields(row, dict(scope, actor=actor, reason="GRANTED", permission=permission))
    return row["evaluated_at"]


def time_value(value):
    need(type(value) is str and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z", value),
         "invalid timestamp")
    return datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ")


def segment_digest(parent, first, last, predecessor, tip):
    return sha(b"syneqis-decision-segment/v1\0" + digest_text(parent) +
               first.to_bytes(8, "big") + last.to_bytes(8, "big") +
               digest_text(predecessor) + digest_text(tip))


def checkpoint(db, scope, target, count, expected_tip, segment_pin):
    previous, position, sequence = GENESIS, 0, 0
    parent = sha(b"syneqis-decision-segments/v1/genesis")
    first, predecessor = 1, GENESIS
    segments = []
    states, relevant = {}, []
    for row in db.execute("SELECT * FROM record_ledger NOT INDEXED ORDER BY seq LIMIT ?", (count + 1,)):
        sequence += 1
        event = row["event"]
        req = pin(row["request_digest"])
        need(sequence <= count and row["seq"] == sequence and position < row["position"] and
             pin(row["predecessor"]) == previous, "ledger discontinuity")
        need(event in NEXT.get(states.get(req), set()), "invalid ledger transition")
        fields_expected = dict(scope, schema="syneqis-synthetic-decision-entry/v1", seq=sequence,
                               event=event, predecessor=previous, request_sha256=req,
                               authority_position=row["position"])
        obj = envelope(row)
        fields_expected["actor"] = obj["actor"]
        fields_expected["evaluated_at"] = authority(db, scope, row["position"], obj["actor"], EVENTS[event][1])
        time_value(fields_expected["evaluated_at"])
        effect = obj["effect_sha256"]
        if event == "LOCAL_RECORD_WRITTEN":
            digest_text(effect)
        else:
            need(effect is None, "unexpected effect pin")
        fields(obj, dict(fields_expected, effect_sha256=effect), exact=True)
        if req == target:
            relevant.append(obj)
        states[req], previous, position = event, pin(row["digest"]), row["position"]
        if sequence % SEGMENT_SIZE == 0 or sequence == count:
            parent = segment_digest(parent, first, sequence, predecessor, previous)
            segments.append(parent)
            first, predecessor = sequence + 1, previous
    need(sequence == count and previous == expected_tip, "ledger checkpoint mismatch")
    need(segment_pin is None or parent == segment_pin, "ledger segment commitment mismatch")
    need(relevant, "request absent from verified ledger")
    return relevant, segments


def capability(db, position, agent, contract, version, profile):
    row = one(db, "SELECT * FROM capability_checks WHERE authority_position=?", (position,))
    fields(row, dict(zip(PROFILE_KEYS, PROFILES[profile]), agent_id=agent,
                     expected_contract=contract, expected_version=version,
                     reason="PERMITTED_BY_CONTRACT", data_scope="SYNTHETIC_TEST_FIXTURES"))


def cited_evidence(db, scope, prop, env, activated_at, last_ready):
    citations = db.execute("SELECT * FROM decision_citations NOT INDEXED WHERE proposal_id=? "
                           "ORDER BY ordinal LIMIT 17", (prop["proposal_id"],)).fetchall()
    need(1 <= len(citations) <= 16, "citation limit or missing evidence")
    pins, listed = {}, []
    for ordinal, c in enumerate(citations):
        need(c["ordinal"] == ordinal and c["mission_id"] == prop["mission_id"], "citation order or mission mismatch")
        ref, key, digest = document(c["reference"]), c["reference"], pin(c["payload_digest"])
        need(all(type(ref[k]) is str and ref[k] for k in ("native_id", "version")), "invalid evidence identity")
        fields(ref, dict(scope, kind="EVIDENCE", native_id=ref["native_id"], version=ref["version"]), exact=True)
        need(key not in pins, "repeated citation")
        e = one(db, "SELECT * FROM decision_evidence NOT INDEXED WHERE reference=?", (key,))
        payload = e["payload"]
        need(type(payload) is bytes and len(payload) <= 1 << 20 and sha(payload) == digest == pin(e["payload_digest"])
             and e["mission_id"] == prop["mission_id"] and activated_at < e["attached_at"] < prop["submitted_at"],
             "evidence payload, mission or position mismatch")
        authority(db, scope, e["attached_at"], e["actor"], "evidence.submit")
        fields(envelope(e, "intent", "intent_digest"), dict(scope, schema="syneqis-decision-command/v1",
               command="ATTACH_EVIDENCE", actor=e["actor"], mission=e["mission_id"], reference=ref,
               payload_bytes=len(payload), payload_sha256=digest, expected_sha256=digest), exact=True)
        restriction = one(db, "SELECT * FROM decision_restrictions NOT INDEXED WHERE reference=?", (key,), True)
        if restriction:
            status = restriction["restriction"]
            need(status in ("WITHHELD", "QUARANTINED") and restriction["mission_id"] == e["mission_id"]
                 and pin(restriction["payload_digest"]) == digest and restriction["restricted_at"] > last_ready,
                 "evidence unavailable at required position")
            authority(db, scope, restriction["restricted_at"], restriction["actor"], "evidence.annotate")
            fields(envelope(restriction, "intent", "intent_digest"), dict(scope, schema="syneqis-decision-command/v1",
                   command="RESTRICT_EVIDENCE", actor=restriction["actor"], mission=e["mission_id"],
                   reference=ref, restriction=status, expected_sha256=digest), exact=True)
        listed.append({"reference": ref, "payload_sha256": digest})
        pins[key] = digest
    fields(env, {"citations": listed})
    return pins


def configuration_use(db, scope, proposal, usage):
    """Rebuild the applicable slot history as of the original submission."""
    need(db.execute("PRAGMA user_version").fetchone()[0] >= 9 and type(usage) is dict,
         "unsupported configuration snapshot")
    use = proposal["submitted_at"]
    slot = usage["slot"]
    need(type(slot) is str and slot, "missing configuration slot")
    # Both permissions were evaluated with the same principal and timestamp
    # inside the writer transaction. The read immediately follows submission.
    writer = one(db, "SELECT * FROM authority_evaluations WHERE position=?", (use,))
    reader = one(db, "SELECT * FROM authority_evaluations WHERE position=?", (use + 1,))
    authority(db, scope, use + 1, proposal["actor"], "adaptation.read")
    fields(reader, {key: writer[key] for key in ("session_id", "generation", "policy_digest", "evaluated_at")})
    params = (scope["source_system"], scope["tenant"], scope["workspace"], slot, use)
    history = db.execute("""SELECT * FROM adaptation_selections NOT INDEXED
                            WHERE source_system=? AND tenant=? AND workspace=? AND slot=? AND position<?
                            ORDER BY position LIMIT 1025""", params).fetchall()
    need(0 < len(history) <= 1024, "missing or oversized configuration history")
    previous, accepted = None, {}
    for row in history:
        candidate, report = pin(row["candidate"]), pin(row["assessment"])
        restore = pin(row["restores"]) if row["restores"] is not None else None
        need(row["effect_position"] < row["position"] and
             (pin(row["predecessor"]) if row["predecessor"] is not None else None) == previous,
             "selection ancestry mismatch")
        if restore is not None:
            need(restore != previous and accepted.get(restore) == (candidate, report), "invalid restore target")
        plan = dict(scope, schema="syneqis-adaptation-selection-plan/v1", slot=slot,
                    candidate_sha256=candidate, assessment_sha256=report,
                    expected_current_sha256=previous, restore_sha256=restore)
        action = sha(canon(plan))
        need(action == pin(row["action"]), "selection action mismatch")
        receipt = dict(scope, schema="syneqis-adaptation-selection/v1", slot=slot,
                       authority_position=row["position"], effect_position=row["effect_position"],
                       candidate_sha256=candidate, assessment_sha256=report,
                       request_sha256=pin(row["request"]), action_sha256=action,
                       predecessor_sha256=previous, restores_sha256=restore)
        previous = sha(canon(receipt))
        need(previous == pin(row["digest"]), "selection receipt mismatch")
        accepted[previous] = (candidate, report)
    need(previous == usage["selection_sha256"], "selection was not active at submission")
    selected = history[-1]
    actor = one(db, "SELECT actor FROM authority_evaluations WHERE position=?", (selected["effect_position"],))
    authority(db, scope, selected["position"], actor["actor"], "adaptation.apply")
    attempt = one(db, "SELECT * FROM adaptation_attempts WHERE position=?", (selected["position"],))
    fields(attempt, dict(command="APPLY", reason="ROLLED_BACK" if restore else "ACTIVATED",
                         digest=selected["digest"]))
    effect = one(db, "SELECT * FROM record_effects NOT INDEXED WHERE position=?", (selected["effect_position"],))
    fields(effect, dict(request_digest=selected["request"], payload_digest=selected["action"], payload=canon(plan)))
    ledger = one(db, "SELECT * FROM record_ledger NOT INDEXED WHERE position=?", (selected["effect_position"],))
    fields(ledger, dict(request_digest=selected["request"], event="LOCAL_RECORD_WRITTEN"))
    fields(envelope(ledger), dict(effect_sha256=action))
    stored = one(db, "SELECT * FROM adaptation_candidates NOT INDEXED WHERE digest=?", (selected["candidate"],))
    fields(stored, dict(scope, slot=slot))
    pins = {name + "_sha256": sha(stored[name]) for name in ("configuration", "prompt", "provider", "contract_schema")}
    commitment = dict(scope, schema="syneqis-adaptation-candidate/v1", slot=slot,
                      version=stored["version"], modality=stored["modality"], **pins)
    need(sha(canon(commitment)) == candidate, "configuration candidate mismatch")
    assessed = db.execute("""SELECT * FROM adaptation_assessments NOT INDEXED
                            WHERE candidate=? AND position<? ORDER BY position DESC LIMIT 1""",
                          (selected["candidate"], selected["position"])).fetchone()
    need(assessed and stored["position"] < assessed["position"] < selected["position"]
         and sha(assessed["report"]) == report == pin(assessed["digest"]), "assessment mismatch")
    declaration = document(assessed["report"], canonical=False)
    fields(declaration, dict(schema="syneqis-adaptation-assessment/v1", candidate_sha256=candidate,
                            passed=declaration["cases"], blocking_regressions=0))
    need(type(declaration["cases"]) is int and 1 <= declaration["cases"] <= 100000, "invalid case count")
    author = one(db, "SELECT actor FROM authority_evaluations WHERE position=?", (stored["position"],))["actor"]
    assessor = one(db, "SELECT actor FROM authority_evaluations WHERE position=?", (assessed["position"],))["actor"]
    need(author != assessor, "selection lacks a separate assessor")
    authority(db, scope, stored["position"], author, "adaptation.stage")
    authority(db, scope, assessed["position"], assessor, "adaptation.assess")
    fields(usage, dict(schema="syneqis-configuration-use/v1", slot=slot, use_position=use,
                       selection_sha256=previous, **pins), exact=True)
    return dict(usage, candidate_sha256=candidate, assessment_sha256=report, version=stored["version"])


def proposal_record(db, scope, req, last_ready, proposal_basis_pin):
    pid = req["proposal_id"]
    p = one(db, "SELECT * FROM decision_proposals NOT INDEXED WHERE proposal_id=?", (pid,))
    env = envelope(p, "envelope", "submission_digest")
    need(p["submission_digest"] == req["proposal_digest"] and p["content"] == req["action"]
         and p["actor"] == req["actor"],
         "proposal, requester or action mismatch")
    params = (p["mission_id"],)
    m = one(db, "SELECT * FROM decision_missions NOT INDEXED WHERE mission_id=?", params)
    activate = one(db, "SELECT * FROM decision_activations NOT INDEXED WHERE mission_id=?", params)
    need(m["creator"] == p["actor"] and m["created_at"] < activate["activated_at"] < p["submitted_at"],
         "mission author or order mismatch")
    fields(m, scope)
    authority(db, scope, m["created_at"], m["creator"], "mission.create")
    authority(db, scope, activate["activated_at"], activate["actor"], "mission.activate")
    authority(db, scope, p["submitted_at"], p["actor"], "proposal.submit")
    base = dict(scope, schema="syneqis-decision-command/v1", mission=p["mission_id"])
    producer = dict(agent=m["agent_id"], contract=m["contract_id"], contract_version=str(m["contract_version"]))
    fields(envelope(m, "intent", "intent_digest"), dict(base, **producer, actor=m["creator"],
           command="CREATE_MISSION", objective_sha256=sha(m["objective"].encode())), exact=True)
    fields(envelope(activate, "intent", "intent_digest"), dict(base, actor=activate["actor"], command="ACTIVATE_MISSION"), exact=True)
    if proposal_basis_pin is not None:
        basis = dict(scope, schema="syneqis-proposal-basis/v1", mission=p["mission_id"], proposal=pid,
                     proposal_sha256=pin(p["submission_digest"]), submitted_at=p["submitted_at"],
                     created_at=m["created_at"], activated_at=activate["activated_at"],
                     objective_sha256=sha(m["objective"].encode()), creation_sha256=pin(m["intent_digest"]),
                     activation_sha256=pin(activate["intent_digest"]))
        need(sha(canon(basis)) == proposal_basis_pin, "proposal mission basis mismatch")
    profile = next((name for name, values in PROFILES.items()
                    if values == tuple(env[k] for k in PROFILE_KEYS)), None)
    need(profile is not None, "unsupported proposal profile")
    capability(db, p["submitted_at"], m["agent_id"], m["contract_id"], m["contract_version"], profile)
    configuration = None
    if env.get("schema") == "syneqis-decision-command/v2":
        configuration = configuration_use(db, scope, p, env["configuration_use"])
        base.update(schema="syneqis-decision-command/v2", configuration_use=env["configuration_use"])
    fields(env, dict(base, **producer, command="SUBMIT_PROPOSAL", data_scope="SYNTHETIC_TEST_FIXTURES",
                     actor=p["actor"], proposal=pid, content_sha256=sha(p["content"]),
                     content_bytes=len(p["content"]), citations=env["citations"], **dict(zip(PROFILE_KEYS, PROFILES[profile]))),
           exact=True)
    return p, m, profile, cited_evidence(db, scope, p, env, activate["activated_at"], last_ready), configuration


def policy_rules(data, scope, idx, head):
    obj = document(data, canonical=False)
    rules = obj["rules"]
    fields(obj, dict(scope, schema="syneqis-arbiter-rules/v1", revision=idx, predecessor_sha256=head, rules=rules), exact=True)
    need(type(rules) is list and len(rules) <= 32, "invalid policy rule count")
    seen = set()
    for rule in rules:
        need(isinstance(rule, dict) and set(rule) == {"key", "priority", "profile", "minimum_citations", "on_failure"}
             and re.fullmatch(r"[A-Z0-9_]{1,64}", rule["key"]) and rule["key"] not in seen
             and type(rule["priority"]) is int and 0 <= rule["priority"] <= 10000
             and type(rule["minimum_citations"]) is int and 1 <= rule["minimum_citations"] <= 17
             and rule["profile"] in ("ANY", *PROFILES) and rule["on_failure"] in ("BLOCK", "HOLD"),
             "unsupported policy rule")
        seen.add(rule["key"])
    return rules


def eligible_policy(db, scope, verdict, profile, count, verdict_position):
    revision = verdict["policy_revision"]
    need(type(revision) is int and revision >= 0, "unsupported policy revision")
    need(revision <= 128, "LIMIT: policy revision capacity exceeded")
    head = sha(canon(dict(scope, schema="syneqis-arbiter-rules/v1", revision=0, predecessor_sha256=None, rules=[])))
    rules = []
    for idx in range(1, revision + 1):
        row = one(db, "SELECT * FROM adjudication_policy_history NOT INDEXED WHERE source_system=? "
                      "AND tenant=? AND workspace=? AND revision=?", (*scope.values(), idx))
        draft = one(db, "SELECT position,document FROM adjudication_policy_proposals NOT INDEXED WHERE digest=?", (row["digest"],))
        data = draft["document"]
        need(draft["position"] < verdict_position and len(data) <= 16384 and sha(data) == pin(row["digest"])
             and head == pin(row["predecessor_digest"]), "policy lineage mismatch")
        rules = policy_rules(data, scope, idx, head)
        head = sha(data)
    need(head == verdict["policy_sha256"] and not any(
        r["profile"] in ("ANY", profile) and count < r["minimum_citations"] for r in rules),
        "policy did not admit proposal")


def activation_receipts(path, expected):
    need((path is None) == (expected is None), "supply both activation receipts and their independent pin")
    if path is None:
        return None
    digest_text(expected)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        need(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "expected regular activation file")
        data = stream.read(MAX_DOCUMENT + 1)
    need(len(data) <= MAX_DOCUMENT, "LIMIT: activation file capacity exceeded")
    need(sha(data) == expected, "activation file digest mismatch")
    result = json.loads(data.decode(), object_pairs_hook=members, parse_float=no_float, parse_constant=no_float)
    need(type(result) is list and all(type(v) is dict for v in result)
         and canon(result) == data, "invalid canonical policy activation array")
    need(len(result) <= 128, "LIMIT: policy revision capacity exceeded")
    return result


def activation_history(db, scope, receipts):
    # The owner activates between authority evaluations. A receipt with
    # after_position N first affects an evaluation whose position exceeds N.
    rows = db.execute("SELECT * FROM adjudication_policy_history NOT INDEXED WHERE source_system=? "
                      "AND tenant=? AND workspace=? ORDER BY revision LIMIT 129", tuple(scope.values())).fetchall()
    need(len(rows) <= 128, "LIMIT: policy revision capacity exceeded")
    need(len(rows) == len(receipts), "policy activation inventory differs")
    prior = sha(canon(dict(scope, schema="syneqis-arbiter-rules/v1", revision=0, predecessor_sha256=None, rules=[])))
    last = 0
    for index, (row, receipt) in enumerate(zip(rows, receipts, strict=True), 1):
        digest, predecessor = pin(row["digest"]), pin(row["predecessor_digest"])
        need(row["revision"] == index and predecessor == prior, "activation predecessor or order mismatch")
        draft = one(db, "SELECT position,document FROM adjudication_policy_proposals NOT INDEXED WHERE digest=?",
                    (row["digest"],))
        proposed, after = draft["position"], receipt["after_position"]
        need(type(after) is int and last < proposed <= after and len(draft["document"]) <= 16384
             and sha(draft["document"]) == digest, "activation position or document mismatch")
        policy_rules(draft["document"], scope, index, prior)
        auth = one(db, "SELECT * FROM authority_evaluations WHERE position=?", (proposed,))
        fields(auth, dict(scope, reason="GRANTED", permission="policy_change.propose"))
        attempt = one(db, "SELECT * FROM adjudication_policy_attempts NOT INDEXED WHERE authority_position=?", (proposed,))
        fields(attempt, dict(reason="POLICY_PROPOSED", expected_digest=row["digest"], content_digest=row["digest"]))
        one(db, "SELECT position FROM authority_evaluations WHERE position=?", (after,))
        fields(receipt, dict(scope, schema="syneqis-policy-activation/v1", revision=index, policy_sha256=digest,
                             predecessor_sha256=prior, proposed_at=proposed, after_position=after), exact=True)
        last, prior = after, digest
    # Legacy installations have only detached receipts. Every retained
    # owner marker must agree with the corresponding detached boundary.
    cuts = [r["after_position"] for r in receipts]
    markers = db.execute("SELECT * FROM authority_evaluations WHERE reason='OWNER_ACTIVATED' "
                         "ORDER BY position LIMIT 129")
    for marker in markers:
        fields(marker, dict(scope, actor=None, session_id=None, matched_roles=b"[]",
                            permission="policy_change.activate"))
        need(marker["position"] - 1 in cuts, "owner activation boundary mismatch")
        policy = one(db, "SELECT digest FROM authority_policies WHERE generation=?", (marker["generation"],))
        need(pin(policy["digest"]) == pin(marker["policy_digest"]), "owner policy generation mismatch")
    return cuts


def adjudication(db, scope, req, prop, mission, profile, pins):
    pid = (req["proposal_id"],)
    base = dict(scope, proposal=pid[0], proposal_sha256=pin(req["proposal_digest"]))
    proceed = "PROCEED_TO_ARBITER"
    session = one(db, "SELECT * FROM adjudication_sessions NOT INDEXED WHERE proposal_id=?", pid)
    council = one(db, "SELECT * FROM adjudication_results NOT INDEXED WHERE proposal_id=?", pid)
    verdict = one(db, "SELECT * FROM adjudication_verdicts NOT INDEXED WHERE proposal_id=? AND digest=?", (*pid, req["verdict_digest"]))
    need(prop["submitted_at"] < session["position"] < council["position"] < verdict["position"] < req["position"],
         "adjudication order mismatch")
    authority(db, scope, session["position"], session["actor"], "hmwh.initiate_review")
    authority(db, scope, council["position"], council["actor"], "hmwh.initiate_review")
    authority(db, scope, verdict["position"], verdict["actor"], "arbiter.evaluate")
    fields(envelope(session), dict(base, schema="syneqis-council-session/v1", actor=session["actor"]), exact=True)
    team = {session["actor"], council["actor"], prop["actor"], req["actor"], verdict["actor"]}
    actors, agents, assessments = set(), set(), []
    for r in db.execute("SELECT * FROM adjudication_assessments NOT INDEXED WHERE proposal_id=? ORDER BY actor LIMIT 33", pid):
        obj = envelope(r)
        key = r["evidence_reference"]
        agent, actor = r["reviewer_agent"], r["actor"]
        need(len(assessments) < 32 and actor not in actors and agent not in agents and agent != mission["agent_id"]
             and actor != prop["actor"] and session["position"] < r["position"] < council["position"]
             and key in pins and pins[key] == pin(r["evidence_digest"]) and r["recommendation"] == proceed,
             "invalid council assessment")
        need(re.fullmatch(r"[1-9][0-9]{0,18}", obj["contract_version"]), "invalid reviewer contract version")
        registration = one(db, "SELECT registered_at FROM capability_agents NOT INDEXED WHERE agent_id=?", (agent,))
        need(registration["registered_at"] < r["position"], "reviewer not registered before assessment")
        authority(db, scope, registration["registered_at"], actor, "valkyrie.register")
        authority(db, scope, r["position"], actor, "hmwh.assess")
        capability(db, r["position"], agent, obj["reviewer_contract"], int(obj["contract_version"]), "REPLAY_ASSESSMENT")
        fields(obj, dict(base, schema="syneqis-council-assessment/v1", actor=actor, reviewer_agent=agent,
               recommendation=proceed, reviewer_contract=obj["reviewer_contract"], contract_version=obj["contract_version"],
               role="EVIDENCE_CRITIC", independence="INDEPENDENT_DECLARED_REVIEWER", evidence=document(key),
               evidence_sha256=pins[key], rationale_sha256=sha(r["rationale"].encode())), exact=True)
        actors.add(actor)
        agents.add(agent)
        assessments.append(pin(r["digest"]))
    need(assessments and council["recommendation"] == proceed, "missing eligible council")
    fields(envelope(council), dict(base, schema="syneqis-council-result/v1", actor=council["actor"],
           recommendation=proceed, assessments=assessments, session_sha256=pin(session["digest"])), exact=True)
    v = envelope(verdict)
    result = dict(verdict="REQUIRE_HUMAN_APPROVAL", basis="ARBITER_REQUIRES_HUMAN_APPROVAL",
                  next_stage="M09_APPROVAL_REQUEST_CREATION")
    fields(verdict, result)
    eligible_policy(db, scope, v, profile, len(pins), verdict["position"])
    need(verdict["council_digest"] == council["digest"], "council selection mismatch")
    basis = dict(base, schema="syneqis-arbiter-basis/v1", actor=None, policy="syneqis-local-adjudication/v1",
                 selected_rule=None, policy_revision=v["policy_revision"], policy_sha256=v["policy_sha256"],
                 scope_permitted=True, council_sha256=pin(council["digest"]), council_recommendation=proceed,
                 evidence=[dict(reference=document(key), sha256=digest, status="READY") for key, digest in pins.items()])
    need(sha(canon(basis)) == pin(verdict["basis_digest"]), "verdict basis mismatch")
    fields(v, dict(basis, schema="syneqis-arbiter-verdict/v1", actor=verdict["actor"],
                   basis_sha256=pin(verdict["basis_digest"]), **result), exact=True)
    return team | actors, pin(council["digest"]), verdict["position"], v["policy_revision"]


def request_record(db, scope, target, entries):
    r = one(db, "SELECT * FROM record_requests NOT INDEXED WHERE request_digest=?", (digest_text(target),))
    obj = envelope(r, "envelope", "request_digest")
    action = r["action"]
    need(type(action) is bytes and 0 < len(action) <= 65536 and sha(action) == pin(r["action_digest"])
         and 1 <= r["ttl"] <= 3600 and r["position"] == entries[0]["authority_position"]
         and r["actor"] == entries[0]["actor"], "invalid request")
    fields(obj, dict(scope, schema="syneqis-approval-request/v1", proposal=r["proposal_id"],
           proposal_sha256=pin(r["proposal_digest"]), verdict_sha256=pin(r["verdict_digest"]),
           operation="APPEND_SYNTHETIC_RECORD", action_sha256=sha(action), action_bytes=len(action),
           requested_by=r["actor"], expires_at=r["expires_at"], ttl_seconds=r["ttl"]), exact=True)
    need(time_value(r["expires_at"]) - time_value(entries[0]["evaluated_at"]) ==
         datetime.timedelta(seconds=r["ttl"]), "expiry mismatch")
    return r


def transitions(db, req, team, entries, mission, profile):
    signer, seen = None, {}
    for e in entries:
        event, pos, actor = e["event"], e["authority_position"], e["actor"]
        if event in ("APPROVAL_REQUESTED", "APPROVED", "LOCAL_RECORD_WRITTEN"):
            capability(db, pos, mission["agent_id"], mission["contract_id"], mission["contract_version"], profile)
        if event != "APPROVAL_REVOKED":
            need(time_value(e["evaluated_at"]) < time_value(req["expires_at"]), "request expired")
        if event in ("APPROVED", "DENIED"):
            need(actor not in team, "approver independence mismatch")
            signer = actor
        if event == "APPROVAL_REVOKED":
            need(actor == signer, "revoker mismatch")
        if event == "LOCAL_RECORD_WRITTEN":
            need(actor == req["actor"] and e["effect_sha256"] == pin(req["action_digest"]), "consumer or payload mismatch")
        attempt = one(db, "SELECT * FROM record_attempts WHERE position=?", (pos,))
        fields(attempt, dict(command=EVENTS[event][0], proposal_id=req["proposal_id"],
               proposal_digest=req["proposal_digest"], verdict_digest=req["verdict_digest"], action_digest=req["action_digest"],
               presented_digest=req["action_digest"], reason=event, entry_seq=e["seq"],
               request_digest=None if event == "APPROVAL_REQUESTED" else req["request_digest"],
               ttl=req["ttl"] if event == "APPROVAL_REQUESTED" else None))
        seen[event] = e
    arg = (req["request_digest"],)
    decision = one(db, "SELECT * FROM record_decisions NOT INDEXED WHERE request_digest=?", arg, True)
    revoke = one(db, "SELECT * FROM record_revocations NOT INDEXED WHERE request_digest=?", arg, True)
    effect = one(db, "SELECT * FROM record_effects NOT INDEXED WHERE request_digest=?", arg, True)
    need(bool(decision) == bool(signer) and bool(revoke) == ("APPROVAL_REVOKED" in seen)
         and bool(effect) == ("LOCAL_RECORD_WRITTEN" in seen), "materialized state disagrees with ledger")
    if decision:
        decision_event = seen["APPROVED"] if "APPROVED" in seen else seen["DENIED"]
        fields(decision, dict(actor=signer, decision=decision_event["event"], position=decision_event["authority_position"]))
    if revoke:
        fields(revoke, dict(position=seen["APPROVAL_REVOKED"]["authority_position"]))
    if effect:
        fields(effect, dict(position=seen["LOCAL_RECORD_WRITTEN"]["authority_position"],
                            payload=req["action"], payload_digest=req["action_digest"]))
        need(sha(effect["payload"]) == pin(effect["payload_digest"]), "effect digest mismatch")
    return pin(effect["payload_digest"]) if effect else None


def file_digest(fd, size):
    hasher = hashlib.sha256()
    offset = 0
    while offset < size:
        chunk = os.pread(fd, min(1 << 20, size - offset), offset)
        need(chunk, "incomplete snapshot")
        hasher.update(chunk)
        offset += len(chunk)
    return hasher.hexdigest()


def verify(snapshot, scope, target, count, tip, snapshot_pin=None, proposal_basis_pin=None,
           activations=None, activations_pin=None, segment_pin=None):
    if segment_pin is not None:
        digest_text(segment_pin)
    if proposal_basis_pin is not None:
        digest_text(proposal_basis_pin)
    receipts = activation_receipts(activations, activations_pin)
    digest_text(target)
    digest_text(tip)
    if snapshot_pin is not None:
        digest_text(snapshot_pin)
    need(type(count) is int and count >= 1, "checkpoint out of range")
    need(count <= MAX_SEQUENCE, "LIMIT: ledger observation capacity exceeded")
    need(all(type(x) is str and 0 < len(x.encode()) <= 256 for x in scope.values()), "invalid scope")
    path = Path(snapshot).absolute()
    with contextlib.ExitStack() as stack:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        stack.callback(os.close, fd)
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_size > 0, "snapshot size or type invalid")
        need(info.st_size <= MAX_FILE, "LIMIT: snapshot observation capacity exceeded")
        for suffix in ("-wal", "-journal"):
            try:
                size = Path(str(path) + suffix).lstat().st_size
            except FileNotFoundError:
                continue
            need(size == 0, "provide a standalone snapshot without a journal")
        if snapshot_pin is not None:
            need(file_digest(fd, info.st_size) == snapshot_pin, "snapshot digest mismatch")
        uri = f"file:/proc/self/fd/{fd}?mode=ro&immutable=1"
        db = sqlite3.connect(uri, uri=True)
        stack.callback(db.close)
        db.row_factory = sqlite3.Row
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 2 << 20)
        budget = iter(range(10000))
        db.set_progress_handler(lambda: int(next(budget, None) is None), 1000)
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("BEGIN")
        version = db.execute("PRAGMA user_version").fetchone()[0]
        need(db.execute("PRAGMA application_id").fetchone()[0] == 0x53594E41
             and version in (5, 6, 7, 8, 9, 10), "unsupported snapshot schema")
        actual = {r["name"] for r in db.execute("PRAGMA main.table_list")
                  if r["type"] == "table" and r["strict"] == 1}
        if version >= 7:
            need({"release_reservations","release_publications","release_attempts"} <= actual, "unsupported release schema")
        if version >= 8:
            need({"monitor_occurrences", "monitor_occurrence_attempts"} <= actual, "unsupported recurrence schema")
        if version >= 9:
            need({"adaptation_candidates", "adaptation_assessments", "adaptation_selections",
                  "adaptation_attempts"} <= actual, "unsupported adaptation schema")
        if version >= 10:
            need("briefing_recipient_events" in actual, "unsupported briefing receipt schema")
        required = TABLES | ({"adjudication_policy_attempts", "authority_policies"} if receipts is not None else set())
        need(required <= actual, "unsupported snapshot tables")
        for table in required:
            need(not any(c["hidden"] for c in db.execute(f"PRAGMA main.table_xinfo({table})")),
                 "unsupported table columns")
        entries, segments = checkpoint(db, scope, target, count, tip, segment_pin)
        req = request_record(db, scope, target, entries)
        last_ready = max(e["authority_position"] for e in entries if e["event"] in
                         ("APPROVAL_REQUESTED", "APPROVED", "LOCAL_RECORD_WRITTEN"))
        prop, mission, profile, pins, configuration = proposal_record(db, scope, req, last_ready, proposal_basis_pin)
        team, council, verdict_at, revision = adjudication(db, scope, req, prop, mission, profile, pins)
        if receipts is not None:
            cuts = activation_history(db, scope, receipts)
            # Policy revision is monotone. Check both ends of the interval
            # covering all transitions requiring an active approval basis.
            need(sum(cut < verdict_at for cut in cuts) == revision
                 and sum(cut < last_ready for cut in cuts) == revision,
                 "policy inactive at verdict or subsequent use")
        effect = transitions(db, req, team, entries, mission, profile)
        final = os.fstat(fd)
        need(os.path.samestat(final, os.stat(path, follow_symlinks=False)), "snapshot replaced while reading")
        need((info.st_size, info.st_mtime_ns, info.st_ctime_ns) == (final.st_size, final.st_mtime_ns, final.st_ctime_ns),
             "snapshot changed while reading")
        observation = dict(scope, schema="syneqis-effect-observation/v1", request_sha256=target,
                    proposal_sha256=pin(req["proposal_digest"]), verdict_sha256=pin(req["verdict_digest"]),
                    configuration_status="BOUND" if configuration else "UNBOUND",
                    configuration_use=configuration, council_sha256=council, evidence_sha256=list(pins.values()),
                    action_sha256=pin(req["action_digest"]), effect_sha256=effect,
                    effect_count=int(effect is not None), state=entries[-1]["event"], sequence=count, tip_sha256=tip)
        if segment_pin is not None:
            observation["ledger_segments_sha256"] = segments
        if snapshot_pin is not None:
            observation["snapshot_sha256"] = snapshot_pin
        if proposal_basis_pin is not None:
            observation["proposal_basis_sha256"] = proposal_basis_pin
        if receipts is not None:
            observation["policy_activations_sha256"] = activations_pin
            observation["policy_revision_at_submission"] = sum(cut < prop["submitted_at"] for cut in cuts)
            observation["policy_revision_at_verdict"] = revision
            observation["policy_checked_through"] = last_ready
        return observation


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("snapshot", "source-system", "tenant", "workspace", "request-sha256", "tip-sha256"):
        parser.add_argument("--" + key, required=True)
    parser.add_argument("--sequence", type=int, required=True)
    parser.add_argument("--snapshot-sha256", help="independently retained digest of the entire closed SQLite file")
    parser.add_argument("--segment-root-sha256", help="retained terminal ledger segment commitment")
    parser.add_argument("--proposal-basis-sha256", help="retained mission and proposal basis commitment")
    parser.add_argument("--policy-activations", help="canonical array of detached owner policy activation receipts")
    parser.add_argument("--policy-activations-sha256", help="independently retained digest of the activation array")
    args = parser.parse_args()
    scope = dict(source_system=args.source_system, tenant=args.tenant, workspace=args.workspace)
    try:
        result = verify(args.snapshot, scope, args.request_sha256, args.sequence, args.tip_sha256,
                        args.snapshot_sha256, args.proposal_basis_sha256, args.policy_activations,
                        args.policy_activations_sha256, args.segment_root_sha256)
    except (ValueError, OSError, sqlite3.Error, TypeError, KeyError, IndexError, RecursionError, OverflowError) as exc:
        print("Effect observation refused:", exc, file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
