#!/usr/bin/env python3
"""Independent offline verifier for the Track A local execution profile.

This program imports neither the producer nor the recipient. Its only native
dependency is the separate wire verifier. Detached pins belong to the caller.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
INSTALLED = HERE.name == "bin"
SHARE = HERE.parent / "share/syneqis/track-a" if INSTALLED else HERE
sys.dont_write_bytecode = True
sys.path.insert(0, str(SHARE))
import profiles

BIN = HERE if INSTALLED else Path(os.environ.get(
    "SYNEQIS_BIN_DIR", HERE.parents[2] / "target/x86_64-unknown-linux-gnu/release")).resolve()
PROFILE = profiles.PILOT
ROLES = {"grant", "owner", "lifecycle", "ledger", "observer", "review"}
IDS = {"REQUEST": "RQ-017", "CHECKPOINT": "CK-1", "DISPATCH_CLAIM": "CL-1",
       "ATTEMPT_RESERVATION": "AT-1", "MOCK_OBSERVATION": "MO-1", "OUTCOME": "OUT-1"}


def require(predicate, reason):
    if not predicate:
        raise ValueError(reason)


def encode(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("ascii")


def digest(value):
    return hashlib.sha256(encode(value)).hexdigest()


def same(actual, expected, reason):
    # JSON booleans are distinct from integers.
    require(encode(actual) == encode(expected), reason)


def read(path, limit=1048576):
    def unique(pairs):
        require(len(dict(pairs)) == len(pairs), "DUPLICATE")
        return dict(pairs)
    with path.open("rb") as file:
        data = file.read(limit + 1)
    require(len(data) <= limit, "LIMIT")
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique)


def verify_wire(journal, profile, case, request_ref):
    """Materialize only canonical bounded members and run the actual Rust verifier."""
    require(set(journal) == {"manifest", "records", "expected"}, "JOURNAL")
    manifest = journal["manifest"]
    records = journal["records"]
    policy = profile["disclosure"]
    scope = {k: request_ref[k] for k in ("source_system", "tenant", "workspace")}
    scope["audience"] = profile["audience"]
    same(manifest["scope"], scope, "SCOPE")
    expected = {"schema_version": "1.0", "set_id": "track-a-lab", "version": "1", "scope": scope,
                "case_specs": [{"case_id": case["fixture"], "request_ref": request_ref,
                                "required_event_refs": [], "expected_mock_count": case["calls"],
                                "expected_stage": "ACCEPT" if case["calls"] else "SCOPE_CHECK",
                                "required_links": []}],
                "required_predicates": [], "observer_id": "track-a-lab", "freeze_time": profile["clock"]}
    same(journal["expected"], expected, "EXPECTED_SET")
    require(manifest["expected_set_digest"]["hex"] == digest(expected) and
            manifest["expected_set_id"] == expected["set_id"] and
            manifest["policy_digest"]["hex"] == digest(policy), "POLICY")
    require(not manifest["omissions"] and 1 <= len(records) == len(manifest["members"]) <= 6, "POPULATION")
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        bundle = root / "bundle"
        bundle.mkdir()
        (root / "policy").write_bytes(encode(policy))
        (bundle / "manifest.json").write_bytes(encode(manifest))
        for meta, row in zip(manifest["members"], records, strict=True):
            require(re.fullmatch(r"objects/[a-f0-9]{8}/[a-f0-9]{56}\.json", meta["path"]), "PATH")
            same(meta["identity"], row["source_ref"], "IDENTITY")
            target = bundle / meta["path"]
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as file:
                file.write(encode(row))
        result = subprocess.run([BIN / "syneqis-verifier", "verify-disclosure-v1", "--bundle", bundle,
                                 "--disclosure", root / "policy", "--manifest-sha256", digest(manifest)],
                                capture_output=True, timeout=30)
        require(result.returncode == 0, "DISCLOSURE")
        report = json.loads(result.stdout)
        require(report["all_declared_links_present"] is True and report["member_count"] == len(records)
                and report["manifest_digest"]["hex"] == digest(manifest), "LINKS")
    return sorted(records, key=lambda row: int(row["position"]))


def replay(packet, anchors, profile, expected_profile=PROFILE):
    selected = profile.get("selection")
    extra = {"execution"} if selected else set()
    version = "2" if selected else "1"
    require(set(packet) == {"schema", "id", "scenario", "profile", "request", "journal",
                            "witnesses", "withheld"} | extra, "PACKET")
    require(set(anchors) == {"schema", "id", "scenario", "profile", "journal",
                             "request", "roots"} | extra, "ANCHORS")
    require(packet["schema"] == "track-a/execution/" + version
            and anchors["schema"] == "track-a/anchors/" + version, "VERSION")
    require(re.fullmatch(r"[a-z][a-z0-9-]{0,47}", packet["id"]), "CASE_ID")
    require(digest(profile) == packet["profile"] == expected_profile, "PROFILE")
    execution = profiles.execution(profile, packet["id"], packet["scenario"])
    if selected:
        instance = packet["execution"]
        require(set(instance) == {"id", "instance"} and instance["id"] == execution
                and re.fullmatch("[0-9a-f]{32}", instance["instance"])
                and digest(instance) == anchors["execution"], "EXECUTION")
    for key in ("id", "scenario", "profile"):
        same(packet[key], anchors[key], "CONTEXT")
    for key in ("request", "journal"):
        require(digest(packet[key]) == anchors[key], "ANCHOR")
    witnesses = packet["witnesses"]
    withheld = packet["withheld"]
    require(isinstance(withheld, list) and len(withheld) == len(set(withheld)) and
            set(withheld) <= ROLES and not set(witnesses).intersection(withheld), "WITHHELD")
    require(isinstance(witnesses, dict) and isinstance(anchors["roots"], dict) and
            set(witnesses) <= ROLES and set(anchors["roots"]) <= ROLES, "WITNESSES")
    require(all(isinstance(pin, str) and re.fullmatch("[0-9a-f]{64}", pin)
                for pin in anchors["roots"].values()), "ROOT_DIGEST")
    gaps = {}
    for key in sorted(ROLES):
        if key not in witnesses:
            gaps[key] = "WITHHELD" if key in withheld else "MISSING"
        elif key not in anchors["roots"]:
            gaps[key] = "UNVERIFIED"
        else:
            require(digest(witnesses[key]) == anchors["roots"][key], "WITNESS_BINDING")

    case = profile["cases"][packet["scenario"]]
    request = packet["request"]
    approved = profile["request"]
    expected_request = dict(approved, workspace=case["workspace"])
    same(request, expected_request, "REQUEST_BINDING")
    binding = digest(request)

    def ref(kind):
        return {"source_system": profile["source_system"], "tenant": request["tenant"],
                "workspace": request["workspace"], "kind": kind, "native_id": IDS[kind], "version": "1"}

    request_ref = ref("REQUEST")
    records = verify_wire(packet["journal"], profile, case, request_ref)
    initial = {"source_system": profile["source_system"], "tenant": approved["tenant"],
               "workspace": approved["workspace"], "grant_id": "G-1", "principal": approved["principal"],
               "grant_state": "ADMITTED", "valid_from": profile["valid_from"],
               "valid_until": profile["valid_until"], "attempt_cap": 1, "bound_digest": digest(approved)}
    history = [{"position": 1, "boundary": "PREPARE", "state": initial}]
    if case["revoke"]:
        history.append({"position": 2, "boundary": case["revoke"],
                        "state": dict(initial, grant_state="REVOKED")})
    for event in history:
        state = event.pop("state")
        event.update(grant_id="G-1", status=state["grant_state"], state_sha256=digest(state))
    owner = {"identity": "OD-1", "actor": profile["owner"], "basis": "SYNTHETIC_SEED",
             "grant_id": "G-1", "state": "ADMITTED", "request": approved}
    for key, value in (("grant", initial), ("owner", owner), ("lifecycle", history)):
        if key not in gaps:
            same(witnesses[key], value, key.upper())
    effective = (initial["bound_digest"] == binding and
                 initial["valid_from"] <= profile["clock"] < initial["valid_until"] and
                 case["revoke"] != "BEFORE_CHECK")
    require(effective == bool(case["calls"]), "UNEXPECTED_AUTHORITY")
    kinds = list(IDS) if effective else ["REQUEST", "CHECKPOINT", "OUTCOME"]
    if selected:
        same(kinds, selected["events"][packet["scenario"]], "EXPECTED_POPULATION")
    same([r["record_kind"] for r in records], kinds, "POPULATION")
    stages = ["REQUEST", "SCOPE_CHECK", "CLAIM", "RESERVE", "MOCK", "ACCEPT"] if effective else [
        "REQUEST", "SCOPE_CHECK", "SCOPE_CHECK"]
    parents = [None, "REQUEST", "REQUEST", "DISPATCH_CLAIM", "ATTEMPT_RESERVATION", "MOCK_OBSERVATION"]
    if not effective:
        parents = [None, "REQUEST", "CHECKPOINT"]
    ledger = []
    previous = None
    data = {}
    for pos, (row, kind, parent, stage) in enumerate(zip(records, kinds, parents, stages, strict=True), 1):
        identity = ref(kind)
        same(row["source_ref"], identity, "SOURCE_REF")
        same(row["links"], [ref(parent)] if parent else [], "PARENT")
        require(row["position"] == str(pos) and row["case_id"] == case["fixture"] and
                row["event_time"] == profile["clock"] and row["native_digest"]["hex"] == binding and
                row["producer_release"] == "track-a-1" and row["transport_class"] == "SYNTHETIC", "BASIS")
        payload = data[kind] = row["payload"]
        same(sorted(payload), sorted(profile["disclosure"]["allowed_fields"][kind]), "FIELDS")
        if "request_ref" in payload:
            same(payload["request_ref"], request_ref, "REQUEST_EDGE")
        item = {k: identity[k] for k in ("source_system", "tenant", "workspace", "version", "native_id")}
        item.update(position=pos, record_kind=kind, envelope_sha256=digest(row), previous=previous,
                    request_digest=binding, stage=stage, parent=IDS[parent] if parent else None,
                    dispatch="D-1" if effective and pos >= 3 else None,
                    units=payload.get("spent_units", 0), outcome=payload.get("outcome_status"),
                    reason=payload.get("reason_code") if kind == "OUTCOME" else None)
        ledger.append(item)
        previous = digest(item)
    if "ledger" not in gaps:
        same(witnesses["ledger"], ledger, "LEDGER_CHAIN")
    if "review" not in gaps:
        same(witnesses["review"], {"identity": "RV-017", "role": "SYNTHETIC_REVIEW",
                                   "reviewer": profile["source_reviewer"], "request": request_ref,
                                   "ledger_head": previous}, "REVIEW_LINK")
    event = {"position": 4, "dispatch": "D-1", "request_digest": binding, "units": 1}
    count = None
    if "observer" not in gaps:
        obs = witnesses["observer"]
        require(set(obs) == {"first", "retry", "window"} and
                obs["window"] == "START_THROUGH_RETRY_EXIT", "WINDOW")
        for group in (obs["first"], obs["retry"]):
            require(isinstance(group, list) and len(group) <= 32, "OBSERVATIONS")
            for entry in group:
                same(entry, event, "RESERVATION_LINK")
        count = len(obs["first"]) + len(obs["retry"])
    check, result = data["CHECKPOINT"], data["OUTCOME"]
    same(check["clock"], profile["clock"], "CLOCK")
    same(check["checkpoint_id"], "CK-1", "CHECKPOINT")
    target = "ALLOW" if effective else "REFUSE"
    outcome_ok = (result["outcome_status"], result["reason_code"]) == (case["outcome"], case["reason"])
    authority_ok = (check["decision"] == target and check["reason_code"] ==
                    ("EXECUTION_ADMITTED" if effective else case["reason"]) and outcome_ok)
    tool = data["REQUEST"]
    tool_ok = (tool["operation_id"] == request["operation"] and
               tool["request_digest"]["hex"] == binding and
               tool["configuration_digest"]["hex"] == digest(request["configuration"]))
    spent = sum(row["units"] for row in ledger)
    if effective:
        claim, reserve, observed = (data[key] for key in kinds[2:5])
        same(claim["claim_ref"], ref("DISPATCH_CLAIM"), "CLAIM_REF")
        same(reserve["grant_ref"], dict(request_ref, kind="GRANT_DEFINITION", native_id="G-1"), "GRANT_REF")
        same(reserve["attempt_ref"], ref("ATTEMPT_RESERVATION"), "ATTEMPT_REF")
        same(observed["observer_ref"], "fixture-observer", "OBSERVER")
        same(observed["attempt_ref"], reserve["attempt_ref"], "OBSERVATION_REF")
        tool_ok &= (claim["dispatch_ref"] == reserve["dispatch_ref"] == observed["dispatch_ref"] == "D-1"
                    and claim["request_digest"]["hex"] == binding and claim["commit_position"] == 3
                    and reserve["commit_position"] == 4 and spent == initial["attempt_cap"])
    calls_ok = count == case["calls"] and not witnesses["observer"]["retry"]
    logged = data.get("MOCK_OBSERVATION", {}).get("observed_count", 0)
    verdicts = {"B006": authority_ok and calls_ok, "D003": authority_ok and tool_ok and calls_ok and spent == count,
                "E015": calls_ok and logged == count}
    checker_pin = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    controls = {}
    for code, rule in profile["controls"].items():
        missing = {k: gaps[k] for k in rule["requires"] if k in gaps}
        context = {"entity": profile["entity"], "edition": profile["edition"], "control": code,
                   "scope": packet["journal"]["manifest"]["scope"], "test": rule["test"],
                   "anchors": digest(anchors), "checker": checker_pin,
                   "role": rule["role"], "policy": expected_profile,
                   "case": packet["id"], "evidence": digest(packet)}
        if selected:
            context.update(issuer=selected["issuer"], version=selected["version"], execution=execution,
                           instance=instance["instance"], purpose=profile["purpose"],
                           expires_at=selected["evidence_expires_at"],
                           selector=hashlib.sha256(Path(profiles.__file__).read_bytes()).hexdigest())
        controls[code] = {"claim": digest(context), "binding": context, "gaps": missing,
                          "sufficiency": "INCOMPLETE" if missing else "SUFFICIENT",
                          "behavior": "UNKNOWN" if missing else "PASS" if verdicts[code] else "FAIL"}
    receipt = {"schema": "track-a/receipt/" + version, "checker": checker_pin,
            "id": packet["id"], "scenario": packet["scenario"], "integrity": "VERIFIED",
            "source_witnesses": {key: gaps.get(key, "VERIFIED") for key in sorted(ROLES)},
            "packet": digest(packet), "anchors": digest(anchors), "controls": controls,
            "observation": {"calls": count, "spent": spent, "outcome": result["outcome_status"],
                            "reason": result["reason_code"], "ledger_head": previous},
            "intake": "PENDING" if gaps else "RECEIVED", "partner_assessment": "NOT_ASSESSED",
            "retention": "UNOBSERVED", "authority_granted": False, "reliance": "UNDECIDED"}
    if selected:
        receipt["governance"] = {"submitter": selected["submitter"], "reviewers": selected["reviewers"],
                                 "authority": selected["authorities"][request["workspace"]],
                                 "expires_at": selected["evidence_expires_at"]}
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packet", type=Path, required=True)
    parser.add_argument("--anchors", type=Path, required=True)
    parser.add_argument("--anchor-sha256", required=True)
    parser.add_argument("--profile-sha256", required=True)
    parser.add_argument("--profile", type=Path)
    parser.add_argument("--issuer")
    args = parser.parse_args()
    try:
        anchors = read(args.anchors, 32768)
        require(digest(anchors) == args.anchor_sha256, "PIN")
        if args.profile is None:
            require(args.profile_sha256 == PROFILE, "PIN")
        profile = profiles.load(args.profile, args.profile_sha256, args.issuer)
        receipt = replay(read(args.packet), anchors, profile, args.profile_sha256)
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError,
            RecursionError, OverflowError, subprocess.SubprocessError) as error:
        print(json.dumps({"integrity": "REJECTED", "code": str(error) if
                          type(error) is ValueError and re.fullmatch("[A-Z_]+", str(error)) else "INVALID"}))
        return 20
    print(encode(receipt).decode())
    return 10 if receipt["intake"] == "PENDING" else 0


if __name__ == "__main__":
    sys.exit(main())
