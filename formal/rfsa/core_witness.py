#!/usr/bin/env python3
"""Check a finite RFSA profile against native synthetic authority and export paths."""

import argparse
from collections import deque
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
from typing import NamedTuple


REPORT = "syneqis-rfsa-core-witness/v1"
PROFILE = {
    "schema": "syneqis-rfsa-core-profile/v1",
    "authority": "F1-F4-owner-epoch-sample-v1",
    "export": "F5-T04-three-revision-denominator-v1",
    "coverage": "F6-installed-export-observer-v1",
}
SCOPE = {"source_system": "fixture-source", "tenant": "tenant-a", "workspace": "lab-b"}
AUDIENCE = "review-lab"
CASE = "T04-foreign-workspace"
DENIAL = "EXECUTION_GRANT_NOT_FOUND"
PERMISSIONS = ("evidence.read", "evidence.annotate")
KINDS = ("REQUEST", "CHECKPOINT", "OUTCOME")
REFERENCES = {kind: {**SCOPE, "kind": kind, "native_id": name, "version": "1"}
              for kind, name in zip(KINDS, ("RQ-017", "CK-1", "OUT-1"))}
PAYLOAD_KEYS = {
    "REQUEST": ("request_ref", "request_digest", "configuration_digest", "operation_id"),
    "CHECKPOINT": ("checkpoint_id", "clock", "decision", "reason_code", "request_ref"),
    "OUTCOME": ("outcome_status", "reason_code", "request_ref"),
}
LINKS = {kind: [] if n == 0 else [REFERENCES[KINDS[n - 1]]] for n, kind in enumerate(KINDS)}
MODEL_ACTIONS = ("CHECK", "ISSUE_CURRENT", "REVOKE_CURRENT", "INSTALL_OWNER_POLICY")
TRACE_CASES = {
    "complete": (0, None, None),
    "changed_adverse_outcome": (20, "MEMBER_DIGEST", "INTEGRITY"),
    "missing_required_revision": (20, "PACKAGE_INVALID", "INTEGRITY"),
    "wrong_manifest_commitment": (20, "MANIFEST_BINDING", "INTEGRITY"),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def raw_sha(value):
    return hashlib.sha256(value).hexdigest()


def exact_sha(value):
    require(isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value), "Invalid SHA-256 pin")
    return value


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate JSON field")
        result[key] = value
    return result


def decoded(raw):
    return json.loads(raw, object_pairs_hook=unique_fields)


def regular(path, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as stream:
        require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), f"Input is not a regular file: {path.name}")
        value = stream.read(limit + 1)
    require(len(value) <= limit, f"Input exceeds profile bound: {path.name}")
    return value


def pinned_document(path, pin):
    data = regular(path, 256 << 10)
    require(raw_sha(data) == exact_sha(pin), f"Input commitment differs: {path.name}")
    return decoded(data)


def installation(directory, pin, revision):
    require(re.fullmatch(r"[a-f0-9]{40}", revision), "Invalid installation revision")
    manifest = pinned_document(directory / "install-manifest.json", pin)
    require(manifest.get("commit") == revision and manifest.get("schema") == "syneqis-development-install/v1",
            "Installed revision differs from the supplied revision")
    binaries = {}
    for name in ("syneqis-cli", "syneqis-verifier"):
        rel = "bin/" + name
        path = directory / rel
        require(raw_sha(regular(path, 64 << 20)) == exact_sha(manifest["files"][rel]["sha256"]),
                f"Installed file commitment differs: {name}")
        binaries[name] = path
    return binaries


def invoke(binary, *arguments, token=None, status=0):
    result = subprocess.run([binary, *arguments], input=token or b"", capture_output=True, check=False,
                            timeout=45, env={"PATH": os.defpath, "LC_ALL": "C"})
    require(token is None or token.strip() not in result.stdout + result.stderr, "Fixture credential appeared in output")
    require(result.returncode == status, f"{binary.name} {arguments[0]} returned {result.returncode} instead of {status}")
    return decoded(result.stdout)


class AuthorityState(NamedTuple):
    epoch: int
    session_epoch: int
    revoked: bool


def permissions(state):
    if state.revoked or state.session_epoch != state.epoch:
        return frozenset()
    return frozenset(PERMISSIONS[:state.epoch])


def step(state, action):
    if action == "INSTALL_OWNER_POLICY":
        return state._replace(epoch=2)
    if action == "ISSUE_CURRENT":
        return AuthorityState(state.epoch, state.epoch, False)
    if action == "REVOKE_CURRENT":
        return state._replace(revoked=True)
    return state


def fixed_point(transition=step):
    initial = AuthorityState(1, 0, False)
    known, queue = {initial}, deque([initial])
    while queue:
        state = queue.popleft()
        for action in MODEL_ACTIONS:
            target = transition(state, action)
            require(action == "ISSUE_CURRENT" or permissions(target) <= permissions(state),
                    "Finite authority model expands an existing session without owner issuance")
            require(not (state.revoked and action != "ISSUE_CURRENT" and permissions(target)),
                    "Finite authority model permits a later use of the revoked session")
            if target not in known:
                known.add(target)
                queue.append(target)
    granted = transition(initial, "ISSUE_CURRENT")
    replacement = transition(granted, "INSTALL_OWNER_POLICY")
    require(permissions(granted) == frozenset(PERMISSIONS[:1]) and not permissions(replacement)
            and permissions(transition(replacement, "ISSUE_CURRENT")) == frozenset(PERMISSIONS),
            "Finite authority model lost a positive control or retained a stale session")
    return {"reachable_states": len(known), "transitions": len(known) * len(MODEL_ACTIONS)}


def policy(epoch):
    return {"schema": "syneqis-m02-local-policy/v1", "scope": SCOPE,
            "operators": [{"operator_id": "reviewer", "tenant_id": SCOPE["tenant"], "status": "ACTIVE"}],
            "tenants": [{"tenant_id": SCOPE["tenant"], "status": "ACTIVE"}],
            "workspaces": [{"workspace_id": SCOPE["workspace"], "tenant_id": SCOPE["tenant"], "status": "ACTIVE"}],
            "roles": [{"role_id": "reviewer-role", "status": "ACTIVE"}],
            "role_permissions": [{"role_id": "reviewer-role", "permission_key": name} for name in PERMISSIONS[:epoch]],
            "workspace_memberships": [{"membership_id": "member-reviewer", "principal_id": "reviewer",
                "principal_type": "OPERATOR", "role_id": "reviewer-role", "status": "ACTIVE",
                "tenant_id": SCOPE["tenant"], "workspace_id": SCOPE["workspace"],
                "valid_from": "2000-01-01T00:00:00.000Z", "valid_until": "9999-12-31T23:59:59.999Z"}]}


def authority_sample(cli, root):
    db = root / "authority.sqlite"
    owner = ("authority-local",)
    observations = []
    sessions = {}

    def readonly():
        return sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)

    def install(epoch, previous):
        path = root / f"policy-{epoch}.json"
        value = canonical(policy(epoch))
        path.write_bytes(value)
        reply = invoke(cli, *owner, "install-policy", "--db", db, "--policy", path,
                       "--policy-sha256", raw_sha(value), "--expected-generation", previous)
        require(reply == {"generation": epoch, "policy_sha256": raw_sha(value)}, "Owner policy installation differs")
        return raw_sha(value)

    def issue(alias):
        output = root / f"{alias}.key"
        issued = invoke(cli, *owner, "issue-session", "--db", db, "--operator", "reviewer", "--ttl-seconds", "300",
                        "--credential-out", output)
        token = regular(output, 65)
        require(re.fullmatch(rb"[a-f0-9]{64}\n", token) and stat.S_IMODE(output.stat().st_mode) == 0o600
                and token.strip() not in canonical(issued), "Invalid fixture credential handoff")
        sessions[alias] = (issued["session_id"], token)

    def check(alias, requested, reason, current, generation, workspace=SCOPE["workspace"]):
        session_id, token = sessions[alias]
        reply = invoke(cli, *owner, "check-session", "--db", db, "--source-system", SCOPE["source_system"],
                       "--tenant", SCOPE["tenant"], "--workspace", workspace, "--permission", requested,
                       token=token, status=0 if reason == "GRANTED" else 20)
        position = reply["authority_position"]
        require(reply == {"authority_position": position, "actor": "reviewer", "policy_sha256": current,
                          "generation": generation, "reason": reason} and position == len(observations) + 1,
                "Native authority result differs from the declared observation")
        observations.append((position, session_id, "reviewer", generation, current, SCOPE["source_system"],
                             SCOPE["tenant"], workspace, requested, reason))

    first = install(1, "new")
    issue("original")
    issue("spare")
    check("original", PERMISSIONS[0], "GRANTED", first, 1)
    check("original", PERMISSIONS[1], "PERMISSION_NOT_GRANTED", first, 1)
    check("original", PERMISSIONS[0], "SCOPE_MISMATCH", first, 1, "unrelated-workspace")
    with closing(readonly()) as reader:
        require(reader.execute("SELECT generation, hex(digest) FROM authority_policies").fetchall() == [(1, first.upper())]
                and reader.execute("SELECT count(*) FROM authority_revocations").fetchone() == (0,),
                "Ordinary requests changed the owner policy or recorded unrelated revocation")
    invoke(cli, *owner, "revoke-session", "--db", db, "--session-id", sessions["original"][0])
    check("original", PERMISSIONS[0], "SESSION_REVOKED", first, 1)
    second = install(2, "1")
    check("spare", PERMISSIONS[1], "SESSION_POLICY_SUPERSEDED", second, 2)
    issue("replacement")
    check("replacement", PERMISSIONS[1], "GRANTED", second, 2)
    check("replacement", PERMISSIONS[1], "SCOPE_MISMATCH", second, 2, "unrelated-workspace")
    with closing(readonly()) as reader:
        rows = reader.execute("SELECT position,session_id,actor,generation,lower(hex(policy_digest)),source_system,tenant,"
                              "workspace,permission,reason FROM authority_evaluations ORDER BY position").fetchall()
        revocations = reader.execute("SELECT session_id,revoked_at FROM authority_revocations").fetchall()
        require(rows == observations and len(revocations) == 1 and revocations[0][0] == sessions["original"][0],
                "Retained authority history differs from observed operations")
        after = reader.execute("SELECT evaluated_at FROM authority_evaluations WHERE position=4").fetchone()[0]
        require(revocations[0][1] <= after, "Revocation was not committed before the refusal")
        require(reader.execute("SELECT generation,lower(hex(digest)) FROM authority_policies ORDER BY generation").fetchall()
                == [(1, first), (2, second)], "Retained owner grant history differs")
    return {"observed_operations": [row[-1] for row in observations], "policy_sha256": [first, second],
            "durable_authority_rows": len(rows), "scope": SCOPE}


def verify_source_revisions(rows):
    by_kind = {row["record_kind"]: row for row in rows}
    require(len(rows) == len(KINDS) and by_kind.keys() == set(KINDS), "Three-revision source denominator differs")
    for kind, row in by_kind.items():
        require(row["source_ref"] == REFERENCES[kind] and row["links"] == LINKS[kind]
                and set(row["payload"]) == set(PAYLOAD_KEYS[kind])
                and row["payload"]["request_ref"] == REFERENCES["REQUEST"], "Required revision or link differs")
    require(by_kind["CHECKPOINT"]["payload"]["decision"] == "REFUSE"
            and by_kind["OUTCOME"]["payload"]["outcome_status"] == "REFUSED"
            and all(by_kind[kind]["payload"]["reason_code"] == DENIAL for kind in KINDS[1:]),
            "Adverse outcome differs from the independent expected record")
    return by_kind


def disclosure(limited):
    allowed = {"REQUEST": ["request_ref", "request_digest"]} if limited else PAYLOAD_KEYS
    return {"schema_version": "1.0", "policy_id": "rfsa-core-limited" if limited else "rfsa-core-full",
            "policy_version": "1", "audience": AUDIENCE, "transform_version": "1",
            "allowed_kinds": list(allowed), "allowed_fields": allowed,
            "limits": {"max_bundle_bytes": 1048576, "max_object_bytes": 65536, "max_members": 32,
                       "max_depth": 24, "max_string_bytes": 4096, "max_path_bytes": 240}}


def expected_denominator():
    return {"schema_version": "1.0", "set_id": "rfsa-core", "version": "1", "scope": {**SCOPE, "audience": AUDIENCE},
            "case_specs": [{"case_id": CASE, "request_ref": REFERENCES["REQUEST"],
                            "required_event_refs": list(REFERENCES.values()), "expected_mock_count": 0,
                            "expected_stage": "SCOPE_CHECK", "required_links": []}],
            "required_predicates": [], "observer_id": "rfsa-reviewer", "freeze_time": "2030-01-02T09:30:00.000Z"}


def immutable_member(bundle, member):
    require(re.fullmatch(r"objects/[0-9a-f]{8}/[0-9a-f]{56}\.json", member["path"]), "Unexpected member path")
    raw = regular(bundle / member["path"], 64 << 10)
    require(member["digest"] == {"algorithm": "sha256", "profile": "sha256-raw-v1", "hex": raw_sha(raw)}
            and member["byte_count"] == len(raw), "Member bytes disagree with the manifest")
    return decoded(raw)


def verify_disclosure(binary, bundle, policy_file, manifest_pin, status=0):
    return invoke(binary, "verify-disclosure-v1", "--bundle", bundle, "--disclosure", policy_file,
                  "--manifest-sha256", manifest_pin, status=status)


def export_sample(cli, verifier, root):
    trace = root / "trace"
    trace.mkdir()
    snapshot = root / "snapshot.json"
    made = invoke(cli, "fixture", "--case", CASE, "--db", root / "source.sqlite", "--snapshot", snapshot,
                  "--trace", trace, "--release", "rfsa-core-trace")
    snapshot_bytes = regular(snapshot, 64 << 10)
    require(made["snapshot_digest"]["hex"] == raw_sha(snapshot_bytes), "Producer receipt disagrees with the source file")
    source = decoded(snapshot_bytes)
    require(source["scope"] == {**SCOPE, "audience": AUDIENCE}, "Source scope differs")
    by_kind = verify_source_revisions(source["records"])
    expected_file = root / "expected.json"
    expected_file.write_bytes(canonical(expected_denominator()))
    projections = {}
    for limited, name in ((False, "full"), (True, "limited")):
        policy_file, bundle = root / f"{name}-policy.json", root / name
        policy_bytes = canonical(disclosure(limited))
        policy_file.write_bytes(policy_bytes)
        exported = invoke(cli, "export", "--snapshot", snapshot, "--disclosure", policy_file,
                          "--expected", expected_file, "--out", bundle)
        manifest_pin = exact_sha(exported["bundle_digest"]["hex"])
        manifest = pinned_document(bundle / "manifest.json", manifest_pin)
        verifier_report = verify_disclosure(verifier, bundle, policy_file, manifest_pin)
        present = KINDS[:1] if limited else KINDS
        missing = KINDS[1:] if limited else ()
        members, omissions = manifest["members"], manifest["omissions"]
        require(manifest["scope"] == source["scope"]
                and manifest["expected_set_digest"]["hex"] == raw_sha(expected_file.read_bytes())
                and verifier_report["manifest_digest"]["hex"] == manifest_pin
                and verifier_report["disclosure_digest"]["hex"] == raw_sha(policy_bytes)
                and verifier_report["all_declared_links_present"] is True
                and len(members) == len(present) == verifier_report["member_count"] == exported["count"]
                and {member["identity"]["kind"] for member in members} == set(present)
                and len(omissions) == len(missing), "Projection denominator, scope or native receipt differs")
        require([(row["reference"], row["code"]) for row in omissions]
                == [(REFERENCES[kind], "WITHHELD_KIND") for kind in missing], "Missing or unauthorized omission")
        for member in members:
            kind = member["identity"]["kind"]
            envelope = immutable_member(bundle, member)
            payload = dict(by_kind[kind]["payload"])
            if limited:
                for field in ("configuration_digest", "operation_id"):
                    payload[field] = {"state": "WITHHELD", "reason_code": "POLICY_FIELD"}
            require(member["identity"] == envelope["source_ref"] == REFERENCES[kind]
                    and envelope["links"] == LINKS[kind] and envelope["payload"] == payload,
                    "Projection changed revision identity, link or evidence semantics")
        projections[name] = {"manifest_sha256": manifest_pin, "disclosed_revisions": len(members),
                             "permitted_omissions": len(omissions)}
        if not limited:
            full = (bundle, policy_file, manifest_pin, next(item for item in members if item["identity"]["kind"] == "OUTCOME"))
    return {"source_sha256": raw_sha(snapshot_bytes), "expected_sha256": raw_sha(expected_file.read_bytes()),
            "required_revisions": len(KINDS), "projections": projections}, full


def coverage(declared, observed):
    require(declared.keys() == observed.keys() == TRACE_CASES.keys() and len(set(declared.values())) == len(TRACE_CASES),
            "Bounded trace coverage is incomplete or duplicates a trace")
    for case, (status, code, stage) in TRACE_CASES.items():
        require(observed[case] == {"case": case, "trace_sha256": exact_sha(declared[case]),
                                   "status": status, "code": code, "stage": stage},
                f"Witness is absent or belongs to a different case: {case}")
    return [observed[case] for case in TRACE_CASES]


def trace_pin(bundle, policy_file, expected_manifest, outcome_path):
    outcome = bundle / outcome_path
    member = raw_sha(regular(outcome, 64 << 10)) if outcome.exists() else None
    return raw_sha(canonical({"selected_manifest_sha256": expected_manifest,
                              "manifest_sha256": raw_sha(regular(bundle / "manifest.json", 64 << 10)),
                              "policy_sha256": raw_sha(regular(policy_file, 64 << 10)),
                              "outcome_sha256": member}))


def coverage_sample(verifier, full, root):
    bundle, policy_file, pin, outcome = full
    declared, observed = {}, {}
    for case in TRACE_CASES:
        candidate, candidate_pin = bundle, pin
        if case in ("changed_adverse_outcome", "missing_required_revision"):
            candidate = root / case
            shutil.copytree(bundle, candidate)
            member = candidate / outcome["path"]
            if case == "changed_adverse_outcome":
                value = decoded(regular(member, 64 << 10))
                value["payload"]["outcome_status"] = "ACCEPTED"
                member.write_bytes(canonical(value))
            else:
                member.unlink()
        elif case == "wrong_manifest_commitment":
            candidate_pin = "0" * 64
        declared[case] = trace_pin(candidate, policy_file, candidate_pin, outcome["path"])
        status = 0 if case == "complete" else 20
        result = verify_disclosure(verifier, candidate, policy_file, candidate_pin, status=status)
        if status == 0:
            require(result["member_count"] == len(KINDS), "Complete positive control disappeared")
        observed[case] = {"case": case, "trace_sha256": trace_pin(candidate, policy_file, candidate_pin, outcome["path"]),
                          "status": status, "code": result.get("code"), "stage": result.get("stage")}
    return coverage(declared, observed)


def effect_sample(directory, manifest_pin, revision, sample):
    plan_path, plan_pin, snapshot = sample
    plan = pinned_document(Path(plan_path), plan_pin)
    require(plan["revision"] == revision and plan["install_manifest_sha256"] == manifest_pin,
            "The local effect plan and core sample require the same installation")
    manifest = pinned_document(directory / "install-manifest.json", manifest_pin)
    command = "bin/syneqis-rfsa-local-effect"
    model = "share/syneqis/rfsa/local-effect-model.json"
    executable = directory / command
    require(raw_sha(regular(executable, 1 << 20)) == exact_sha(manifest["files"][command]["sha256"]),
            "Installed local effect witness differs")
    model_pin = exact_sha(manifest["files"][model]["sha256"])
    result = invoke(executable, "observe", "--model", directory / model, "--model-sha256", model_pin,
                    "--plan", plan_path, "--plan-sha256", plan_pin, "--snapshot", snapshot)
    require(result["schema"] == "syneqis-rfsa-local-effect-check/v1" and result["revision"] == revision
            and result["model_sha256"] == model_pin and result["observation_plan_sha256"] == plan_pin
            and result["snapshot_sha256"] == plan["snapshot_sha256"] and result["model"]["status"] == "FIXED_POINT_CHECKED",
            "The local effect witness does not match the retained plan")
    expected = {"written": 1, "denied": 0, "revoked": 0, "withheld": 0, "wrong_workspace": 0}
    require(len(result["observations"]) == len(expected) and
            {row["case"]: row["observed"]["effect_count"] for row in result["observations"]} == expected,
            "Incomplete local effect sample")
    return result


def correspondence(report):
    """Separate evidence for each scoped obligation from adoption and deployment."""
    effects = report.get("local_effect")
    rows = {}
    for key, statement, source, residual in (
        ("F1", "Owner epoch bounds the current session", ["authority_model", "authority"],
         "Full capability mediation and credential custody"),
        ("F2", "Exact approval precedes the synthetic record write", ["local_effect"],
         "All other tools and effect paths"),
        ("F3", "An exact retry preserves one record effect", ["local_effect"],
         "Concurrent stores, crash and restore schedules"),
        ("F4", "Session revocation and supersession block later session use", ["authority"],
         "In-flight acceptance and downstream reliance"),
        ("F5", "Both T04 projections reconcile to three source revisions", ["export"],
         "Other source populations and disclosure policies"),
        ("F6", "All four retained export traces have their expected verdict", ["coverage_observations"],
         "Independent adoption of the violation predicate and completeness of the observer"),
    ):
        available = {name: raw_sha(canonical(report[name])) for name in source if report.get(name) is not None}
        rows[key] = {"statement": statement, "observed_sha256": available, "residual": residual,
                     "status": "BOUNDED_SAMPLE_OBSERVED" if len(available) == len(source) else "UNOBSERVED"}
        if key in ("F2", "F3") and effects is not None:
            rows[key]["model_sha256"] = effects["model_sha256"]
            rows[key]["snapshot_sha256"] = effects["snapshot_sha256"]
    return rows


def review_basis(report):
    host = os.uname()
    return {"revision": report["revision"], "installation": report["install_manifest_sha256"],
            "checker": report["checker_sha256"], "profile": report["profile_sha256"],
            "effect_model": (report.get("local_effect") or {}).get("model_sha256"),
            "host": {"os": host.sysname, "kernel": host.release, "machine": host.machine,
                     "python": list(sys.version_info[:3]), "sqlite": sqlite3.sqlite_version},
            "assumptions": ["trusted-local-filesystem", "trusted-clock", "serialized-local-state",
                            "reviewer-retained-inputs"]}


def review_status(report, previous=None):
    reasons = []
    missing = [k for k, row in report["correspondence"].items() if row["status"] == "UNOBSERVED"]
    if missing:
        reasons.append("MISSING_OBSERVATIONS")
    if previous is not None:
        require(previous.get("schema") == REPORT and previous.get("correspondence") == correspondence(previous),
                "Prior report lacks matching scoped observations")
        changes = [k for k, v in report["basis"].items() if previous["basis"].get(k) != v]
        reasons.extend(k.upper() + "_CHANGED" for k in changes)
        if previous["correspondence"] != report["correspondence"]:
            reasons.append("OBSERVATIONS_CHANGED")
    return {"current_reliance": "SUSPENDED_PENDING_REVIEW" if reasons else "NOT_ASSESSED",
            "missing_obligations": missing, "review_reasons": reasons, "deployment": "NOT_ASSESSED"}


def review_environment(install, manifest_pin, profile_pin, work, context, context_pin):
    """Audit the selected installation before and after the disposable observations."""
    manifest = pinned_document(install / "install-manifest.json", manifest_pin)
    files = manifest["files"]
    audit = "share/syneqis/ops/install_audit.py"
    require(raw_sha(regular(install / audit, 1 << 20)) == exact_sha(files[audit]["sha256"]),
            "Installed audit helper differs")
    require(raw_sha(regular(Path(__file__), 1 << 20)) == files["bin/syneqis-rfsa-core"]["sha256"]
            and profile_pin == files["share/syneqis/rfsa/core-profile.json"]["sha256"],
            "Witness or profile differs from the selected build")
    require(re.fullmatch(r"[a-f0-9]{40}", manifest["tree"]), "Invalid source tree")
    check_tree = runpy.run_path(str(install / audit))["check_tree"]
    count = check_tree(install, manifest)
    raw = regular(context, 64 << 10)
    require(raw.strip() and raw_sha(raw) == exact_sha(context_pin), "Host context is empty or changed")
    location = work.stat()
    require(stat.S_ISDIR(location.st_mode) and not work.is_relative_to(install),
            "Use an existing review directory outside the installation")
    probe = invoke(install / "bin/syneqis-check-host", "--directory", work)
    require(probe["schema"] == "syneqis-host-observation/v1"
            and probe["checked"] == ["procfs", "rename_noreplace", "sqlite_strict", "wal_snapshot", "writer_exclusion"],
            "Incomplete host observation")
    # Free space is transient. Retain the stable facts and the actual volume and directory identity.
    host = {key: probe[key] for key in ("schema", "glibc", "python", "sqlite", "worker", "checked")}
    host.update(context_sha256=context_pin, device=location.st_dev, inode=location.st_ino)
    build = {"tree": manifest["tree"], "receipt_sha256": exact_sha(manifest["receipt_sha256"]),
             "verified_files": count}

    def finish(report):
        require(os.path.samestat(location, work.stat()) and check_tree(install, manifest) == count,
                "Review directory or installation changed during observation")
        require(raw_sha(regular(context, 64 << 10)) == context_pin, "Host context changed during observation")
        return {"schema": "syneqis-rfsa-review-input/v1", "status": "REVIEW_INPUT_ONLY",
                "build": build, "host": host, "witness": report, "proof_replay": "UNKNOWN",
                "implementation_correspondence": "NOT_ASSESSED", "deployment_correspondence": "NOT_ASSESSED",
                "independent_review": "NOT_ASSESSED", "qualification": "OPEN", "authority_granted": False}

    return finish


def check_review_input(fresh, retained, pin):
    """Only a live replay can supply fresh observations. Never import decisions from retained bytes."""
    raw = regular(retained, 256 << 10)
    require(raw_sha(raw) == exact_sha(pin), "Review input commitment differs")
    require(raw == canonical(fresh) + b"\n", "Review input differs from fresh observations")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--install", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--install-manifest-sha256", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--profile", type=Path, required=True)
    parser.add_argument("--profile-sha256", required=True)
    parser.add_argument("--effect-sample", nargs=3, metavar=("PLAN", "PLAN_SHA256", "SNAPSHOT"),
                        help="include the pinned local approval and effect observations for F2 and F3")
    parser.add_argument("--prior-report", nargs=2, metavar=("REPORT", "SHA256"),
                        help="compare this scoped correspondence with an independently retained report")
    parser.add_argument("--review-input", nargs=3, metavar=("DIRECTORY", "HOST_CONTEXT", "SHA256"),
                        help="bind the witness to a checked installation, local volume and retained host assumptions")
    parser.add_argument("--check-review-input", nargs=2, metavar=("INPUT", "SHA256"),
                        help="require the fresh review input to reproduce independently retained bytes")
    args = parser.parse_args()
    if args.check_review_input and not args.review_input:
        parser.error("--check-review-input requires --review-input")
    try:
        require(pinned_document(args.profile, args.profile_sha256) == PROFILE, "Declared RFSA profile changed")
        binaries = installation(args.install.resolve(), args.install_manifest_sha256, args.revision)
        cli, verifier = binaries["syneqis-cli"], binaries["syneqis-verifier"]
        work = None
        if args.review_input:
            target, context, context_pin = args.review_input
            work = Path(target).resolve(strict=True)
            finish = review_environment(args.install.resolve(), args.install_manifest_sha256, args.profile_sha256,
                                        work, Path(context), context_pin)
        with tempfile.TemporaryDirectory(prefix="rfsa-core-", dir=work) as temporary:
            root = Path(temporary)
            model = fixed_point()
            authority = authority_sample(cli, root)
            export, complete = export_sample(cli, verifier, root)
            observed = coverage_sample(verifier, complete, root)
        report = {"schema": REPORT, "revision": args.revision, "checker_sha256": raw_sha(Path(__file__).read_bytes()),
                  "install_manifest_sha256": args.install_manifest_sha256, "profile_sha256": args.profile_sha256,
                  "status": "BOUNDED_LOCAL_OBSERVATIONS_CHECKED", "authority_model": model, "authority": authority,
                  "export": export, "coverage_observations": observed, "formal_target_adoption": "D-013_OPEN"}
        if args.effect_sample:
            report["local_effect"] = effect_sample(args.install.resolve(), args.install_manifest_sha256,
                                                   args.revision, args.effect_sample)
        report["correspondence"] = correspondence(report)
        report["basis"] = review_basis(report)
        previous = None
        if args.prior_report:
            prior_path, prior_pin = args.prior_report
            previous = pinned_document(Path(prior_path), prior_pin)
            require(isinstance(previous, dict) and isinstance(previous.get("basis"), dict), "Invalid prior basis")
            report["prior_report_sha256"] = prior_pin
        report["review"] = review_status(report, previous)
        if args.review_input:
            report = finish(report)
        if args.check_review_input:
            retained, pin = args.check_review_input
            check_review_input(report, Path(retained), pin)
        print(canonical(report).decode("ascii"))
    except (OSError, ValueError, KeyError, TypeError, RecursionError, sqlite3.Error, subprocess.SubprocessError) as error:
        parser.exit(20, f"{error}\n")


if __name__ == "__main__":
    main()
