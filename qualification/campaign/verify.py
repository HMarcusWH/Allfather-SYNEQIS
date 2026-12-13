#!/usr/bin/env python3
"""Check the byte evidence behind a private release review, without issuing an acceptance."""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "release/full-product"), str(ROOT / "formal/rfsa")]
import build
import core_witness
import retain
from reconcile import fields, identifier, index, pin, reconcile, require, unique


GROUPS = ("facts", "regressions", "cross_records")
FORMAL = tuple(f"F{i}" for i in range(1, 7))
PROOFS = ("proof_replay_sha256", "implementation_sha256", "deployment_sha256")
SAMPLE = "rfsa-review-input.json"


def document(stream, digest):
    raw = stream.read((4 << 20) + 1)
    require(len(raw) <= 4 << 20 and hashlib.sha256(raw).hexdigest() == pin(digest),
            "Changed or oversized document")
    result = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    require(type(result) is dict, "Expected an object")
    return result


class Objects:
    """Read a quiescent private directory by digest. Never import or run its contents."""

    def __init__(self, directory):
        retain.private(directory)
        self.directory = directory
        self.sizes = {}

    def read(self, digest):
        with retain.source_file(self.directory, pin(digest)) as stream:
            result = document(stream, digest)
            self.sizes[digest] = stream.tell()
            return result

    def verify(self, digest, *, allow_empty=False):
        if pin(digest) not in self.sizes:
            with retain.source_file(self.directory, digest) as stream:
                require(hashlib.file_digest(stream, "sha256").hexdigest() == digest, "Changed evidence")
                self.sizes[digest] = stream.tell()
        require(allow_empty or self.sizes[digest], "Empty evidence")


def coverage(scope, plan, plan_pin):
    """Validate an independently pinned roster and invert the owner-supplied witness mapping."""
    fields(scope, "schema", "plan_sha256", "native", "formal", "other", "coverage")
    require(scope["schema"] == "syneqis-campaign-scope/v1" and scope["plan_sha256"] == plan_pin,
            "Scope does not match the plan")
    fields(scope["formal"], *FORMAL)
    for section, size in (("native", 37), ("other", 54)):
        require(type(scope[section]) is list and len(scope[section]) == size, "Wrong roster size")
    checks = scope["native"] + scope["other"] + list(scope["formal"].values())
    require(set(map(identifier, checks)) == set(plan["checks"]), "Wrong qualification roster")
    mapped = {key: {name: [] for name in GROUPS} for key in checks}
    fields(scope["coverage"], *GROUPS)
    for name in GROUPS:
        owners = scope["coverage"][name]
        fields(owners, *plan["campaign"][name])
        for key, assigned in owners.items():
            require(type(assigned) is list and assigned and len(set(map(identifier, assigned))) == len(assigned)
                    and set(assigned) <= mapped.keys(), "Invalid witness mapping")
            for check in assigned:
                mapped[check][name].append(key)
    return mapped


def sample(out, completion):
    with retain.source_file(out, SAMPLE) as stream:
        report = document(stream, completion["files_sha256"][SAMPLE])
    witness = report["witness"]
    require(report["schema"] == "syneqis-rfsa-review-input/v1"
            and report["build"]["tree"] == completion["tree"]
            and report["build"]["receipt_sha256"] == completion["files_sha256"]["product-build-receipt.json"]
            and witness["schema"] == core_witness.REPORT
            and witness["correspondence"] == core_witness.correspondence(witness)
            and witness["review"] == core_witness.review_status(witness),
            "Inconsistent RFSA sample")
    return witness["correspondence"]


def retained_release(args, tree):
    retain.private(args.out)
    with retain.source_file(args.out, retain.MARKER) as stream:
        marker = document(stream, args.completion_sha256)
    require(marker["revision"] == args.revision and marker["tree"] == tree, "Wrong revision or tree")
    archive = marker["archive"]
    require(archive in ("syneqis-dev-linux-x86_64.tar.gz",
                        f"SYNEQIS-development-{args.revision[:8]}-linux-x86_64.tar.gz"), "Archive name")
    for name in retain.MEMBERS | {"distribution/" + archive}:
        with retain.source_file(args.out, name) as stream:
            if name.endswith(".json"):
                require(os.fstat(stream.fileno()).st_size <= 16 << 20, "Oversized release record")
    return build.verify_completion(args.out, args.revision, args.completion_sha256)


def check_observations(store, binding, observations, expected):
    for name, group in observations.items():
        for key, row in group.items():
            observed = row["observed_sha256"]
            record = store.read(row["evidence_sha256"])
            trace = record["trace_sha256"]
            reason = record["blocked_reason"]
            require(record == dict(schema="syneqis-campaign-observation/v1", **binding, group=name, id=key,
                                   schedule=expected[name][key].get("schedule"), observed_sha256=observed,
                                   trace_sha256=trace, blocked_reason=reason), "Wrong observation binding")
            store.verify(trace)
            if observed is None:
                identifier(reason)
            else:
                require(reason is None, "Observation also marked blocked")
                store.verify(observed, allow_empty=True)


def basis(observations, assigned):
    """Bind each decision to precisely the observations that the scope assigns to it."""
    evidence = {name: {key: observations.get(name, {}).get(key, {}).get("evidence_sha256")
                       for key in assigned[name]} for name in GROUPS}
    raw = json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(raw).hexdigest()


def check_decision(store, binding, basis_pin, key, row, obligation, sample_pin):
    store.verify(row["evidence_sha256"])
    decision = store.read(row["decision_sha256"])
    description = {k: v for k, v in row.items() if k != "decision_sha256"}
    formal = decision["formal"]
    require(decision == dict(schema="syneqis-campaign-decision/v1", **binding, check=key, **description,
                             basis_sha256=basis_pin, formal=formal),
            "Wrong decision or observation basis")
    if obligation is None:
        require(formal is None, "Unexpected formal evidence")
        return None
    fields(formal, "obligation", "review_input_sha256", *PROOFS)
    require(formal["obligation"] == obligation and formal["review_input_sha256"] == sample_pin,
            "Wrong RFSA obligation or review input")
    for name in PROOFS:
        if formal[name] is not None:
            require(formal[name] != sample_pin, "The bounded sample cannot stand in for independent evidence")
            store.verify(formal[name])
    return formal


def assess(store, completion, binding, plan, scope, mapped, samples, run_pin):
    run = store.read(run_pin)
    result = reconcile(completion, binding["completion_sha256"], plan, binding["plan_sha256"], run, run_pin)
    check_observations(store, binding, run["observations"], plan["campaign"])
    obligations = {check: name for name, check in scope["formal"].items()}
    bases = {key: basis(run["observations"], assigned) for key, assigned in mapped.items()}
    formal, held = {}, {}
    for key, row in result["checks"].items():
        reasons = []
        obligation = obligations.get(key)
        proof = None
        if key in run["checks"]:
            proof = check_decision(store, binding, bases[key], key, row,
                                   obligation, completion["files_sha256"][SAMPLE])
        if row["status"] != "ACCEPTED":
            reasons.append(row["status"])
        for name in GROUPS:
            if any(result["groups"][name]["results"][i] != "MATCHED" for i in mapped[key][name]):
                reasons.append(name.upper() + "_INCOMPLETE")
        if obligation is not None:
            formal[obligation] = {"check": key, "sample": samples[obligation], "submitted": proof}
            if samples[obligation]["status"] != "BOUNDED_SAMPLE_OBSERVED":
                reasons.append("SAMPLE_MISSING")
            for name in PROOFS:
                if not proof or proof[name] is None:
                    reasons.append(name.removesuffix("_sha256").upper() + "_MISSING")
        if reasons:
            held[key] = reasons
    result.update(formal=formal, holds=held, decision_basis_sha256=bases, native_review_counts=dict(Counter(
        result["checks"][key]["status"] for key in scope["native"])))
    return result, run


def compare(previous, current):
    def rows(run, name):
        return run["checks"] if name == "checks" else run["observations"].get(name, {})

    changed = {}
    for name in (*GROUPS, "checks"):
        before, after = rows(previous, name), rows(current, name)
        for key, record in before.items():
            if record != after.get(key):
                changed.setdefault(name, {})[key] = "REPLACED" if key in after else "OMITTED"
    return changed


def verify(args):
    require("GITHUB_ACTIONS" not in os.environ, "Use private custody outside hosted CI")
    tree = retain.checked_tree(args.revision)
    completion = retained_release(args, tree)
    samples = sample(args.out, completion)
    store = Objects(args.objects)
    binding = dict(revision=args.revision, completion_sha256=args.completion_sha256,
                   plan_sha256=args.plan_sha256, scope_sha256=args.scope_sha256)
    plan = store.read(args.plan_sha256)
    expected = index(plan)
    require(expected, "Missing frozen campaign")
    scope = store.read(args.scope_sha256)
    mapped = coverage(scope, plan, args.plan_sha256)
    for name in ("migration_sha256", "evaluator_sha256"):
        store.verify(plan["campaign"][name])
    for group in expected.values():
        for row in group.values():
            store.verify(row["expected_sha256"], allow_empty=True)

    inputs = (store, completion, binding, plan, scope, mapped, samples)
    review, run = assess(*inputs, args.run_sha256)
    changes = {}
    if args.previous_run_sha256 is not None:
        _, previous = assess(*inputs, args.previous_run_sha256)
        changes = compare(previous, run)
    require(retain.checked_tree(args.revision) == tree, "Changed source")
    return dict(schema="syneqis-campaign-evidence/v1", **binding, review=review,
                previous_run_sha256=args.previous_run_sha256, changes=changes,
                checked_objects=len(store.sizes), checked_bytes=sum(store.sizes.values()),
                status="HOLD" if review["holds"] or changes else "EVIDENCE_PRESENT",
                qualification="OPEN", reviewer_authenticated=False, authority_granted=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="retained release directory")
    parser.add_argument("--objects", type=Path, required=True, help="reviewer's private SHA-256 directory")
    for name in ("revision", "completion-sha256", "plan-sha256", "scope-sha256", "run-sha256"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--previous-run-sha256")
    try:
        result = verify(parser.parse_args())
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError,
            subprocess.SubprocessError) as error:
        parser.exit(20, f"Campaign evidence refused. {error}\n")
    print(json.dumps(result, sort_keys=True, indent=2))
    return 10 if result["status"] == "HOLD" else 0


if __name__ == "__main__":
    sys.exit(main())
