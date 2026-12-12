#!/usr/bin/env python3
"""Evaluate named conjunctions of independently committed, scoped R00 claims."""

import argparse
import json
from pathlib import Path
import subprocess
import sys
import time
import tracemalloc


SCRIPT = Path(__file__)
HERE = SCRIPT.resolve().parent
SHARED = HERE.parent / "share/syneqis/analysis" if HERE.name == "bin" else HERE.parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(SHARED))
from checked_claims import checker_argument, closed, commitment, digest, identifier, load_claim, read_pinned, RejectedClaim, scope

FULL_BASIS = ("result_wire", "request_wire", "catalogue_wire", "report_raw", "checker_source_raw",
              "input_raw", "target_raw", "policy_raw", "model_raw", "observation_raw", "output_raw")


def read_plan(path, expected=None):
    value, pin = read_pinned(path, digest(expected) if expected is not None else None)
    if not isinstance(value, dict) or value.get("schema") not in ("syneqis-aec-plan/v1", "syneqis-aec-plan/v2"):
        raise ValueError("Unknown composition plan schema")
    strict = value["schema"] == "syneqis-aec-plan/v2"
    if strict and expected is None:
        raise ValueError("A v2 composition requires a detached plan digest")
    closed(value, ("schema", "scope", "conclusions", "audience") if strict else ("schema", "scope", "conclusions"))
    context = scope(value["scope"])
    basis_keys = FULL_BASIS if strict else ("result_wire",)
    conclusions = {}
    versions = {}
    if not isinstance(value["conclusions"], list) or not 1 <= len(value["conclusions"]) <= 64:
        raise ValueError("Expected one to 64 conclusions")
    for row in value["conclusions"]:
        row = closed(row, ("id", "requires"))
        name = identifier(row["id"])
        requirements = row["requires"]
        if name in conclusions or not isinstance(requirements, list) or not 1 <= len(requirements) <= 64:
            raise ValueError("Duplicate conclusion or invalid requirements")
        needs = {}
        for requirement in requirements:
            requirement = closed(requirement, ("claim_id", *basis_keys))
            claim = identifier(requirement["claim_id"])
            version = {k: digest(requirement[k]) for k in basis_keys}
            if claim in needs or (claim in versions and versions[claim] != version):
                raise ValueError("Duplicate premise or inconsistent premise version")
            needs[claim] = version["result_wire"]
            versions[claim] = version
        conclusions[name] = needs
    if len(versions) > 64:
        raise ValueError("Expected at most 64 premises")
    basis = {"plan_sha256": pin, "detached_pin_checked": expected is not None,
             "audience": identifier(value["audience"]) if strict else None,
             "plan_schema": value["schema"], "scope": context}
    return basis, conclusions, versions


def compose(checker, basis, conclusions, versions, submissions, withdrawn, *, nodes=None, reuse=True, stats=None):
    start = time.perf_counter_ns()
    if len(submissions) > 64 or len(withdrawn) > 64:
        raise ValueError("Expected at most 64 premises and withdrawals")
    if len(withdrawn) != len(set(withdrawn)) or set(withdrawn) - versions.keys():
        raise ValueError("Unknown or repeated premise withdrawal")
    observed = {}
    for name, bundle, catalogue_pin, report_pin in submissions:
        if identifier(name) not in versions or name in observed:
            raise ValueError("Unknown or repeated premise submission")
        try:
            claim = load_claim(checker, bundle, catalogue_pin, report_pin)
        except RejectedClaim as error:
            observed[name] = {"status": str(error)}
            continue
        if claim["claim_id"] != name:
            observed[name] = {"status": "DIFFERENT_CLAIM"}
        elif claim["scope"] != basis["scope"]:
            observed[name] = {"status": "DIFFERENT_SCOPE"}
        else:
            changed = [key for key, pin in versions[name].items() if claim[key] != pin]
            status = "DIFFERENT_VERSION" if changed else "CURRENT"
            observed[name] = {"status": status, "claim": claim, "changed": changed}
    for name in versions.keys() - observed.keys():
        observed[name] = {"status": "MISSING"}

    verified = time.perf_counter_ns()
    leaves = {name: commitment({"premise": name, "expected": versions[name], "observed": record})
              for name, record in observed.items()}
    # A hit is a candidate for replay, never a saved decision. The full plan
    # binding stays intact even if only one local rule changes between plans.
    if nodes is None:
        nodes = {}
    seeded = set(nodes) if stats is not None else set()
    seen = set()
    hits = seeded_hits = 0
    replay_ns = 0
    context = commitment({"operator": "and/v1", "basis": basis})
    results = []
    for name, needs in conclusions.items():
        parents = tuple(leaves[key] for key in needs)
        key = (context, parents)
        seen.add(key)
        missing = {item: observed[item]["status"] for item in needs if observed[item]["status"] != "CURRENT"}
        payload = {"operator": "and/v1", "basis": basis, "parents": parents}
        if reuse and not missing and key in nodes:
            check_start = time.perf_counter_ns()
            node = nodes[key]
            if node != commitment(payload):
                raise ValueError("Dependency replay mismatch")
            replay_ns += time.perf_counter_ns() - check_start
            hits += 1
            seeded_hits += int(key in seeded)
        else:
            node = commitment(payload)
            if reuse and not missing:
                nodes[key] = node
        excluded = sorted(needs.keys() & set(withdrawn))
        results.append({"id": name, "requires": needs, "unsupported_premises": missing,
                        "conjunction_sha256": node,
                        "status": "UNSUPPORTED" if missing or excluded else "SUPPORTED",
                        "withdrawn": excluded})
    if stats is not None:
        stats.update(verification_ns=verified - start, hit_verification_ns=replay_ns,
                     construction_ns=time.perf_counter_ns() - verified - replay_ns,
                     premise_checks=len(submissions), hits=hits, seeded_hits=seeded_hits, built=len(results) - hits)
    version = "v2" if basis["audience"] is not None else "v1"
    return {"schema": f"syneqis-aec-comparison/{version}", **basis, "premises": observed, "conclusions": results,
            "expected": versions, "premise_nodes": leaves, "unique_conjunctions": len(seen),
            "current_reliance": "NOT_ASSESSED"}


def changes(previous, current):
    """Compare local ordered rules under two complete, independently checked plan pins."""
    before, after = ({row["id"]: row for row in report["conclusions"]} for report in (previous, current))
    rows = []
    for name in sorted(before.keys() | after.keys()):
        if name not in before or name not in after:
            rows.append({"id": name, "action": "ADDED" if name in after else "REMOVED", "reasons": []})
            continue
        old, new = before[name], after[name]
        reasons = [field for field in ("scope", "audience") if previous[field] != current[field]]
        if list(old["requires"]) != list(new["requires"]):
            reasons.append("required_parents")
        for claim in sorted(old["requires"].keys() & new["requires"].keys()):
            if previous["expected"][claim] != current["expected"][claim]:
                reasons.append(f"requirement/{claim}")
            if previous["premises"][claim] != current["premises"][claim]:
                reasons.append(f"observation/{claim}")
        if old["withdrawn"] != new["withdrawn"]:
            reasons.append("withdrawal")
        row = {"id": name, "action": "REOPEN_REQUIRED" if reasons else "UNCHANGED", "reasons": reasons}
        if "required_parents" in reasons:
            # JSON object key order is not durable under sorted serialization.
            row.update(previous_parents=list(old["requires"]), current_parents=list(new["requires"]))
        rows.append(row)
    return rows


def replay_study(checker, review, previous_nodes):
    """Time complete native checks separately from graph work. Keep timing out of normal reports."""
    samples = {}
    cold = {}
    baseline = None
    for mode, nodes in (("uncached", None), ("cold", cold), ("warm", cold), ("after_previous", previous_nodes.copy())):
        stats = {}
        report = compose(checker, *review, nodes=nodes, reuse=nodes is not None, stats=stats)
        if baseline is None:
            baseline = report
        if report != baseline:
            raise ValueError("Uncached and replayed conclusions differ")
        stats["report_bytes"] = len(json.dumps(report, sort_keys=True).encode())
        samples[mode] = stats
    # Profile allocations separately, so instrumentation does not bias the timings.
    for mode, nodes in (("uncached", None), ("cold", {}), ("warm", cold), ("after_previous", previous_nodes)):
        tracemalloc.start()
        try:
            report = compose(checker, *review, nodes=nodes, reuse=nodes is not None)
            samples[mode]["peak_python_bytes"] = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        if report != baseline:
            raise ValueError("Allocation replay changed the report")
    return baseline, samples


def compare_revisions(checker, previous, current, study=False):
    if any(review[0]["plan_schema"] != "syneqis-aec-plan/v2" for review in (previous, current)):
        raise ValueError("Revision comparison requires two pinned v2 plans")
    nodes = {}
    before = compose(checker, *previous, nodes=nodes)
    if study:
        after, samples = replay_study(checker, current, nodes)
    else:
        after = compose(checker, *current, nodes=nodes)
    report = {"schema": "syneqis-aec-revisions/v1", "previous": before, "current": after,
              "changes": changes(before, after), "authority": "NONE", "current_reliance": "NOT_ASSESSED"}
    if study:
        report["replay_study"] = samples
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    checker_argument(parser, SCRIPT)
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--plan-sha256", help="detached digest of the exact plan bytes, required for v2")
    parser.add_argument("--withdrawn", action="append", default=[], metavar="CLAIM_ID",
                        help="exclude this premise in this comparison while retaining its checked history")
    parser.add_argument("--premise", action="append", nargs=4, default=[],
                        metavar=("CLAIM_ID", "BUNDLE", "CATALOGUE_WIRE", "REPORT_RAW"))
    parser.add_argument("--previous-plan", nargs=2, metavar=("PLAN", "SHA256"),
                        help="compare two retained v2 plans with separately supplied premises")
    parser.add_argument("--previous-premise", action="append", nargs=4, default=[],
                        metavar=("CLAIM_ID", "BUNDLE", "CATALOGUE_WIRE", "REPORT_RAW"))
    parser.add_argument("--previous-withdrawn", action="append", default=[], metavar="CLAIM_ID")
    parser.add_argument("--replay-study", action="store_true", help="measure cached and uncached revision replay")
    args = parser.parse_args()
    try:
        current = (*read_plan(args.plan, args.plan_sha256), args.premise, args.withdrawn)
        if args.previous_plan:
            previous = (*read_plan(*args.previous_plan), args.previous_premise, args.previous_withdrawn)
            report = compare_revisions(args.checker, previous, current, args.replay_study)
        elif args.previous_premise or args.previous_withdrawn or args.replay_study:
            raise ValueError("Revision flags require --previous-plan")
        else:
            report = compose(args.checker, *current)
        print(json.dumps(report, sort_keys=True))
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
