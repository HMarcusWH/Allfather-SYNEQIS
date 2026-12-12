#!/usr/bin/env python3
"""Reconcile separately retained reviewer records against one completed release."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re

import build


def require(condition, message):
    if not condition:
        raise ValueError(message)


def fields(value, *keys):
    require(type(value) is dict and set(value) == set(keys), f"Expected fields {', '.join(keys)}")


def pin(value):
    require(type(value) is str and re.fullmatch("[0-9a-f]{64}", value), "Invalid SHA-256")
    return value


def identifier(value):
    require(type(value) is str and re.fullmatch("[A-Za-z0-9_.:/-]{1,160}", value), "Invalid identifier")
    return value


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "Duplicate JSON key")
    return result


def load(path, digest):
    require(not path.resolve().is_relative_to(build.ROOT), "Keep reviewer inputs outside the repository")
    with path.open("rb") as stream:
        raw = stream.read(4_194_305)
    require(len(raw) <= 4_194_304 and hashlib.sha256(raw).hexdigest() == pin(digest), "Input size or pin")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique)


def index(plan):
    fields(plan, "schema", "checks", "campaign")
    require(plan["schema"] == "syneqis-review-plan/v1", "Plan version")
    checks = plan["checks"]
    require(type(checks) is list and len(checks) == 97 and len(set(map(identifier, checks))) == 97,
            "Expected 97 distinct qualification IDs")
    campaign = plan["campaign"]
    if campaign is None:
        return {}
    fields(campaign, "migration_sha256", "evaluator_sha256", "facts", "regressions", "cross_records")
    pin(campaign["migration_sha256"])
    pin(campaign["evaluator_sha256"])
    expected = {}
    schedules = set()
    for name, count in (("facts", 286), ("regressions", 28), ("cross_records", 17)):
        group = campaign[name]
        require(type(group) is dict and len(group) == count, f"Expected {count} {name}")
        for key, row in group.items():
            identifier(key)
            if name == "facts":
                fields(row, "schedule", "expected_sha256")
                schedules.add(identifier(row["schedule"]))
            else:
                fields(row, "expected_sha256")
            pin(row["expected_sha256"])
        expected[name] = group
    require(len(schedules) == 46, "Expected 46 schedules")
    return expected


def reconcile(completion, completion_pin, plan, plan_pin, run=None, run_pin=None):
    expected = index(plan)
    binding = dict(revision=completion["revision"], completion_sha256=pin(completion_pin),
                   plan_sha256=pin(plan_pin))
    require((run is None) == (run_pin is None), "Missing run or digest")
    results, reviews = {}, {}
    if run is not None:
        pin(run_pin)
        fields(run, "schema", *binding, "checks", "observations", "migration_sha256", "evaluator_sha256")
        require(run["schema"] == "syneqis-review-run/v1" and all(run[k] == v for k, v in binding.items()),
                "Run does not match this release and plan")
        for key in ("migration_sha256", "evaluator_sha256"):
            require(run[key] == (plan["campaign"] or {}).get(key), f"Changed {key}")
        reviews, results = run["checks"], run["observations"]
        require(type(reviews) is dict and reviews.keys() <= set(plan["checks"]), "Unknown check")
        require(type(results) is dict and results.keys() <= expected.keys(), "Unexpected observation group")
    checks = {}
    for key in plan["checks"]:
        if key not in reviews:
            checks[key] = {"status": "UNASSESSED"}
            continue
        record = reviews[key]
        fields(record, "evidence_class", "reviewer", "evidence_sha256", "decision_sha256", "status")
        require(record["status"] in ("ACCEPTED", "REJECTED", "BLOCKED"), "Decision status")
        identifier(record["evidence_class"])
        identifier(record["reviewer"])
        pin(record["evidence_sha256"])
        pin(record["decision_sha256"])
        checks[key] = record
    groups, schedules = {}, {}
    for name, rows in expected.items():
        supplied = results.get(name, {})
        require(type(supplied) is dict and supplied.keys() <= rows.keys(), f"Unknown {name} result")
        outcomes = {}
        for key, row in rows.items():
            status = "UNOBSERVED"
            if key in supplied:
                event = supplied[key]
                fields(event, "observed_sha256", "evidence_sha256")
                pin(event["evidence_sha256"])
                observed = event["observed_sha256"]
                status = "BLOCKED" if observed is None else (
                    "MATCHED" if pin(observed) == row["expected_sha256"] else "MISMATCHED")
            outcomes[key] = status
            if name == "facts":
                schedules.setdefault(row["schedule"], Counter())[status] += 1
        groups[name] = {"counts": dict(Counter(outcomes.values())), "results": outcomes}
    return {"schema": "syneqis-review-index/v1", **binding, "tree": completion["tree"],
            "artifacts": completion["files_sha256"], "run_sha256": run_pin, "checks": checks,
            "review_counts": dict(Counter(row["status"] for row in checks.values())),
            "campaign": "INDEXED" if expected else "NO_PLAN", "groups": groups, "schedules": schedules,
            "qualification": "OPEN", "reviewer_authenticated": False, "authority_granted": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="retained release directory")
    parser.add_argument("--revision", required=True)
    parser.add_argument("--completion-sha256", required=True)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--run", type=Path)
    parser.add_argument("--run-sha256")
    args = parser.parse_args()
    try:
        build.checked_source(args.revision)
        completion = build.verify_completion(args.out.resolve(), args.revision, args.completion_sha256)
        plan = load(args.plan, args.plan_sha256)
        run = load(args.run, args.run_sha256) if args.run else None
        result = reconcile(completion, args.completion_sha256, plan, args.plan_sha256, run, args.run_sha256)
        print(json.dumps(result, sort_keys=True, indent=2))
    except (OSError, ValueError, TypeError, KeyError, RecursionError) as exc:
        parser.exit(1, f"Review refused. {exc}\n")


if __name__ == "__main__":
    main()
