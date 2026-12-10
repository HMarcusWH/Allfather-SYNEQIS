#!/usr/bin/env python3
"""Compare local capacity recommendations across two checked observation cuts."""

import argparse
import json
from pathlib import Path
import subprocess
import sys


SCRIPT = Path(__file__)
HERE = SCRIPT.resolve().parent
SHARED = HERE.parent / "share/syneqis/analysis" if HERE.name == "bin" else HERE.parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(SHARED))
from checked_claims import checker_argument, closed, digest, identifier, load_claim, read, scope


METRICS = {"pending-items", "arrival-count", "completion-count", "completion-latency-ms"}
OPERATORS = {"at-least", "at-most"}


def integer(value, minimum=0):
    if type(value) is not int or not minimum <= value <= 1_000_000_000:
        raise ValueError("Invalid bounded operational count")
    return value


def policy(path, pin):
    record = closed(read(path, digest(pin)), ("schema", "scope", "conditions"))
    if record["schema"] != "syneqis-mcm-capacity-policy/v1":
        raise ValueError("Unknown local capacity policy")
    context = scope(record["scope"])
    conditions = {}
    rows = record["conditions"]
    if not isinstance(rows, list) or not 1 <= len(rows) <= 16:
        raise ValueError("Expected one to 16 capacity conditions")
    for row in rows:
        row = closed(row, ("observation_id", "metric", "operator", "threshold"))
        name, metric, operator = (identifier(row[key]) for key in ("observation_id", "metric", "operator"))
        if name in conditions or metric not in METRICS or operator not in OPERATORS:
            raise ValueError("Invalid or repeated capacity condition")
        conditions[name] = {"metric": metric, "operator": operator, "threshold": integer(row["threshold"])}
    return context, conditions


def observation(checker, context, condition, submission):
    name, bundle, catalogue, report = submission
    claim = load_claim(checker, bundle, catalogue, report)
    if claim["claim_id"] != name or claim["scope"] != context:
        raise ValueError("R00 observation claim has a different identity or scope")
    pin = claim["observation_raw"]
    record = closed(read(Path(bundle) / "payloads" / pin, pin),
                    ("schema", "scope", "observation_id", "metric", "value", "revision", "supersedes"))
    if (record["schema"] != "syneqis-mcm-observation/v1" or scope(record["scope"]) != context
            or record["observation_id"] != name or record["metric"] != condition["metric"]):
        raise ValueError("Checked observation has a different identity, scope or metric")
    revision = integer(record["revision"], 1)
    predecessor = record["supersedes"]
    if revision != 1:
        digest(predecessor)
    elif predecessor is not None:
        raise ValueError("Initial observation declares a predecessor")
    integer(record["value"])
    return {"observation": record, "r00": claim}


def collect(checker, context, conditions, submissions):
    if not 1 <= len(submissions) <= len(conditions):
        raise ValueError("Unexpected number of observation submissions")
    cut = {}
    for submission in submissions:
        name = identifier(submission[0])
        if name not in conditions or name in cut:
            raise ValueError("Unknown or repeated observation identity")
        cut[name] = observation(checker, context, conditions[name], submission)
    return cut


def evaluate(cut, conditions):
    trace = {}
    for name, condition in conditions.items():
        observed = cut[name]
        value = observed["observation"]["value"]
        limit = condition["threshold"]
        met = value >= limit if condition["operator"] == "at-least" else value <= limit
        trace[name] = {**condition, "evidence": observed, "met": met}
    recommendation = "REVIEW_LOCAL_CAPACITY" if all(row["met"] for row in trace.values()) else "CONTINUE_LOCAL_OBSERVATION"
    return {"recommendation": recommendation, "conditions": trace}


def compare(checker, policy_path, policy_pin, previous, revisions):
    context, conditions = policy(policy_path, policy_pin)
    before = collect(checker, context, conditions, previous)
    if before.keys() != conditions.keys():
        raise ValueError("Previous cut is missing required observations")
    updates = collect(checker, context, conditions, revisions)
    for name, current in updates.items():
        previous_item = before[name]
        if (current["observation"]["revision"] != previous_item["observation"]["revision"] + 1
                or current["observation"]["supersedes"] != previous_item["r00"]["observation_raw"]):
            raise ValueError("Observation revision does not extend the previous checked observation")
    old, new = evaluate(before, conditions), evaluate({**before, **updates}, conditions)
    return {"schema": "syneqis-mcm-capacity-comparison/v1", "scope": context,
            "policy_raw": policy_pin, "previous": old, "current": new,
            "revised_observations": sorted(updates),
            "condition_changes": sorted(name for name in updates if old["conditions"][name]["met"] != new["conditions"][name]["met"]),
            "recommendation_changed": old["recommendation"] != new["recommendation"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    checker_argument(parser, SCRIPT)
    parser.add_argument("--policy", required=True, type=Path)
    parser.add_argument("--policy-sha256", required=True)
    for cut in ("previous", "revision"):
        parser.add_argument("--" + cut, action="append", nargs=4, default=[],
                            metavar=("OBSERVATION_ID", "BUNDLE", "CATALOGUE_WIRE", "REPORT_RAW"))
    args = parser.parse_args()
    try:
        result = compare(args.checker, args.policy, args.policy_sha256, args.previous, args.revision)
        print(json.dumps(result, sort_keys=True))
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
