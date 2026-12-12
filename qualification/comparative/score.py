#!/usr/bin/env python3
"""Compare separately pinned offline observations on a frozen case population."""

import argparse
from collections import defaultdict
import hashlib
import hmac
import json
from pathlib import Path
import re
import sys

PROTOCOL = "syneqis-comparative-protocol/v1"
EXPECTED = "syneqis-comparative-expected/v1"
OBSERVATIONS = "syneqis-comparative-observations/v1"
REPORT = "syneqis-comparative-report/v1"
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}")
PIN = re.compile(r"[0-9a-f]{64}")
LABELS = {"SUPPORTED", "MISSING", "WITHHELD", "INVALID", "ABSTAIN", "UNKNOWN"}
STATES = {"OBSERVED", "BUDGET_EXHAUSTED", "FAILED"}
SPLITS = ("DEVELOPMENT", "HELD_OUT")
COUNTERS = ("denominator", "observed", "matched", "mismatch", "not_observed", "not_reported",
            "observed_abstained", "observed_unknown", "budget_exhausted", "worker_failure",
            "false_support", "expected_non_support", "work")
MAX_CASES = 1024
MAX_BYTES = 2 * 1024 * 1024


class Refused(ValueError):
    """The supplied comparison does not match the frozen protocol."""


def require(condition, reason):
    if not condition:
        raise Refused(reason)


def obj(value, *names):
    require(type(value) is dict and value.keys() == set(names), "SHAPE")
    return value


def token(value):
    require(type(value) is str and TOKEN.fullmatch(value), "IDENTIFIER")
    return value


def pin(value):
    require(type(value) is str and PIN.fullmatch(value), "PIN_FORMAT")
    return value


def integer(value, minimum, maximum):
    require(type(value) is int and minimum <= value <= maximum, "INTEGER_DOMAIN")
    return value


def choice(value, options, failure):
    require(type(value) is str and value in options, failure)
    return value


def records(value, *, maximum=MAX_CASES):
    require(type(value) is list and len(value) <= maximum, "CASE_LIMIT")
    return value


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def duplicate_free(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "DUPLICATE_FIELD")
    return result


def no_float(_):
    raise Refused("ENCODING")


def load(path, supplied):
    pin(supplied)
    with open(path, "rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    require(len(raw) <= MAX_BYTES, "INPUT_LIMIT")
    digest = sha(raw)
    require(hmac.compare_digest(digest, supplied), "FILE_PIN_MISMATCH")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=duplicate_free,
                      parse_constant=no_float, parse_float=no_float)


def decode_protocol(plan):
    obj(plan, "schema", "evaluation", "cases", "budget", "criteria", "methods")
    require(plan["schema"] == PROTOCOL, "UNSUPPORTED_PROTOCOL")
    token(plan["evaluation"])
    methods = plan["methods"]
    require(type(methods) is dict and set(methods) in (
        {"baseline", "candidate"}, {"baseline", "candidate", "adverse"}
    ), "METHOD_ROSTER")
    for identity in methods.values():
        obj(identity, "revision", "artifact_sha256")
        token(identity["revision"])
        pin(identity["artifact_sha256"])

    budget = obj(plan["budget"], "max_attempts", "max_work")
    integer(budget["max_attempts"], 1, MAX_CASES)
    integer(budget["max_work"], 1, 1000000000)
    cases = {}
    family_split = {}
    input_family = {}
    for case in records(plan["cases"]):
        obj(case, "case", "domain", "family", "input_sha256", "split", "mandatory_negative")
        case_id = token(case["case"])
        require(case_id not in cases, "DUPLICATE_CASE")
        token(case["domain"])
        family = token(case["family"])
        digest = pin(case["input_sha256"])
        split = choice(case["split"], SPLITS, "INVALID_SPLIT")
        require(family_split.setdefault(family, split) == split, "FAMILY_SPLIT_LEAK")
        require(input_family.get(digest, family) == family, "INPUT_FAMILY_SUBSTITUTION")
        require(digest not in input_family, "DUPLICATE_INPUT")
        input_family[digest] = family
        require(type(case["mandatory_negative"]) is bool, "SHAPE")
        require(not case["mandatory_negative"] or split == "HELD_OUT", "COUNTERMODEL_SPLIT")
        cases[case_id] = case
    held_out = sum(case["split"] == "HELD_OUT" for case in cases.values())
    require(0 < held_out < len(cases), "MISSING_SPLIT")
    require(any(case["mandatory_negative"] for case in cases.values()), "MISSING_COUNTERMODEL")
    criteria = obj(plan["criteria"], "min_matched", "max_false_support")
    integer(criteria["min_matched"], 0, held_out)
    integer(criteria["max_false_support"], 0, held_out)
    return cases


def check_header(document, schema, plan, plan_pin):
    require(document["schema"] == schema, "UNSUPPORTED_PROFILE")
    require(document["evaluation"] == plan["evaluation"], "EVALUATION_MISMATCH")
    require(pin(document["protocol_sha256"]) == plan_pin, "PROTOCOL_PIN_MISMATCH")


def decode_expected(document, plan, plan_pin, cases):
    obj(document, "schema", "evaluation", "protocol_sha256", "labels")
    check_header(document, EXPECTED, plan, plan_pin)
    labels = {}
    for item in records(document["labels"]):
        obj(item, "case", "outcome")
        case_id = token(item["case"])
        require(case_id in cases and case_id not in labels, "LABEL_INVENTORY")
        outcome = choice(item["outcome"], LABELS, "EXPECTED_OUTCOME")
        require(not cases[case_id]["mandatory_negative"] or outcome != "SUPPORTED",
                "COUNTERMODEL_EXPECTED_SUPPORT")
        labels[case_id] = outcome
    require(labels.keys() == cases.keys(), "LABEL_INVENTORY")
    return labels


def decode_lane(document, role, plan, plan_pin, cases):
    obj(document, "schema", "evaluation", "protocol_sha256", "role", "method", "rows")
    check_header(document, OBSERVATIONS, plan, plan_pin)
    require(document["role"] == role and document["method"] == plan["methods"][role],
            "METHOD_MISMATCH")
    rows = {}
    attempts = 0
    work_total = 0
    budget = plan["budget"]
    for row in records(document["rows"]):
        obj(row, "case", "input_sha256", "state", "outcome", "work")
        case_id = token(row["case"])
        require(case_id in cases and case_id not in rows, "OBSERVATION_INVENTORY")
        require(pin(row["input_sha256"]) == cases[case_id]["input_sha256"], "CASE_PIN_MISMATCH")
        state = choice(row["state"], STATES, "OBSERVATION_STATE")
        if state == "OBSERVED":
            choice(row["outcome"], LABELS, "OBSERVED_OUTCOME")
        else:
            require(row["outcome"] is None, "UNOBSERVED_OUTCOME")
        work = integer(row["work"], int(state == "OBSERVED"), budget["max_work"])
        attempts += int(state != "BUDGET_EXHAUSTED" or work > 0)
        work_total += work
        rows[case_id] = row
    require(attempts <= budget["max_attempts"] and work_total <= budget["max_work"],
            "COMMON_BUDGET_EXCEEDED")
    return rows, attempts, work_total


def count_initial():
    return dict.fromkeys(COUNTERS, 0)


def counts(summary, row, expected):
    observation = row["outcome"]
    summary["denominator"] += 1
    summary["expected_non_support"] += int(expected != "SUPPORTED")
    summary[row["comparison"].lower()] += 1
    summary["work"] += row["work"]
    if row["comparison"] == "NOT_OBSERVED":
        summary["not_reported"] += int(row["observation_state"] == "NOT_REPORTED")
        summary["budget_exhausted"] += int(row["observation_state"] == "BUDGET_EXHAUSTED")
        summary["worker_failure"] += int(row["observation_state"] == "FAILED")
    else:
        summary["observed"] += 1
        summary["observed_abstained"] += int(observation == "ABSTAIN")
        summary["observed_unknown"] += int(observation == "UNKNOWN")
        summary["false_support"] += int(row["false_support"])


def score_lane(plan, cases, labels, document, role, plan_pin, lane_pin):
    observations, attempts, work = decode_lane(document, role, plan, plan_pin, cases)
    totals = {split: count_initial() for split in SPLITS}
    domains = {split: defaultdict(count_initial) for split in SPLITS}
    rows = {}
    mandatory_failures = 0
    for case_id, case in cases.items():
        expected = labels[case_id]
        offered = observations.get(case_id)
        state = offered["state"] if offered else "NOT_REPORTED"
        outcome = offered["outcome"] if offered else None
        observed = state == "OBSERVED"
        comparison = ("MATCHED" if outcome == expected else "MISMATCH") if observed else "NOT_OBSERVED"
        false_support = observed and outcome == "SUPPORTED" and expected != "SUPPORTED"
        mandatory = None
        if case["mandatory_negative"]:
            mandatory = ("TRIGGERED" if false_support else "SURVIVED") if observed else "NOT_TESTABLE"
            mandatory_failures += int(false_support)
        row = {
            "case": case_id, "domain": case["domain"], "family": case["family"],
            "split": case["split"], "case_input_sha256": case["input_sha256"],
            "observation_sha256": sha(canonical(offered)) if offered else None,
            "comparison": comparison, "observation_state": state, "outcome": outcome,
            "false_support": false_support, "mandatory_countermodel": mandatory,
            "work": offered["work"] if offered else 0,
        }
        rows[case_id] = row
        split = case["split"]
        counts(totals[split], row, expected)
        counts(domains[split][case["domain"]], row, expected)

    actual = totals["HELD_OUT"]
    criteria = plan["criteria"]
    if mandatory_failures or actual["false_support"] > criteria["max_false_support"]:
        result = "FALSE_SUPPORT_RECORDED"
    elif actual["not_observed"]:
        result = "INCOMPLETE"
    elif actual["matched"] < criteria["min_matched"]:
        result = "BELOW_DECLARED_MATCH_COUNT"
    else:
        result = "MET_DECLARED_SCORING_CRITERIA"
    return {
        "method": plan["methods"][role], "observations_sha256": lane_pin,
        "attempts": attempts, "work": work, "result": result,
        "mandatory_false_support": mandatory_failures, "by_split": totals,
        "by_domain": domains, "rows": rows,
    }


def paired_counts():
    return dict.fromkeys(("denominator", "both_matched", "candidate_only_matched",
                          "baseline_only_matched", "both_mismatch", "unpaired"), 0)


def observe_pair(counts, field):
    counts["denominator"] += 1
    counts[field] += 1


def pair(lanes, cases):
    by_split = {split: paired_counts() for split in SPLITS}
    by_domain = {split: defaultdict(paired_counts) for split in SPLITS}
    baseline = lanes["baseline"]["rows"]
    candidate = lanes["candidate"]["rows"]
    for case_id, case in cases.items():
        b = baseline[case_id]["comparison"]
        c = candidate[case_id]["comparison"]
        if "NOT_OBSERVED" in (b, c):
            outcome = "unpaired"
        elif b == c == "MATCHED":
            outcome = "both_matched"
        elif c == "MATCHED":
            outcome = "candidate_only_matched"
        elif b == "MATCHED":
            outcome = "baseline_only_matched"
        else:
            outcome = "both_mismatch"
        split = case["split"]
        observe_pair(by_split[split], outcome)
        observe_pair(by_domain[split][case["domain"]], outcome)
    return {"by_split": by_split, "by_domain": by_domain}


def score(inputs):
    plan = load(inputs.protocol, inputs.protocol_sha256)
    cases = decode_protocol(plan)
    expected = load(inputs.expected, inputs.expected_sha256)
    labels = decode_expected(expected, plan, inputs.protocol_sha256, cases)
    methods = plan["methods"]
    require((inputs.adverse is None) == (inputs.adverse_sha256 is None), "ADVERSE_ARGUMENTS")
    require(("adverse" in methods) == (inputs.adverse is not None), "METHOD_ROSTER")
    lanes = {}
    for role in methods:
        lane_pin = getattr(inputs, role + "_sha256")
        observations = load(getattr(inputs, role), lane_pin)
        lanes[role] = score_lane(plan, cases, labels, observations, role, inputs.protocol_sha256, lane_pin)
    return {
        "schema": REPORT, "evaluation": plan["evaluation"], "protocol_sha256": inputs.protocol_sha256,
        "expected_sha256": inputs.expected_sha256, "evaluator_sha256": sha(Path(__file__).read_bytes()),
        "common_budget": plan["budget"], "declared_criteria": plan["criteria"],
        "lanes": lanes, "paired": pair(lanes, cases), "scope": "OFFLINE_COMPARATIVE_REPLAY",
        "qualification": "REQUIRES_INDEPENDENT_ACCEPTANCE",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("protocol", "expected", "baseline", "candidate", "adverse"):
        parser.add_argument("--" + name, required=name != "adverse")
        parser.add_argument("--" + name + "-sha256", required=name != "adverse")
    try:
        report = score(parser.parse_args())
    except Refused as error:
        print(str(error), file=sys.stderr)
        return 20
    except (OSError, ValueError, RecursionError):
        print("INPUT_UNREADABLE", file=sys.stderr)
        return 20
    sys.stdout.buffer.write(canonical(report) + b"\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
