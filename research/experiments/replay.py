#!/usr/bin/env python3
"""Replay an ordered offline experiment using retained governed trials."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess


PLAN_SCHEMA = "syneqis-experiment-plan/v1"
REPORT_SCHEMA = "syneqis-experiment-replay/v1"
DIMENSIONS = ("R02-MCM", "R02-RACR", "R02-AEC", "R02-OOL")
OUTCOMES = ("PASS_FIXED_COMPARISON", "REJECTED_FIXED_COMPARISON")
MAX_PLAN_BYTES = 65536


def require(condition, message):
    if not condition:
        raise ValueError(message)


def fields(value, expected, label):
    require(isinstance(value, dict) and value.keys() == set(expected.split()), f"Invalid {label} fields")


def identifier(value):
    require(isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", value), "Invalid identifier")
    return value


def digest(value):
    require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value), "Expected a lowercase SHA-256 digest")
    return value


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def invalid_constant(value):
    raise ValueError(f"Invalid JSON constant: {value}")


def decode(data):
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique_keys, parse_constant=invalid_constant)


def check_plan(plan):
    fields(plan, "schema experiment_id tenant workspace comparison trials fixtures", "experiment plan")
    require(plan["schema"] == PLAN_SCHEMA, "Unsupported experiment plan")
    for field in ("experiment_id", "tenant", "workspace"):
        identifier(plan[field])
    comparison = plan["comparison"]
    fields(comparison, "plan_sha256 baseline_revision candidate_revision", "comparison tuple")
    digest(comparison["plan_sha256"])
    for field in ("baseline_revision", "candidate_revision"):
        value = comparison[field]
        require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{40}", value), "Expected a full Git revision")
    require(comparison["baseline_revision"] != comparison["candidate_revision"], "Comparison tuple requires distinct revisions")

    trials = plan["trials"]
    require(isinstance(trials, list) and 1 <= len(trials) <= 32, "Invalid experiment trial count")
    seen = set()
    for trial in trials:
        fields(trial, "id record_sha256", "trial commitment")
        name = identifier(trial["id"])
        require(name not in seen, "Duplicate planned trial")
        seen.add(name)
        digest(trial["record_sha256"])

    fixtures = plan["fixtures"]
    require(isinstance(fixtures, list) and len(fixtures) <= 128, "Invalid fixture count")
    fixture_keys = set()
    for fixture in fixtures:
        fields(fixture, "dimension id trial case lane input_sha256 source_sha256 stdout_sha256", "fixture binding")
        identifier(fixture["id"])
        identifier(fixture["trial"])
        identifier(fixture["case"])
        require(fixture["dimension"] in DIMENSIONS and fixture["lane"] in ("baseline", "candidate"),
                "Unsupported fixture dimension or lane")
        require(fixture["trial"] in seen, "Fixture names an unplanned trial")
        key = (fixture["dimension"], fixture["id"], fixture["trial"], fixture["lane"])
        require(key not in fixture_keys, "Duplicate fixture binding")
        fixture_keys.add(key)
        for field in ("input_sha256", "source_sha256"):
            digest(fixture[field])
        if fixture["stdout_sha256"] is not None:
            digest(fixture["stdout_sha256"])
    return plan


def read_plan(path, expected):
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags), "rb") as stream:
        require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "Experiment plan is not a regular file")
        data = stream.read(MAX_PLAN_BYTES + 1)
    require(len(data) <= MAX_PLAN_BYTES and hashlib.sha256(data).hexdigest() == digest(expected),
            "Experiment plan size or SHA-256 differs")
    return check_plan(decode(data))


def replay_trial(binary, database, plan, trial):
    scope = {"source_system": "syneqis-evolution", "tenant": plan["tenant"], "workspace": plan["workspace"],
             "kind": "EVIDENCE", "native_id": trial["id"], "version": "1"}
    args = (binary, "replay", "--db", database, "--trial", trial["id"], "--tenant", scope["tenant"],
            "--workspace", scope["workspace"], "--record-sha256", trial["record_sha256"], "--include-execution")
    try:
        completed = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=30,
                                   env={"PATH": os.defpath, "LC_ALL": "C"}, check=False)
    except subprocess.TimeoutExpired:
        return {**trial, "status": "REPLAY_FAILED", "reason": "EVALUATOR_TIMEOUT"}
    if completed.returncode != 0:
        return {**trial, "status": "REPLAY_FAILED", "reason": "EVALUATOR_REFUSED", "exit_code": completed.returncode}
    try:
        observed = decode(completed.stdout)
        executed = isinstance(observed, dict) and "execution" in observed
        fields(observed, "record_sha256 identity comparison" + (" execution" if executed else ""), "trial replay")
        require(observed["record_sha256"] == trial["record_sha256"] and observed["identity"] == scope,
                "Trial replay names different bytes or scope")
        comparison = observed["comparison"]
        require(isinstance(comparison, dict)
                and all(comparison.get(key) == value for key, value in plan["comparison"].items()),
                "Trial replay uses a different comparison tuple")
        require(comparison.get("outcome") in OUTCOMES and isinstance(comparison.get("cases"), list),
                "Invalid trial comparison result")
        cases = comparison["cases"]
        require(all(isinstance(case, dict) and isinstance(case.get("id"), str)
                    and isinstance(case.get("baseline"), dict) and isinstance(case.get("candidate"), dict)
                    for case in cases) and len({case["id"] for case in cases}) == len(cases),
                "Invalid replayed case inventory")
        if executed:
            execution = observed["execution"]
            fields(execution, "plan_sha256 runner_sha256 lanes cases", "replayed execution")
            digest(execution["plan_sha256"])
            digest(execution["runner_sha256"])
            fields(execution["lanes"], "baseline candidate", "replayed execution lanes")
            require(isinstance(execution["cases"], dict) and set(execution["cases"]) == {row["id"] for row in cases},
                    "Invalid execution case inventory")
            for lane, probes in execution["lanes"].items():
                require(isinstance(probes, dict) and all(isinstance(probe, str) and probe in probes
                            for probe in execution["cases"].values()), "Invalid execution probe inventory")
                for case in cases:
                    row = probes[execution["cases"][case["id"]]]
                    require(isinstance(row, dict) and row.get("stdout_sha256") == case[lane].get("stdout_sha256"),
                            "Execution output does not match the retained comparison")
                    digest(row.get("input_sha256"))
    except (ValueError, RecursionError):
        return {**trial, "status": "REPLAY_FAILED", "reason": "INVALID_REPLAY_BINDING"}
    record = {**trial, "status": "REPLAYED", "comparison": comparison}
    if executed:
        record["execution"] = execution
    return record


def fixture_result(fixture, trial):
    if trial["status"] != "REPLAYED":
        return {**fixture, "status": "TRIAL_UNAVAILABLE", "source_and_input": "UNAVAILABLE"}
    row = {**fixture, "status": "FIXTURE_BINDING_FAILED", "source_and_input": "PLAN_ONLY",
           "trial_outcome": trial["comparison"]["outcome"]}
    case = next((c for c in trial["comparison"]["cases"] if c["id"] == fixture["case"]), None)
    if case is None:
        return row
    if "execution" in trial:
        execution = trial["execution"]
        probe = execution["lanes"][fixture["lane"]][execution["cases"][fixture["case"]]]
        if (probe["input_sha256"], execution["runner_sha256"]) != (fixture["input_sha256"], fixture["source_sha256"]):
            return {**row, "source_and_input": "MISMATCH"}
        row["source_and_input"] = "CHECKED_EXECUTION"
    observed = case[fixture["lane"]]
    row["case_status"] = observed.get("status")
    if observed.get("stdout_sha256") != fixture["stdout_sha256"]:
        return row
    if fixture["stdout_sha256"] is None:
        if row["case_status"] == "UNOBSERVED":
            row["status"] = "UNOBSERVED"
    elif row["case_status"] in ("MATCH", "MISMATCH", "WRONG_EXIT", "INVALID_OUTPUT"):
        row["status"] = "OBSERVED"
    return row


def coverage(rows):
    observed = [r for r in rows if r["status"] == "OBSERVED"]
    unobserved = sum(r["status"] == "UNOBSERVED" for r in rows)
    # Counts refer to fixture bindings. A repeated observation cited by two
    # fixture IDs is still only one observed trial/case/lane.
    return {
        "selected": len(rows), "observed": len(observed), "unobserved": unobserved,
        "bound": len(observed) + unobserved,
        "binding_failed": sum(r["status"] == "FIXTURE_BINDING_FAILED" for r in rows),
        "unavailable": sum(r["status"] == "TRIAL_UNAVAILABLE" for r in rows),
        "observed_failures": sum(r["case_status"] != "MATCH" for r in observed),
        "from_rejected_trials": sum(r.get("trial_outcome") == OUTCOMES[1] for r in rows),
        "checked_observations": sum(r["source_and_input"] == "CHECKED_EXECUTION" for r in observed),
        "distinct_observed_cases": len({(r["trial"], r["case"], r["lane"]) for r in observed}),
        "all_selected_observed": bool(rows) and len(observed) == len(rows),
    }


def experiment_report(plan, pin, replayed):
    expected = [(t["id"], t["record_sha256"]) for t in plan["trials"]]
    require([(r["id"], r["record_sha256"]) for r in replayed] == expected, "Different ordered trial population")
    for row in replayed:
        require(row["status"] == "REPLAY_FAILED" and "comparison" not in row
                or row["status"] == "REPLAYED" and row["comparison"]["outcome"] in OUTCOMES,
                "Invalid replay status")
    indexed = {trial["id"]: trial for trial in replayed}
    fixtures = [fixture_result(fixture, indexed[fixture["trial"]]) for fixture in plan["fixtures"]]
    dimensions = {}
    for dimension in DIMENSIONS:
        selected = [row for row in fixtures if row["dimension"] == dimension]
        if any(row["status"] == "FIXTURE_BINDING_FAILED" for row in selected):
            status = "FIXTURE_BINDING_FAILED"
        elif any(row["status"] == "OBSERVED" for row in selected):
            status = "OBSERVED"
        else:
            status = "UNOBSERVED" if selected else "NOT_SELECTED"
        dimensions[dimension] = {"status": status, "fixtures": selected, "coverage": coverage(selected)}
    counts = {outcome: sum(row.get("comparison", {}).get("outcome") == outcome for row in replayed) for outcome in OUTCOMES}
    counts["REPLAY_FAILED"] = sum(row["status"] == "REPLAY_FAILED" for row in replayed)
    complete = not counts["REPLAY_FAILED"] and all(
        row["status"] in {"OBSERVED", "UNOBSERVED"} for row in fixtures
    )
    return {
        "schema": REPORT_SCHEMA, "experiment_id": plan["experiment_id"], "plan_sha256": pin,
        "tenant": plan["tenant"], "workspace": plan["workspace"], "comparison": plan["comparison"],
        "trials": replayed, "counts": counts, "dimensions": dimensions, "complete_replay": complete,
        "coverage": coverage(fixtures),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, type=Path, help="native record database containing N21 trials")
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--plan-sha256", required=True, type=digest)
    args = parser.parse_args()
    try:
        plan = read_plan(args.plan, args.plan_sha256)
        verifier = Path(__file__).resolve().with_name("syneqis-evolution")
        trials = [replay_trial(verifier, args.db, plan, trial) for trial in plan["trials"]]
        report = experiment_report(plan, args.plan_sha256, trials)
    except (ValueError, OSError, RecursionError) as error:
        parser.exit(20, f"{error}\n")
    print(json.dumps(report, sort_keys=True, allow_nan=False))
    return 0 if report["complete_replay"] else 10


if __name__ == "__main__":
    raise SystemExit(main())
