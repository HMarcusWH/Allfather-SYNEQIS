#!/usr/bin/env python3
"""Evaluate pinned local observations and replay the recorded comparison."""

import argparse
import base64
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys
import tempfile


def fixture_module():
    here = Path(__file__).resolve().parent
    sys.dont_write_bytecode = True
    if here.name == "bin":
        sys.path.insert(0, str(here.parent / "share/syneqis/evolution"))
    import fixture_runner

    return fixture_runner


PLAN_SCHEMA = "syneqis-evolution-comparison/v1"
OBSERVATION_SCHEMA = "syneqis-evolution-observations/v1"
TRIAL_SCHEMA = "syneqis-evolution-trial/v1"
EXECUTION_SCHEMA = "syneqis-evolution-fixture-plan/v1"
EXECUTED_TRIAL_SCHEMA = "syneqis-evolution-executed-trial/v1"
MAX_INPUT = 8192
MAX_TRIAL = 65536
INPUTS = ("plan", "baseline", "candidate")
LITERALS = (bool, int, str, type(None))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def digest(value):
    require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value), "Expected a lowercase SHA-256 digest")
    return value


def identifier(value):
    require(isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", value), "Invalid identifier")
    return value


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def json_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def invalid_constant(value):
    raise ValueError(f"Invalid JSON constant: {value}")


def parse(data):
    return json.loads(data.decode("utf-8"), object_pairs_hook=json_object, parse_constant=invalid_constant)


def fields(value, expected, label):
    require(isinstance(value, dict) and value.keys() == set(expected.split()), f"Invalid {label} fields")


def pinned_file(path, expected):
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags), "rb") as stream:
        require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "Comparison input is not a regular file")
        data = stream.read(MAX_INPUT + 1)
    require(len(data) <= MAX_INPUT and sha256(data) == digest(expected), f"Input size or SHA-256 differs: {path.name}")
    return data


def encode_bytes(data):
    return {"sha256": sha256(data), "base64": base64.b64encode(data).decode("ascii")}


def decode_bytes(encoded):
    fields(encoded, "sha256 base64", "byte commitment")
    require(isinstance(encoded["base64"], str), "Invalid committed byte representation")
    data = base64.b64decode(encoded["base64"], validate=True)
    require(len(data) <= MAX_INPUT and sha256(data) == digest(encoded["sha256"]), "Committed bytes differ from their digest")
    return data


def plan_for(raw):
    plan = parse(raw)
    fields(plan, "schema comparison_id tenant workspace baseline_revision candidate_revision cases", "comparison plan")
    require(plan["schema"] == PLAN_SCHEMA, "Unsupported comparison schema")
    for field in ("comparison_id", "tenant", "workspace"):
        identifier(plan[field])
    for field in ("baseline_revision", "candidate_revision"):
        value = plan[field]
        require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{40}", value), "Expected a full Git revision")
    require(plan["baseline_revision"] != plan["candidate_revision"], "Comparison requires distinct revisions")
    cases = plan["cases"]
    require(isinstance(cases, list) and 1 <= len(cases) <= 32, "Invalid fixed comparison case count")
    names = set()
    for case in cases:
        fields(case, "id probe expected_exit path equals", "comparison case")
        name = identifier(case["id"])
        require(name not in names, "Duplicate comparison case")
        names.add(name)
        identifier(case["probe"])
        require(type(case["expected_exit"]) is int and 0 <= case["expected_exit"] <= 255, "Invalid expected exit status")
        path = case["path"]
        require(isinstance(path, list) and len(path) <= 8 and
                all((type(part) is int and part >= 0) or (isinstance(part, str) and 1 <= len(part) <= 128)
                    for part in path), "Invalid comparison JSON path")
        require(type(case["equals"]) in LITERALS, "Comparison requires a JSON literal")
    return plan


def observations_for(raw, plan_sha256, revision, allowed_probes):
    report = parse(raw)
    fields(report, "schema plan_sha256 revision observations", "observations")
    require(report["schema"] == OBSERVATION_SCHEMA and report["plan_sha256"] == plan_sha256
            and report["revision"] == revision, "Observations are bound to another comparison or revision")
    rows = report["observations"]
    require(isinstance(rows, dict) and rows.keys() <= allowed_probes, "Observations include an unplanned probe")
    result = {}
    for probe, row in rows.items():
        fields(row, "exit_code stdout", "probe result")
        require(type(row["exit_code"]) is int and -255 <= row["exit_code"] <= 255, "Invalid observed exit status")
        result[probe] = (row["exit_code"], decode_bytes(row["stdout"]))
    return result


def compare_case(case, observation):
    if observation is None:
        return {"status": "UNOBSERVED"}
    exit_code, raw = observation
    result = {"exit_code": exit_code, "stdout_sha256": sha256(raw)}
    if exit_code != case["expected_exit"]:
        return {**result, "status": "WRONG_EXIT"}
    try:
        value = parse(raw)
        for part in case["path"]:
            if isinstance(value, dict) and isinstance(part, str):
                value = value[part]
            elif isinstance(value, list) and type(part) is int:
                value = value[part]
            else:
                raise ValueError("Invalid observed path")
    except (ValueError, KeyError, IndexError, RecursionError):
        return {**result, "status": "INVALID_OUTPUT"}
    if type(value) not in LITERALS:
        return {**result, "status": "MISMATCH"}
    expected = case["equals"]
    return {**result, "observed": value, "status": "MATCH" if type(value) is type(expected) and value == expected else "MISMATCH"}


def compare(raw):
    plan = plan_for(raw["plan"])
    plan_pin = sha256(raw["plan"])
    allowed = {case["probe"] for case in plan["cases"]}
    observations = {
        lane: observations_for(raw[lane], plan_pin, plan[lane + "_revision"], allowed)
        for lane in ("baseline", "candidate")
    }
    cases = [
        {"id": case["id"], **{lane: compare_case(case, result.get(case["probe"])) for lane, result in observations.items()}}
        for case in plan["cases"]
    ]
    counts = {lane: sum(case[lane]["status"] == "MATCH" for case in cases) for lane in observations}
    baseline_observed = all(case["baseline"]["status"] != "UNOBSERVED" for case in cases)
    passing = baseline_observed and counts["candidate"] == len(cases)
    result = {
        "comparison_id": plan["comparison_id"], "plan_sha256": plan_pin,
        "baseline_revision": plan["baseline_revision"], "candidate_revision": plan["candidate_revision"],
        "cases": cases, "matched": counts, "baseline_observed": baseline_observed,
        "outcome": "PASS_FIXED_COMPARISON" if passing else "REJECTED_FIXED_COMPARISON",
    }
    return plan, result


def capture_fixtures(comparison, execution):
    runner = fixture_module()
    plan = plan_for(comparison)
    plan_pin = sha256(comparison)
    request = parse(execution)
    fields(request, "schema comparison_sha256 lanes", "fixture execution plan")
    require(request["schema"] == EXECUTION_SCHEMA and request["comparison_sha256"] == plan_pin,
            "Fixture execution names a different comparison")
    fields(request["lanes"], "baseline candidate", "fixture lanes")
    allowed = {case["probe"] for case in plan["cases"]}
    require(len(allowed) <= runner.MAX_PROBES, "Fixture run exceeds the probe bound")
    outcomes = {}
    raw = {"plan": comparison}
    for lane, definition in request["lanes"].items():
        fields(definition, "revision probes", "fixture lane")
        revision = plan[lane + "_revision"]
        require(definition["revision"] == revision, "Fixture lane names a different revision")
        probes = definition["probes"]
        require(isinstance(probes, dict) and probes.keys() == allowed, "Fixture probe inventory differs from the comparison")
        captured = {}
        outcomes[lane] = {}
        for probe, spec in probes.items():
            fields(spec, "method arguments max_steps", "fixture specification")
            exit_code, outcome = runner.observe(spec["method"], spec["arguments"], spec["max_steps"])
            output = canonical(outcome)
            captured[probe] = {"exit_code": exit_code, "stdout": encode_bytes(output)}
            outcomes[lane][probe] = {"exit_code": exit_code, "input_sha256": sha256(canonical(spec)),
                                     "stdout_sha256": sha256(output), **outcome}
        raw[lane] = canonical({"schema": OBSERVATION_SCHEMA, "plan_sha256": plan_pin,
                               "revision": revision, "observations": captured})
        require(len(raw[lane]) <= MAX_INPUT, "Fixture observations exceed the native input bound")
    return raw, {"plan_sha256": sha256(execution), "runner_sha256": runner.source_digest(), "lanes": outcomes,
                 "cases": {case["id"]: case["probe"] for case in plan["cases"]}}


def reference(tenant, workspace, trial):
    return {"source_system": "syneqis-evolution", "tenant": identifier(tenant), "workspace": identifier(workspace),
            "kind": "EVIDENCE", "native_id": identifier(trial), "version": "1"}


def cli(binary, verb, *flags):
    result = subprocess.run([binary, verb, *flags], stdin=subprocess.DEVNULL, capture_output=True, timeout=60,
                            env={"PATH": os.defpath, "LC_ALL": "C"}, check=False)
    require(result.returncode == 0, f"{verb} failed ({result.returncode}): {result.stderr.decode(errors='replace').strip()}")
    return parse(result.stdout)


def evaluate(args):
    raw = {name: pinned_file(getattr(args, name), getattr(args, name + "_sha256")) for name in INPUTS}
    return retain(args, raw)


def run_fixtures(args):
    require(args.cli == Path(__file__).resolve().with_name("syneqis-cli"),
            "Fixture runs require the installed sibling native record CLI")
    comparison = pinned_file(args.plan, args.plan_sha256)
    execution = pinned_file(args.execution, args.execution_sha256)
    raw, observed = capture_fixtures(comparison, execution)
    return retain(args, raw, execution, observed)


def retain(args, raw, execution=None, observed=None):
    plan, score = compare(raw)
    identity = reference(plan["tenant"], plan["workspace"], args.trial)
    trial = {"schema": TRIAL_SCHEMA, "identity": identity, "inputs": {name: encode_bytes(data) for name, data in raw.items()},
             "comparison": score}
    if execution is not None:
        trial.update(schema=EXECUTED_TRIAL_SCHEMA, execution_plan=encode_bytes(execution), execution=observed)
    record = canonical(trial)
    require(len(record) <= MAX_TRIAL, "Trial exceeds the native record bound")
    with tempfile.TemporaryDirectory(prefix="syneqis-evolution-") as temporary:
        selector, payload = Path(temporary) / "identity.json", Path(temporary) / "trial.json"
        selector.write_bytes(canonical(identity))
        payload.write_bytes(record)
        stored = cli(args.cli, "record-import", "--db", args.db, "--identity", selector, "--payload", payload)
        require(stored in ({"inserted": 1, "existing": 0}, {"inserted": 0, "existing": 1}), "Unexpected trial import result")
    result = {"record_sha256": sha256(record), "identity": identity, "storage": stored, "comparison": score}
    if execution is not None:
        result["execution"] = trial["execution"]
    return result


def replay(args):
    identity = reference(args.tenant, args.workspace, args.trial)
    selector = canonical(identity)
    with tempfile.TemporaryDirectory(prefix="syneqis-evolution-") as temporary:
        selection = Path(temporary) / "identity.json"
        selection.write_bytes(selector)
        metadata = cli(args.cli, "record-inspect", "--db", args.db, "--identity", selection)
    raw_pin = {"algorithm": "sha256", "profile": "sha256-raw-v1", "hex": args.record_sha256}
    require(isinstance(metadata, dict) and metadata.get("source_ref") == identity and metadata.get("payload_digest") == raw_pin,
            "Stored trial differs from its independently retained identity or digest")
    with closing(sqlite3.connect(args.db.absolute().as_uri() + "?mode=ro", uri=True)) as connection:
        row = connection.execute("SELECT original_reference, payload FROM native_revisions WHERE position=?",
                                 (metadata["position"],)).fetchone()
    require(row is not None and row[0] == selector and len(row[1]) <= MAX_TRIAL and sha256(row[1]) == args.record_sha256,
            "Stored trial bytes or identity differ")
    trial = parse(row[1])
    require(isinstance(trial, dict), "Invalid stored trial")
    executed = trial.get("schema") == EXECUTED_TRIAL_SCHEMA
    fields(trial, "schema identity inputs comparison" + (" execution_plan execution" if executed else ""), "trial")
    require(trial["schema"] in (TRIAL_SCHEMA, EXECUTED_TRIAL_SCHEMA) and trial["identity"] == identity,
            "Trial record has another identity or schema")
    fields(trial["inputs"], "plan baseline candidate", "trial input")
    raw = {name: decode_bytes(trial["inputs"][name]) for name in INPUTS}
    if executed:
        observed_raw, execution = capture_fixtures(raw["plan"], decode_bytes(trial["execution_plan"]))
        require(observed_raw == raw and execution == trial["execution"],
                "Fixture execution differs from the durable observation or runner")
    plan, score = compare(raw)
    require(plan["tenant"] == args.tenant and plan["workspace"] == args.workspace and score == trial["comparison"],
            "Replay differs from the durable comparison or scope")
    result = {"record_sha256": args.record_sha256, "identity": identity, "comparison": score}
    if executed and args.include_execution:
        result["execution"] = execution
    return result


def check_assessment(args):
    """Re-execute a pinned bounded trial and compare a separate N18 declaration."""
    require(args.cli == Path(__file__).resolve().with_name("syneqis-cli"),
            "Assessment replay requires the installed native record CLI")
    suite = parse(pinned_file(args.suite, args.suite_sha256))
    fields(suite, "schema candidate_sha256 evaluator checker_sha256 runner_sha256 "
                  "plan_sha256 execution_sha256 cases", "assessment suite")
    require(suite["schema"] == "syneqis-adaptation-suite/v1"
            and suite["candidate_sha256"] == args.candidate_sha256
            and suite["checker_sha256"] == sha256(Path(__file__).read_bytes()),
            "Different candidate or assessment checker")
    identifier(suite["evaluator"])
    raw = pinned_file(args.declaration, args.declaration_sha256)
    require(len(raw) <= 4096, "Oversized assessor declaration")
    declaration = parse(raw)
    fields(declaration, "schema candidate_sha256 evaluator suite_sha256 cases passed blocking_regressions",
           "assessor declaration")
    require(declaration["schema"] == "syneqis-adaptation-assessment/v1"
            and declaration["candidate_sha256"] == args.candidate_sha256
            and declaration["evaluator"] == suite["evaluator"]
            and declaration["suite_sha256"] == args.suite_sha256, "Different assessment basis")
    result = replay(args)
    score = result["comparison"]
    require("execution" in result and score["plan_sha256"] == suite["plan_sha256"]
            and result["execution"]["plan_sha256"] == suite["execution_sha256"]
            and result["execution"]["runner_sha256"] == suite["runner_sha256"],
            "Trial has no matching reproducible execution")
    cases = suite["cases"]
    require(type(cases) is list and len(cases) == len(score["cases"]), "Different case count")
    blocked = 0
    for observed, expected in zip(score["cases"], cases, strict=True):
        fields(expected, "id blocking", "suite case")
        require(expected["id"] == observed["id"] and type(expected["blocking"]) is bool,
                "Different case or order")
        blocked += expected["blocking"] and observed["candidate"]["status"] != "MATCH"
    counts = dict(cases=len(cases), passed=score["matched"]["candidate"], blocking_regressions=blocked)
    require(all(type(declaration[k]) is int and declaration[k] == value for k, value in counts.items()),
            "Assessor totals differ from replay")
    return {"schema": "syneqis-assessment-replay/v1", "identity": result["identity"],
            "candidate_sha256": args.candidate_sha256, "record_sha256": args.record_sha256,
            "declaration_sha256": args.declaration_sha256, "suite_sha256": args.suite_sha256,
            "evaluator": suite["evaluator"], "checker_sha256": suite["checker_sha256"],
            "runner_sha256": suite["runner_sha256"], "counts": counts, "comparison": score,
            "authority_granted": False, "independent_review": "OPEN"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, default=Path(__file__).resolve().with_name("syneqis-cli"),
                        help="installed syneqis-cli when running the evaluator from source")
    commands = parser.add_subparsers(dest="command", required=True)
    first = commands.add_parser("evaluate", help="compare observations and append a retained synthetic trial")
    runner = commands.add_parser("run-fixtures", help="run and retain allowlisted deterministic local fixtures")
    reader = commands.add_parser("replay", help="read and rerun a committed comparison offline")
    assessment = commands.add_parser("check-assessment", help="recompute an N18 declaration from a fixture trial")
    for command in (first, runner, reader, assessment):
        command.add_argument("--db", required=True, type=Path)
        command.add_argument("--trial", required=True, type=identifier)
    for name in INPUTS:
        first.add_argument("--" + name, required=True, type=Path)
        first.add_argument("--" + name + "-sha256", required=True, type=digest)
    for name in ("plan", "execution"):
        runner.add_argument("--" + name, required=True, type=Path)
        runner.add_argument("--" + name + "-sha256", required=True, type=digest)
    for command in (reader, assessment):
        command.add_argument("--tenant", required=True, type=identifier)
        command.add_argument("--workspace", required=True, type=identifier)
        command.add_argument("--record-sha256", required=True, type=digest)
    for name in ("suite", "declaration"):
        assessment.add_argument("--" + name, required=True, type=Path)
        assessment.add_argument("--" + name + "-sha256", required=True, type=digest)
    assessment.add_argument("--candidate-sha256", required=True, type=digest)
    assessment.set_defaults(run=check_assessment, include_execution=True)
    reader.add_argument("--include-execution", action="store_true", help="report exact recomputed local fixture execution")
    first.set_defaults(run=evaluate)
    runner.set_defaults(run=run_fixtures)
    reader.set_defaults(run=replay)
    args = parser.parse_args()
    try:
        result = args.run(args)
    except (OSError, ValueError, RecursionError, ImportError, sqlite3.Error, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
