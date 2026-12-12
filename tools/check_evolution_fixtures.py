"""Exercise the installed N21 fixture runner and R04 history on a native ledger."""

import base64
from contextlib import closing
import copy
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def run(binary, *args, status=0):
    observed = subprocess.run([binary, *args], stdin=subprocess.DEVNULL, capture_output=True, timeout=40)
    if observed.returncode != status:
        raise ValueError(f"{binary.name} exited {observed.returncode} instead of {status}: {observed.stderr!r}")
    return json.loads(observed.stdout) if observed.stdout else None


def check(install, directory):
    database = directory / "native.sqlite3"
    evolution = install / "bin/syneqis-evolution"
    experiment = install / "bin/syneqis-experiment-replay"
    native = install / "bin/syneqis-cli"
    baseline, candidate = "a" * 40, "b" * 40
    tenant, workspace = "synthetic", "lifecycle"

    def retain(name, value):
        raw = canonical(value)
        path = directory / name
        path.write_bytes(raw)
        return path, sha(raw)

    plan_path, plan_pin = retain("comparison.json", {
        "schema": "syneqis-evolution-comparison/v1", "comparison_id": "bounded-arithmetic",
        "tenant": tenant, "workspace": workspace, "baseline_revision": baseline, "candidate_revision": candidate,
        "cases": [
            {"id": "mean", "probe": "mean", "expected_exit": 0, "path": ["result", "numerator"], "equals": 3},
            {"id": "dot", "probe": "dot", "expected_exit": 0, "path": ["result", "value"], "equals": 23},
        ],
    })

    def lane(revision, values):
        return {"revision": revision, "probes": {
            "mean": {"method": "integer-mean-v1", "arguments": {"values": values}, "max_steps": 2},
            "dot": {"method": "integer-dot-product-v1", "arguments": {"left": [2, 3], "right": [4, 5]}, "max_steps": 2},
        }}

    execution = {"schema": "syneqis-evolution-fixture-plan/v1", "comparison_sha256": plan_pin,
                 "lanes": {"baseline": lane(baseline, [1, 3]), "candidate": lane(candidate, [2, 4])}}

    def execute(trial, definition, status=0):
        path, pin = retain("execution.json", definition)
        return run(evolution, "run-fixtures", "--db", database, "--trial", trial,
                   "--plan", plan_path, "--plan-sha256", plan_pin,
                   "--execution", path, "--execution-sha256", pin, status=status)

    def replay(trial, record, status=0):
        return run(evolution, "replay", "--db", database, "--tenant", tenant, "--workspace", workspace,
                   "--trial", trial, "--record-sha256", record, "--include-execution", status=status)

    accepted = execute("accepted", execution)
    assert accepted["storage"] == {"inserted": 1, "existing": 0}
    assert accepted["comparison"]["outcome"] == "PASS_FIXED_COMPARISON"
    assert accepted["comparison"]["matched"] == {"baseline": 1, "candidate": 2}
    assert accepted["execution"]["lanes"]["baseline"]["mean"]["result"] == {
        "total": 4, "count": 2, "numerator": 2, "denominator": 1,
    }
    again = execute("accepted", execution)
    assert again["record_sha256"] == accepted["record_sha256"] and again["storage"] == {"inserted": 0, "existing": 1}

    limited = copy.deepcopy(execution)
    limited["lanes"]["candidate"]["probes"]["mean"]["max_steps"] = 1
    rejected = execute("step-limit", limited)
    assert rejected["comparison"]["outcome"] == "REJECTED_FIXED_COMPARISON"
    exhausted = rejected["execution"]["lanes"]["candidate"]["mean"]
    assert exhausted["status"] == "STEP_LIMIT" and exhausted["steps_required"] == 2 and exhausted["steps_used"] == 0
    execute("accepted", limited, status=1)

    invalid = copy.deepcopy(execution)
    invalid["lanes"]["candidate"]["probes"]["dot"]["arguments"]["right"] = [4]
    failed = execute("domain-failure", invalid)
    assert failed["comparison"]["outcome"] == "REJECTED_FIXED_COMPARISON"
    assert failed["execution"]["lanes"]["candidate"]["dot"]["status"] == "INVALID_INPUT"

    unknown = copy.deepcopy(execution)
    unknown["lanes"]["candidate"]["probes"]["dot"]["method"] = "external-command"
    execute("unlisted", unknown, status=1)
    replay("unlisted", "0" * 64, status=1)
    moved = copy.deepcopy(execution)
    moved["lanes"]["baseline"]["revision"] = candidate
    execute("wrong-revision", moved, status=1)
    path, _ = retain("execution.json", execution)
    run(evolution, "run-fixtures", "--db", database, "--trial", "moved-plan", "--plan", plan_path,
        "--plan-sha256", plan_pin, "--execution", path, "--execution-sha256", "0" * 64, status=1)

    selector, _ = retain("identity.json", accepted["identity"])
    row = run(native, "record-inspect", "--db", database, "--identity", selector)
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as storage:
        retained = json.loads(storage.execute("SELECT payload FROM native_revisions WHERE position=?",
                                             (row["position"],)).fetchone()[0])
    legacy_flags = []
    for lane_name in ("baseline", "candidate"):
        raw = base64.b64decode(retained["inputs"][lane_name]["base64"], validate=True)
        file = directory / f"{lane_name}.json"
        file.write_bytes(raw)
        legacy_flags.extend(["--" + lane_name, file, "--" + lane_name + "-sha256", sha(raw)])
    legacy = run(evolution, "evaluate", "--db", database, "--trial", "legacy-import", "--plan", plan_path,
                 "--plan-sha256", plan_pin, *legacy_flags)
    assert legacy["comparison"] == accepted["comparison"]

    # Bind a separately held assessor declaration to an executed, ordered suite.
    admission = "3" * 64
    suite = dict(schema="syneqis-adaptation-suite/v1", candidate_sha256=admission,
                 evaluator="fixture-review", checker_sha256=sha(evolution.read_bytes()),
                 runner_sha256=accepted["execution"]["runner_sha256"], plan_sha256=plan_pin,
                 execution_sha256=sha(canonical(execution)),
                 cases=[{"id": case, "blocking": True} for case in ("mean", "dot")])

    def verify_declared(trial="accepted", result=accepted, selection=suite, commitment=admission,
                        assessor="fixture-review", status=0, passed=2, blocking=0):
        file, pin = retain("suite.json", selection)
        declaration, receipt = retain("declared.json", {
            "schema": "syneqis-adaptation-assessment/v1", "candidate_sha256": admission,
            "evaluator": assessor, "suite_sha256": pin, "cases": 2,
            "passed": passed, "blocking_regressions": blocking,
        })
        return run(evolution, "check-assessment", "--db", database, "--trial", trial,
                   "--tenant", tenant, "--workspace", workspace, "--record-sha256", result["record_sha256"],
                   "--candidate-sha256", commitment, "--suite", file, "--suite-sha256", pin,
                   "--declaration", declaration, "--declaration-sha256", receipt, status=status)

    receipt = verify_declared()
    assert receipt["counts"]["passed"] == 2 and not receipt["authority_granted"]
    verify_declared(assessor="substituted", status=1)
    verify_declared(commitment="2" * 64, status=1)
    verify_declared(selection=dict(suite, cases=suite["cases"][:1]), status=1)
    verify_declared(selection=dict(suite, cases=list(reversed(suite["cases"]))), status=1)
    verify_declared(selection=dict(suite, runner_sha256="0" * 64), status=1)
    verify_declared("legacy-import", legacy, status=1)
    failed_suite = dict(suite, execution_sha256=sha(canonical(limited)))
    verify_declared("step-limit", rejected, failed_suite, status=1)
    failed_assessment = verify_declared("step-limit", rejected, failed_suite, passed=1, blocking=1)
    assert failed_assessment["comparison"]["outcome"] == "REJECTED_FIXED_COMPARISON"

    forged = copy.deepcopy(retained)
    forged["identity"]["native_id"] = "forged-observation"
    forged["execution"]["lanes"]["candidate"]["mean"]["result"]["numerator"] = 99
    selector, _ = retain("forged-identity.json", forged["identity"])
    payload, forged_pin = retain("forged.json", forged)
    assert run(native, "record-import", "--db", database, "--identity", selector, "--payload", payload) == {
        "inserted": 1, "existing": 0,
    }
    replay("forged-observation", forged_pin, status=1)

    before = sha(database.read_bytes())
    ordered = [("step-limit", rejected), ("accepted", accepted), ("domain-failure", failed), ("legacy-import", legacy)]
    for name, result in ordered:
        readback = replay(name, result["record_sha256"])
        assert readback.get("execution") == result.get("execution") and readback["comparison"] == result["comparison"]
    experiment_path, experiment_pin = retain("experiment.json", {
        "schema": "syneqis-experiment-plan/v1", "experiment_id": "run-replay", "tenant": tenant, "workspace": workspace,
        "comparison": {"plan_sha256": plan_pin, "baseline_revision": baseline, "candidate_revision": candidate},
        "trials": [{"id": name, "record_sha256": result["record_sha256"]} for name, result in ordered], "fixtures": [],
    })
    report = run(experiment, "--db", database, "--plan", experiment_path, "--plan-sha256", experiment_pin)
    assert report["complete_replay"] and report["counts"] == {
        "PASS_FIXED_COMPARISON": 2, "REJECTED_FIXED_COMPARISON": 2, "REPLAY_FAILED": 0,
    }
    assert [trial["id"] for trial in report["trials"]] == [name for name, _ in ordered]
    assert [trial.get("execution") for trial in report["trials"]] == [result.get("execution") for _, result in ordered]
    assert all(value["status"] == "NOT_SELECTED" for value in report["dimensions"].values())
    assert sha(database.read_bytes()) == before
    print("N21/R04 replayed passing, step-limited, invalid-domain and legacy trials and refused a forged observation.")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="syneqis-evolution-fixtures-") as temporary:
        check(Path(sys.argv[1]).resolve(strict=True), Path(temporary))
