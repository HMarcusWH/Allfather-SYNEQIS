#!/usr/bin/env python3
"""Exercise the RACR entry point with hand-derived outputs and adverse controls."""

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
EQUALITY = "eed387f6068b02c95701ffedf7be6f36dfb950e67a244490036d6d0952ea5b10"
RELOCK = "490c6e3043821e848aeb3ca920a8425130aaed4621755eb2b6c214b2f0a62347"


def require(condition, label):
    if not condition:
        raise ValueError(label)


def frozen(path, expected):
    value = path.read_bytes()
    require(hashlib.sha256(value).hexdigest() == expected, path.name + " pin")
    return value


def run(cli, directory, request, status=0, pin=None):
    raw = json.dumps(request).encode() if isinstance(request, dict) else request
    path = directory / "request.json"
    path.write_bytes(raw)
    pin = pin or hashlib.sha256(raw).hexdigest()
    result = subprocess.run([cli, "--request", path, "--request-sha256", pin],
                            capture_output=True, timeout=10)
    require(result.returncode == status,
            f"unexpected status {result.returncode} wanted {status}: {result.stderr!r}")
    if status == 20:
        require(not result.stdout, "invalid input emitted a receipt")
        return result.stderr.decode().strip()
    require(not result.stderr, "unexpected diagnostic")
    value = json.loads(result.stdout)
    require(value["request_sha256"] == pin, "request pin not retained")
    return value


def main():
    cli = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "routing.py"
    equality = frozen(ROOT / "examples/tolerance-equality.json", EQUALITY)
    relock = frozen(ROOT / "examples/relock.json", RELOCK)
    with tempfile.TemporaryDirectory() as work:
        work = Path(work)
        boundary = run(cli, work, equality, pin=EQUALITY)
        audit = boundary["audit"][0]
        require(boundary["decision"] == "STOP" and boundary["spent"] == 2
                and audit["update_then_project"] == "2" and audit["project_then_update"] == "1"
                and audit["signed_residual"] == "1" and audit["within_tolerance"], "equality is allowed")
        below = json.loads(equality)
        below["initial"]["state"] = ["0", "-1/2"]
        audit = run(cli, work, below)["audit"][0]
        require(audit["signed_residual"] == "-1/2" and audit["residual_magnitude"] == "1/2"
                and audit["within_tolerance"], "signed and absolute residual distinction")
        candidate = run(cli, work, relock, pin=RELOCK)
        require(candidate["decision"] == "BRANCH_CANDIDATE" and candidate["spent"] == 6
                and candidate["branch"]["execution"] == "NOT_PERFORMED"
                and candidate["branch"]["remaining_budget_ok"], "exact branch budget")
        require([(row["update_then_project"], row["project_then_update"], row["residual_magnitude"])
                 for row in candidate["audit"]] == [("2", "0", "2"), ("5/4", "1", "1/4"),
                                                      ("11/8", "1", "3/8")],
                "projection comparison and higher-fidelity audits")
        require(run(cli, work, relock, pin=RELOCK) == candidate, "deterministic replay")

        request = json.loads(relock)
        cases = [
            (dict(request, budget=0), "INITIAL_AUDIT_EXCEEDS_BUDGET", 0, 0),
            (dict(request, budget=4), "RELOCK_AUDIT_EXCEEDS_BUDGET", 4, 2),
            (dict(request, budget=6), "BRANCH_EXCEEDS_BUDGET", 6, 3),
            (dict(request, rupture_observed=False), "RELOCK_WITHOUT_RUPTURE", 6, 3),
            (dict(request, safe_interval=["-1", "1"]), "PROJECTION_OUTSIDE_SAFE_SET", 2, 1),
            (dict(request, checks=request["checks"][:1]), "RELOCK_UNESTABLISHED", 4, 2),
        ]
        for value, reason, spent, audits in cases:
            outcome = run(cli, work, value, status=10)
            require((outcome["reason"], outcome["spent"], len(outcome["audit"]))
                    == (reason, spent, audits), reason)
        unstable = deepcopy(request)
        unstable["checks"][1]["state"] = ["2", "3/8"]
        outcome = run(cli, work, unstable, status=10)
        require(outcome["reason"] == "RELOCK_UNESTABLISHED"
                and outcome["audit"][-1]["within_tolerance"]
                and not outcome["audit"][-1]["within_relock_neighborhood"],
                "small residual alone does not establish re-lock")

        out_of_order = deepcopy(request)
        out_of_order["checks"][1]["fidelity"] = 1
        require(run(cli, work, out_of_order, status=20) == "FIDELITY_ORDER", "fidelity replay")
        require(run(cli, work, equality, status=20, pin=RELOCK) == "REQUEST_PIN_MISMATCH",
                "input substitution")
        duplicate = b'{"budget":1,"budget":2}'
        require(run(cli, work, duplicate, status=20) == "DUPLICATE_FIELD", "duplicate policy field")
    print("RACR local replay passed exact paths, inclusive threshold, budget, safe-set and re-lock controls")


if __name__ == "__main__":
    main()
