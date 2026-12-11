#!/usr/bin/env python3
"""Replay an independently worked finite-chain result and applicability refusals."""

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
FIXTURE = "4f83cf60e4504bb34383770bf6de4363f46a88694347091fdeb7cd2e6344cca6"


def require(condition, label):
    if not condition:
        raise ValueError(label)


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
        require(not result.stdout, "invalid model emitted a receipt")
        return result.stderr.decode().strip()
    require(not result.stderr, "unexpected diagnostic")
    value = json.loads(result.stdout)
    require(value["request_sha256"] == pin, "request pin not retained")
    if status == 10:
        require(value["status"] == "NA" and "forward_committor" not in value, "unsupported flux")
    return value


def main():
    cli = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "finite_chain.py"
    fixture = (ROOT / "examples/reflecting-four-state.json").read_bytes()
    require(hashlib.sha256(fixture).hexdigest() == FIXTURE, "fixture pin")
    with tempfile.TemporaryDirectory() as work:
        work = Path(work)
        model = json.loads(fixture)
        initial = run(cli, work, fixture, pin=FIXTURE)
        # Each interior state averages its two neighbors. The solution for
        # endpoints zero and one is [0, 1/3, 2/3, 1]. With pi=1/4, the
        # two opposite gross fluxes on the middle edge are 1/18 and 1/72.
        require(initial["forward_committor"] == ["0", "1/3", "2/3", "1"]
                and initial["backward_committor"] == ["1", "2/3", "1/3", "0"], "committors")
        require(initial["gross_reactive_flux"]
                == [["0", "1/24", "0", "0"], ["0", "0", "1/18", "0"],
                    ["0", "1/72", "0", "1/24"], ["0", "0", "0", "0"]], "gross flux")
        require(initial["net_reactive_current"]
                == [["0", "1/24", "0", "0"], ["0", "0", "1/24", "0"],
                    ["0", "0", "0", "1/24"], ["0", "0", "0", "0"]], "net current")
        require(initial["source_exit_flux"] == initial["target_entry_flux"] == "1/24",
                "boundary flux")
        require(run(cli, work, fixture, pin=FIXTURE) == initial, "deterministic replay")
        reversed_case = run(cli, work, dict(model, source=["B"], target=["A"]))
        require(reversed_case["forward_committor"] == ["1", "2/3", "1/3", "0"]
                and reversed_case["source_exit_flux"] == "1/24", "reverse stationarity")

        wrong_regime = dict(model, formulation="finite-time-dtmc/v1")
        require(run(cli, work, wrong_regime, status=10)["reason"] == "MODEL_INAPPLICABLE",
                "stationary verses transient")
        missing_support = dict(model, support="UNRESOLVED")
        require(run(cli, work, missing_support, status=10)["reason"] == "MODEL_SUPPORT_UNRESOLVED",
                "model inadequacy")
        unsupported = dict(model)
        del unsupported["kernel"]
        require(run(cli, work, unsupported, status=20) == "SHAPE", "missing process law")
        require(run(cli, work, dict(model, target=["A"]), status=20) == "BOUNDARY_OVERLAP",
                "disjoint boundaries")
        require(run(cli, work, dict(model, stationary=["1/3", "1/3", "1/6", "1/6"]), status=20)
                == "DETAILED_BALANCE_FAILED", "substituted stationary law")
        split = deepcopy(model)
        split["kernel"] = [[str(int(i == j)) for j in range(4)] for i in range(4)]
        require(run(cli, work, split, status=20) == "REDUCIBLE_PROCESS", "disconnected chain")
        malformed = deepcopy(model)
        malformed["kernel"][0][0] = "3/4"
        require(run(cli, work, malformed, status=20) == "DISTRIBUTION_NOT_NORMALIZED",
                "kernel normalization")
        require(run(cli, work, fixture, status=20, pin="2" * 64) == "REQUEST_PIN_MISMATCH",
                "input substitution")
        require(run(cli, work, b'{"states":[],"states":[]}', status=20) == "DUPLICATE_FIELD",
                "duplicate state definition")
    print("TPT local replay passed exact committor and flux, stationarity, support and boundary controls")


if __name__ == "__main__":
    main()
