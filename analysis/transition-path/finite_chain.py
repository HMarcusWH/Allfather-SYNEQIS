#!/usr/bin/env python3
"""Check model-conditional reactive flux for an exact finite reversible DTMC."""

import argparse
from fractions import Fraction
import hashlib
import hmac
import json
import re
import sys

REQUEST = "syneqis-finite-tpt-request/v1"
RECEIPT = "syneqis-finite-tpt-receipt/v1"
FORMULATION = "stationary-reversible-dtmc/v1"
SOURCE_SHA256 = "2ce30f4e99659a5b26c8650a3ed3472b228e2c9db14492db959005388eaa55e1"
LABEL = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}")
RATIONAL = re.compile(r"(?:0|[1-9][0-9]{0,5})(?:/[1-9][0-9]{0,5})?")
PIN = re.compile(r"[0-9a-f]{64}")
MAX_BYTES = 65536


class Refused(ValueError):
    """The supplied request cannot enter the finite profile."""


def require(condition, reason):
    if not condition:
        raise Refused(reason)


def fields(value, *names):
    require(type(value) is dict and value.keys() == set(names), "SHAPE")
    return value


def probability(value):
    require(type(value) is str and RATIONAL.fullmatch(value), "PROBABILITY_ENCODING")
    probability = Fraction(value)
    require(probability <= 1, "PROBABILITY_DOMAIN")
    return probability


def distribution(value, size):
    require(type(value) is list and len(value) == size, "MODEL_DIMENSION")
    result = tuple(probability(weight) for weight in value)
    require(sum(result) == 1, "DISTRIBUTION_NOT_NORMALIZED")
    return result


def labels(value, size):
    require(type(value) is list and 1 <= len(value) <= size, "MODEL_DIMENSION")
    require(all(type(label) is str and LABEL.fullmatch(label) for label in value),
            "STATE_LABEL")
    require(len(value) == len(set(value)), "DUPLICATE_STATE")
    return tuple(value)


def duplicate_free(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "DUPLICATE_FIELD")
    return result


def no_float(_):
    raise Refused("ENCODING")


def load(path, supplied):
    require(PIN.fullmatch(supplied), "PIN_FORMAT")
    with open(path, "rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    require(len(raw) <= MAX_BYTES, "INPUT_LIMIT")
    digest = hashlib.sha256(raw).hexdigest()
    require(hmac.compare_digest(digest, supplied), "REQUEST_PIN_MISMATCH")
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=duplicate_free,
                       parse_constant=no_float, parse_float=no_float)
    return value, digest


def model(raw):
    names = labels(raw["states"], 8)
    size = len(names)
    indices = {name: index for index, name in enumerate(names)}
    source = labels(raw["source"], size)
    target = labels(raw["target"], size)
    require(set(source) <= indices.keys() and set(target) <= indices.keys(), "UNKNOWN_STATE")
    source = {indices[name] for name in source}
    target = {indices[name] for name in target}
    require(source.isdisjoint(target), "BOUNDARY_OVERLAP")

    require(type(raw["kernel"]) is list and len(raw["kernel"]) == size, "MODEL_DIMENSION")
    kernel = tuple(distribution(row, size) for row in raw["kernel"])
    stationary = distribution(raw["stationary"], size)
    require(all(stationary), "STATIONARY_LAW_NOT_POSITIVE")
    for left in range(size):
        for right in range(left + 1, size):
            require(stationary[left] * kernel[left][right] == stationary[right] * kernel[right][left],
                    "DETAILED_BALANCE_FAILED")
    reached = {0}
    pending = [0]
    while pending:
        for index, mass in enumerate(kernel[pending.pop()]):
            if mass and index not in reached:
                reached.add(index)
                pending.append(index)
    require(len(reached) == size, "REDUCIBLE_PROCESS")
    return names, source, target, kernel, stationary


def forward_committor(kernel, source, target):
    size = len(kernel)
    interior = [index for index in range(size) if index not in source and index not in target]
    # The boundary values are 0 on A and 1 on B. Substitution gives
    # (I-P_CC)q_C = P_CB 1 on the remaining states.
    rows = [
        [int(i == j) - kernel[i][j] for j in interior]
        + [sum((kernel[i][j] for j in target), Fraction(0))]
        for i in interior
    ]
    for column in range(len(interior)):
        pivot = next((i for i in range(column, len(rows)) if rows[i][column]), None)
        require(pivot is not None, "SINGULAR_COMMITTOR")
        rows[pivot], rows[column] = rows[column], rows[pivot]
        scale = rows[column][column]
        rows[column] = [entry / scale for entry in rows[column]]
        for index, row in enumerate(rows):
            if index != column and row[column]:
                factor = row[column]
                rows[index] = [entry - factor * reduced for entry, reduced in zip(row, rows[column])]
    result = [Fraction(int(index in target)) for index in range(size)]
    for index, row in zip(interior, rows):
        result[index] = row[-1]
    require(all(0 <= value <= 1 for value in result), "COMMITTOR_RANGE")
    require(all(result[i] == sum(kernel[i][j] * result[j] for j in range(size))
                for i in interior), "COMMITTOR_RESIDUAL")
    return result


def run(request, digest):
    fields(request, "schema", "formulation", "support", "states", "source", "target",
           "kernel", "stationary")
    require(request["schema"] == REQUEST, "UNSUPPORTED_PROFILE")
    result = {
        "schema": RECEIPT, "request_sha256": digest, "specification_archive_sha256": SOURCE_SHA256,
        "formulation": FORMULATION, "scope": "EXACT_SYNTHETIC_MODEL",
    }
    require(type(request["formulation"]) is str, "SHAPE")
    if request["formulation"] != FORMULATION:
        return dict(result, status="NA", reason="MODEL_INAPPLICABLE")
    require(request["support"] in ("EXACT_SYNTHETIC_DISTRIBUTION", "UNRESOLVED"), "SUPPORT_STATE")
    if request["support"] == "UNRESOLVED":
        return dict(result, status="NA", reason="MODEL_SUPPORT_UNRESOLVED")

    states, source, target, kernel, stationary = model(request)
    size = len(states)
    forward = forward_committor(kernel, source, target)
    # Reversibility makes the reverse transition law equal to the forward law.
    backward = [1 - value for value in forward]
    gross = [[stationary[i] * backward[i] * kernel[i][j] * forward[j]
              for j in range(size)] for i in range(size)]
    net = [[max(Fraction(0), gross[i][j] - gross[j][i])
            for j in range(size)] for i in range(size)]
    from_source = sum(gross[i][j] for i in source for j in range(size) if j not in source)
    into_target = sum(gross[i][j] for j in target for i in range(size) if i not in target)
    require(from_source == into_target, "BOUNDARY_FLUX_CONSERVATION")
    for i in range(size):
        if i not in source and i not in target:
            require(sum(gross[i]) == sum(row[i] for row in gross), "INTERIOR_FLUX_CONSERVATION")
    return dict(result, status="EVALUATED", reason="EXACT_REVERSIBLE_STATIONARY_LAW", states=states,
                source=[label for i, label in enumerate(states) if i in source],
                target=[label for i, label in enumerate(states) if i in target],
                stationary_law=list(map(str, stationary)), forward_committor=list(map(str, forward)),
                backward_committor=list(map(str, backward)),
                gross_reactive_flux=[list(map(str, row)) for row in gross],
                net_reactive_current=[list(map(str, row)) for row in net],
                source_exit_flux=str(from_source), target_entry_flux=str(into_target),
                flux_unit="stationary_reactive_flow_per_model_step")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--request", required=True)
    parser.add_argument("--request-sha256", required=True)
    options = parser.parse_args()
    try:
        request, pin = load(options.request, options.request_sha256)
        receipt = run(request, pin)
    except Refused as error:
        print(str(error), file=sys.stderr)
        return 20
    except (OSError, ValueError, RecursionError):
        print("INPUT_UNREADABLE", file=sys.stderr)
        return 20
    print(json.dumps(receipt, sort_keys=True, separators=(",", ":"), allow_nan=False))
    return 10 if receipt["status"] == "NA" else 0


if __name__ == "__main__":
    sys.exit(main())
