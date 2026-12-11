#!/usr/bin/env python3
"""Replay a bounded rational projection audit and its local re-lock decision."""

import argparse
from fractions import Fraction
import hashlib
import hmac
import json
import re
import sys

REQUEST = "syneqis-racr-affine-request/v1"
RECEIPT = "syneqis-racr-affine-receipt/v1"
SOURCE_SHA256 = "2f35acb0a8e2fd98d99bde75bed669ecfca0230b27beff803c1d44bde39a7383"
RATIONAL = re.compile(r"(?:0|-?[1-9][0-9]{0,5})(?:/[1-9][0-9]{0,5})?")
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


def scalar(value):
    require(type(value) is str and RATIONAL.fullmatch(value), "RATIONAL_DOMAIN")
    return Fraction(value)


def integer(value, minimum, maximum):
    require(type(value) is int and minimum <= value <= maximum, "INTEGER_DOMAIN")
    return value


def vector(value, width):
    require(type(value) is list and len(value) == width, "MODEL_DIMENSION")
    return tuple(map(scalar, value))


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


def decode(raw):
    fields(raw, "schema", "model", "initial", "checks", "safe_interval", "thresholds",
           "budget", "branch_cost", "rupture_observed")
    require(raw["schema"] == REQUEST, "UNSUPPORTED_PROFILE")
    model = fields(raw["model"], "full_matrix", "full_offset", "reduced_scale", "reduced_offset")
    require(type(model["full_matrix"]) is list and len(model["full_matrix"]) == 2,
            "MODEL_DIMENSION")
    matrix = tuple(vector(row, 2) for row in model["full_matrix"])
    offset = vector(model["full_offset"], 2)
    reduced = scalar(model["reduced_scale"]), scalar(model["reduced_offset"])

    initial = fields(raw["initial"], "state", "cost")
    start = vector(initial["state"], 2), integer(initial["cost"], 1, 1000000)
    require(type(raw["checks"]) is list and len(raw["checks"]) <= 16, "CHECK_LIMIT")
    checks = []
    previous_fidelity = 0
    for raw_check in raw["checks"]:
        check = fields(raw_check, "fidelity", "state", "cost")
        fidelity = integer(check["fidelity"], 1, 1000000)
        require(fidelity > previous_fidelity, "FIDELITY_ORDER")
        previous_fidelity = fidelity
        checks.append((fidelity, vector(check["state"], 2), integer(check["cost"], 1, 1000000)))

    thresholds = fields(raw["thresholds"], "projection", "relock", "stability", "consecutive")
    projection = scalar(thresholds["projection"])
    relock = scalar(thresholds["relock"])
    stability = scalar(thresholds["stability"])
    require(0 <= relock <= projection and stability >= 0, "THRESHOLD_ORDER")
    consecutive = integer(thresholds["consecutive"], 2, 16)
    lower, upper = vector(raw["safe_interval"], 2)
    require(lower <= upper, "INVALID_SAFE_INTERVAL")
    require(type(raw["rupture_observed"]) is bool, "SHAPE")
    budget = integer(raw["budget"], 0, 1000000)
    branch_cost = integer(raw["branch_cost"], 1, 1000000)
    return ((matrix, offset, reduced), start, checks, (lower, upper),
            (projection, relock, stability, consecutive), budget, branch_cost)


def audit(model, state, safe_interval):
    matrix, offset, (reduced_scale, reduced_offset) = model
    full = tuple(sum(coefficient * value for coefficient, value in zip(row, state)) + shift
                 for row, shift in zip(matrix, offset))
    left = full[0]
    right = reduced_scale * state[0] + reduced_offset
    signed = left - right
    lower, upper = safe_interval
    safe = lower <= left <= upper and lower <= right <= upper
    return left, right, signed, safe


def run(raw, digest):
    model, (state, initial_cost), checks, safe, thresholds, budget, branch_cost = decode(raw)
    projection, relock, stability, consecutive = thresholds
    observed_rupture = raw["rupture_observed"]
    events = []
    spent = 0
    streak = 0

    def append(phase, fidelity, point, cost, tolerance, previous):
        point_full, reduced, residual, inside = audit(model, point, safe)
        magnitude = abs(residual)
        local_valid = inside and magnitude <= tolerance
        stable = previous is None or abs(point_full - previous) <= stability
        count = (streak + 1 if stable else 1) if local_valid else 0
        events.append({
            "phase": phase, "fidelity": fidelity, "state": list(map(str, point)), "cost": cost,
            "update_then_project": str(point_full), "project_then_update": str(reduced),
            "signed_residual": str(residual), "residual_magnitude": str(magnitude),
            "tolerance": str(tolerance), "within_tolerance": magnitude <= tolerance,
            "safe_set_ok": inside, "within_relock_neighborhood": stable if previous is not None else None,
            "consecutive_valid_checks": count if phase == "RELOCK_AUDIT" else None,
        })
        return point_full, count, inside, local_valid

    def finish(action, reason, relocked=False):
        return {
            "schema": RECEIPT, "request_sha256": digest, "specification_sha256": SOURCE_SHA256,
            "profile": "two-coordinate-affine-first-coordinate/v1",
            "decision": action, "reason": reason, "budget": budget, "spent": spent,
            "audit": events, "thresholds": {
                "projection": str(projection), "relock": str(relock), "stability": str(stability),
                "consecutive": consecutive,
            },
            "branch": {
                "rupture_observed": observed_rupture, "relocked": relocked,
                "remaining_budget_ok": spent + branch_cost <= budget,
                "branch_cost": branch_cost,
                "safe_set_ok": bool(events) and events[-1]["safe_set_ok"],
                "execution": "NOT_PERFORMED",
            },
            "evidence_scope": "EXACT_SYNTHETIC_FIXTURE",
        }

    if initial_cost > budget:
        return finish("ABSTAIN", "INITIAL_AUDIT_EXCEEDS_BUDGET")
    spent += initial_cost
    _, _, inside, valid = append("PROJECTION_AUDIT", 0, state, initial_cost, projection, None)
    if not inside:
        return finish("ABSTAIN", "PROJECTION_OUTSIDE_SAFE_SET")
    if valid:
        return finish("STOP", "PROJECTION_CERTIFIED")

    prior = None
    for fidelity, point, cost in checks:
        if spent + cost > budget:
            return finish("ABSTAIN", "RELOCK_AUDIT_EXCEEDS_BUDGET")
        spent += cost
        full, streak, _, eligible = append("RELOCK_AUDIT", fidelity, point, cost, relock, prior)
        prior = full if eligible else None
        if streak == consecutive:
            if not observed_rupture:
                return finish("REFINE", "RELOCK_WITHOUT_RUPTURE", relocked=True)
            if spent + branch_cost > budget:
                return finish("ABSTAIN", "BRANCH_EXCEEDS_BUDGET", relocked=True)
            return finish("BRANCH_CANDIDATE", "LOCAL_RELOCK_AND_BUDGET", relocked=True)
    return finish("REFINE", "RELOCK_UNESTABLISHED")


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
    return 10 if receipt["decision"] in {"ABSTAIN", "REFINE"} else 0


if __name__ == "__main__":
    sys.exit(main())
