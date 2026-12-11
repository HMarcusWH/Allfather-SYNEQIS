"""Deterministic, bounded arithmetic used by local experiment trials."""

import hashlib
from math import gcd
from pathlib import Path


MAX_STEPS = 64
MAX_MAGNITUDE = 1_000_000
MAX_PROBES = 16


def mean(values):
    total = sum(values)
    divisor = gcd(total, len(values))
    return {"total": total, "count": len(values), "numerator": total // divisor,
            "denominator": len(values) // divisor}


def dot(left, right):
    return {"value": sum(a * b for a, b in zip(left, right))}


METHODS = {
    "integer-mean-v1": (("values",), mean),
    "integer-dot-product-v1": (("left", "right"), dot),
}


def source_digest():
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def valid_vector(value):
    return isinstance(value, list) and 1 <= len(value) <= MAX_STEPS and all(
        type(element) is int and abs(element) <= MAX_MAGNITUDE for element in value
    )


def observe(method, arguments, max_steps):
    """Return the exit category and observation without running external code."""
    if not isinstance(method, str) or method not in METHODS:
        raise ValueError("Unsupported local fixture method")
    if type(max_steps) is not int or not 0 <= max_steps <= MAX_STEPS:
        raise ValueError("Invalid fixture step limit")
    names, calculate = METHODS[method]
    if not isinstance(arguments, dict) or set(arguments) != set(names):
        raise ValueError("Unexpected fixture arguments")
    vectors = [arguments[name] for name in names]
    event = {"method": method, "max_steps": max_steps, "steps_used": 0}
    if not all(valid_vector(vector) for vector in vectors) or any(len(v) != len(vectors[0]) for v in vectors):
        return 20, {**event, "status": "INVALID_INPUT"}
    steps = len(vectors[0])
    if steps > max_steps:
        return 75, {**event, "status": "STEP_LIMIT", "steps_required": steps}
    return 0, {**event, "status": "COMPLETED", "steps_used": steps, "result": calculate(*vectors)}
