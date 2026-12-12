#!/usr/bin/env python3
"""Compute and replay two finite observation bounds using exact rational arithmetic."""
import argparse
import hashlib
import json
import os
from fractions import Fraction
from pathlib import Path
import re
import stat
import sys

THEOREMS = {
    "binary_error": "FFBBP.BinaryDecisionBounds.binaryRuleErrorBound",
    "common_channel": "FFBBP.ChannelVariation.channelVariationBound",
}
SHA = "1784f568de3c5c2ce9d1dc1b2395350a81a8738a"
SUPPORT = 16
MAX_BYTES = 131072
LABEL = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}\Z")
COMPONENT = re.compile(r"(?:0|-?[1-9][0-9]{0,18})\Z")


class Refusal(ValueError):
    """The input could not produce a result in this finite profile."""


def valid_label(value):
    return isinstance(value, str) and LABEL.fullmatch(value) is not None


def probability(value):
    if not isinstance(value, list) or len(value) != 2:
        raise Refusal("SHAPE")
    if not all(isinstance(v, str) and COMPONENT.fullmatch(v) for v in value):
        raise Refusal("ENCODING")
    numerator, denominator = map(int, value)
    if any(n < -(1 << 63) or n >= 1 << 63 for n in (numerator, denominator)):
        raise Refusal("INPUT_RANGE")
    if denominator <= 0:
        raise Refusal("INVALID_DOMAIN")
    if not 0 <= numerator <= denominator:
        raise Refusal("MASS")
    return Fraction(numerator, denominator)


def labelled_rows(rows, parse):
    if not isinstance(rows, list):
        raise Refusal("SHAPE")
    if not 1 <= len(rows) <= SUPPORT:
        raise Refusal("SUPPORT_LIMIT")
    result = {}
    for row in rows:
        if not isinstance(row, list) or len(row) != 2:
            raise Refusal("SHAPE")
        label, value = row
        if not valid_label(label):
            raise Refusal("LABEL")
        if label in result:
            raise Refusal("DUPLICATE")
        result[label] = parse(value)
    return result


def law(rows):
    masses = labelled_rows(rows, probability)
    if sum(masses.values()) != 1:
        raise Refusal("TOTAL")
    return masses


def total_variation(p, q):
    differences = (abs(p.get(x, 0) - q.get(x, 0)) for x in p.keys() | q.keys())
    return sum(differences, Fraction(0)) / 2


def push_forward(distribution, channel, output_labels):
    # All channel labels have already been checked against this common support.
    # A dense row can use direct lookup with one write per output.
    if all(len(channel[x]) == len(output_labels) for x in distribution):
        return {y: sum((mass * channel[x][y] for x, mass in distribution.items()), Fraction(0))
                for y in output_labels}
    result = dict.fromkeys(output_labels, Fraction(0))
    for x, mass in distribution.items():
        if mass:
            for y, probability in channel[x].items():
                if probability:
                    result[y] += mass * probability
    return result


def identify(request):
    """Enumerate a fixed deterministic observation channel on synthetic histories."""
    if not isinstance(request, dict) or set(request) != {"channel", "histories", "observations"}:
        raise Refusal("SHAPE")
    histories, observed = request["histories"], request["observations"]
    if (not valid_label(request["channel"]) or not isinstance(histories, list) or not 1 <= len(histories) <= 256
            or not isinstance(observed, list) or not 1 <= len(observed) <= 64
            or not all(map(valid_label, observed))):
        raise Refusal("OBSERVATION_DOMAIN")
    seen, answers = set(), set()
    observations = set(observed)
    count = 0
    for row in histories:
        if (not isinstance(row, dict) or set(row) != {"id", "visible", "answer"}
                or not all(map(valid_label, row.values())) or row["id"] in seen):
            raise Refusal("HISTORY")
        seen.add(row["id"])
        if observations == {row["visible"]}:
            answers.add(row["answer"])
            count += 1
    return {"status": "INCONSISTENT" if not count else "DETERMINED" if len(answers) == 1 else "AMBIGUOUS",
            "answer": next(iter(answers)) if len(answers) == 1 else None,
            "channel": request["channel"], "compatible_histories": str(count),
            "histories": str(len(seen)), "distinct_observations": str(len(observations))}


def pair(q):
    return [str(q.numerator), str(q.denominator)]


def evaluate(operation, request):
    fields = {"left", "right", "channel"}
    if operation == "binary_error":
        fields.add("labels")
    if operation not in THEOREMS or not isinstance(request, dict) or request.keys() != fields:
        raise Refusal("SHAPE")
    p, q = law(request["left"]), law(request["right"])
    domain = p.keys() | q.keys()
    channel = labelled_rows(request["channel"], law)
    if len(domain) > SUPPORT:
        raise Refusal("SUPPORT_LIMIT")
    if channel.keys() != domain:
        raise Refusal("CHANNEL_DOMAIN")
    outputs = set().union(*channel.values())
    if len(outputs) > SUPPORT:
        raise Refusal("SUPPORT_LIMIT")
    left = push_forward(p, channel, outputs)
    right = push_forward(q, channel, outputs)
    before, after = total_variation(p, q), total_variation(left, right)
    result = {"input_tv": pair(before), "output_tv": pair(after), "contraction": after <= before}
    if operation == "binary_error":
        labels = request["labels"]
        if (not isinstance(labels, list) or len(labels) != 2 or not all(map(valid_label, labels))
                or labels[0] == labels[1]):
            raise Refusal("BINARY_LABELS")
        if outputs.difference(labels):
            raise Refusal("BINARY_SUPPORT")
        error_p = 1 - left.get(labels[0], Fraction(0))
        error_q = 1 - right.get(labels[1], Fraction(0))
        result.update(error_left=pair(error_p), error_right=pair(error_q), bound=1 <= before + error_p + error_q)
    return result


def unique_fields(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise Refusal("DUPLICATE")
        obj[key] = value
    return obj


def read_bytes(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise Refusal("INPUT_FILE")
        data = stream.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise Refusal("BYTE_LIMIT")
        return data


def parse(raw):
    def reject_number(_):
        raise Refusal("ENCODING")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields,
                      parse_float=reject_number, parse_int=reject_number, parse_constant=reject_number)


def receipt(operation, raw):
    if operation == "identify":
        return {"profile": "syneqis.finite-history-identification.v1", "operation": operation,
                "input_sha256": hashlib.sha256(raw).hexdigest(), "result": identify(parse(raw))}
    result = evaluate(operation, parse(raw))
    if not result["contraction"] or not result.get("bound", True):
        raise Refusal("BOUND_VIOLATED")
    return {"profile": "syneqis.ffbbp.finite-observation.v1", "operation": operation,
            "source_revision": SHA, "theorem": THEOREMS[operation],
            "input_sha256": hashlib.sha256(raw).hexdigest(), "result": result}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=(*THEOREMS, "identify"))
    parser.add_argument("input", type=Path)
    parser.add_argument("--check", type=Path, metavar="RECEIPT", help="recompute an existing receipt")
    args = parser.parse_args()
    try:
        expected = canonical(receipt(args.operation, read_bytes(args.input)))
        if args.check and canonical(parse(read_bytes(args.check))) != expected:
            raise Refusal("RECEIPT_MISMATCH")
    except (Refusal, UnicodeError, json.JSONDecodeError, RecursionError, OSError) as error:
        print(str(error) if isinstance(error, Refusal) else "INVALID_INPUT", file=sys.stderr)
        return 1
    sys.stdout.buffer.write(expected + b"\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
