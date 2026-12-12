#!/usr/bin/env python3
"""Score pre-outcome local forecasts against pinned native record history."""

import argparse
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
SHARED = HERE.parent / "share/syneqis/analysis" if HERE.name == "bin" else HERE.parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(SHARED))
from checked_claims import closed, digest, identifier, parse, raw_digest, read


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def probability(pair):
    if (not isinstance(pair, list) or len(pair) != 2 or any(type(value) is not int for value in pair)
            or not 0 <= pair[0] <= pair[1] or not 1 <= pair[1] <= 10_000):
        raise ValueError("Invalid rational forecast probability")
    return Fraction(*pair)


def planned_record(selector, scope, kind, event):
    selector = closed(selector, ("ref", "payload_sha256", "payload"))
    reference = closed(selector["ref"], (*scope, "kind", "native_id", "version"))
    if reference["kind"] != "EVIDENCE" or any(reference[key] != value for key, value in scope.items()):
        raise ValueError("Forecast reference is outside the declared scope")
    identifier(reference["native_id"])
    identifier(reference["version"])
    measure = "probability" if kind == "forecast" else "outcome"
    document = closed(selector["payload"], ("schema", "event", measure))
    if document["schema"] != f"syneqis-binary-{kind}/v1" or document["event"] != event:
        raise ValueError("Forecast or outcome belongs to a different event")
    pin = digest(selector["payload_sha256"])
    raw = canonical(document)
    if sha256(raw) != pin:
        raise ValueError("Forecast or outcome payload changed")
    value = probability(document[measure]) if kind == "forecast" else document[measure]
    if kind == "outcome" and (type(value) is not int or value not in (0, 1)):
        raise ValueError("Outcome is not a binary measurement")
    return value, reference, pin, len(raw)


def inspect_batch(cli, database, expected, selectors):
    with tempfile.TemporaryDirectory(prefix="syneqis-forecast-") as directory:
        ref_file = Path(directory) / "selectors.json"
        ref_file.write_bytes(canonical([row[1] for row in selectors]))
        result = subprocess.run([cli, "record-inspect-batch", "--db", database, "--identities", ref_file,
                                 "--checkpoint-sha256", expected], capture_output=True, timeout=30, check=False)
    if result.returncode or result.stderr:
        raise ValueError("Pinned forecast checkpoint or required record is missing or unreadable")
    response = closed(parse(result.stdout), ("checkpoint_digest", "records"))
    if raw_digest(response["checkpoint_digest"]) != expected:
        raise ValueError("Native forecast checkpoint changed")
    rows = response["records"]
    if not isinstance(rows, list) or len(rows) != len(selectors):
        raise ValueError("Native forecast record count mismatch")
    return [checked_record(selector, row) for selector, row in zip(selectors, rows, strict=True)]


def checked_record(selector, row):
    value, reference, pin, size = selector
    observed = closed(row, ("position", "source_ref", "reference_digest", "payload_digest", "payload_bytes"))
    ref_bytes = canonical(reference)
    position = observed["position"]
    if (observed["source_ref"] != reference or raw_digest(observed["reference_digest"]) != sha256(ref_bytes)
            or raw_digest(observed["payload_digest"]) != pin or observed["payload_bytes"] != size
            or type(position) is not int or position < 1):
        raise ValueError("Native forecast or outcome differs from the retained pin")
    return value, position, {"ref": reference, "position": position, "payload_sha256": pin}


def score(cli, database, plan, plan_pin):
    plan = closed(plan, ("schema", "scope", "checkpoint_sha256", "cases"))
    if plan["schema"] != "syneqis-forecast-evaluation/v1":
        raise ValueError("Unsupported forecast evaluation plan")
    scope = {name: identifier(value) for name, value in closed(
        plan["scope"], ("source_system", "tenant", "workspace")).items()}
    cases = plan["cases"]
    if not isinstance(cases, list) or not 1 <= len(cases) <= 64:
        raise ValueError("Forecast evaluation requires one to 64 declared cases")
    checkpoint = digest(plan["checkpoint_sha256"])
    events, positions = set(), set()
    selectors = []
    for case in cases:
        case = closed(case, ("event", "forecast", "outcome"))
        event = identifier(case["event"])
        if event in events:
            raise ValueError("Forecast evaluation repeats an event")
        events.add(event)
        selectors.extend(planned_record(case[kind], scope, kind, event) for kind in ("forecast", "outcome"))
    records = inspect_batch(cli, database, checkpoint, selectors)
    observed = []
    calibration = [[] for _ in range(4)]
    for case, (forecast, before, forecast_basis), (outcome, after, outcome_basis) in zip(
            cases, records[::2], records[1::2], strict=True):
        if before == after or before in positions or after in positions:
            raise ValueError("Forecast evaluation repeats a record revision")
        positions.update((before, after))
        error = (forecast - outcome) ** 2
        observed.append({"event": case["event"], "forecast": forecast_basis, "outcome": outcome_basis,
                         "squared_error": str(error)})
        calibration[min(3, 4 * forecast // 1)].append((forecast, outcome))
    if max(item["forecast"]["position"] for item in observed) >= min(item["outcome"]["position"] for item in observed):
        raise ValueError("The complete forecast batch was not recorded before the outcomes")
    brier = sum(Fraction(item["squared_error"]) for item in observed) / len(observed)
    return {"schema": "syneqis-forecast-score/v1", "scope": scope, "plan_sha256": plan_pin,
            "checkpoint_sha256": checkpoint,
            "brier_mean": str(brier), "cases": observed, "calibration": [
                {"from": str(Fraction(index, 4)), "through": str(Fraction(index + 1, 4)),
                 "upper_inclusive": index == 3, "count": len(bucket),
                 "mean_forecast": str(sum(p for p, _ in bucket) / len(bucket)) if bucket else None,
                 "observed_frequency": str(Fraction(sum(o for _, o in bucket), len(bucket))) if bucket else None}
                for index, bucket in enumerate(calibration)
            ]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--cli", type=Path, default=HERE / "syneqis-cli")
    args = parser.parse_args()
    try:
        expected = digest(args.plan_sha256)
        print(canonical(score(args.cli, args.db, read(args.plan, expected), expected)).decode("ascii"))
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Forecast scoring refused ({error}).\n")


if __name__ == "__main__":
    main()
