#!/usr/bin/env python3
"""Replay a finite simulated software queue against detached observations."""

import argparse
import json
from pathlib import Path
import sys


HERE = Path(__file__).resolve().parent
SHARED = HERE.parent / "share/syneqis/analysis" if HERE.name == "bin" else HERE.parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(SHARED))
from checked_claims import closed, digest, identifier, read


PROFILE = "finite-local-software-queue/v1"
MAX_TICKS = 256
MAX_COUNT = 10_000
MODEL = "syneqis-software-queue-model/v1"
OBSERVATION = "syneqis-software-queue-observation/v1"


def integer(value, cap):
    if type(value) is not int or not 0 <= value <= cap:
        raise ValueError("Invalid bounded queue integer")
    return value


def integer_interval(value):
    value = closed(value, ("first_tick", "end_tick"))
    first = integer(value["first_tick"], 10_000_000)
    last = integer(value["end_tick"], 10_000_000)
    if not 1 <= last - first <= MAX_TICKS:
        raise ValueError("Queue time interval is empty or outside its bound")
    return first, last


def scope(value):
    return {key: identifier(item) for key, item in closed(value, ("tenant", "workspace")).items()}


def identity(value, schema):
    if value["schema"] != schema or value["profile"] != PROFILE:
        raise ValueError("Unsupported software queue profile")
    return scope(value["scope"]), identifier(value["subject"]), integer_interval(value["interval"])


def bounded_list(value):
    if not isinstance(value, list) or len(value) > MAX_TICKS:
        raise ValueError("Invalid bounded queue sequence")
    return value


def replay(first, end, assumptions):
    assumptions = closed(assumptions, ("initial", "queue_limit", "service_per_tick", "arrivals"))
    initial = integer(assumptions["initial"], MAX_COUNT)
    queue_limit = integer(assumptions["queue_limit"], MAX_COUNT)
    service_per_tick = integer(assumptions["service_per_tick"], MAX_COUNT)
    arrivals = bounded_list(assumptions["arrivals"])
    if not (initial <= queue_limit and queue_limit > 0 and len(arrivals) == end - first):
        raise ValueError("Queue assumptions disagree with the stated interval or bounds")
    arrived = [integer(amount, MAX_COUNT) for amount in arrivals]
    trace = []
    remaining = initial
    for tick, amount in enumerate(arrived, first):
        offered = remaining + amount
        admitted = min(offered, queue_limit)
        discarded = offered - admitted
        completed = min(admitted, service_per_tick)
        remaining = admitted - completed
        trace.append({"tick": tick, "completed": completed, "discarded": discarded, "remaining": remaining})
    return trace


def recorded_trace(value):
    observed = []
    for row in bounded_list(value):
        row = closed(row, ("tick", "completed", "discarded", "remaining"))
        observed.append({
            "tick": integer(row["tick"], 10_000_000),
            "completed": integer(row["completed"], MAX_COUNT),
            "discarded": integer(row["discarded"], MAX_COUNT),
            "remaining": integer(row["remaining"], MAX_COUNT),
        })
    if any(left["tick"] >= right["tick"] for left, right in zip(observed, observed[1:])):
        raise ValueError("Queue observations must be in strict tick order")
    return observed


def intervention_log(value, first, end):
    interventions = []
    for row in bounded_list(value):
        event = closed(row, ("tick", "kind", "jobs"))
        tick = integer(event["tick"], 10_000_000)
        jobs = integer(event["jobs"], MAX_COUNT)
        if event["kind"] != "manual-removal" or not first <= tick < end or jobs == 0:
            raise ValueError("Invalid local assistance observation")
        interventions.append({"tick": tick, "kind": "manual-removal", "jobs": jobs})
    if any(left["tick"] >= right["tick"] for left, right in zip(interventions, interventions[1:])):
        raise ValueError("Local assistance observations must be in strict tick order")
    return interventions


def assess(model_path, model_sha, observation_path, observation_sha):
    model_sha, observation_sha = digest(model_sha), digest(observation_sha)
    model = closed(read(model_path, model_sha), ("schema", "profile", "scope", "subject", "interval", "assumptions"))
    supplied = closed(read(observation_path, observation_sha),
                      ("schema", "profile", "scope", "subject", "interval", "model_sha256", "ticks",
                       "trace_complete", "intervention_log_complete", "interventions"))
    model_scope, subject, (first, end) = identity(model, MODEL)
    observed_scope, observed_subject, (observed_first, observed_end) = identity(supplied, OBSERVATION)
    expected_model = digest(supplied["model_sha256"])
    for name in ("trace_complete", "intervention_log_complete"):
        if type(supplied[name]) is not bool:
            raise ValueError("Queue observation completeness must be explicit")
    calculated = replay(first, end, model["assumptions"])
    observed = recorded_trace(supplied["ticks"])
    interventions = intervention_log(supplied["interventions"], observed_first, observed_end)

    gaps = []
    if model_scope != observed_scope:
        gaps.append("SCOPE_SUBSTITUTED")
    if subject != observed_subject:
        gaps.append("SUBJECT_SUBSTITUTED")
    if (first, end) != (observed_first, observed_end):
        gaps.append("INTERVAL_SUBSTITUTED")
    if expected_model != model_sha:
        gaps.append("MODEL_SUBSTITUTED")
    if not gaps:
        if not supplied["trace_complete"] or [row["tick"] for row in observed] != list(range(first, end)):
            gaps.append("OBSERVATION_INCOMPLETE")
        elif observed != calculated:
            gaps.append("TRACE_DISAGREES")
        if not supplied["intervention_log_complete"]:
            gaps.append("INTERVENTION_LOG_INCOMPLETE")
        if interventions:
            gaps.append("EXTERNAL_ASSISTANCE_OBSERVED")

    return {
        "schema": "syneqis-software-queue-assessment/v1", "profile": PROFILE,
        "status": "HOLD" if gaps else "FINITE_REPLAY_MATCHED", "gaps": gaps,
        "basis": {"model_sha256": model_sha, "observation_sha256": observation_sha,
                  "scope": model_scope, "subject": subject, "interval": model["interval"],
                  "assumptions": model["assumptions"]},
        "simulation": {"stop": "HORIZON_REACHED", "ticks": calculated},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model", type=Path)
    parser.add_argument("model_sha256")
    parser.add_argument("observation", type=Path)
    parser.add_argument("observation_sha256")
    args = parser.parse_args()
    try:
        result = assess(args.model, args.model_sha256, args.observation, args.observation_sha256)
        print(json.dumps(result, sort_keys=True, separators=(",", ":"), allow_nan=False))
    except (OSError, ValueError, RecursionError):
        parser.exit(20, "Software queue assessment refused. Check the input shapes and detached pins.\n")


if __name__ == "__main__":
    main()
