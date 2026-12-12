"""Measure complete residence checks and finite channel evaluations in one process."""
from fractions import Fraction
import hashlib
import json
from statistics import median
import time
import tracemalloc

import residence as r
from residence import (parse, header, keys, require, probability, canonical, VALUES, CHOICES, TIES,
                       START, BY_START, TOTAL, MAX_CELL_BITS, MAX_TOTAL_BITS)
from disclosure_study import ff
from test_residence import sample, path_request, avoid


# Direct reference from math/permansson/residence.py at 4743c632e5b27b68502b0a826bf8c0e1741f6dea.
# Keep the original iteration and validation order. Neither checker calls the optimizer.
def direct_check(request, witness):
    """Verify every Bellman inequality and attaining action directly against the supplied table."""
    p = parse(request)
    meta = header(p)
    keys(witness, *meta, VALUES, CHOICES, TIES, START, BY_START, TOTAL)
    # Typed comparison does not equate True with 1, including inside nested metadata.
    require(canonical({k: witness[k] for k in meta}) == canonical(meta), "receipt header mismatch")
    width, columns = len(p.states), len(p.statuses)
    for k in (VALUES, CHOICES, TIES):
        grid = witness[k]
        require(type(grid) is list and len(grid) == p.horizon + 1, "wrong time axis")
        for band in grid:
            require(type(band) is list and len(band) == width and
                    all(type(line) is list and len(line) == columns for line in band), "wrong state axes")
    table = [[[probability(v, MAX_CELL_BITS, 5000, True) for v in row] for row in band] for band in witness[VALUES]]
    for t, band in enumerate(table):
        for i, state in enumerate(p.states):
            for j, status in enumerate(p.statuses):
                given, action, declared = band[i][j], witness[CHOICES][t][i][j], witness[TIES][t][i][j]
                if t == p.horizon or status in ("failed", "success"):
                    require(given == int(status == "success") and action is None and declared == [],
                            "invalid terminal value or action")
                    continue
                reaching = []
                # Sum over world outcomes first, then over strategic updates conditional on that outcome.
                # The checker uses the witness's next slice, without calling the optimizer or using its atom table.
                for a in p.allowed[state]:
                    move = (*state, a)
                    score = Fraction()
                    for xp in p.world:
                        conditional = Fraction()
                        for sp in p.strategic:
                            dest = p.states.index((sp, xp))
                            next_status = p.advance(status, dest, t + 1)
                            conditional += p.update[*move, xp][sp] * table[t + 1][dest][p.statuses.index(next_status)]
                        score += p.physical[move][xp] * conditional
                    require(score <= given, "a feasible action exceeds the claimed optimum")
                    if score == given:
                        reaching.append(a)
                require(action in reaching and declared == reaching, "optimizer witness or tie set invalid")
    first = [p.advance("search", i, 0) for i in range(width)]
    distribution = [table[0][i][p.statuses.index(st)] for i, st in enumerate(first)]
    total = sum(m * v for m, v in zip(p.initial, distribution))
    require(witness[START] == first and witness[BY_START] == [str(v) for v in distribution] and
            probability(witness[TOTAL], MAX_TOTAL_BITS, 8432, True) == total, "initial projection mismatch")
    return {"format": "Permansson.App.IndependentResidenceCheck.v1", "status": "PASS",
            "checked_states": width, "checked_monitor_states": columns, "checked_times": p.horizon + 1,
            "receipt_sha256": hashlib.sha256(canonical(witness)).hexdigest(),
            "proof_status": "NOT_EXECUTED", "claim_status": "FINITE_RESIDENCE_NUMERIC_ONLY"}


def direct_push(distribution, channel, output_labels):
    return {y: sum((mass * channel[x].get(y, 0) for x, mass in distribution.items()), Fraction(0))
            for y in output_labels}


def residence_cases():
    sparse = path_request()
    yield "retryable", sparse
    yield "first-entry", {**sparse, "mode": "first_entry"}
    yield "avoid", avoid(sparse, "turn")
    yield "boundary", {**sparse, "deadline": 0, "dwell_transitions": 0}
    dense = sample()
    for kernel in ("P", "U"):
        for row in dense["model"][kernel]:
            row["weights"] = dict.fromkeys(row["weights"], "1/2")
    yield "dense-ties", dense
    yield "mixed", sample()


def calls():
    def residence_pair(request, witness):
        return lambda: direct_check(request, witness), lambda: r.check(request, witness)

    def channel_pair(n, sparse):
        mass = dict.fromkeys(range(n), Fraction(1, n))
        channel = {i: {i: Fraction(1)} if sparse else mass for i in mass}
        return (lambda: direct_push(mass, channel, mass.keys()),
                lambda: ff.push_forward(mass, channel, mass.keys()))

    for label, request in residence_cases():
        yield label, residence_pair(request, r.solve(request))
    for n in (2, 8, 16):
        for sparse in (True, False):
            yield f"channel-{'sparse' if sparse else 'dense'}-{n}", channel_pair(n, sparse)


def measure(pair, repeats=6):
    if pair[0]() != pair[1]():
        raise ValueError("Reference and candidate disagree")
    elapsed = [[], []]
    for trial in range(repeats):
        for i in (trial % 2, 1 - trial % 2):
            start = time.perf_counter_ns()
            pair[i]()
            elapsed[i].append(time.perf_counter_ns() - start)
    # Isolate allocation tracing overhead from latency observations.
    result = {}
    for i, method in enumerate(("direct", "candidate")):
        tracemalloc.start()
        try:
            pair[i]()
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        result[method] = {"median_wall_ns": median(elapsed[i]), "peak_python_bytes": peak}
    return result


if __name__ == "__main__":
    print(json.dumps({label: measure(pair) for label, pair in calls()}, indent=2))
