#!/usr/bin/env python3
"""Exact finite residence optimization and independent Bellman certificate checking."""
import argparse
from dataclasses import dataclass
from fractions import Fraction
import hashlib
from itertools import product
import json
import os
import stat
import re
import sys


REQUEST = "Permansson.App.FiniteResidenceRequest.v1"
MODEL = "Permansson.App.FiniteStrategicWorld.v1"
RECEIPT = "Permansson.App.FiniteResidenceReceipt.v1"
PROFILE = "Permansson.App.TypedRationalJCS.v1"
TOKEN = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}")
UNSIGNED_RATIO = re.compile(r"(?:0|[1-9][0-9]*)(?:/[1-9][0-9]*)?")
MIB = 1 << 20
MAX_CELL_BITS = 8192
MAX_TOTAL_BITS = 14000


class Rejected(ValueError):
    """A specific input, resource or receipt failure returned by the CLI."""


def require(condition, reason):
    if not condition:
        raise Rejected(reason)


def canonical(obj):
    # Every declared field, label and ordered identifier in this profile is ASCII.
    return json.dumps(obj, allow_nan=False, ensure_ascii=False, separators=(",", ":"),
                      sort_keys=True).encode("utf-8")


def identity(kind, payload):
    digest = hashlib.sha256(canonical({"profile": PROFILE, "kind": kind, "payload": payload}))
    return {"profile": PROFILE, "sha256": digest.hexdigest()}


def keys(obj, *names):
    require(isinstance(obj, dict) and set(obj) == set(names), "unexpected fields")


def probability(text, bits=256, size=160, normalized=False):
    require(type(text) is str and len(text) <= size and UNSIGNED_RATIO.fullmatch(text), "invalid probability")
    # Bound component strings before Fraction performs any integer conversion.
    require(all(len(part) <= 4215 for part in text.split("/")), "rational component too long")
    value = Fraction(text)
    require(value <= 1 and max(value.numerator.bit_length(), value.denominator.bit_length()) <= bits,
            "probability outside supported range")
    if normalized:
        require(str(value) == text, "noncanonical receipt probability")
    return value


def labels(names):
    require(type(names) is list and 1 <= len(names) <= 6, "unsupported model dimension")
    require(all(type(n) is str and TOKEN.fullmatch(n) for n in names), "invalid identifier")
    require(len(set(names)) == len(names), "duplicate identifier")
    return tuple(names)


def support(rows, expected_keys, key_names, value_name):
    require(type(rows) is list and len(rows) == len(expected_keys), "incomplete model table")
    result = {}
    for row in rows:
        keys(row, *key_names, value_name)
        index = tuple(row[k] for k in key_names)
        require(all(type(k) is str for k in index) and index in expected_keys and index not in result,
                "unknown or duplicate model row")
        result[index] = row[value_name]
    return result


def distributions(raw, names):
    result = {}
    for k, weights in raw.items():
        keys(weights, *names)
        values = {name: probability(weights[name]) for name in names}
        require(sum(values.values()) == 1, "transition distribution must sum to one")
        result[k] = values
    return result


def table_rows(table, names, states):
    return [{**dict(zip(names, k)), "weights": {n: str(v) for n, v in table[k].items()}} for k in states]


@dataclass
class Problem:
    states: tuple
    strategic: tuple
    world: tuple
    allowed: dict
    physical: dict
    update: dict
    initial: tuple
    targets: tuple
    dangers: tuple
    mode: str
    deadline: int
    semantics: str
    dwell: int
    last_entry: int
    horizon: int
    statuses: tuple
    model_id: dict
    problem_id: dict

    def advance(self, status, joint_index, time):
        if status in ("failed", "success"):
            return status
        if self.mode == "avoid" and joint_index in self.dangers:
            return "failed"
        if joint_index not in self.targets:
            if time >= self.last_entry or (self.mode == "first_entry" and status != "search"):
                return "failed"
            return "search"
        if status == "search" and time > self.last_entry:
            return "failed"
        seen = 0 if status == "search" else int(status[4:])
        return "success" if seen == self.dwell else f"run:{seen + 1}"


def parse(request):
    keys(request, "format", "model", "mode", "deadline", "deadline_semantics", "dwell_transitions",
         "target", "danger", "initial_law")
    require(request["format"] == REQUEST, "unsupported request format")
    model = request["model"]
    keys(model, "format", "states", "feasible", "alpha", "P", "U")
    require(model["format"] == MODEL, "unsupported model format")
    inventory = model["states"]
    keys(inventory, "strategic", "world", "actions")
    strategic, world, actions = (labels(inventory[k]) for k in ("strategic", "world", "actions"))
    states = tuple(product(strategic, world))
    require(len(states) <= 8, "unsupported joint state dimension")
    allowed = support(model["feasible"], states, ("s", "x"), "actions")
    for state, available in allowed.items():
        group = labels(available)
        require(set(group) <= set(actions), "unknown feasible action")
        allowed[state] = tuple(a for a in actions if a in group)
    alpha = distributions(support(model["alpha"], states, ("s", "x"), "weights"), actions)
    for state, row in alpha.items():
        require(all(mass == 0 or a in allowed[state] for a, mass in row.items()), "infeasible alpha mass")
    moves = [(*state, a) for state in states for a in allowed[state]]
    updates = [(*move, x) for move in moves for x in world]
    physical = distributions(support(model["P"], moves, ("s", "x", "a"), "weights"), world)
    update = distributions(support(model["U"], updates, ("s", "x", "a", "xp"), "weights"), strategic)
    normalized = {
        "format": MODEL, "states": inventory,
        "feasible": [{"s": s, "x": x, "actions": allowed[s, x]} for s, x in states],
        "alpha": table_rows(alpha, ("s", "x"), states),
        "P": table_rows(physical, ("s", "x", "a"), moves),
        "U": table_rows(update, ("s", "x", "a", "xp"), updates),
    }
    model_id = identity("finite-strategic-world", normalized)
    mode, semantics = request["mode"], request["deadline_semantics"]
    require(mode in ("retryable", "first_entry", "avoid") and semantics in ("entry_by", "completion_by"),
            "unsupported residence mode")
    deadline, dwell = request["deadline"], request["dwell_transitions"]
    require(type(deadline) is int and 0 <= deadline <= 8 and type(dwell) is int and 0 <= dwell <= 4,
            "unsupported deadline or dwell")
    require(mode != "avoid" or semantics == "completion_by", "avoid requires completion_by")
    require(semantics != "completion_by" or dwell <= deadline, "insufficient completion horizon")
    latest = deadline if semantics == "entry_by" else deadline - dwell
    horizon = latest + dwell
    def subset(rows):
        require(type(rows) is list and len(rows) <= len(states), "invalid state set")
        indices = []
        for row in rows:
            keys(row, "strategic", "world")
            pair = (row["strategic"], row["world"])
            require(pair in states and states.index(pair) not in indices, "unknown or repeated joint state")
            indices.append(states.index(pair))
        return tuple(sorted(indices))
    targets, dangers = (subset(request[k]) for k in ("target", "danger"))
    require(targets and bool(dangers) == (mode == "avoid"), "invalid target or danger set")
    law = request["initial_law"]
    require(type(law) is list and len(law) == len(states), "incomplete initial law")
    initial = []
    for pair, item in zip(states, law):
        keys(item, "state", "mass")
        require(item["state"] == list(pair), "wrong initial state order")
        initial.append(probability(item["mass"]))
    require(sum(initial) == 1, "initial law must sum to one")
    problem_id = identity("finite-residence-monitor", {
        "model": model_id, "target": targets, "danger": dangers, "mode": mode, "deadline": deadline,
        "deadline_semantics": semantics, "dwell_transitions": dwell, "initial_law": law,
    })
    statuses = ("search", *(f"run:{t}" for t in range(1, dwell + 1)), "failed", "success")
    return Problem(states, strategic, world, allowed, physical, update, tuple(initial), targets, dangers,
                   mode, deadline, semantics, dwell, latest, horizon, statuses, model_id, problem_id)


def header(p):
    return {"format": RECEIPT, "problem_semantic_identity": p.problem_id, "model_semantic_identity": p.model_id,
            "joint_states": [{"strategic": s, "world": x} for s, x in p.states],
            "target_indices": list(p.targets), "danger_indices": list(p.dangers), "mode": p.mode,
            "deadline": p.deadline, "deadline_semantics": p.semantics, "dwell_transitions": p.dwell,
            "latest_entry": p.last_entry, "horizon": p.horizon, "monitor_states": list(p.statuses),
            "initial_law": [str(m) for m in p.initial],
            "policy_class": "fully_observed_time_and_monitor_deterministic_Markov", "physical_P_U_held_fixed": True,
            "danger_priority": "BEFORE_OR_AT_SUCCESS" if p.mode == "avoid" else "NOT_APPLICABLE",
            "through_horizon_risk": "NOT_EVALUATED", "lean_status": "NOT_EXECUTED",
            "empirical_identification": "NOT_IDENTIFIED", "scientific_claims_verified": False}


VALUES = "values_by_observation_time"
CHOICES = "chosen_actions_by_observation_time"
TIES = "argmax_actions_by_observation_time"
START = "initial_monitor_states"
BY_START = "probability_by_initial_state"
TOTAL = "optimal_success_probability"


def solve(request):
    p = parse(request)
    # Sparse positive atoms allow deterministic dynamics to bypass zero terms.
    atoms = {}
    for state in p.states:
        for action in p.allowed[state]:
            key = (*state, action)
            row = []
            for dest, (s_next, x_next) in enumerate(p.states):
                weight = p.physical[key][x_next] * p.update[*key, x_next][s_next]
                if weight:
                    row.append((dest, weight))
            atoms[key] = row
    receipt = header(p)
    for k in (VALUES, CHOICES, TIES):
        receipt[k] = [None] * (p.horizon + 1)
    following = {}
    for time in reversed(range(p.horizon + 1)):
        current = {}
        values, chosen, ties = [], [], []
        for i, state in enumerate(p.states):
            vrow, crow, arow = [], [], []
            for status in p.statuses:
                if time == p.horizon or status in ("failed", "success"):
                    best, winners = Fraction(status == "success"), []
                else:
                    scores = {a: sum(weight * following[dest, p.advance(status, dest, time + 1)]
                                     for dest, weight in atoms[*state, a]) for a in p.allowed[state]}
                    best = max(scores.values())
                    winners = [a for a, q in scores.items() if q == best]
                require(max(best.numerator.bit_length(), best.denominator.bit_length()) <= MAX_CELL_BITS,
                        "unsupported computed probability size")
                current[i, status] = best
                vrow.append(str(best))
                crow.append(winners[0] if winners else None)
                arow.append(winners)
            values.append(vrow)
            chosen.append(crow)
            ties.append(arow)
        receipt[VALUES][time], receipt[CHOICES][time], receipt[TIES][time] = values, chosen, ties
        following = current
    starting = [p.advance("search", i, 0) for i in range(len(p.states))]
    values = [following[i, st] for i, st in enumerate(starting)]
    total = sum(m * v for m, v in zip(p.initial, values))
    require(max(total.numerator.bit_length(), total.denominator.bit_length()) <= MAX_TOTAL_BITS,
            "unsupported aggregate probability size")
    receipt.update({START: starting, BY_START: [str(v) for v in values], TOTAL: str(total)})
    return receipt


def check(request, witness):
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
    state_index = {state: i for i, state in enumerate(p.states)}
    monitor_index = {status: j for j, status in enumerate(p.statuses)}
    # Independent conditional sums still cover every feasible action. For each
    # slice, next values depend on destination and monitor, never on origin.
    destinations = {xp: [(sp, state_index[sp, xp]) for sp in p.strategic] for xp in p.world}
    for t, band in enumerate(table):
        if t < p.horizon:
            successor = {
                st: [table[t + 1][dest][monitor_index[p.advance(st, dest, t + 1)]] for dest in range(width)]
                for st in p.statuses if st not in ("failed", "success")
            }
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
                values = successor[status]
                for a in p.allowed[state]:
                    move = (*state, a)
                    score = Fraction()
                    for xp, physical in p.physical[move].items():
                        if not physical:
                            continue
                        updates = p.update[*move, xp]
                        conditional = Fraction()
                        for sp, dest in destinations[xp]:
                            if updates[sp] and values[dest]:
                                conditional += updates[sp] * values[dest]
                        if conditional:
                            score += physical * conditional
                    require(score <= given, "a feasible action exceeds the claimed optimum")
                    if score == given:
                        reaching.append(a)
                require(action in reaching and declared == reaching, "optimizer witness or tie set invalid")
    first = [p.advance("search", i, 0) for i in range(width)]
    distribution = [table[0][i][monitor_index[st]] for i, st in enumerate(first)]
    total = sum(m * v for m, v in zip(p.initial, distribution))
    require(witness[START] == first and witness[BY_START] == [str(v) for v in distribution] and
            probability(witness[TOTAL], MAX_TOTAL_BITS, 8432, True) == total, "initial projection mismatch")
    return {"format": "Permansson.App.IndependentResidenceCheck.v1", "status": "PASS",
            "checked_states": width, "checked_monitor_states": columns, "checked_times": p.horizon + 1,
            "receipt_sha256": hashlib.sha256(canonical(witness)).hexdigest(),
            "proof_status": "NOT_EXECUTED", "claim_status": "FINITE_RESIDENCE_NUMERIC_ONLY"}


def read_json(path, cap):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as stream:
        require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "expected a regular file")
        raw = stream.read(cap + 1)
    require(len(raw) <= cap, "file too large")
    def unique(pairs):
        out = {}
        for k, v in pairs:
            require(k not in out, "duplicate JSON key")
            out[k] = v
        return out
    def refuse_number(value):
        raise Rejected("unexpected noninteger JSON number")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                      parse_float=refuse_number, parse_constant=refuse_number)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="operation", required=True)
    modes.add_parser("solve").add_argument("request")
    verifier = modes.add_parser("check")
    verifier.add_argument("request")
    verifier.add_argument("receipt")
    args = parser.parse_args()
    try:
        raw = read_json(args.request, MIB)
        result = solve(raw) if args.operation == "solve" else check(raw, read_json(args.receipt, 8 * MIB))
        print(canonical(result).decode())
    except (ValueError, OSError, RecursionError) as exc:
        print(f"residence: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
