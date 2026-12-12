"""Finite source study of residence under a shared deterministic observation channel."""

from fractions import Fraction
import json
from pathlib import Path
import sys

import residence as r

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ffbbp"))
import finite_observation as ff


def histories(request, actions):
    """Propagate an open-loop action sequence, without conditioning on a hidden state."""
    p = r.parse(request)
    if len(actions) != p.horizon:
        raise ValueError("A fixed action is required at every transition")
    paths = [((i,), p.advance("search", i, 0), mass) for i, mass in enumerate(p.initial) if mass]
    for time, action in enumerate(actions, 1):
        after = []
        for path, status, mass in paths:
            state = p.states[path[-1]]
            if action not in p.allowed[state]:
                raise ValueError("Action unavailable in a reachable state")
            move = (*state, action)
            for i, (sp, xp) in enumerate(p.states):
                weight = mass * p.physical[move][xp] * p.update[*move, xp][sp]
                if weight:
                    after.append((path + (i,), p.advance(status, i, time), weight))
                    if len(after) > 256:
                        raise ValueError("Finite history bound exceeded")
        paths = after
    if sum(mass for _, _, mass in paths) != 1:
        raise ValueError("History probabilities do not sum to one")
    return p, paths


def compare(request, actions, channel, observations):
    p, paths = histories(request, actions)
    if set(channel) != set(p.states) or not all(ff.valid_label(v) for v in channel.values()):
        raise ValueError("One observation per joint state is required")
    if not observations:
        return {"status": "UNOBSERVED", "probability": None}
    # Each observation identifies a full visible trace, never a hidden-state key.
    traces = [tuple(channel[p.states[i]] for i in path) for path, _, _ in paths]
    labels = {trace: f"v{i}" for i, trace in enumerate(sorted(set(traces)))}
    rows = [{"id": f"h{i}", "visible": labels[traces[i]],
             "answer": "success" if status == "success" else "failure"}
            for i, (_, status, _) in enumerate(paths)]
    result = ff.identify({"channel": "fixed", "histories": rows,
                          "observations": [labels.get(trace, "absent") for trace in observations]})
    # Independently condition exact physical masses on every disclosed trace.
    compatible = [(status, mass) for path, status, mass in paths
                  if all(tuple(channel[p.states[i]] for i in path) == obs for obs in observations)]
    total = sum((mass for _, mass in compatible), Fraction())
    success = sum((mass for status, mass in compatible if status == "success"), Fraction())
    answer = ("success" if success else "failure") if total and success in (0, total) else None
    status = "INCONSISTENT" if not total else "DETERMINED" if answer else "AMBIGUOUS"
    if (result["status"], result["answer"], int(result["compatible_histories"])) != (status, answer, len(compatible)):
        raise ValueError("Disclosure classification disagrees with exact conditioning")
    return {"status": status, "probability": str(success / total) if total else None,
            "answer": answer, "compatible": len(compatible)}


if __name__ == "__main__":
    sample = json.loads(Path(__file__).with_name("examples").joinpath("residence.json").read_bytes())
    visible = {state: state[1] for state in r.parse(sample).states}
    print(json.dumps(compare(sample, ["sample"], visible, [("dark", "window")]), sort_keys=True))
