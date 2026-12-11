"""Exercise a revised synthetic observation through the native R00 checker."""

import argparse
import hashlib
from pathlib import Path
import sys
import tempfile


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "epistemic-compiler"))
from test_claims import canonical, claim_bundle, run


def check(command, schema, root):
    scope = {"domain": "finite-count", "context": "shared"}

    def observation(folder, name, metric, value, revision=1, supersedes=None, context="shared"):
        raw = canonical({"schema": "syneqis-mcm-observation/v1", "scope": {**scope, "context": context},
                         "observation_id": name, "metric": metric, "value": value,
                         "revision": revision, "supersedes": supersedes})
        bundle, _, pin = claim_bundle(root / folder, schema, name, context,
                                       "The checked observation contains the local capacity count.", "local-count", raw)
        return [name, *bundle], pin

    pending, first_pin = observation("first", "pending", "pending-items", 4)
    arrivals, _ = observation("arrivals", "arrivals", "arrival-count", 8)
    revised, current_pin = observation("revised", "pending", "pending-items", 14, 2, first_pin)
    stable, _ = observation("stable", "pending", "pending-items", 6, 2, first_pin)
    wrong_parent, _ = observation("wrong-parent", "pending", "pending-items", 14, 2, "0" * 64)
    wrong_scope, _ = observation("different-scope", "pending", "pending-items", 14, 2, first_pin, "foreign")
    raw_policy = canonical({"schema": "syneqis-mcm-capacity-policy/v1", "scope": scope, "conditions": [
        {"observation_id": "pending", "metric": "pending-items", "operator": "at-least", "threshold": 10},
        {"observation_id": "arrivals", "metric": "arrival-count", "operator": "at-most", "threshold": 8},
    ]})
    policy_path = root / "policy.json"
    policy_path.write_bytes(raw_policy)
    pin = hashlib.sha256(raw_policy).hexdigest()
    args = ["--policy", policy_path, "--policy-sha256", pin, "--previous", *pending, "--previous", *arrivals]
    result = run(command, *args, "--revision", *revised)
    assert result["condition_changes"] == ["pending"] and result["recommendation_changed"]
    before, after = result["previous"], result["current"]
    assert before["recommendation"] == "CONTINUE_LOCAL_OBSERVATION" and after["recommendation"] == "REVIEW_LOCAL_CAPACITY"
    assert before["conditions"]["arrivals"] == after["conditions"]["arrivals"]
    for cut, expected in ((before, first_pin), (after, current_pin)):
        evidence = cut["conditions"]["pending"]["evidence"]
        assert evidence["r00"]["observation_raw"] == expected and evidence["r00"]["scope"] == scope
        assert hashlib.sha256(canonical(evidence["observation"])).hexdigest() == expected
    result = run(command, *args, "--revision", *stable)
    assert result["revised_observations"] == ["pending"] and result["condition_changes"] == []
    assert not result["recommendation_changed"]
    run(command, *args, "--revision", *wrong_parent, error="does not extend the previous checked observation")
    run(command, *args, "--revision", *wrong_scope, error="different identity or scope")
    run(command, *args[:3], "0" * 64, *args[4:], "--revision", *revised, error="does not match")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--schema", required=True, type=Path)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--checker", type=Path)
    group.add_argument("--install", type=Path)
    args = parser.parse_args()
    if args.install:
        command = [args.install.resolve() / "bin/syneqis-local-diagnostic"]
    else:
        command = [sys.executable, "-B", HERE / "diagnose.py", "--checker", args.checker.resolve()]
    with tempfile.TemporaryDirectory() as path:
        check(command, args.schema.read_bytes(), Path(path))
    print("R02 MCM traced changed and unchanged recommendations to exact scoped, checked observations.")


if __name__ == "__main__":
    main()
