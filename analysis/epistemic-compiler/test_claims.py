"""Exercise the local or installed analytical commands with native R00 input checks."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "research/contracts/examples"))
from finite_count import canonical, digest, example, wire, write_bundle


def claim_bundle(folder, schema, claim_id, context, statement, checker, observation, *, status="CHECKED_SCOPED",
                 input_count=2, assumptions=(), checker_source=None, model=None, target=None, operation_revision="1"):
    output = {"schema": "syneqis-analytical-claim/v1", "claim_id": claim_id,
              "scope": {"domain": "finite-count", "context": context}, "statement": statement}
    docs, blobs, _ = example(schema, output_bytes=512, output_value=canonical(output), status=status)

    def raw(data):
        value = digest(data, "sha256-raw-v1")
        blobs[value["hex"]] = data
        return value

    obs = raw(observation)
    source = raw(checker_source if checker_source is not None else f"Public finite-count demonstration {checker}".encode())
    request = docs["request"]
    request["input"]["digest"] = raw(canonical({"count": input_count}))
    policy = json.loads(blobs[request["policy"]["digest"]["hex"]])
    if model is not None:
        policy["model"]["digest"] = raw(model)
    if target is not None:
        request["target"]["digest"] = raw(target)
        for key in ("report", "receipt"):
            docs[key]["target"] = request["target"]["digest"]
        docs["result"]["target_digest"] = request["target"]["digest"]
    policy.update(declared_input=request["input"], assumptions=list(assumptions),
                  operation_revision=operation_revision)
    request["policy"]["digest"] = raw(canonical(policy))
    input_pin = request["input"]["digest"]
    docs["catalogue"]["entries"][0].update(checker=checker, checker_source=source,
                                            operation_revision=operation_revision)
    docs["result"].update(checker_release=checker, receipt_refs=["sha256:" + obs["hex"]],
                          input_digest=input_pin, assumptions=list(assumptions))
    result_digest = wire(docs["result"])
    catalogue_digest = wire(docs["catalogue"])
    docs["report"].update(checker=checker, checker_source=source, observation=obs,
                          result=result_digest, catalogue=catalogue_digest, input=input_pin,
                          request=wire(request), policy=request["policy"]["digest"])
    report_digest = raw(canonical(docs["report"]))
    docs["receipt"].update(checker_revision=checker, result=result_digest, input=input_pin)
    docs["receipt"]["report"].update(source=checker, revision=source["hex"], digest=report_digest)
    write_bundle(folder, docs, blobs)
    return [folder, catalogue_digest["hex"], report_digest["hex"]], result_digest["hex"], obs["hex"]


def run(command, *args, error=None):
    result = subprocess.run([*command, *args], capture_output=True, text=True, timeout=30)
    if error is not None:
        assert result.returncode == 1 and not result.stdout and error in result.stderr, result
        return
    assert result.returncode == 0 and not result.stderr, result
    return json.loads(result.stdout)


def check(compose, project, schema, root):
    samples = ("first", "second")
    count_by_length = len(samples)
    count_by_iteration = sum(1 for _ in samples)
    assert count_by_length == count_by_iteration == 2
    observation = b"The fixed synthetic sample consists of first and second."
    alpha, alpha_pin, observation_pin = claim_bundle(root / "alpha", schema, "alpha", "shared",
        f"The length check counted {count_by_length} entries.", "length-checker", observation)
    beta, beta_pin, _ = claim_bundle(root / "beta", schema, "beta", "shared",
        f"The iteration check counted {count_by_iteration} entries.", "iteration-checker", observation)
    revised, _, _ = claim_bundle(root / "revised-alpha", schema, "alpha", "shared",
        "The revised length report counted two entries.", "length-checker", observation)
    scoped, _, _ = claim_bundle(root / "narrow-alpha", schema, "alpha", "narrow",
        "The same observation was counted in the narrow context.", "length-checker", observation)
    wrong_observation, _, _ = claim_bundle(root / "different-observation", schema, "alpha", "narrow",
        "A different fixture was counted.", "length-checker", b"Different synthetic observation")
    incomplete, _, _ = claim_bundle(root / "incomplete", schema, "alpha", "shared",
        "The revised length check has an incomplete report.", "length-checker", observation, status="INCOMPLETE")
    plan = root / "plan.json"
    requirements = [{"claim_id": claim, "result_wire": pin} for claim, pin in (("alpha", alpha_pin), ("beta", beta_pin))]
    plan.write_bytes(canonical({"schema": "syneqis-aec-plan/v1", "scope": {"domain": "finite-count", "context": "shared"},
        "conclusions": [{"id": "both-checks-current", "requires": requirements},
                        {"id": "iteration-check-current", "requires": requirements[1:]}]}))

    def compose_with(premise):
        result = run(compose, "--plan", plan, "--premise", "alpha", *premise, "--premise", "beta", *beta)
        return result["premises"], result["conclusions"]

    premises, conclusions = compose_with(alpha)
    assert all(row["status"] == "SUPPORTED" for row in conclusions)
    assert premises["alpha"]["claim"]["checker_source_raw"] != premises["beta"]["claim"]["checker_source_raw"]
    for substituted, reason in ((revised, "DIFFERENT_VERSION"), (scoped, "DIFFERENT_SCOPE"),
                                (beta, "DIFFERENT_CLAIM"), ([*alpha[:2], "0" * 64], "R00_REJECTED"),
                                (incomplete, "R00_NOT_CHECKED_SCOPED")):
        substituted_premises, outcomes = compose_with(substituted)
        assert outcomes[0]["status"] == "UNSUPPORTED" and outcomes[0]["unsupported_premises"] == {"alpha": reason}
        assert outcomes[1] == conclusions[1]
        assert ("claim" in substituted_premises["alpha"]) == (reason == "DIFFERENT_VERSION")
    missing = run(compose, "--plan", plan, "--premise", "beta", *beta)
    assert missing["conclusions"][0]["unsupported_premises"] == {"alpha": "MISSING"}

    # v2 pins the complete R00 evidence behind each observed result.
    required = [{k: v for k, v in premises[x]["claim"].items() if k not in ("scope", "statement")}
                for x in ("alpha", "beta")]
    graph = {"schema": "syneqis-aec-plan/v2", "scope": premises["alpha"]["claim"]["scope"],
             "audience": "internal", "conclusions": [{"id": "both", "requires": required},
             {"id": "same-basis", "requires": required}, {"id": "second", "requires": required[1:]}]}
    plan.write_bytes(canonical(graph))
    plan_pin = hashlib.sha256(plan.read_bytes()).hexdigest()
    run(compose, "--plan", plan, error="detached plan digest")
    run(compose, "--plan", plan, "--plan-sha256", "0" * 64, error="retained digest")

    def reviewed(submission, *flags, pin=plan_pin):
        return run(compose, "--plan", plan, "--plan-sha256", pin, "--premise", "alpha", *submission,
                   "--premise", "beta", *beta, *flags)

    cold = reviewed(alpha)
    assert cold["detached_pin_checked"] and cold["plan_sha256"] == plan_pin
    assert cold["unique_conjunctions"] == 2 and cold["current_reliance"] == "NOT_ASSESSED"
    first, alias, second = cold["conclusions"]
    assert alias["conjunction_sha256"] == first["conjunction_sha256"]
    assert all(x["status"] == "SUPPORTED" for x in cold["conclusions"])
    for key, field in (("checker_source", "checker_source_raw"), ("model", "model_raw")):
        changed, original_result, _ = claim_bundle(root / key, schema, "alpha", "shared",
            premises["alpha"]["claim"]["statement"], "length-checker", observation, **{key: b"revised"})
        assert original_result == alpha_pin
        result = reviewed(changed)
        assert field in result["premises"]["alpha"]["changed"]
        assert [x["status"] for x in result["conclusions"]] == ["UNSUPPORTED", "UNSUPPORTED", "SUPPORTED"]
        assert result["conclusions"][2] == second
    withheld = reviewed(alpha, "--withdrawn", "alpha")
    assert withheld["premise_nodes"] == cold["premise_nodes"]
    assert [x["status"] for x in withheld["conclusions"]] == ["UNSUPPORTED", "UNSUPPORTED", "SUPPORTED"]
    method = ([Path(compose[0]).with_name("syneqis-method-review")] if len(compose) == 1
              else [sys.executable, "-B", HERE.parent / "method_review.py"])
    held = root / "held.json"
    held.write_bytes(canonical(withheld))
    summary = run(method, "--record", held, hashlib.sha256(held.read_bytes()).hexdigest())
    assert summary["records"][0]["conclusions"][0]["withdrawn"] == ["alpha"]
    assert summary["records"][0]["status"] == "PREMISE_GAPS"
    assert reviewed(alpha) == cold
    # Replay prior evidence independently. A later plan may affect one rule even
    # when each of the new plan's individual requirements is satisfied.
    previous = root / "previous.json"
    previous.write_bytes(plan.read_bytes())
    prior = ["--previous-plan", previous, plan_pin, "--previous-premise", "alpha", *alpha,
             "--previous-premise", "beta", *beta]
    run(compose, "--plan", plan, "--plan-sha256", plan_pin, "--replay-study", error="require --previous-plan")
    run(compose, "--plan", plan, "--plan-sha256", plan_pin, "--previous-plan", previous,
        "0" * 64, error="retained digest")

    def replay(submission, *flags):
        revision = reviewed(submission, *prior, *flags, "--replay-study",
                            pin=hashlib.sha256(plan.read_bytes()).hexdigest())
        assert revision["authority"] == "NONE" and revision["current_reliance"] == "NOT_ASSESSED"
        assert revision["previous"] == cold
        samples = revision["replay_study"]
        assert samples["uncached"]["hits"] == 0
        assert samples["warm"]["hits"] >= samples["cold"]["hits"]
        assert len({v["report_bytes"] for v in samples.values()}) == 1
        for row in samples.values():
            assert row["verification_ns"] > 0 and row["construction_ns"] > 0
            assert row["premise_checks"] == 2 and row["built"] + row["hits"] == 3
        assert all(samples[k]["peak_python_bytes"] > 0 for k in ("uncached", "cold", "warm"))
        return revision, {row["id"]: row for row in revision["changes"]}

    stable, rows = replay(alpha)
    assert stable["current"] == cold and all(row["action"] == "UNCHANGED" for row in rows.values())
    assert [stable["replay_study"][k]["hits"] for k in ("cold", "warm", "after_previous")] == [1, 3, 3]
    assert stable["replay_study"]["cold"]["seeded_hits"] == 0
    assert stable["replay_study"]["after_previous"]["seeded_hits"] == 3
    print("AEC bounded replay", json.dumps(stable["replay_study"], sort_keys=True))

    # A cached digest is untrusted even though this process built the graph.
    compiler = runpy.run_path(str(compose[0] if len(compose) == 1 else HERE / "compose.py"))
    checker = Path(compose[0]).with_name("syneqis-research-check") if len(compose) == 1 else compose[-1]
    review = (*compiler["read_plan"](previous, plan_pin), [["alpha", *alpha], ["beta", *beta]], [])
    nodes = {}
    assert compiler["compose"](checker, *review, nodes=nodes) == cold
    nodes[next(iter(nodes))] = "0" * 64
    try:
        compiler["compose"](checker, *review, nodes=nodes)
    except ValueError as error:
        assert "Dependency replay mismatch" in str(error)
    else:
        raise AssertionError("Corrupt dependency hit was accepted")
    revision, rows = replay(alpha, "--withdrawn", "alpha")
    assert revision["current"] == withheld and revision["replay_study"]["after_previous"]["hits"] == 3
    assert rows["both"]["reasons"] == ["withdrawal"] and rows["second"]["action"] == "UNCHANGED"
    restored = reviewed(alpha, *prior, "--previous-withdrawn", "alpha")
    assert restored["previous"] == withheld and restored["current"] == cold
    assert restored["changes"][0]["action"] == "REOPEN_REQUIRED"

    for key, kwargs, field in (("parent", {"input_count": 3}, "input_raw"),
                               ("policy", {"operation_revision": "2"}, "policy_raw"),
                               ("attribution", {"checker_source": b"Other checker"}, "checker_source_raw")):
        replacement, pin, _ = claim_bundle(root / key, schema, "alpha", "shared",
            premises["alpha"]["claim"]["statement"], "length-checker", observation, **kwargs)
        if key != "parent":
            assert pin == alpha_pin
        revision, rows = replay(replacement)
        assert field in revision["current"]["premises"]["alpha"]["changed"]
        assert revision["replay_study"]["after_previous"]["hits"] == 1
        assert rows["second"]["action"] == "UNCHANGED"
        for name in ("both", "same-basis"):
            assert rows[name]["action"] == "REOPEN_REQUIRED" and rows[name]["reasons"] == ["observation/alpha"]

    # Accept a newly pinned checker for alpha. The old and revised plan both
    # have full support but only consumers of alpha need review.
    original = required[0]
    updated = revision["current"]["premises"]["alpha"]["claim"]
    required[0] = {key: updated[key] for key in original}
    plan.write_bytes(canonical(graph))
    revision, rows = replay(replacement)
    assert all(row["status"] == "SUPPORTED" for row in revision["current"]["conclusions"])
    assert rows["both"]["reasons"] == ["requirement/alpha", "observation/alpha"]
    assert rows["second"]["action"] == "UNCHANGED"
    required[0] = original

    # Revise a single conjunction, including a reordering of the same parents.
    for needs in (required[1:], required[::-1]):
        graph["conclusions"][0]["requires"] = needs
        plan.write_bytes(canonical(graph))
        revision, rows = replay(alpha)
        assert revision["current"]["plan_sha256"] != plan_pin
        assert revision["previous"]["plan_sha256"] == plan_pin
        assert all(row["status"] == "SUPPORTED" for row in revision["current"]["conclusions"])
        assert rows["both"]["action"] == "REOPEN_REQUIRED" and rows["both"]["reasons"] == ["required_parents"]
        assert rows["both"]["previous_parents"] == ["alpha", "beta"]
        assert rows["both"]["current_parents"] == [item["claim_id"] for item in needs]
        assert rows["second"]["action"] == rows["same-basis"]["action"] == "UNCHANGED"
    graph["conclusions"][0]["requires"] = required
    graph["conclusions"][0]["id"] = "new-conclusion"
    plan.write_bytes(canonical(graph))
    revision = reviewed(alpha, *prior, pin=hashlib.sha256(plan.read_bytes()).hexdigest())
    assert {row["id"]: row["action"] for row in revision["changes"]} == {
        "both": "REMOVED", "new-conclusion": "ADDED", "second": "UNCHANGED", "same-basis": "UNCHANGED"}
    graph["conclusions"][0]["id"] = "both"
    plan.write_bytes(b"  " + previous.read_bytes())
    revision = reviewed(alpha, *prior, pin=hashlib.sha256(plan.read_bytes()).hexdigest())
    assert all(row["action"] == "UNCHANGED" for row in revision["changes"])
    assert revision["current"]["plan_sha256"] != plan_pin

    graph["audience"] = "external"
    plan.write_bytes(canonical(graph))
    other = reviewed(alpha, pin=hashlib.sha256(plan.read_bytes()).hexdigest())
    assert other["conclusions"][0]["conjunction_sha256"] != first["conjunction_sha256"]

    revision, rows = replay(alpha)
    assert revision["current"] == other and all(row["reasons"] == ["audience"] for row in rows.values())
    assert revision["replay_study"]["after_previous"]["seeded_hits"] == 0
    result = run(project, "--observation", observation_pin, "--claim", *alpha, "--claim", *scoped)
    assert [claim["scope"]["context"] for claim in result["claims"]] == ["narrow", "shared"]
    assert {claim["observation_raw"] for claim in result["claims"]} == {observation_pin}
    assert len({claim["result_wire"] for claim in result["claims"]}) == 2
    run(project, "--observation", observation_pin, "--claim", *alpha, "--claim", *beta,
        error="same observation scope")
    run(project, "--observation", observation_pin, "--claim", *alpha, "--claim", *wrong_observation,
        error="different R00 observation")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--schema", required=True, type=Path)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--checker", type=Path)
    group.add_argument("--install", type=Path)
    args = parser.parse_args()
    if args.install:
        binaries = args.install.resolve() / "bin"
        compose, project = [[binaries / name] for name in ("syneqis-epistemic-compiler", "syneqis-observer-logic")]
    else:
        common = ["--checker", args.checker.resolve()]
        compose = [sys.executable, "-B", HERE / "compose.py", *common]
        project = [sys.executable, "-B", HERE.parent / "observer-logic/project.py", *common]
    with tempfile.TemporaryDirectory() as path:
        check(compose, project, args.schema.read_bytes(), Path(path))
    print("R02 AEC and OOL preserved checked provenance, targeted invalidation and distinct observation scopes.")


if __name__ == "__main__":
    main()
