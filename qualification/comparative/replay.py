#!/usr/bin/env python3
"""Replay the comparison CLI against public literals and input substitution controls."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
PINS = {
    "protocol": "1095889e2471a7d0eb6ee508fb9397592a50471fcdfa9a287015c26dc9a5aa7f",
    "expected": "9196413a66bc801a0058e881fb6c997b22ef315959d05da4609f9766e41cfcc1",
    "baseline": "7f7cba2c0d1545c2fe1679484263dd12d044382264e51d36cb94724a67798b64",
    "candidate": "26b39e1a8e75307102a59c9197b0c9d48c5ec5e50686fdc6a7005c159fa0d736",
    "adverse": "6cf284804b92a1fa77c60f9e99fe9046cba27d899aa6c05a682f53f09b6c0e05",
}


def require(condition, label):
    if not condition:
        raise ValueError(label)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def run(cli, directory, docs, *, code=0, pinned=None):
    command = [cli]
    for name in PINS:
        value = docs[name]
        data = value if isinstance(value, bytes) else encode(value)
        target = directory / (name + ".json")
        target.write_bytes(data)
        pin = (pinned or {}).get(name, sha(data))
        command.extend(["--" + name, target, "--" + name + "-sha256", pin])
    result = subprocess.run(command, capture_output=True, timeout=10)
    require(result.returncode == code,
            f"unexpected status {result.returncode} wanted {code}: {result.stderr!r}")
    if code == 20:
        require(not result.stdout, "invalid comparison emitted a report")
        return result.stderr.decode().strip()
    require(not result.stderr, "unexpected comparison diagnostic")
    return json.loads(result.stdout)


def verify_document(cli, directory, fixture):
    original = run(cli, directory, fixture, pinned=PINS)
    require(original == run(cli, directory, fixture, pinned=PINS), "deterministic replay")
    require(original["protocol_sha256"] == PINS["protocol"]
            and original["expected_sha256"] == PINS["expected"]
            and original["evaluator_sha256"] == sha(cli.read_bytes())
            and original["qualification"] == "REQUIRES_INDEPENDENT_ACCEPTANCE",
            "qualification and source pins")
    lanes = original["lanes"]
    baseline, candidate, adverse = (lanes[role] for role in ("baseline", "candidate", "adverse"))
    require(baseline["result"] == "FALSE_SUPPORT_RECORDED" and baseline["mandatory_false_support"] == 1
            and baseline["by_split"]["HELD_OUT"]["worker_failure"] == 1, "baseline adverse evidence")
    require(adverse["by_split"]["HELD_OUT"]["false_support"] == 6
            and adverse["mandatory_false_support"] == 5, "weak adverse method")
    require(candidate["by_split"]["HELD_OUT"] == {
        "denominator": 7, "observed": 5, "matched": 4, "mismatch": 1,
        "not_observed": 2, "not_reported": 1, "observed_abstained": 1, "observed_unknown": 1,
        "budget_exhausted": 1, "worker_failure": 0, "false_support": 0,
        "expected_non_support": 6, "work": 5,
    }, "fixed held-out candidate denominator and outcomes")
    require(candidate["by_split"]["DEVELOPMENT"]["denominator"] == 1
            and candidate["by_domain"]["HELD_OUT"]["evidence"]["matched"] == 2
            and candidate["by_domain"]["HELD_OUT"]["routing"]["not_observed"] == 2,
            "development and each domain denominator")
    require(original["paired"]["by_split"]["HELD_OUT"] == {
        "denominator": 7, "both_matched": 2, "baseline_only_matched": 1, "candidate_only_matched": 1,
        "both_mismatch": 0, "unpaired": 3,
    }, "paired comparison")
    rows = candidate["rows"]
    require(rows["held-unknown"]["comparison"] == "NOT_OBSERVED"
            and rows["held-unknown"]["observation_state"] == "BUDGET_EXHAUSTED"
            and rows["held-unknown"]["mandatory_countermodel"] == "NOT_TESTABLE"
            and rows["held-withheld"]["observation_sha256"] is None
            and rows["held-unresolved"]["comparison"] == "MATCHED"
            and rows["held-unresolved"]["outcome"] == "UNKNOWN", "unknown versus no observation")
    require(all("expected" not in row for row in rows.values()), "reference labels disclosed in report")
    observed = json.loads(fixture["candidate"])["rows"][1]
    require(rows["held-missing"]["observation_sha256"] == sha(encode(observed))
            and candidate["observations_sha256"] == PINS["candidate"]
            and rows["held-missing"]["case_input_sha256"] == observed["input_sha256"],
            "bound observation row")


def refusal(cli, directory, docs, document, edit, reason, *, pinned=None):
    changed = dict(docs)
    changed[document] = json.loads(changed[document])
    edit(changed[document])
    require(run(cli, directory, changed, code=20, pinned=pinned) == reason, reason)


def verify_refusals(cli, directory, docs):
    refusal(cli, directory, docs, "expected", lambda value: value["labels"].pop(),
            "FILE_PIN_MISMATCH", pinned={"expected": PINS["expected"]})
    refusal(cli, directory, docs, "candidate", lambda value: value["rows"][0].update(outcome="MISSING"),
            "FILE_PIN_MISMATCH", pinned={"candidate": PINS["candidate"]})
    refusal(cli, directory, docs, "expected", lambda value: value["labels"].pop(), "LABEL_INVENTORY")
    refusal(cli, directory, docs, "expected", lambda value: value["labels"][1].update(outcome="SUPPORTED"),
            "COUNTERMODEL_EXPECTED_SUPPORT")
    refusal(cli, directory, docs, "candidate", lambda value: value["method"].update(revision="substitution"),
            "METHOD_MISMATCH")
    refusal(cli, directory, docs, "candidate", lambda value: value["rows"][1].update(input_sha256="1"*64),
            "CASE_PIN_MISMATCH")
    refusal(cli, directory, docs, "candidate", lambda value: value["rows"].append(value["rows"][1]),
            "OBSERVATION_INVENTORY")
    refusal(cli, directory, docs, "candidate", lambda value: value["rows"][1].update(case="foreign-case"),
            "OBSERVATION_INVENTORY")
    refusal(cli, directory, docs, "candidate", lambda value: value["rows"][4].update(outcome="UNKNOWN"),
            "UNOBSERVED_OUTCOME")
    refusal(cli, directory, docs, "candidate", lambda value: value["rows"][0].update(work=24),
            "COMMON_BUDGET_EXCEEDED")
    refusal(cli, directory, docs, "protocol", lambda value: value["cases"][1].update(family="dev-family"),
            "FAMILY_SPLIT_LEAK")
    refusal(cli, directory, docs, "protocol",
            lambda value: value["cases"][1].update(input_sha256=value["cases"][0]["input_sha256"]),
            "INPUT_FAMILY_SUBSTITUTION")
    refusal(cli, directory, docs, "protocol",
            lambda value: value["cases"].append(dict(value["cases"][1], case="held-missing-copy")),
            "DUPLICATE_INPUT")
    refusal(cli, directory, docs, "expected", lambda value: value.update(protocol_sha256="7"*64),
            "PROTOCOL_PIN_MISMATCH")


def verify_complete(cli, directory, docs):
    complete = dict(docs)
    complete["candidate"] = json.loads(complete["candidate"])
    rows = complete["candidate"]["rows"]
    rows[2].update(outcome="SUPPORTED")
    rows[4].update(state="OBSERVED", outcome="UNKNOWN", work=1)
    rows.append({
        "case": "held-withheld", "state": "OBSERVED", "outcome": "WITHHELD", "work": 1,
        "input_sha256": json.loads(complete["protocol"])["cases"][5]["input_sha256"],
    })
    report = run(cli, directory, complete)
    candidate = report["lanes"]["candidate"]
    require(candidate["result"] == "MET_DECLARED_SCORING_CRITERIA"
            and candidate["by_split"]["HELD_OUT"]["matched"] == 7,
            "complete explicit labels")
    incomplete = dict(docs)
    incomplete["candidate"] = json.loads(incomplete["candidate"])
    incomplete["candidate"]["rows"][1].update(outcome="SUPPORTED")
    report = run(cli, directory, incomplete)
    require(report["lanes"]["candidate"]["result"] == "FALSE_SUPPORT_RECORDED"
            and report["lanes"]["candidate"]["by_split"]["HELD_OUT"]["not_observed"] == 2,
            "missing data does not conceal observed adverse evidence")


def main():
    cli = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "score.py"
    fixture = {name: (ROOT / "examples" / (name + ".json")).read_bytes() for name in PINS}
    require({name: sha(raw) for name, raw in fixture.items()} == PINS, "public regression pins")
    with tempfile.TemporaryDirectory() as work:
        directory = Path(work)
        verify_document(cli, directory, fixture)
        verify_refusals(cli, directory, fixture)
        verify_complete(cli, directory, fixture)
    print("R06 replay passed paired and per-domain counts, missingness, false support and pinned-input controls")


if __name__ == "__main__":
    main()
