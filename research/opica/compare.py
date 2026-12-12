#!/usr/bin/env python3
"""Compare two source-distinct R00 checks, retaining each input and assumption."""

import argparse
import json
from pathlib import Path
import subprocess
import sys


SCRIPT = Path(__file__)
HERE = SCRIPT.resolve().parent
SHARED = HERE.parent / "share/syneqis/analysis" if HERE.name == "bin" else HERE.parents[1] / "analysis"
sys.dont_write_bytecode = True
sys.path.insert(0, str(SHARED))
from checked_claims import checker_argument, closed, commitment, digest, identifier, load_claim, raw_digest, read, scope


def review(checker, submission, context, claim_id, observation):
    claim = load_claim(checker, *submission)
    if claim["scope"] != context or claim["claim_id"] != claim_id or claim["observation_raw"] != observation:
        raise ValueError("Checked claim has a different scope, identity or observation")
    bundle = Path(submission[0])
    report = read(bundle / "report.json", claim["report_raw"])
    request = read(bundle / "request.json")
    if commitment(request) != claim["request_wire"]:
        raise ValueError("R00 request differs from the checked request")
    policy_pin = raw_digest(report["policy"])
    policy = closed(read(bundle / "payloads" / policy_pin, policy_pin),
                    ("type", "model", "operation_revision", "declared_input", "assumptions"))
    input_pin = raw_digest(report["input"])
    if raw_digest(policy["declared_input"]["digest"]) != input_pin:
        raise ValueError("Policy names a different checked input")
    return {"claim": claim, "checker": report["checker"], "input_raw": input_pin,
            "input": policy["declared_input"], "target_raw": raw_digest(report["target"]),
            "operation": request["operation"], "service": request["service"],
            "service_release": request["revision"], "target": request["target"],
            "operation_revision": policy["operation_revision"], "model": policy["model"],
            "policy_raw": policy_pin, "assumptions": policy["assumptions"]}


def compare(checker, context, claim_id, observation, submissions):
    if len(submissions) != 2:
        raise ValueError("Expected exactly two scoped checker submissions")
    context, claim_id, observation = scope(context), identifier(claim_id), digest(observation)
    left, right = (review(checker, item, context, claim_id, observation) for item in submissions)
    if left["claim"]["checker_source_raw"] == right["claim"]["checker_source_raw"]:
        raise ValueError("The two checks have the same committed checker source")
    if left["checker"] == right["checker"]:
        raise ValueError("The two checks identify the same checker")
    dimensions = ("service", "service_release", "operation", "operation_revision",
                  "target", "model", "input", "assumptions")
    matches = {f"same_{key}": left[key] == right[key] for key in dimensions}
    differences = [key for key in dimensions if not matches[f"same_{key}"]]
    same_statement = left["claim"]["statement"] == right["claim"]["statement"]
    relation = "INCOMPARABLE" if differences else "AGREE" if same_statement else "DISAGREE"
    return {"schema": "syneqis-opica-comparison/v1", "scope": context,
            "claim_id": claim_id, "observation_raw": observation, "checks": [left, right],
            "same_statement": same_statement, **matches, "different_basis": differences,
            "relation": relation, "independent_custody": "NOT_VERIFIED"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    checker_argument(parser, SCRIPT)
    parser.add_argument("--scope", required=True, nargs=2, metavar=("DOMAIN", "CONTEXT"))
    parser.add_argument("--claim-id", required=True)
    parser.add_argument("--observation", required=True, metavar="SHA256")
    parser.add_argument("--check", action="append", nargs=3, default=[], metavar=("BUNDLE", "CATALOGUE_WIRE", "REPORT_RAW"))
    args = parser.parse_args()
    try:
        context = dict(zip(("domain", "context"), args.scope))
        result = compare(args.checker, context, args.claim_id, args.observation, args.check)
        print(json.dumps(result, sort_keys=True))
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
