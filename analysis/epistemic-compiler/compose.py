#!/usr/bin/env python3
"""Evaluate named conjunctions of independently committed, scoped R00 claims."""

import argparse
import json
from pathlib import Path
import subprocess
import sys


SCRIPT = Path(__file__)
HERE = SCRIPT.resolve().parent
SHARED = HERE.parent / "share/syneqis/analysis" if HERE.name == "bin" else HERE.parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(SHARED))
from checked_claims import checker_argument, closed, digest, identifier, load_claim, read, RejectedClaim, scope


def read_plan(path):
    value = closed(read(path), ("schema", "scope", "conclusions"))
    if value["schema"] != "syneqis-aec-plan/v1":
        raise ValueError("Unknown composition plan schema")
    context = scope(value["scope"])
    conclusions = {}
    versions = {}
    if not isinstance(value["conclusions"], list) or not 1 <= len(value["conclusions"]) <= 64:
        raise ValueError("Expected one to 64 conclusions")
    for row in value["conclusions"]:
        row = closed(row, ("id", "requires"))
        name = identifier(row["id"])
        requirements = row["requires"]
        if name in conclusions or not isinstance(requirements, list) or not 1 <= len(requirements) <= 64:
            raise ValueError("Duplicate conclusion or invalid requirements")
        needs = {}
        for requirement in requirements:
            requirement = closed(requirement, ("claim_id", "result_wire"))
            claim = identifier(requirement["claim_id"])
            pin = digest(requirement["result_wire"])
            if claim in needs or (claim in versions and versions[claim] != pin):
                raise ValueError("Duplicate premise or inconsistent premise version")
            needs[claim] = pin
            versions[claim] = pin
        conclusions[name] = needs
    if len(versions) > 64:
        raise ValueError("Expected at most 64 premises")
    return context, conclusions, versions


def compose(checker, context, conclusions, versions, submissions):
    observed = {}
    for name, bundle, catalogue_pin, report_pin in submissions:
        if identifier(name) not in versions or name in observed:
            raise ValueError("Unknown or repeated premise submission")
        try:
            claim = load_claim(checker, bundle, catalogue_pin, report_pin)
        except RejectedClaim as error:
            observed[name] = {"status": str(error)}
            continue
        if claim["claim_id"] != name:
            observed[name] = {"status": "DIFFERENT_CLAIM"}
        elif claim["scope"] != context:
            observed[name] = {"status": "DIFFERENT_SCOPE"}
        else:
            status = "CURRENT" if claim["result_wire"] == versions[name] else "DIFFERENT_VERSION"
            observed[name] = {"status": status, "claim": claim}
    for name in versions.keys() - observed.keys():
        observed[name] = {"status": "MISSING"}
    results = []
    for name, needs in conclusions.items():
        missing = {premise: observed[premise]["status"] for premise in needs if observed[premise]["status"] != "CURRENT"}
        results.append({"id": name, "requires": needs, "unsupported_premises": missing,
                        "status": "UNSUPPORTED" if missing else "SUPPORTED"})
    return {"schema": "syneqis-aec-comparison/v1", "scope": context,
            "premises": observed, "conclusions": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    checker_argument(parser, SCRIPT)
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--premise", action="append", nargs=4, default=[],
                        metavar=("CLAIM_ID", "BUNDLE", "CATALOGUE_WIRE", "REPORT_RAW"))
    args = parser.parse_args()
    try:
        if len(args.premise) > 64:
            raise ValueError("Expected at most 64 premises")
        context, conclusions, versions = read_plan(args.plan)
        print(json.dumps(compose(args.checker, context, conclusions, versions, args.premise), sort_keys=True))
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
