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
from checked_claims import checker_argument, closed, commitment, digest, identifier, load_claim, read_pinned, RejectedClaim, scope

FULL_BASIS = ("result_wire", "request_wire", "catalogue_wire", "report_raw", "checker_source_raw",
              "input_raw", "target_raw", "policy_raw", "model_raw", "observation_raw", "output_raw")


def read_plan(path, expected=None):
    value, pin = read_pinned(path, digest(expected) if expected is not None else None)
    if not isinstance(value, dict) or value.get("schema") not in ("syneqis-aec-plan/v1", "syneqis-aec-plan/v2"):
        raise ValueError("Unknown composition plan schema")
    strict = value["schema"] == "syneqis-aec-plan/v2"
    if strict and expected is None:
        raise ValueError("A v2 composition requires a detached plan digest")
    closed(value, ("schema", "scope", "conclusions", "audience") if strict else ("schema", "scope", "conclusions"))
    context = scope(value["scope"])
    basis_keys = FULL_BASIS if strict else ("result_wire",)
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
            requirement = closed(requirement, ("claim_id", *basis_keys))
            claim = identifier(requirement["claim_id"])
            version = {k: digest(requirement[k]) for k in basis_keys}
            if claim in needs or (claim in versions and versions[claim] != version):
                raise ValueError("Duplicate premise or inconsistent premise version")
            needs[claim] = version["result_wire"]
            versions[claim] = version
        conclusions[name] = needs
    if len(versions) > 64:
        raise ValueError("Expected at most 64 premises")
    basis = {"plan_sha256": pin, "detached_pin_checked": expected is not None,
             "audience": identifier(value["audience"]) if strict else None,
             "plan_schema": value["schema"], "scope": context}
    return basis, conclusions, versions


def compose(checker, basis, conclusions, versions, submissions, withdrawn):
    if len(withdrawn) != len(set(withdrawn)) or set(withdrawn) - versions.keys():
        raise ValueError("Unknown or repeated premise withdrawal")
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
        elif claim["scope"] != basis["scope"]:
            observed[name] = {"status": "DIFFERENT_SCOPE"}
        else:
            changed = [key for key, pin in versions[name].items() if claim[key] != pin]
            status = "DIFFERENT_VERSION" if changed else "CURRENT"
            observed[name] = {"status": status, "claim": claim, "changed": changed}
    for name in versions.keys() - observed.keys():
        observed[name] = {"status": "MISSING"}

    # Bound to this invocation. Every submitted premise goes through R00 before
    # sharing a node. A later plan, withdrawal or new audience starts a fresh graph.
    leaves = {name: commitment({"premise": name, "expected": versions[name], "observed": record})
              for name, record in observed.items()}
    nodes = {}
    results = []
    for name, needs in conclusions.items():
        parents = tuple(leaves[key] for key in needs)
        if parents not in nodes:
            nodes[parents] = commitment({"operator": "and/v1", "basis": basis, "parents": parents})
        # The cached identity only addresses the historical conjunction. Recheck
        # its current eligibility on every use, independently of historical support.
        missing = {key: observed[key]["status"] for key in needs if observed[key]["status"] != "CURRENT"}
        excluded = sorted(needs.keys() & set(withdrawn))
        results.append({"id": name, "requires": needs, "unsupported_premises": missing,
                        "conjunction_sha256": nodes[parents],
                        "status": "UNSUPPORTED" if missing or excluded else "SUPPORTED",
                        "withdrawn": excluded})
    version = "v2" if basis["audience"] is not None else "v1"
    return {"schema": f"syneqis-aec-comparison/{version}", **basis, "premises": observed, "conclusions": results,
            "expected": versions, "premise_nodes": leaves, "unique_conjunctions": len(nodes),
            "current_reliance": "NOT_ASSESSED"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    checker_argument(parser, SCRIPT)
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--plan-sha256", help="detached digest of the exact plan bytes, required for v2")
    parser.add_argument("--withdrawn", action="append", default=[], metavar="CLAIM_ID",
                        help="exclude this premise in this comparison while retaining its checked history")
    parser.add_argument("--premise", action="append", nargs=4, default=[],
                        metavar=("CLAIM_ID", "BUNDLE", "CATALOGUE_WIRE", "REPORT_RAW"))
    args = parser.parse_args()
    try:
        if len(args.premise) > 64 or len(args.withdrawn) > 64:
            raise ValueError("Expected at most 64 premises and withdrawals")
        basis, conclusions, versions = read_plan(args.plan, args.plan_sha256)
        print(json.dumps(compose(args.checker, basis, conclusions, versions, args.premise, args.withdrawn), sort_keys=True))
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
