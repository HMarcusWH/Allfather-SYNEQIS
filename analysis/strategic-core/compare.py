#!/usr/bin/env python3
"""Compare local record-reconciliation options under a frozen objective."""

import argparse
import json
from pathlib import Path
import sys


HERE = Path(__file__).resolve().parent
SHARED = HERE.parent / "share/syneqis/analysis" if HERE.name == "bin" else HERE.parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(SHARED))
from checked_claims import closed, digest, identifier, read


PLAN = "syneqis-reconciliation-comparison-plan/v1"
EVIDENCE = "syneqis-reconciliation-measurements/v1"
MAX_ITEMS = 1_000_000
MAX_OPTIONS = 16


def integer(value, minimum=0):
    if type(value) is not int or not minimum <= value <= MAX_ITEMS:
        raise ValueError("Invalid bounded comparison integer")
    return value


def scope(value):
    return {key: identifier(item) for key, item in closed(value, ("tenant", "workspace")).items()}


def read_plan(path, expected):
    plan = closed(read(path, expected), ("schema", "scope", "subject", "objective", "constraints", "options",
                                         "predecessor_sha256"))
    if plan["schema"] != PLAN:
        raise ValueError("Unsupported comparison plan")
    plan["scope"] = scope(plan["scope"])
    identifier(plan["subject"])
    objective = closed(plan["objective"], ("id", "minimum_verified"))
    identifier(objective["id"])
    integer(objective["minimum_verified"], 1)
    constraints = closed(plan["constraints"], ("maximum_cost",))
    integer(constraints["maximum_cost"], 1)
    if not isinstance(plan["options"], list) or not 2 <= len(plan["options"]) <= MAX_OPTIONS:
        raise ValueError("Comparison expects two to sixteen options")
    options = [identifier(item) for item in plan["options"]]
    if len(set(options)) != len(options):
        raise ValueError("Repeated comparison option")
    if plan["predecessor_sha256"] is not None:
        digest(plan["predecessor_sha256"])
    return plan


def read_evidence(path, expected):
    evidence = closed(read(path, expected), ("schema", "scope", "subject", "plan_sha256", "measurements"))
    if evidence["schema"] != EVIDENCE:
        raise ValueError("Unsupported comparison measurements")
    evidence["scope"] = scope(evidence["scope"])
    identifier(evidence["subject"])
    digest(evidence["plan_sha256"])
    rows = evidence["measurements"]
    if not isinstance(rows, list) or len(rows) > MAX_OPTIONS:
        raise ValueError("Invalid number of comparison measurements")
    measurements = {}
    for row in rows:
        row = closed(row, ("option", "status", "verified_records", "cost"))
        option = identifier(row["option"])
        if option in measurements:
            raise ValueError("Repeated option measurement")
        status = row["status"]
        if status == "OBSERVED":
            integer(row["verified_records"])
            integer(row["cost"])
        elif status != "UNOBSERVED" or row["verified_records"] is not None or row["cost"] is not None:
            raise ValueError("Invalid measurement status")
        measurements[option] = row
    return evidence, measurements


def read_predecessor(plan, predecessor):
    declared = plan["predecessor_sha256"]
    if (declared is None) != (predecessor is None):
        raise ValueError("The exact comparison predecessor is required")
    if predecessor is None:
        return None
    path, pin = predecessor
    if digest(pin) != declared:
        raise ValueError("Comparison predecessor digest mismatch")
    prior = read_plan(path, pin)
    if prior["scope"] != plan["scope"] or prior["subject"] != plan["subject"]:
        raise ValueError("Comparison predecessor scope or subject mismatch")
    return prior


def rank(plan, measurements):
    alternatives = []
    eligible = []
    held = False
    for option in sorted(plan["options"]):
        observed = measurements.get(option)
        if observed is None or observed["status"] == "UNOBSERVED":
            held = True
            alternatives.append({"option": option, "status": "UNOBSERVED", "verified_records": None, "cost": None})
            continue
        verified, cost = observed["verified_records"], observed["cost"]
        feasible = verified >= plan["objective"]["minimum_verified"] and cost <= plan["constraints"]["maximum_cost"]
        alternatives.append({**observed, "status": "FEASIBLE" if feasible else "OUTSIDE_CONSTRAINTS"})
        if feasible:
            eligible.append((-verified, cost, option))
    if not eligible:
        return alternatives, "INCOMPLETE" if held else "NO_FEASIBLE_OPTION", None
    eligible.sort()
    if held:
        return alternatives, "INCOMPLETE", None
    if len(eligible) > 1 and eligible[0][:2] == eligible[1][:2]:
        return alternatives, "UNRESOLVED_TIE", None
    return alternatives, "COMPARED", eligible[0][2]


def compare(plan_path, plan_pin, evidence_path, evidence_pin, predecessor=None):
    plan_pin, evidence_pin = digest(plan_pin), digest(evidence_pin)
    plan = read_plan(plan_path, plan_pin)
    prior = read_predecessor(plan, predecessor)
    evidence, measurements = read_evidence(evidence_path, evidence_pin)
    basis = {
        "plan_sha256": plan_pin, "measurements_sha256": evidence_pin,
        "predecessor_sha256": plan["predecessor_sha256"], "scope": plan["scope"],
        "subject": plan["subject"], "objective": plan["objective"],
        "constraints": plan["constraints"], "options": plan["options"],
    }
    report = {"schema": "syneqis-reconciliation-option-comparison/v1", "basis": basis,
              "ranking": ["verified_records_desc", "cost_asc"],
              "status": "COMPARISON_REFUSED", "gaps": [], "alternatives": [], "recommendation": None}
    if evidence["scope"] != plan["scope"]:
        report["gaps"].append("SCOPE_SUBSTITUTED")
    if evidence["subject"] != plan["subject"]:
        report["gaps"].append("SUBJECT_SUBSTITUTED")
    if evidence["plan_sha256"] != plan_pin:
        report["gaps"].append("PLAN_SUBSTITUTED")
    if set(measurements) - set(plan["options"]):
        report["gaps"].append("UNKNOWN_OPTION")
    if report["gaps"]:
        return report
    if prior is not None:
        changed = [key for key in ("objective", "constraints") if prior[key] != plan[key]]
        old, new = set(prior["options"]), set(plan["options"])
        if old != new:
            changed.append("options")
            report["option_changes"] = {"added": sorted(new - old), "removed": sorted(old - new)}
        if changed:
            report["status"] = "REOPEN_REQUIRED"
            report["gaps"] = [f"{key.upper()}_CHANGED" for key in changed]
            report["previous"] = {key: prior[key] for key in ("objective", "constraints", "options")}
            return report
    alternatives, status, recommendation = rank(plan, measurements)
    return {**report, "status": status, "alternatives": alternatives, "recommendation": recommendation}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path)
    parser.add_argument("plan_sha256")
    parser.add_argument("measurements", type=Path)
    parser.add_argument("measurements_sha256")
    parser.add_argument("--predecessor", nargs=2, metavar=("PLAN", "PLAN_SHA256"))
    args = parser.parse_args()
    try:
        result = compare(args.plan, args.plan_sha256, args.measurements, args.measurements_sha256, args.predecessor)
        print(json.dumps(result, sort_keys=True, separators=(",", ":"), allow_nan=False))
    except (OSError, ValueError, RecursionError):
        parser.exit(20, "Option comparison refused. Check the input shapes and detached pins.\n")


if __name__ == "__main__":
    main()
