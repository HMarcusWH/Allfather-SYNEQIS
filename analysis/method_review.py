#!/usr/bin/env python3
"""Read typed dispositions from retained analytical reports without treating them as approvals."""

import argparse
import json
from pathlib import Path
import sys


HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE.parent / "share/syneqis/analysis" if HERE.name == "bin" else HERE))
from checked_claims import digest, identifier, read


def require(condition):
    if not condition:
        raise ValueError("Invalid or inconsistent local analytical disposition")


def reasons(items):
    require(isinstance(items, list) and all(isinstance(s, str) and 1 <= len(s) <= 100 for s in items))
    return items


def disposition(value):
    """Summarize only the outcome fields. The original, digest-bound report remains authoritative."""
    schema = value["schema"]
    if schema == "syneqis-racr-affine-receipt/v1":
        status = value["decision"]
        require(status in ("STOP", "BRANCH_CANDIDATE", "ABSTAIN", "REFINE"))
        require(value["branch"]["execution"] == "NOT_PERFORMED")
        require(type(value["spent"]) is int and type(value["budget"]) is int and 0 <= value["spent"] <= value["budget"])
        return {"status": status, "reasons": reasons([value["reason"]]), "branch": "NOT_PERFORMED",
                "scope": value["evidence_scope"], "request_sha256": digest(value["request_sha256"]),
                "spent": value["spent"], "budget": value["budget"]}
    if schema == "syneqis-finite-tpt-receipt/v1":
        status = value["status"]
        require((status, value["reason"]) in {
            ("EVALUATED", "EXACT_REVERSIBLE_STATIONARY_LAW"),
            ("NA", "MODEL_INAPPLICABLE"), ("NA", "MODEL_SUPPORT_UNRESOLVED")})
        return {"status": status, "reasons": [value["reason"]], "scope": value["scope"],
                "request_sha256": digest(value["request_sha256"]), "formulation": value["formulation"]}
    if schema == "syneqis-software-queue-assessment/v1":
        gaps = reasons(value["gaps"])
        require(value["status"] == ("HOLD" if gaps else "FINITE_REPLAY_MATCHED"))
        return {"status": value["status"], "reasons": gaps, "basis": value["basis"]}
    if schema == "syneqis-reconciliation-option-comparison/v1":
        status = value["status"]
        require(status in {"COMPARED", "INCOMPLETE", "UNRESOLVED_TIE", "REOPEN_REQUIRED",
                           "COMPARISON_REFUSED", "NO_FEASIBLE_OPTION"})
        require((status == "COMPARED") == (value["recommendation"] is not None))
        return {"status": status, "reasons": reasons(value["gaps"]), "basis": value["basis"],
                "option_changes": value.get("option_changes"), "alternatives": value["alternatives"],
                "recommendation": value["recommendation"]}
    if schema == "syneqis-aec-comparison/v2":
        require(value["detached_pin_checked"] is True)
        outcomes = []
        for row in value["conclusions"]:
            gaps = row["unsupported_premises"]
            withdrawn = [identifier(item) for item in row["withdrawn"]]
            require(isinstance(gaps, dict) and row["status"] == ("UNSUPPORTED" if gaps or withdrawn else "SUPPORTED"))
            outcomes.append({"id": identifier(row["id"]), "status": row["status"], "withdrawn": withdrawn,
                             "gaps": gaps, "conjunction_sha256": digest(row["conjunction_sha256"])})
        require(1 <= len(outcomes) <= 64)
        return {"status": "PREMISE_GAPS" if any(r["status"] == "UNSUPPORTED" for r in outcomes) else "PLAN_MATCHED",
                "scope": value["scope"], "audience": identifier(value["audience"]),
                "plan_sha256": digest(value["plan_sha256"]), "conclusions": outcomes}
    raise ValueError("Unknown analytical report schema")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--record", nargs=2, action="append", required=True, metavar=("REPORT", "RETAINED_SHA256"))
    args = parser.parse_args()
    try:
        require(1 <= len(args.record) <= 16)
        rows = []
        seen = set()
        for path, pin in args.record:
            require(pin not in seen)
            seen.add(pin)
            report = read(path, digest(pin))
            rows.append({"report_sha256": pin, "source_schema": report["schema"], **disposition(report)})
        print(json.dumps({"schema": "syneqis-method-review/v1", "records": rows, "authority": "NONE",
                          "execution": "NOT_INDEPENDENTLY_OBSERVED", "scope": "PINNED_REPORT_SUMMARY_ONLY"},
                         sort_keys=True, allow_nan=False, separators=(",", ":")))
    except (OSError, KeyError, TypeError, RecursionError, ValueError) as error:
        parser.exit(20, f"Report review refused: {error}\n")


if __name__ == "__main__":
    main()
