#!/usr/bin/env python3
"""Inspect one synthetic retention schedule and an optional pinned observation log."""
import argparse
from datetime import datetime, timedelta
import hashlib
import json
from pathlib import Path
import re
import sys

OPERATIONS = {"STORED", "RETRIEVED", "HOLD", "CLEAR", "DISCLOSURE_ALLOWED",
              "DISCLOSURE_DENIED", "DISPOSAL_AUTHORIZED", "DISPOSAL_REFUSED", "DISPOSED"}


def require(ok):
    if not ok:
        raise ValueError("invalid retention input")


def timestamp(value):
    require(re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z", value))
    return datetime.fromisoformat(value)


def digest(value):
    return bool(re.fullmatch("[a-f0-9]{64}", value))


def read(path, pin):
    def unique(pairs):
        require(len(dict(pairs)) == len(pairs))
        return dict(pairs)
    require(path.is_file() and not path.is_symlink())
    with path.open("rb") as stream:
        raw = stream.read(1048577)
    require(len(raw) <= 1048576 and hashlib.sha256(raw).hexdigest() == pin)
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique)


def inspect(policy, pin, log, log_pin):
    require(set(policy) == {"schema", "scope", "document_sha256", "approval_sha256",
                            "effective_from", "effective_until", "written_retention_days", "applicable"})
    require(policy["schema"] == "synthetic-retention/schedule/1" and digest(policy["document_sha256"]))
    scope = policy["scope"]
    require(set(scope) == {"source_system", "tenant", "workspace", "audience"}
            and all(re.fullmatch("[a-z][a-z0-9-]{0,47}", v) for v in scope.values()))
    approval, days = policy["approval_sha256"], policy["written_retention_days"]
    start, end = timestamp(policy["effective_from"]), timestamp(policy["effective_until"])
    require(start < end and type(days) is int and 1 <= days <= 36500 and type(policy["applicable"]) is bool
            and (approval is None or (digest(approval) and approval != policy["document_sha256"])))
    result = dict(schema="synthetic-retention/observation/1", schedule_sha256=pin,
                  observations_sha256=log_pin, approval_sha256=approval, applicable=policy["applicable"],
                  document_sha256=policy["document_sha256"], scope=scope,
                  effective_from=policy["effective_from"], effective_until=policy["effective_until"],
                  written_retention_days=days, status="UNKNOWN", authority_granted=False,
                  observed=[], observed_counts=dict.fromkeys(OPERATIONS, 0), partner_assessment="NOT_ASSESSED")
    if log is None:
        require(log_pin is None)
        return result
    require(set(log) == {"schema", "schedule_sha256", "scope", "artifact_sha256", "cutoff", "events"}
            and log["schema"] == "synthetic-retention/log/1" and log["scope"] == scope
            and log["schedule_sha256"] == pin and digest(log["artifact_sha256"])
            and isinstance(log["events"], list) and len(log["events"]) <= 1024)
    cutoff = timestamp(log["cutoff"])
    result.update(artifact_sha256=log["artifact_sha256"], cutoff=log["cutoff"],
                  effective_at_cutoff=start <= cutoff < end)
    prior = due = hold = authorized = None
    cleared = disposed = False
    seen, gaps, conflicts = set(), set(), []
    for index, event in enumerate(log["events"], 1):
        require(set(event) == {"position", "at", "operation", "receipt_sha256", "reference"}
                and type(event["position"]) is int and event["position"] == index)
        at, op = timestamp(event["at"]), event["operation"]
        receipt, ref = event["receipt_sha256"], event["reference"]
        require((prior is None or prior <= at) and at < cutoff and op in OPERATIONS
                and digest(receipt) and receipt not in seen
                and receipt not in (pin, approval, policy["document_sha256"], log["artifact_sha256"]))
        prior = at
        seen.add(receipt)
        result["observed"].append(event)
        result["observed_counts"][op] += 1
        if op not in ("CLEAR", "DISPOSED"):
            require(ref is None)
        if disposed:
            conflicts.append(index)
        if op == "STORED":
            require(due is None)
            due = at + timedelta(days=days)
            if not start <= at < end:
                gaps.add("SCHEDULE_AT_STORAGE")
        elif due is None:
            gaps.add("STORAGE_LOG")
        if op == "HOLD":
            require(hold is None)
            hold, cleared, authorized = receipt, False, None
        elif op == "CLEAR":
            require(ref == hold)
            hold, cleared, authorized = None, True, None
        elif op == "DISPOSAL_REFUSED":
            authorized = None
        elif op in ("DISPOSAL_AUTHORIZED", "DISPOSED"):
            if op == "DISPOSED":
                require(ref is None or digest(ref))
            if hold or (due and at < due) or not (approval and policy["applicable"] and start <= at < end):
                conflicts.append(index)
            if not cleared and not hold:
                gaps.add("HOLD_CHECK")
            if op == "DISPOSAL_AUTHORIZED":
                authorized = receipt
            else:
                if not authorized or ref != authorized:
                    gaps.add("DISPOSAL_AUTHORIZATION")
                disposed = True
    if conflicts:
        result["status"] = "CONFLICT"
    elif hold:
        result["status"] = "ACTIVE_HOLD"
    elif gaps:
        result["status"] = "MISSING_EVIDENCE"
    elif disposed:
        result["status"] = "OBSERVED_AUTHORIZED_DISPOSAL"
    elif seen:
        result["status"] = "PARTIAL_OBSERVATIONS"
    result.update(gaps=sorted(gaps), conflict_positions=sorted(set(conflicts)), active_hold=hold,
                  schedule_boundary=due.isoformat(timespec="milliseconds").replace("+00:00", "Z") if due else None)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--schedule", type=Path, required=True)
    parser.add_argument("--schedule-sha256", required=True)
    parser.add_argument("--observations", type=Path)
    parser.add_argument("--observations-sha256")
    args = parser.parse_args()
    try:
        policy = read(args.schedule, args.schedule_sha256)
        log = read(args.observations, args.observations_sha256) if args.observations else None
        result = inspect(policy, args.schedule_sha256, log, args.observations_sha256)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError):
        print('{"status":"REJECTED","authority_granted":false}')
        return 20
    print(json.dumps(result, sort_keys=True))
    return 10 if result["status"] in ("CONFLICT", "MISSING_EVIDENCE", "UNKNOWN") else 0


if __name__ == "__main__":
    sys.exit(main())
