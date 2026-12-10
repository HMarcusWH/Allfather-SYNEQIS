#!/usr/bin/env python3
"""Summarize one organization's observed local operating topology."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys


NATIVE_SCHEMA = "syneqis-twin-read-model/v1"
REPORT_SCHEMA = "syneqis-local-operating-topology/v1"
MAX_REPORT = 2 * 1024 * 1024
HEX = re.compile(r"[0-9a-f]{64}")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def unique_fields(items):
    fields = dict(items)
    require(len(fields) == len(items), "Duplicate field in the native twin report.")
    return fields


def native_report(args):
    require(HEX.fullmatch(args.prefix_sha256) and HEX.fullmatch(args.twin_sha256),
            "Supply the independently retained source and twin SHA-256 pins.")
    program = args.bin_dir.resolve() / "syneqis-history"
    command = [program, "twins", args.database, args.source, args.tenant, args.workspace,
               str(args.through), args.prefix_sha256, args.start_utc, args.end_utc]
    result = subprocess.run(command, capture_output=True, timeout=30, check=False)
    require(result.returncode == 0, "The native history reader refused the scope, cut or source pins.")
    require(len(result.stdout) <= MAX_REPORT, "The native twin report exceeded the read limit.")
    packet = json.loads(result.stdout, object_pairs_hook=unique_fields)
    body = packet["report"]
    require(body["schema"] == NATIVE_SCHEMA and
            packet["report_sha256"] == digest(body) == args.twin_sha256,
            "The native twin report does not match the retained digest.")
    expected_scope = {"source_system": args.source, "tenant": args.tenant, "workspace": args.workspace}
    require(body["basis"] == {"scope": expected_scope, "through": args.through,
                             "prefix_sha256": args.prefix_sha256, "window_start": args.start_utc,
                             "window_end": args.end_utc}, "The native twin basis differs from the requested cut.")
    return body


def cite(scope, subject, revision, observations):
    position = revision["position"]
    observation = {**revision, "reference": dict(scope, kind="EVIDENCE", native_id=subject,
                                                 version=revision["version"])}
    require(HEX.fullmatch(revision["reference_sha256"]) and HEX.fullmatch(revision["payload_sha256"])
            and type(position) is int and position > 0, "A displayed fact is missing a source observation pin.")
    require(observations.setdefault(position, observation) == observation,
            "Two displayed facts disagree about one native observation.")
    return position


def cite_head(scope, record, observations):
    head = record["current"]
    require(head in record["versions"] and head["eligible"] is True,
            "The native twin head does not have an eligible source revision.")
    for version in record["versions"]:
        cite(scope, record["id"], version, observations)
    return head["position"]


def project(args, twin):
    scope = twin["basis"]["scope"]
    entities = {entity["id"]: entity for entity in twin["entities"]}
    focal = entities.get(args.entity)
    require(focal is not None, "No eligible entity observation supports this operating view.")
    observations = {}
    focus_position = cite_head(scope, focal, observations)
    relationships = []
    grouped = {}
    for edge in twin["relationships"]:
        if edge["from"] == focal["id"]:
            direction, neighbor_id = "OUTBOUND", edge["to"]
        elif edge["to"] == focal["id"]:
            direction, neighbor_id = "INBOUND", edge["from"]
        else:
            continue
        neighbor = entities.get(neighbor_id)
        require(neighbor is not None, "A focal relationship is missing an eligible endpoint observation.")
        evidence = sorted((focus_position, cite_head(scope, edge, observations),
                           cite_head(scope, neighbor, observations)))
        relationships.append({"relationship_id": edge["id"], "direction": direction,
                              "predicate": edge["predicate"], "counterparty_id": neighbor_id,
                              "counterparty_label": neighbor["label"], "source_positions": evidence})
        grouped.setdefault((direction, edge["predicate"]), []).append(relationships[-1])
    require(set(args.require_relationship) <= {edge["relationship_id"] for edge in relationships},
            "A required focal relationship has no admitted source evidence at this cut.")

    groups = []
    for (direction, predicate), edges in sorted(grouped.items()):
        groups.append({"direction": direction, "predicate": predicate, "observed_count": len(edges),
                       "relationship_ids": sorted(edge["relationship_id"] for edge in edges),
                       "source_positions": sorted({position for edge in edges for position in edge["source_positions"]})})
    holds = []
    for held in twin["held"]:
        pins = [cite(scope, held["id"], version, observations) for version in held["versions"]]
        require(pins, "A held observation has no retained provenance.")
        holds.append({"subject_id": held["id"], "reason": held["reason"], "source_positions": sorted(pins)})
    return {
        "schema": REPORT_SCHEMA,
        "profile": "OBSERVED_FIRST_DEGREE_TOPOLOGY",
        "basis": {**twin["basis"], "twin_report_sha256": args.twin_sha256},
        "entity": {"id": focal["id"], "identity_key": focal["identity_key"], "label": focal["label"],
                   "source_positions": [focus_position]},
        "relationships": sorted(relationships, key=lambda edge: edge["relationship_id"]),
        "operating_groups": groups,
        "scoped_holds": sorted(holds, key=lambda held: held["subject_id"]),
        "source_observations": [observations[position] for position in sorted(observations)],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    parser.add_argument("source")
    parser.add_argument("tenant")
    parser.add_argument("workspace")
    parser.add_argument("through", type=int)
    parser.add_argument("prefix_sha256")
    parser.add_argument("start_utc")
    parser.add_argument("end_utc")
    parser.add_argument("twin_sha256")
    parser.add_argument("entity", help="native subject ID")
    parser.add_argument("--require-relationship", action="append", default=[],
                        help="require a selected focal relationship by its native ID")
    parser.add_argument("--bin-dir", type=Path, default=Path(__file__).resolve().parent)
    args = parser.parse_args()
    try:
        report = project(args, native_report(args))
        sys.stdout.buffer.write(canonical({"report": report, "report_sha256": digest(report)}) + b"\n")
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(f"Operating topology refused. {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
