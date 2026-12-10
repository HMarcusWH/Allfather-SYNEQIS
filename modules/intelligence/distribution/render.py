#!/usr/bin/env python3
"""Render one already-approved local intelligence projection."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import runpy
import sqlite3
import subprocess
import sys


FULL = "review-full"
LIMITED = "review-limited"
LOCAL_SCOPE = "SYNTHETIC_T04_ONLY"
LINEAGE = "n10-t04-release"
VERSION = "1"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def file_pin(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def wire_digest(digest):
    return {"algorithm": "sha256", "profile": "syneqis-wire-v1", "hex": digest}


def release_checker(root, manifest_pin):
    path = root / "install-manifest.json"
    with path.open("rb") as stream:
        raw = stream.read(1024 * 1024 + 1)
    require(len(raw) <= 1024 * 1024 and sha(raw) == manifest_pin,
            "Installation manifest differs from the independently retained pin.")
    manifest = json.loads(raw)
    require(manifest["schema"] == "syneqis-development-install/v1" and
            re.fullmatch(r"[0-9a-f]{40}", manifest["commit"]), "Unsupported development installation.")
    for binary in ("syneqis-release-check", "syneqis-effect-check", "syneqis-verifier"):
        name = f"bin/{binary}"
        path = root / name
        require(path.is_file() and not path.is_symlink() and file_pin(path) == manifest["files"][name]["sha256"],
                f"Installed {binary} differs from its manifest.")
    return runpy.run_path(str(root / "bin/syneqis-release-check")), manifest["commit"]


def full_reliance(args, checker, checked, request_identity):
    require(all((args.reliance_report, args.reliance_report_sha256, args.reliance_observation,
                 args.reliance_cut, args.reliance_basis, args.receipt)),
            "Full distribution needs an independently retained N10 reliance observation and basis.")
    raw_report = checker["read"](args.reliance_report, limit=512 * 1024)
    require(sha(raw_report) == args.reliance_report_sha256, "The detached reliance report digest differs.")
    report = json.loads(raw_report, object_pairs_hook=checker["pairs"])
    require(report["schema"] == "syneqis-n10-reliance-witness/v1" and
            report["native_partner_assessment"] == "NOT_ASSESSED", "Wrong reliance profile.")
    observed = report["observations"][args.reliance_observation]
    require(type(observed["cut"]) is int and observed["cut"] == args.reliance_cut
            and observed["authority_position"] > args.reliance_cut,
            "The reliance observation names a different durable cut.")
    observation = observed["observation"]
    require(observed["authority_reason"] == "GRANTED" and observed["result"] == "OBSERVED"
            and observed["version"] == VERSION and observation is not None
            and observation["state"] == "CURRENT_SCOPED", "Full reliance is insufficient at this historical cut.")

    raw_basis = checker["read"](args.reliance_basis)
    basis = checker["load"](raw_basis)
    require(observation["basis_pin"] == sha(raw_basis) and
            basis["schema"] == "syneqis-n10-reliance-basis/v1" and basis["scope"] == LOCAL_SCOPE
            and basis["audience"] == FULL and basis["release_lineage"] == LINEAGE
            and basis["release_version"] == VERSION and basis["key"]["subject"] == request_identity
            and basis["fixture_at"] <= observed["fixture_at"] < basis["expires_at"],
            "The native reliance basis does not bind this audience and release.")
    attempt = report["attempts"]["activate_v1"]
    event = attempt["event"]
    require(attempt["authority_reason"] == "GRANTED" and attempt["result"] == "CREATED"
            and event["schema"] == "syneqis-n10-reliance-event/v1" and event["command"] == "ACTIVATE"
            and event["scope"] == LOCAL_SCOPE and event["release_version"] == VERSION
            and event["release_lineage"] == LINEAGE and event["audience"] == FULL
            and event["intent_id"] == basis["intent_id"] and event["review_id"] == basis["review_id"]
            and event["review_pin"] == basis["review_digest"]["hex"] and event["basis_pin"] == sha(raw_basis)
            and event["authority_position"] == attempt["authority_position"] == attempt["original_authority_position"]
            == observation["activation_position"] <= args.reliance_cut,
            "The reliance observation has no matching retained activation.")

    raw_receipt = checker["read"](args.receipt)
    receipt = checker["load"](raw_receipt)
    require(wire_digest(sha(raw_receipt)) == basis["receipt_digest"]
            and receipt["bundle_digest"] == wire_digest(checked["manifest_sha256"])
            and receipt["expected_set_digest"] == wire_digest(checked["expected_sha256"])
            and receipt["trust_digest"] == basis["trust_digest"]
            and {row["check_id"]: row["status"] for row in receipt["checks"]} == {
                "DISCLOSED_INTEGRITY": "VALID", "TRUST": "VALID", "EXPECTED_COVERAGE": "VALID", "REQUIRED_LINKS": "VALID",
            }, "The retained recipient receipt does not verify this approved projection.")
    return {"state": "HISTORICAL_CURRENT_SCOPED", "cut": args.reliance_cut,
            "fixture_at": observed["fixture_at"], "receipt_sha256": sha(raw_receipt),
            "basis_sha256": sha(raw_basis), "observation_sha256": sha(checker["canon"](observed))}


def render(args):
    checker, installation = release_checker(args.install.resolve(), args.manifest_sha256)
    selected_directory = args.release / args.audience
    checked = checker["check"](argparse.Namespace(**{**vars(args), "release": selected_directory}))
    require(checked["state"] == "CHECKED_LOCAL_PROJECTION", "Approval and publication were not observed.")
    captured = checker["capture_audience"](selected_directory, args.audience)
    manifest = checker["load"](captured["bundle/manifest.json"])
    require(sha(captured["bundle/manifest.json"]) == checked["manifest_sha256"] and
            manifest["scope"]["audience"] == args.audience, "The selected projection does not match approval.")
    disclosure = checker["load"](captured["disclosure.json"])
    records = []
    for entry in manifest["members"]:
        envelope = checker["load"](captured["bundle/" + entry["path"]])
        kind = envelope["record_kind"]
        fields = disclosure["allowed_fields"][kind]
        records.append({"identity": entry["identity"], "envelope_sha256": entry["digest"]["hex"],
                        "payload": {field: envelope["payload"][field] for field in fields}})
    requests = [row["identity"] for row in records if row["identity"]["kind"] == "REQUEST"]
    [request_identity] = requests
    if args.audience == FULL:
        reliance = full_reliance(args, checker, checked, request_identity)
    else:
        require(not any((args.reliance_report, args.reliance_report_sha256, args.reliance_observation,
                         args.reliance_cut, args.reliance_basis, args.receipt)),
                "The limited audience has no full-audience reliance basis.")
        reliance = {"state": "UNAVAILABLE_FOR_LIMITED_COVERAGE"}
    proof = {key: checked[key] for key in ("request_sha256", "proposal_sha256", "verdict_sha256", "action_sha256",
                                           "ledger_tip_sha256", "publication_sha256", "publication_position")}
    proof.update(snapshot_sha256=args.snapshot_sha256, sequence=args.sequence)
    return {
        "schema": "syneqis-local-intelligence-distribution/v1",
        "scope": LOCAL_SCOPE,
        "state": "RENDERED_APPROVED_LOCAL_PROJECTION",
        "installation_commit": installation,
        "audience": args.audience,
        "release_lineage": LINEAGE,
        "release_version": VERSION,
        "approval_lineage_sha256": sha(checker["canon"](proof)),
        "projection": {key: checked[key] for key in ("manifest_sha256", "disclosure_sha256", "expected_sha256")},
        "coverage": checked["fixture_event_coverage"],
        "omissions": manifest["omissions"],
        "withheld_fields": sorted({field for transform in manifest["transforms"]
                                   for field in transform["withheld_field_ids"]}),
        "records": records,
        "reliance": reliance,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("install", "snapshot", "plan", "source-cut", "release"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("manifest-sha256", "snapshot-sha256", "request-sha256", "tip-sha256", "publication-sha256"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--sequence", type=int, required=True)
    parser.add_argument("--audience", choices=(FULL, LIMITED), required=True)
    for name in ("receipt", "reliance-basis", "reliance-report"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--reliance-observation")
    parser.add_argument("--reliance-report-sha256")
    parser.add_argument("--reliance-cut", type=int)
    try:
        document = render(parser.parse_args())
    except (OSError, ValueError, KeyError, TypeError, IndexError, sqlite3.Error, subprocess.SubprocessError) as error:
        print(f"Distribution refused. {error}", file=sys.stderr)
        return 2
    print(json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
