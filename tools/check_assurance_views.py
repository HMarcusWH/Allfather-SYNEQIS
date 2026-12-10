#!/usr/bin/env python3
"""Replay scoped I01 assurance views with installed, disposable local services."""

import argparse
import copy
from datetime import datetime, timedelta, timezone
from pathlib import Path
import json
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ops/product"))
from check_governance_recovery import (
    AUDIENCE, FIXTURES, POLICY_PIN, SCOPE, STORES,
    admitted_receipts,
    canonical,
    intake,
    process,
    service,
    sha,
)
from replay_n10_v2 import projection, trust
from check_n10_intake import write_new


def ref(row):
    return {key: row[key] for key in ("kind", "id", "revision")} | {"sha256": sha(canonical(row))}


def row(kind, identity, author="submitter", version="1", predecessor=None, **details):
    return {"kind": kind, "id": identity, "revision": version, "author": author,
            "predecessor": ref(predecessor) if predecessor else None, "details": details}


def stamp(moment):
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def dataset(event, incident, cut):
    evidence = event["evidence"]
    review = {"case_id": "recovery-case", "position": event["position"],
              "receipt_sha256": evidence["receipt_sha256"], "subject_sha256": sha(canonical(evidence["subject"])),
              "binding_id": evidence["binding_id"]}
    before = stamp(cut - timedelta(minutes=3))
    expires = stamp(cut + timedelta(days=30))
    interval = {"effective_from": before, "effective_until": expires}
    control = row("CONTROL", "control1", catalogue_edition="edition-1",
                  applicability="APPLICABLE", reason="In declared local scope", review=None, **interval)
    excluded = row("CONTROL", "control2", catalogue_edition="edition-1", applicability="NOT_APPLICABLE",
                   reason="Out of declared local scope", review=review, **interval)
    waived = row("CONTROL", "control3", catalogue_edition="edition-1", applicability="WAIVED",
                 reason="Temporarily set aside by local example", review=review, **interval)
    policy = row("POLICY", "policy-1", document_sha256=sha(b"written policy"),
                 approval=review, renewal_at=expires, written_retention_days=30, observed_retention=None, **interval)
    assigned = row("ASSIGNMENT", "assignment-1", policy=ref(policy), recipient_kind="PERSON",
                   recipient_id="fictional-person", due_at=expires)
    ack = row("ACKNOWLEDGMENT", "ack-1", assignment=ref(assigned), recipient_kind="PERSON",
              recipient_id="fictional-person", acknowledged_at=before, review=review)
    roles = [
        row("ROLE", "role-1", entity_id="scope-example", person_id="other-person",
            assignment_role="RESPONSIBLE", review=review, **interval),
        row("ROLE", "role-2", entity_id="scope-example", person_id="reviewer",
            assignment_role="ACCOUNTABLE", review=review, **interval),
    ]
    gates = [
        row("GATE", "gate-1", control=ref(control), requirement_edition="technical-1", review=review),
        row("GATE", "gate-2", control=ref(control), requirement_edition="technical-1", review=None),
        row("GATE", "gate-3", control=ref(excluded), requirement_edition="technical-1", review=None),
    ]
    artifact = row("ARTIFACT", "artifact-1", bundle_sha256=evidence["receipt"]["bundle_digest"]["hex"],
                   audience=AUDIENCE, review=review)
    access = row("ACCESS", "access-1", artifact=ref(artifact), audience=AUDIENCE,
                 recipient_id="fictional-auditor", effect="ALLOW", revoked_at=None, review=review, **interval)
    handoff = row("HANDOFF", "handoff-1", access=ref(access), artifact=ref(artifact), audience=AUDIENCE,
                  recipient_id="fictional-auditor", question_id="question-1")
    collection = row("COLLECTION", "collection-1", source_id="fixture-source", due_at=before,
                     observation="SUCCESS", observed_at=before, fresh_until=expires, source_count=1,
                     record_count=3, review=review)
    connection = row("CONNECTOR", "connector-1", source_id="fixture-source", available=True,
                     activation="ACTIVE", collection=ref(collection), controls=[ref(control)])
    incident_ref = {"case_id": incident["event"]["case_id"], "position": incident["event"]["position"],
                    "event_sha256": incident["event_sha256"]}
    original_notice = row("NOTICE", "notice-1", incident=incident_ref, rule_edition="fixture-rules-1", audience=AUDIENCE,
                          time_basis="DECLARED_AWARENESS", timezone="+01:00", aware_at=None,
                          proposed_disposition="UNDECIDED", review=None)
    notice = row("NOTICE", "notice-1", version="2", predecessor=original_notice, incident=incident_ref,
                 rule_edition="fixture-rules-1", audience=AUDIENCE, time_basis="OWNER_CORRECTION",
                 timezone="+01:00", aware_at=before, proposed_disposition="NOTIFY", review=review)
    delivery = row("DELIVERY", "delivery-1", notice=ref(notice), audience=AUDIENCE, receipt_id="receipt-failed-1",
                   status="FAILED", occurred_at=before, failure_code="synthetic-undelivered", review=review)
    records = [control, excluded, waived, policy, assigned, ack, *roles, *gates, artifact, access, handoff,
               collection, connection, original_notice, notice, delivery]
    return {"schema": "syneqis-assurance-views-request/v1", "scope": SCOPE, "audience": AUDIENCE,
            "cutoff": stamp(cut), "id": "test-views", "revision": "1", "prior": None,
            "records": records, "incident_receipts": [incident],
            "native_interfaces": ["IP-001", "IP-021", "IP-037"]}


def check(install, views, gov, cli):
    with tempfile.TemporaryDirectory(prefix="syneqis-assurance-views-") as work:
        root = Path(work)
        released = root / "release"
        process([cli, "release-version-demo", "--out", released])
        source = (released / "source-cut.json").read_bytes()
        v2_inputs = released / "v2-receipts"
        v2_inputs.mkdir(mode=0o700)
        for audience in (AUDIENCE, "review-limited"):
            _, policy = projection(source, audience)
            write_new(v2_inputs / (audience + "-policy.json"), policy)
            write_new(v2_inputs / (audience + "-handoff.json"), trust(audience))
        fixtures_dir = root / "receipts"
        fixtures_dir.mkdir(mode=0o700)
        version = "1"
        fixtures = admitted_receipts(cli, released, fixtures_dir)
        fixture = fixtures[(version, AUDIENCE, True)]
        paths = {name: root / filename for name, filename in STORES.items()}
        intake(cli, paths["p05"], version, AUDIENCE, fixture)
        authority = paths["authority"]
        policy_input = (FIXTURES / "authority.json").read_bytes()
        assert sha(policy_input) == POLICY_PIN
        fixture_policy = json.loads(policy_input)
        fixture_policy["role_permissions"].append({"role_id": "full-role", "permission_key": "evidence.case.manage"})
        policy = root / "policy.json"
        policy.write_bytes(canonical(fixture_policy))
        process([cli, "authority-local", "install-policy", "--db", authority, "--policy", policy,
                 "--policy-sha256", sha(policy.read_bytes()), "--expected-generation", "new"])
        credentials = {}
        for candidate in ("submitter", "reviewer", "limited-reviewer"):
            file = root / (candidate + ".session")
            result = json.loads(process([cli, "authority-local", "issue-session", "--db", authority, "--operator", candidate,
                                         "--ttl-seconds", "300", "--credential-out", file]))
            credentials[candidate] = (result["session_id"], file.read_text().strip())
        reg = service(gov, paths, credentials["submitter"][1], "REGISTER", command_id="register",
                      predecessor=None, reason="Synthetic local scope",
                      details={"revision": version, "receipt": fixture[6], "receipt_sha256": fixture[5],
                               "expires_at": "2099-01-02T00:00:00.000Z"})
        reviewed = service(gov, paths, credentials["reviewer"][1], "REVIEW", command_id="review",
                           predecessor=reg["event_position"], reason="Independent review", details="SUPPORTED_SCOPED")
        reviewed = service(gov, paths, credentials["reviewer"][1], "INSPECT")["head"]
        def apply_case(case_id, action, details):
            request = {"schema": "syneqis-i01-case-work-request/v1", "scope": SCOPE,
                       "audience": AUDIENCE, "session": credentials["submitter"][1],
                       "operation": "APPLY", "case_id": case_id, "command_id": case_id,
                       "predecessor": None, "reason": "Synthetic view lineage",
                       "evidence": {"case_id": "recovery-case", "position": reviewed["position"],
                                    "receipt_sha256": fixture[5]},
                       "action": action, "details": details}
            result = json.loads(process([gov, "cases", root / "case-work.sqlite3", paths["i01"], authority,
                                         paths["p05"]], data=canonical(request)))["result"]["head"]
            assert result["event_sha256"] == sha(canonical(result["event"]))
            return result

        def case_ref(event):
            return {key: event["event"][key] for key in ("case_id", "position")} | {"event_sha256": event["event_sha256"]}

        audit_run = apply_case("run-views", "RECORD_RUN", {"run_ref": "fixture-run"})
        finding = apply_case("finding-views", "OPEN_FINDING", {"run": case_ref(audit_run), "occurrence": "one",
                             "control": "fictional-control", "resource": "fixture-resource", "title": "Synthetic finding",
                             "earlier_finding": None})
        incident = apply_case("incident-views", "OPEN_INCIDENT", {"finding": case_ref(finding),
                              "incident_ref": "fixture-incident", "risk_ref": "fixture-risk"})
        time.sleep(0.010)
        cut = datetime.now(timezone.utc)
        original = dataset(reviewed, incident, cut)
        input_file = root / "request.json"
        store = root / "views.sqlite"

        def run(request, pin=None, code=0, expected_error=None, token_owner="reviewer", verify=None):
            data = canonical(request)
            input_file.write_bytes(data)
            args = [views, "verify" if verify else "compute", store, authority, paths["i01"], paths["p05"],
                    input_file, pin or sha(data)]
            if verify:
                args.append(verify)
            token = credentials[token_owner][1]
            response = subprocess.run(args, input=(token + "\n").encode(), capture_output=True, timeout=60)
            assert response.returncode == code, (response.returncode, response.stderr.decode())
            assert token.encode() not in response.stdout + response.stderr
            if expected_error:
                assert response.stderr.decode().strip() == expected_error, (response.stderr.decode(), expected_error)
            return response.stdout.strip()

        first = run(original)
        expected = json.loads(first)
        by_kind = {item["reference"]["id"]: item for item in expected["projection"]["records"]}
        assert expected["projection"]["applicability"]["denominator"] == 1
        assert by_kind["policy-1"]["details"]["implementation_status"] == "MISSING"
        assert by_kind["assignment-1"]["details"]["acknowledgment_observed"]
        assert by_kind["role-2"]["status"] == "ROLE_REVIEW_REQUIRED"
        assert by_kind["gate-1"]["status"] == "SCOPED_GATE_EVIDENCE"
        assert by_kind["gate-2"]["status"] == "MISSING_GATE_EVIDENCE"
        assert by_kind["gate-3"]["status"] == "NOT_APPLICABLE_REVIEWED"
        assert by_kind["handoff-1"]["status"] == "SCOPED_HANDOFF_REFERENCE"
        assert by_kind["connector-1"]["details"]["assessment"] == "NOT_ASSESSED"
        assert by_kind["delivery-1"]["details"]["asserted_status"] == "FAILED"
        assert by_kind["delivery-1"]["status"] == "SCOPED_DELIVERY_RECEIPT"
        assert {item["status"] for item in expected["native_interfaces"]} == {"PENDING_NATIVE_CONTRACT"}
        assert run(original) == first
        assert run(original, verify=sha(first)) == first

        run(original, pin="0" * 64, code=20, expected_error="IDENTITY")
        run(original, token_owner="limited-reviewer", code=20, expected_error="SCOPE")
        wrong_scope = copy.deepcopy(original)
        wrong_scope["scope"] = SCOPE | {"workspace": "foreign-workspace"}
        run(wrong_scope, code=20, expected_error="SCOPE")
        wrong_ref = copy.deepcopy(original)
        wrong_ref["records"][4]["details"]["policy"]["sha256"] = "f" * 64
        run(wrong_ref, code=20, expected_error="IDENTITY")
        mutated = copy.deepcopy(original)
        mutated["records"][0]["details"]["reason"] = "Replaced history"
        run(mutated, code=20, expected_error="IDENTITY")
        mutated = copy.deepcopy(original)
        mutated["records"][-1]["details"]["receipt_id"] = "different-receipt"
        run(mutated, code=20, expected_error="CONFLICT")

        service(gov, paths, credentials["reviewer"][1], "CHALLENGE", command_id="challenge-after-cut",
                predecessor=reviewed["position"], reason="Changed after retained cut", details=None)
        assert run(original, verify=sha(first)) == first
        time.sleep(0.010)
        second = copy.deepcopy(original)
        new_cut = datetime.now(timezone.utc)
        second.update({"revision": "2", "prior": {"revision": "1", "sha256": sha(first)}, "cutoff": stamp(new_cut)})
        prior = original["records"][2]
        expired = row("CONTROL", "control3", version="2", predecessor=prior, **{
            **prior["details"], "effective_until": stamp(cut - timedelta(seconds=2)),
        })
        second["records"].append(expired)
        after = json.loads(run(second))
        projected = {item["reference"]["id"]: item for item in after["projection"]["records"]}
        assert after["projection"]["applicability"]["denominator"] is None
        assert projected["control3"]["status"] == "WAIVER_EXPIRED_REVIEW_REQUIRED"
        assert projected["gate-1"]["status"] == "STALE_GATE_EVIDENCE"
        assert projected["handoff-1"]["status"] == "HANDOFF_WITHHELD"
        process([cli, "authority-local", "revoke-session", "--db", authority,
                 "--session-id", credentials["reviewer"][0]])
        run(original, verify=sha(first), code=20, expected_error="SCOPE")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--install", required=True, type=Path)
    parser.add_argument("--views", type=Path)
    parser.add_argument("--governance", type=Path)
    parser.add_argument("--cli", type=Path)
    args = parser.parse_args()
    check(args.install.resolve(), (args.views or args.install / "bin/syneqis-assurance-views").resolve(),
          (args.governance or args.install / "bin/syneqis-evidence-governance").resolve(),
          (args.cli or args.install / "bin/syneqis-cli").resolve())
    print("I01 assurance views passed: exact scoped reviews, retained cuts, stale and revoked evidence, native contract holds")


if __name__ == "__main__":
    main()
