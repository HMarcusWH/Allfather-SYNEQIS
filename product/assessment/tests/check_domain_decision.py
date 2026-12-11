#!/usr/bin/env python3
"""Exercise a native local supplier assessment, review and decision end to end."""

import json
from datetime import datetime, timezone
from pathlib import Path
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from check_n10_intake import CLOCK, SCOPE, expected_receipt, prepare_profiles, trust, write_new
from check_operator_decision import Fixture as OperatorFixture, encoded, pin, require


def command(args, *, stdin=b"", code=0):
    result = subprocess.run(args, input=stdin, capture_output=True, timeout=60)
    require(result.returncode == code,
            f"{Path(args[0]).name} {args[1]} exited {result.returncode} instead of {code}: {result.stderr[:80]!r}")
    return result


def admitted_artifact(binaries, root):
    cli = binaries / "syneqis-cli"
    release = root / "released"
    command([cli, "release-demo", "--out", release])
    audience = "review-full"
    group, policy = prepare_profiles(release / "release", root / "verification")[audience]
    handoff = root / "handoff.json"
    trust_pin = write_new(handoff, trust(audience))
    selectors = ["--audience", audience, "--bundle", group / "bundle", "--expected", group / "expected.json",
                 "--policy", policy, "--trust", handoff, "--trust-sha256", trust_pin]
    checked = json.loads(command([binaries / "syneqis-verifier", "verify-n10-v1", *selectors,
                                  "--disclosure", group / "disclosure.json", "--as-of", CLOCK]).stdout)
    require(checked == expected_receipt(audience, trust(audience)), "independent P04 receipt mismatch")
    receipt_path = root / "checked.json"
    receipt_pin = write_new(receipt_path, checked)
    inbox = root / "recipient.sqlite3"
    command([cli, "n10-intake", *selectors, "--receipt", receipt_path, "--receipt-sha256", receipt_pin, "--db", inbox])
    return inbox, checked, receipt_pin


class ScopedOperators:
    def __init__(self, cli, root):
        self.cli = cli
        self.root = root
        self.db = root / "authority.sqlite3"
        self.sessions = {}
        self.credentials = {}
        definitions = (ROOT / "crates/cli/src/approval_demo_policy.json").read_bytes()
        definitions = definitions.replace(b'"demo"', b'"fixture-source"').replace(b'"synthetic"', b'"tenant-a"')
        policy = json.loads(definitions.replace(b'"council-lab"', b'"lab-b"'))
        for role in ("producer", "critic", "observer"):
            for permission in ("evidence.read", "recipient.review.full"):
                policy["role_permissions"].append({"role_id": role, "permission_key": permission})
        policy["role_permissions"].append({"role_id": "arbiter", "permission_key": "policy_change.propose"})
        policy_path = root / "policy.json"
        policy_path.write_bytes(encoded(policy))
        command([cli, "authority-local", "install-policy", "--db", self.db, "--policy", policy_path,
                 "--policy-sha256", pin(policy_path.read_bytes()), "--expected-generation", "new"])
        for actor in ("producer", "critic", "chair", "arbiter", "human", "observer"):
            credential = root / f"{actor}.credential"
            command([cli, "authority-local", "issue-session", "--db", self.db, "--operator", actor,
                     "--ttl-seconds", "300", "--credential-out", credential])
            self.credentials[actor] = credential.read_bytes().strip()

    provision_agent = OperatorFixture.provision_agent

    def step(self, actor, method, arguments, payload=None):
        request = encoded({"schema": "syneqis-operator-decision/v1", "operation": method,
                           "scope": SCOPE, "arguments": arguments})
        options = [self.cli, "operator-decision", "--db", self.db, "--request", self.root / "request.json",
                   "--request-sha256", pin(request)]
        (self.root / "request.json").write_bytes(request)
        if payload is not None:
            artifact = self.root / "payload"
            artifact.write_bytes(payload)
            options += ["--payload", artifact]
        response = json.loads(command(options, stdin=self.credentials[actor]).stdout)
        require(response["command_sha256"] == pin(request), "changed operator command binding")
        return response["receipt"]


def replay(binaries, assessment, root):
    inbox, receipt, receipt_pin = admitted_artifact(binaries, root)
    actors = ScopedOperators(binaries / "syneqis-cli", root)
    history = root / "history.sqlite3"

    def evidence(actor, action, **kwargs):
        request = encoded({"schema": "syneqis-i01-local-request/v1", "scope": SCOPE, "audience": "review-full",
                           "case_id": "assessment-evidence", "session": actors.credentials[actor].decode(),
                           "action": action, **kwargs})
        output = command([binaries / "syneqis-evidence-governance", history, actors.db, inbox], stdin=request).stdout
        return json.loads(output)["result"]

    created = evidence("producer", "REGISTER", command_id="assessment-evidence-registered", predecessor=None,
                       reason="Retain the checked fictional supplier evidence", details={
                           "revision": "1", "receipt": receipt, "receipt_sha256": receipt_pin,
                           "expires_at": "2099-12-31T00:00:00.000Z"})
    review = evidence("critic", "REVIEW", command_id="assessment-evidence-reviewed",
                      predecessor=created["event_position"], reason="Independent synthetic review", details="SUPPORTED_SCOPED")
    current = evidence("observer", "INSPECT")["head"]["evaluated_at"]
    for _ in range(100):
        time.sleep(0.005)
        cutoff = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        if cutoff > current:
            break
    else:
        raise ValueError("local authority cut has not passed")
    population = {"schema":"syneqis-assessment-domain-population/v1", "scope":SCOPE, "audience":"review-full",
                  "assessment":"supplier-lineage", "revision":"1", "catalogue_edition":"synthetic-1",
                  "integration":"IP-029", "window_start":"2000-01-01T00:00:00.000Z", "window_end":cutoff,
                  "members":[{"subject":"fictional-lab", "facts": {
                      "service":{"id":"service","version":"1"}, "expected_supplier":{"id":"synthetic-supplier","version":"1"},
                      "dependency":{"id":"dependency","version":"1"}, "edge_state":"CURRENT",
                      "supplier_candidates":[{"id":"synthetic-supplier","version":"1"}]}, "evidence":[{
                          "role":"dependency", "case":"assessment-evidence", "position":review["event_position"],
                          "predicate":"n10-t04-required-events:v1", "receipt_sha256":receipt_pin}]}]}
    population_path = root / "population.json"
    population_path.write_bytes(encoded(population))
    args = [root / "assessment.sqlite3", actors.db, history, inbox, population_path, pin(population_path.read_bytes())]
    token = actors.credentials["observer"]
    assessment_receipt = command([assessment, "compute-domain", *args], stdin=token).stdout.removesuffix(b"\n")
    result = json.loads(assessment_receipt)
    require(result["members"][0]["state"] == "DEPENDENCY_LINKED", "fixture supplier dependency unresolved")
    assessment_pin = pin(assessment_receipt)
    action = command([assessment, "domain-action", *args, assessment_pin], stdin=token).stdout.removesuffix(b"\n")
    require(json.loads(action)["assessment_sha256"] == assessment_pin, "assessment action lost its pin")

    author = actors.provision_agent("producer", "RESEARCHER", "RESEARCH_NOTE")
    critic = actors.provision_agent("critic", "REVIEWER", "REPLAY_ASSESSMENT")
    mission = {"mission":"assess-supplier-dependency"}
    actors.step("producer", "CREATE_MISSION", {**mission, **author, "objective":"Review a fictional scoped dependency."})
    actors.step("producer", "ACTIVATE_MISSION", mission)
    citation = {"reference":result["identity"], "payload_sha256":assessment_pin}
    actors.step("producer", "ATTACH_EVIDENCE", {**mission, **citation}, assessment_receipt)
    proposal = {"proposal":"review-supplier-dependency"}
    submitted = actors.step("producer", "SUBMIT_PROPOSAL", {**mission, **author, **proposal, "profile":"RESEARCH_NOTE",
                            "payload_sha256":pin(action), "citations":[citation]}, action)
    proposal_pin = {**proposal, "proposal_sha256":submitted["sha256"]}
    actors.step("chair", "OPEN_COUNCIL", proposal_pin)
    actors.step("critic", "ASSESS", {**proposal_pin, **critic, "recommendation":"PROCEED_TO_ARBITER", "citation":citation,
                "rationale":"The scoped archived assessment supports a local review."})
    council = actors.step("chair", "FREEZE_COUNCIL", proposal_pin)
    verdict = actors.step("arbiter", "ARBITRATE", {**proposal_pin, "council_sha256":council["sha256"]})
    exact = {**proposal_pin, "verdict_sha256":verdict["sha256"], "action_sha256":pin(action)}
    requested = actors.step("producer", "REQUEST_APPROVAL", {**exact, "ttl_seconds":180}, action)
    action_path = root / "action.json"
    action_path.write_bytes(action)
    approval_input = encoded({"schema":"syneqis-approval-case/v1", "operation":"APPROVE", "scope":SCOPE,
        "proposal_id":proposal["proposal"], "proposal_sha256":proposal_pin["proposal_sha256"],
        "verdict_sha256":verdict["sha256"], "action_sha256":pin(action), "request_sha256":requested["request_sha256"],
        "request_entry_sha256":requested["entry_sha256"], "session":actors.credentials["human"].decode()})
    approved = json.loads(command([actors.cli, "approval-case", "--db", actors.db, "--action", action_path],
                                  stdin=approval_input).stdout)["case"]
    require(approved["state"] == "APPROVED", "independent human decision did not approve")
    observe = [assessment, "observe-domain-decision", *args, assessment_pin]
    held = command([*observe, str(approved["sequence"]), approved["entry_sha256"]], stdin=token, code=20)
    require(held.stderr == b"INVALID_TRANSITION\n", "unconsumed review became a completed action")
    written = actors.step("producer", "CONSUME_APPROVAL", {**exact, "request_sha256":requested["request_sha256"]}, action)
    trace = json.loads(command([*observe, str(written["sequence"]), written["entry_sha256"]], stdin=token).stdout)
    require(trace["assessment_sha256"] == assessment_pin and trace["entry"]["effect_sha256"] == pin(action),
            "native scope-bound decision observation did not retain the exact assessment")
    require(trace["entry"]["request_sha256"] == requested["request_sha256"] and trace["native_assessment"] == "NOT_ASSESSED",
            "wrong decision request or native disposition")
    rejected = command([*observe, str(written["sequence"]), "0" * 64], stdin=token, code=20)
    require(rejected.stderr == b"MISSING_PREREQUISITE\n", "altered ledger tip accepted")
    print("I02 domain action retained the admitted I01 review, exact N06 approval and scoped decision readback.")


if __name__ == "__main__":
    binaries = Path(sys.argv[1]).resolve(strict=True)
    assessment = Path(sys.argv[2]).resolve(strict=True) if len(sys.argv) > 2 else binaries / "syneqis-assessment"
    with tempfile.TemporaryDirectory(prefix="syneqis-i02-domain-") as temporary:
        replay(binaries, assessment, Path(temporary))
