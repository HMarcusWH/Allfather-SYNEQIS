#!/usr/bin/env python3
"""Replay a synthetic local decision with owner-issued sessions and separate actors."""
import hashlib
import json
import sqlite3
import subprocess
import sys
import tempfile
from contextlib import closing
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCOPE = {"source_system": "demo", "tenant": "synthetic", "workspace": "council-lab"}
EVIDENCE = b"The local lab recorded a calibration gap."
ACTION = b"Append a synthetic note recording the calibration gap."


def pin(data):
    return hashlib.sha256(data).hexdigest()


def encoded(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


def require(condition, label):
    if not condition:
        raise ValueError(label)


class Fixture:
    def __init__(self, cli, directory):
        self.cli = cli
        self.directory = directory
        self.db = directory / "authority.sqlite"
        self.request = directory / "request.json"
        self.context = ["--source-system", SCOPE["source_system"], "--tenant", SCOPE["tenant"],
                        "--workspace", SCOPE["workspace"]]
        self.credentials = {}
        self.sessions = {}
        policy = json.loads((ROOT / "crates/cli/src/approval_demo_policy.json").read_bytes())
        for role, permission in [("observer", "evidence.read"), ("observer", "proposal.read"),
                                 ("arbiter", "policy_change.propose")]:
            policy["role_permissions"].append({"role_id": role, "permission_key": permission})
        policy_path = directory / "policy.json"
        policy_path.write_bytes(encoded(policy))
        require(self.owner("install-policy", "--policy", policy_path,
                           "--policy-sha256", pin(policy_path.read_bytes()),
                           "--expected-generation", "new")["generation"] == 1, "initial local policy")
        for actor in ["producer", "critic", "chair", "arbiter", "human", "observer"]:
            credential = directory / f"{actor}.credential"
            issued = self.owner("issue-session", "--operator", actor, "--ttl-seconds", "300",
                                "--credential-out", credential)
            self.credentials[actor] = credential.read_bytes()
            require(len(self.credentials[actor].strip()) == 64, "invalid owner-issued session")
            self.sessions[actor] = issued["session_id"]

    def run(self, args, stdin=b"", code=0):
        result = subprocess.run([self.cli, *args], input=stdin, capture_output=True, timeout=30)
        require(result.returncode == code, f"{args[:2]} returned {result.returncode} instead of {code}")
        require(not any(token.strip() in result.stdout or token.strip() in result.stderr
                        for token in self.credentials.values()), "operator credential leaked")
        return json.loads(result.stdout) if result.stdout else result.stderr.decode().strip()

    def owner(self, op, *args, **kwargs):
        return self.run(["authority-local", op, "--db", self.db, *args], **kwargs)

    def step(self, actor, op, arguments, payload=None, *, workspace=SCOPE["workspace"], code=0,
             wrong_pin=False):
        request = encoded({"schema": "syneqis-operator-decision/v1", "operation": op,
                           "scope": {**SCOPE, "workspace": workspace}, "arguments": arguments})
        self.request.write_bytes(request)
        request_pin = pin(request)
        options = ["operator-decision", "--db", self.db, "--request", self.request,
                   "--request-sha256", "0" * 64 if wrong_pin else request_pin]
        if payload is not None:
            path = self.directory / "payload"
            path.write_bytes(payload)
            options.extend(["--payload", path])
        report = self.run(options, self.credentials[actor], code)
        if isinstance(report, dict):
            require(report["command_sha256"] == request_pin and report["operation"] == op,
                    "response did not bind the exact command")
            return report["receipt"]
        return report

    def provision_agent(self, actor, role, profile):
        agent = f"{actor}-agent"
        fields = {"agent": agent, "contract": f"{actor}-contract"}
        self.step(actor, "REGISTER_AGENT", {"agent": agent, "role": role})
        self.step(actor, "DRAFT_CONTRACT", {**fields, "version": 1, "profile": profile,
                                          "valid_from": "2000-01-01T00:00:00.000Z", "valid_until": None})
        self.step(actor, "TRANSITION_CONTRACT", {**fields, "expected": "DRAFT", "next": "ACTIVE"})
        self.step(actor, "TRANSITION_AGENT", {"agent": agent, "expected": "DRAFT", "next": "ACTIVE"})
        return {**fields, "version": 1}

    def approve(self, actor, op, exact, request, *, code=0):
        action = self.directory / "exact-action"
        action.write_bytes(ACTION)
        proposal_id = exact["proposal"]
        pins = {k: v for k, v in exact.items() if k != "proposal"}
        command = {"schema": "syneqis-approval-case/v1", "operation": op, "scope": SCOPE,
                   "proposal_id": proposal_id, **pins, "request_sha256": request["request_sha256"],
                   "session": self.credentials[actor].decode().strip()}
        if op != "INSPECT":
            command["request_entry_sha256"] = request["entry_sha256"]
        return self.run(["approval-case", "--db", self.db, "--action", action], encoded(command), code)

    def effects(self):
        with closing(sqlite3.connect(f"{self.db.as_uri()}?mode=ro", uri=True)) as db:
            return db.execute("SELECT payload FROM record_effects").fetchall()


def replay(cli, directory):
    f = Fixture(cli, directory)
    genesis = f.owner("arbiter-head", *f.context)
    rules = encoded({"schema": "syneqis-arbiter-rules/v1", **SCOPE, "revision": genesis["revision"] + 1,
                     "predecessor_sha256": genesis["sha256"], "rules": []})
    proposed = f.step("arbiter", "PROPOSE_ARBITER_POLICY", {"payload_sha256": pin(rules)}, rules)
    require(proposed["reason"] == "POLICY_PROPOSED", "scope-bound arbiter proposal")
    adopted = f.owner("activate-arbiter-policy", *f.context, "--expected-revision", str(genesis["revision"]),
                      "--expected-sha256", genesis["sha256"], "--approved-sha256", proposed["sha256"])
    require(adopted["sha256"] == proposed["sha256"], "exact owner arbiter policy activation")

    author = f.provision_agent("producer", "RESEARCHER", "RESEARCH_NOTE")
    critic = f.provision_agent("critic", "REVIEWER", "REPLAY_ASSESSMENT")
    mission = {"mission": "calibration"}
    create = {**mission, **author, "objective": "Record an observed calibration gap."}
    require(f.step("producer", "CREATE_MISSION", create, wrong_pin=True, code=20) == "CONFLICT",
            "changed detached command pin was accepted")
    require(f.step("producer", "CREATE_MISSION", create, code=20,
                   workspace="another-lab")["reason"] == "SCOPE_MISMATCH", "foreign mission scope")
    require(f.step("producer", "CREATE_MISSION", {**create, "ignored": True}, code=20) == "SHAPE",
            "unknown fields were accepted")
    require(f.step("producer", "CREATE_MISSION", create)["reason"] == "MISSION_CREATED", "mission creation")
    require(f.step("producer", "ACTIVATE_MISSION", mission)["reason"] == "MISSION_ACTIVATED",
            "mission activation")
    citation = {"reference": {**SCOPE, "kind": "EVIDENCE", "native_id": "observation", "version": "01"},
                "payload_sha256": pin(EVIDENCE)}
    require(f.step("producer", "ATTACH_EVIDENCE", {**mission, **citation},
                   b"Changed bytes", code=20) == "CONFLICT", "substituted evidence was accepted")
    proposal = {"proposal": "local-note"}
    proposal_command = {**proposal, **mission, **author, "profile": "RESEARCH_NOTE",
                        "payload_sha256": pin(ACTION), "citations": [citation]}
    missing = f.step("producer", "SUBMIT_PROPOSAL", proposal_command, ACTION, code=20)
    require(missing["blocking_reference"] == citation["reference"], "missing evidence refusal")
    require(f.step("producer", "ATTACH_EVIDENCE", {**mission, **citation}, EVIDENCE)["reason"]
            == "EVIDENCE_ATTACHED", "attached evidence")
    require(f.step("observer", "INSPECT_EVIDENCE", citation)["payload_sha256"] == pin(EVIDENCE),
            "exact stored evidence")

    submitted = f.step("producer", "SUBMIT_PROPOSAL", proposal_command, ACTION)
    proposal_pin = {**proposal, "proposal_sha256": submitted["sha256"]}
    historical = f.step("observer", "INSPECT_PROPOSAL", proposal_pin)
    require(historical["payload_sha256"] == pin(ACTION), "exact stored proposal")
    require(f.step("chair", "OPEN_COUNCIL", proposal_pin)["reason"] == "COUNCIL_OPENED",
            "opened council")
    assessment = {**proposal_pin, **critic, "recommendation": "PROCEED_TO_ARBITER", "citation": citation,
                  "rationale": "The original cited observation supports local review."}
    require(f.step("producer", "ASSESS", assessment, code=20)["reason"]
            == "HMWH_SELF_REVIEW_MISREPRESENTED_AS_INDEPENDENT",
            "producer assessed own proposal")
    require(f.step("critic", "ASSESS", assessment)["reason"] == "ASSESSMENT_RECORDED",
            "independent council assessment")
    frozen = f.step("chair", "FREEZE_COUNCIL", proposal_pin)
    council = f.step("chair", "INSPECT_COUNCIL", {**proposal_pin, "record_sha256": frozen["sha256"]})
    require(council["payload_sha256"] == frozen["sha256"]
            and council["envelope"]["schema"] == "syneqis-council-result/v1",
            "exact council historical readback")
    verdict = f.step("arbiter", "ARBITRATE", {**proposal_pin, "council_sha256": frozen["sha256"]})
    require(verdict["verdict"] == "REQUIRE_HUMAN_APPROVAL", "exact arbitral verdict")
    declared = f.step("arbiter", "INSPECT_VERDICT", {**proposal_pin, "record_sha256": verdict["sha256"]})
    require(declared["payload_sha256"] == verdict["sha256"]
            and declared["envelope"]["schema"] == "syneqis-arbiter-verdict/v1",
            "exact verdict historical readback")

    exact = {**proposal_pin, "verdict_sha256": verdict["sha256"], "action_sha256": pin(ACTION)}
    request = f.step("producer", "REQUEST_APPROVAL", {**exact, "ttl_seconds": 180}, ACTION)
    consume = {**exact, "request_sha256": request["request_sha256"]}
    f.step("producer", "CONSUME_APPROVAL", consume, ACTION, code=20)
    require(f.approve("producer", "INSPECT", exact, request, code=20)["reason"] == "APPROVER_NOT_INDEPENDENT",
            "self approval attempt")
    require(f.effects() == [], "effect recorded before an independent approval")
    approval = f.approve("human", "APPROVE", exact, request)
    require(approval["case"]["state"] == "APPROVED", "independent exact approval")
    require(f.step("producer", "CONSUME_APPROVAL", consume, b"changed", code=20) == "CONFLICT",
            "substituted action was consumed")
    require(f.effects() == [], "substituted action created an effect")
    consumed = f.step("producer", "CONSUME_APPROVAL", consume, ACTION)
    retry = f.step("producer", "CONSUME_APPROVAL", consume, ACTION)
    require(consumed["reason"] == "LOCAL_RECORD_WRITTEN" and retry["reason"] == "ALREADY_RECORDED"
            and retry["entry_sha256"] == consumed["entry_sha256"] and retry["sequence"] == consumed["sequence"],
            "native approval did not have one durable effect")
    history = f.step("observer", "VERIFY_HISTORY",
                     {"sequence": consumed["sequence"], "tip_sha256": consumed["entry_sha256"]})
    require(history["reason"] == "VERIFIED" and history["entry"]["effect_sha256"] == pin(ACTION),
            "exact native decision history")
    f.owner("revoke-session", "--session-id", f.sessions["producer"])
    require(f.step("producer", "CONSUME_APPROVAL", consume, ACTION, code=20)["reason"] == "SESSION_REVOKED",
            "revoked principal retained consumption authority")
    require(f.effects() == [(ACTION,)], "expected one exact physical effect")
    print("Operator decision proved separate actors, exact transitions, refusal controls and one durable effect.")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="syneqis-operator-decision-") as directory:
        replay(Path(sys.argv[1]).resolve(strict=True), Path(directory))
