"""Exercise the installed local exchange using the public versioned T04 oracle."""

from contextlib import closing
import json
from pathlib import Path
import sqlite3
import subprocess

from check_n10_intake import CLOCK as CLOCK1, execute, write_new
from check_n10_versioned_recipient import ack, admitted_receipts, check_inbox, intent
from check_n10_review import FULL, LIMITED, SCOPE, canonical, require, sha
from replay_n10_v2 import CLOCK as CLOCK2


def open_reviewed_case(install, work, inbox, fixture):
    root = Path(__file__).resolve().parents[1]
    provision = work / "provision-governance-fixture"
    library = install / "lib"
    execute(["rustc", "--edition", "2021", root / "apps/workbench/governance_test_session.rs",
             "-L", f"dependency={library}",
             "--extern", f"syneqis_identity={library / 'libsyneqis_identity.rlib'}",
             "--extern", f"syneqis_kernel={library / 'libsyneqis_kernel.rlib'}", "-o", provision],
            0, json_output=False)
    policy = root / "product/evidence_governance/tests/fixtures/authority.json"
    require(sha(policy.read_bytes()) == "7876eacb3e01945ae00ece743c216a91e06dd6b4cca9ee81daf9a3092bd0dd06",
            "separate synthetic governance policy changed")
    authority = work / "exchange-authority.sqlite3"
    history = work / "exchange-governance.sqlite3"
    provisioned = execute([provision, authority, policy], 0, json_output=False).stdout.decode("ascii").splitlines()
    require(len(provisioned) == 2 and all(len(secret) == 64 for secret in provisioned),
            "missing synthetic governance authority")
    submitter, reviewer = provisioned

    def observe(secret, action, *, code=0, **extra):
        request = {"schema": "syneqis-i01-local-request/v1", "scope": SCOPE, "audience": FULL,
                   "case_id": "recurring-withdrawal", "session": secret, "action": action, **extra}
        reply = subprocess.run([install / "bin/syneqis-evidence-governance", history, authority, inbox],
                               input=canonical(request), capture_output=True, timeout=60, check=False)
        require(reply.returncode == code and secret.encode("ascii") not in reply.stdout
                and secret.encode("ascii") not in reply.stderr, "unexpected native governance result")
        body = json.loads(reply.stdout)
        require(body["schema"] == "syneqis-i01-local-reply/v1", "unexpected evidence governance schema")
        return body["result"]

    registered = observe(submitter, "REGISTER", command_id="recurring-register", predecessor=None,
                         reason="Register the exact corrected local receipt.",
                         details={"revision": "2", "receipt": fixture[6], "receipt_sha256": fixture[5],
                                  "expires_at": "2099-01-02T00:00:00.000Z"})
    reviewed = observe(reviewer, "REVIEW", command_id="recurring-review",
                       predecessor=registered["event_position"], reason="Review the exact fixture evidence.",
                       details="SUPPORTED_SCOPED")
    require(observe(reviewer, "INSPECT")["head"]["state"] == "REVIEWED", "fixture review did not commit")

    def withdraw():
        arguments = {"command_id": "recurring-withdraw", "predecessor": reviewed["event_position"],
                     "reason": "Withdraw this evidence independently of delivery.", "details": None}
        first = observe(submitter, "WITHDRAW", **arguments)
        retry = observe(submitter, "WITHDRAW", **arguments)
        require(not first["replay"] and retry["replay"] and first["event_position"] == retry["event_position"],
                "the exact withdrawal retry created a second event")

    def check_withdrawn():
        view = observe(reviewer, "INSPECT")
        events = observe(reviewer, "HISTORY", after=0, limit=8)["events"]
        require([event["action"] for event in events] == ["REGISTER", "REVIEW", "WITHDRAW"]
                and view["head"] == events[-1] and view["head"]["state"] == "WITHDRAWN"
                and view["head"]["disposition"] is None
                and all(event["evidence"]["receipt_sha256"] == fixture[5] for event in events)
                and [event["predecessor"] for event in events] == [None, events[0]["position"], events[1]["position"]],
                "recurring transport recovery changed the recipient governance history")
        adverse = observe(reviewer, "REVIEW", code=20, command_id="recurring-stale-review",
                          predecessor=reviewed["event_position"], reason="Attempt a stale review after withdrawal.",
                          details="SUPPORTED_SCOPED")
        require(adverse.get("error") == "CONFLICT", "a stale review reopened withdrawn evidence")
        return events

    return withdraw, check_withdrawn


def observe_recurring_exchange(cli, releases, work):
    work.mkdir()
    fixtures = admitted_receipts(cli, releases, work)
    install = cli.parent.parent
    manifest = sha((install / "install-manifest.json").read_bytes())
    db = work / "recurring.sqlite3"

    def call(version, audience, command, *args, manifest_pin=manifest):
        return [cli.with_name("syneqis-local-exchange"), "--install", install,
                "--manifest-sha256", manifest_pin, "--db", db, "--version", version,
                "--audience", audience, command, *args]

    def exchange(version, audience, command, *args, exit_code=0, manifest_pin=manifest):
        return execute(call(version, audience, command, *args, manifest_pin=manifest_pin), exit_code)

    def receive(version, audience, trusted=True, exit_code=0, receipt_pin=None):
        group, policy, trust, trust_pin, _, expected, _ = fixtures[(version, audience, trusted)]
        args = [
            "--bundle", group / "bundle", "--expected", group / "expected.json",
            "--policy", policy, "--disclosure", group / "disclosure.json",
            "--as-of", CLOCK1 if version == "1" else CLOCK2,
            "--receipt-sha256", expected if receipt_pin is None else receipt_pin,
        ]
        if trusted:
            args += ["--trust", trust, "--trust-sha256", trust_pin]
        return exchange(version, audience, "receive", *args, exit_code=exit_code)

    rejected = exchange("1", FULL, "reconcile", exit_code=20, manifest_pin="0" * 64)
    require(rejected["state"] == "EXCHANGE_REFUSED" and not db.exists(),
            "a rejected release changed the inbox")
    rejected = receive("1", FULL, exit_code=20, receipt_pin="0" * 64)
    require(rejected["state"] == "EXCHANGE_REFUSED" and not db.exists(),
            "a changed receipt pin changed the inbox")
    accepted = []
    for version in ("1", "2"):
        initial = receive(version, FULL)
        require(initial["intake"]["state"] == "RECEIVED" and initial["intake"]["result"] == "CREATED",
                "verified receipt did not create its own version")
        require(initial["installation"]["manifest_sha256"] == manifest, "installed build identity not retained")
        repeated = receive(version, FULL)["intake"]
        require(repeated["intent_id"] == intent(FULL, version) and repeated["result"] == "EXISTING",
                "delivery retry did not reuse the original intent")
        pending = exchange(version, FULL, "reconcile")["handoff"]
        require(pending["handoff_state"] == "PENDING" and pending["intake_state"] == "RECEIVED",
                "intake substituted for acknowledgement")

        body, command = ack(cli, db, version, FULL, fixtures[(version, FULL, True)], work)
        args = command[-4:]
        if version == "2":
            with closing(sqlite3.connect(db, isolation_level=None)) as locker:
                locker.execute("BEGIN IMMEDIATE")
                blocked = exchange(version, FULL, "acknowledge", *args, exit_code=30)
                require(blocked["state"] == "RECONCILE_REQUIRED", "locked recipient was treated as available")
                locker.execute("ROLLBACK")
            require(exchange(version, FULL, "reconcile")["handoff"] == pending,
                    "acknowledgement outage changed a pending handoff")

            withdraw, check_withdrawn = open_reviewed_case(install, work, db, fixtures[(version, FULL, True)])
            # Discard the response from a real committed acknowledgement.
            lost = subprocess.run(call(version, FULL, "acknowledge", *args), stdout=subprocess.DEVNULL,
                                  stderr=subprocess.PIPE, timeout=60, check=False)
            require(lost.returncode == 0, "separate acknowledgement did not commit")
            withdraw()
            prior_history = check_withdrawn()
        else:
            require(exchange(version, FULL, "acknowledge", *args)["handoff"]["state"] == "ACKNOWLEDGED",
                    "separate acknowledgement did not commit")

        after_restart = exchange(version, FULL, "reconcile")["handoff"]
        require(after_restart["handoff_state"] == "ACKNOWLEDGED"
                and after_restart["intent_id"] == intent(FULL, version),
                "reconciliation did not recover the stored acknowledgement")
        require(exchange(version, FULL, "acknowledge", *args)["handoff"]["state"] == "ACKNOWLEDGED",
                "acknowledgement retry did not preserve the original")
        if version == "2":
            require(receive(version, FULL)["intake"]["result"] == "EXISTING"
                    and check_withdrawn() == prior_history,
                    "exact delivery or acknowledgement retry changed withdrawn evidence")
        altered = work / ("altered-v" + version + "-ack.json")
        altered_pin = write_new(altered, dict(body, ack_id="altered-ack"))
        require(exchange(version, FULL, "acknowledge", "--ack", altered,
                         "--ack-sha256", altered_pin, exit_code=20)["state"] == "EXCHANGE_REFUSED",
                "changed acknowledgement overwrote durable history")
        accepted.append(body)

    require(receive("2", FULL, False, exit_code=10)["intake"]["result"] == "CONFLICT",
            "changed verification basis overwrote the current receipt")
    require(receive("2", LIMITED)["intake"]["state"] == "PENDING", "limited coverage was promoted")
    limited = exchange("2", LIMITED, "reconcile")["handoff"]
    require(limited["handoff_state"] == "PENDING" and limited["intent_id"] == intent(LIMITED, "2"),
            "limited audience observed another audience's acknowledgement")
    check_inbox(db, fixtures, [("1", FULL, True), ("2", FULL, True), ("2", LIMITED, True)], accepted, 1)
    print("Local exchange: outage, lost acknowledgement recovery, independent withdrawal, exact retries, receipt conflict and audience isolation passed.")
