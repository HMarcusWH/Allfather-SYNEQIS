"""Exercise the installed local exchange using the public versioned T04 oracle."""

from check_n10_intake import CLOCK as CLOCK1, execute, write_new
from check_n10_versioned_recipient import ack, admitted_receipts, check_inbox, intent
from check_n10_review import FULL, LIMITED, require, sha
from replay_n10_v2 import CLOCK as CLOCK2


def observe_recurring_exchange(cli, releases, work):
    work.mkdir()
    fixtures = admitted_receipts(cli, releases, work)
    install = cli.parent.parent
    manifest = sha((install / "install-manifest.json").read_bytes())
    db = work / "recurring.sqlite3"

    def exchange(version, audience, command, *args, exit_code=0, manifest_pin=manifest):
        return execute(
            [cli.with_name("syneqis-local-exchange"), "--install", install,
             "--manifest-sha256", manifest_pin, "--db", db, "--version", version,
             "--audience", audience, command, *args],
            exit_code,
        )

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
        require(exchange(version, FULL, "acknowledge", *args)["handoff"]["state"] == "ACKNOWLEDGED",
                "separate acknowledgement did not commit")
        # A new process reconciles a committed acknowledgement even when
        # the caller has lost the delivery response.
        after_restart = exchange(version, FULL, "reconcile")["handoff"]
        require(after_restart["handoff_state"] == "ACKNOWLEDGED"
                and after_restart["intent_id"] == intent(FULL, version),
                "reconciliation did not recover the stored acknowledgement")
        require(exchange(version, FULL, "acknowledge", *args)["handoff"]["state"] == "ACKNOWLEDGED",
                "acknowledgement retry did not preserve the original")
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
    print("Local exchange: exact installation, two versions, retry, receipt conflict, interrupted-ack recovery and audience isolation passed.")
