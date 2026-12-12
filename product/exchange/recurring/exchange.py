#!/usr/bin/env python3
"""Replay the local T04 exchange through the installed verifier and recipient."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile


class ExchangeRefusal(ValueError):
    """The selected installation, evidence or reported state could not be bound."""


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def installed_programs(root, expected_manifest):
    manifest_path = root / "install-manifest.json"
    manifest_bytes = manifest_path.read_bytes()
    if sha256(manifest_bytes) != expected_manifest:
        raise ExchangeRefusal("Installation manifest differs from the retained pin.")
    manifest = json.loads(manifest_bytes)
    if manifest["schema"] != "syneqis-development-install/v1":
        raise ExchangeRefusal("Unsupported installation manifest.")
    for key in ("commit", "tree"):
        if re.fullmatch(r"[0-9a-f]{40}", manifest[key]) is None:
            raise ExchangeRefusal("Invalid installation identity.")
    for name in ("syneqis-cli", "syneqis-verifier", "syneqis-evidence-governance"):
        relative = f"bin/{name}"
        program = root / relative
        record = manifest["files"][relative]
        if (
            program.is_symlink()
            or not program.is_file()
            or stat.S_IMODE(program.stat().st_mode) != 0o755
            or record["mode"] != "0755"
        ):
            raise ExchangeRefusal(f"Installed {name} differs from its manifest.")
        with program.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != record["sha256"]:
                raise ExchangeRefusal(f"Installed {name} differs from its manifest.")
    return {
        "commit": manifest["commit"],
        "tree": manifest["tree"],
        "manifest_sha256": expected_manifest,
    }


def run(program, *arguments):
    return subprocess.run([program, *arguments], capture_output=True, timeout=60, check=False)


def record(result, exit_codes):
    if result.returncode not in exit_codes:
        raise ExchangeRefusal(
            f"Native command refused the request ({result.returncode}): "
            f"{result.stderr.decode(errors='replace').strip()}"
        )
    body = json.loads(result.stdout)
    if not isinstance(body, dict):
        raise ExchangeRefusal("Expected a native observation object.")
    return body


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def checked_pin(pin):
    if not isinstance(pin, str) or not re.fullmatch(r"[a-f0-9]{64}", pin):
        raise ExchangeRefusal("Expected a lowercase SHA-256 pin.")
    return pin


def wire_pin(value):
    if value.get("algorithm") != "sha256" or value.get("profile") != "syneqis-wire-v1":
        raise ExchangeRefusal("Unexpected digest profile.")
    return checked_pin(value["hex"])


def scope_key(args):
    # Frozen N10 receiving identity. Do not select an intent from child output.
    return {
        "profile": "syneqis-audience-intake/v1",
        "release_lineage": "n10-t04-release",
        "release_version": args.version,
        "audience": args.audience,
        "subject": {"kind": "REQUEST", "native_id": "RQ-017", "source_system": "fixture-source",
                    "tenant": "tenant-a", "workspace": "lab-b", "version": args.version},
    }


def identity(args):
    return "intent-" + sha256(canonical(scope_key(args)))


def sync_dir(directory):
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def custody(args, create=False):
    # The operator owns the database directory. Keep independently checked
    # bytes outside both the inbox schema and the immutable installation.
    path = args.db.with_name(args.db.name + ".exchange")
    if create:
        path.mkdir(mode=0o700, exist_ok=True)
        sync_dir(path.parent)
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise ExchangeRefusal("Expected an owner-only exchange directory.")
    return path


def read_private(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 1_048_576):
            raise ExchangeRefusal("Expected a bounded owner-only custody record.")
        return stream.read(1_048_577)


def retain(args, name, data):
    """Write once. Never replace a different original on retry or concurrent publication."""
    root = custody(args, create=True)
    target = root / name
    with tempfile.NamedTemporaryFile(dir=root) as staged:
        staged.write(data)
        staged.flush()
        os.fsync(staged.fileno())
        try:
            os.link(staged.name, target)
        except FileExistsError:
            pass
    if read_private(target) != data:
        raise ExchangeRefusal("Retained custody record differs from the original.")
    sync_dir(root)
    return target


def receipt_name(args, pin):
    return f"{identity(args)}-receipt-{checked_pin(pin)}.json"


def retained_receipt(args, pin):
    raw = read_private(custody(args) / receipt_name(args, pin))
    if sha256(raw) != pin:
        raise ExchangeRefusal("Retained receipt differs from the independent pin.")
    return json.loads(raw)


def pending(reason):
    return 30, {"state": "RECONCILE_REQUIRED", "reason": reason}


def unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ExchangeRefusal("Repeated field in recipient output.")
    return result


def require_observation(condition):
    if not condition:
        raise ExchangeRefusal("Recipient reply differs from the requested operation.")


def validate_observation(args, code, body):
    require_observation(body["audience"] == args.audience and body["intent_id"] == identity(args))
    if args.command != "acknowledge":
        key = scope_key(args)
        require_observation(body["release_version"] == key["release_version"]
                            and body["release_lineage"] == key["release_lineage"]
                            and body["subject"] == key["subject"])
        wire_pin(body["bundle_digest"])
    if args.command == "receive":
        require_observation(wire_pin(body["receipt_digest"]) == args.receipt_sha256)
        if code == 10:
            require_observation(body["result"] == body["state"] == "CONFLICT")
        else:
            require_observation(code == 0 and body["result"] in ("CREATED", "EXISTING")
                                and body["state"] in ("PENDING", "RECEIVED"))
        return
    require_observation(code == 0 and body["scope"] == "SYNTHETIC_LOCAL_ONLY"
                        and body["native_partner_acknowledgement"] == "NOT_ASSESSED")
    if args.command == "acknowledge":
        require_observation(body["state"] == "ACKNOWLEDGED"
                            and wire_pin(body["ack_digest"]) == args.ack_sha256)
        return
    require_observation(body["intake_state"] in ("RECEIVED", "PENDING")
                        and body["handoff_state"] in ("ACKNOWLEDGED", "PENDING"))
    wire_pin(body["receipt_digest"])
    wire_pin(body["envelope_digest"])
    if body["handoff_state"] == "ACKNOWLEDGED":
        require_observation(body["intake_state"] == "RECEIVED"
                            and bool(body["ack_id"]) and bool(body["ack_observed_time"]))
        wire_pin(body["ack_digest"])
    else:
        require_observation(body["ack_id"] is body["ack_digest"] is body["ack_observed_time"] is None)
    count = body["conflict_count"]
    require_observation(type(count) is int and count >= 0 and isinstance(body["conflicts"], list)
                        and len(body["conflicts"]) == min(count, 64)
                        and body["conflicts_truncated"] is (count > 64))
    for conflict in body["conflicts"]:
        wire_pin(conflict["receipt_digest"])
        wire_pin(conflict["envelope_digest"])


def dispatch(args, cli, *command):
    """Preserve the exact operation before calling a potentially committing child."""
    operation = {}
    if args.command in ("receive", "acknowledge"):
        pin = args.receipt_sha256 if args.command == "receive" else args.ack_sha256
        offered = {"schema": "syneqis-local-exchange-attempt/v1", "intent_id": identity(args),
                   "action": args.command, "audience": args.audience, "release_version": args.version,
                   "offered_sha256": checked_pin(pin), "manifest_sha256": args.manifest_sha256}
        raw = canonical(offered)
        operation = {"operation_sha256": sha256(raw), "operation": offered}
        retain(args, f"operation-{sha256(raw)}.json", raw)

    def ambiguous():
        code, report = pending("No complete native response. Reconcile this exact operation before retry.")
        return code, dict(report, **operation)

    try:
        result = run(cli, *command)
        # Only a complete, known native diagnostic is a definite refusal.
        rejected = (b"ENCODING", b"DUPLICATE", b"OUT_OF_RANGE", b"LIMIT", b"UNSUPPORTED",
                    b"SHAPE", b"SCOPE", b"IDENTITY", b"CONFLICT", b"INVALID_TRANSITION",
                    b"MISSING_PREREQUISITE", b"INVALID_PATH", b"INCONSISTENT_CUT")
        if result.stdout == b"" and (
            (result.returncode == 20 and result.stderr in (code + b"\n" for code in rejected))
            or (result.returncode == 64 and result.stderr == b"BAD_ARGUMENTS\n")
        ):
            return 20, dict(state="EXCHANGE_REFUSED", reason=result.stderr.decode().strip(), **operation)
        if result.returncode not in (0, 10) or result.stderr:
            return ambiguous()
        body = json.loads(result.stdout, object_pairs_hook=unique_fields)
        validate_observation(args, result.returncode, body)
    except (subprocess.TimeoutExpired, OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return ambiguous()
    return result.returncode, dict(observation=body, **operation)


def receive(args, cli, verifier):
    scope = ["--audience", args.audience, "--bundle", args.bundle]
    inputs = ["--expected", args.expected, "--policy", args.policy]
    trust = []
    if (args.trust is None) != (args.trust_sha256 == "none"):
        raise ExchangeRefusal("Trust requires its separate pin.")
    if args.trust is not None:
        trust = ["--trust", args.trust, "--trust-sha256", args.trust_sha256]
    result = run(
        verifier, f"verify-n10-v{args.version}", *scope, *inputs, *trust,
        "--disclosure", args.disclosure, "--as-of", args.as_of,
    )
    if result.returncode not in (0, 10):
        return result.returncode, {"state": "VERIFIER_REFUSED", "verifier": record(result, (20, 30, 64))}
    receipt_bytes = result.stdout.removesuffix(b"\n")
    if sha256(receipt_bytes) != args.receipt_sha256:
        raise ExchangeRefusal("Verifier receipt differs from the independently retained pin.")
    verdict = record(result, (0, 10))

    # A verified candidate may later be refused or conflict. Its presence in
    # custody alone says nothing about the authoritative inbox.
    verification_receipt = verdict["receipt_id"]
    verification = {"exit": result.returncode,
                    "checks": {item["check_id"]: item["status"] for item in verdict["checks"]}}
    name = receipt_name(args, args.receipt_sha256)
    receipt = retain(args, name, receipt_bytes)
    retain(args, name + ".verification", canonical(dict(verification, receipt_sha256=args.receipt_sha256)))
    code, report = dispatch(
        args, cli, "n10-intake" if args.version == "1" else "n10-intake-v2", *scope, *inputs,
        "--db", args.db, "--receipt", receipt, "--receipt-sha256", args.receipt_sha256,
        "--trust", args.trust if args.trust is not None else "-",
        "--trust-sha256", args.trust_sha256,
    )
    report.update(verification_receipt=verification_receipt, verification=verification,
                  custody={"file": name, "sha256": args.receipt_sha256})
    if code in (0, 10):
        report.update(state="INTAKE_OBSERVED", intake=report.pop("observation"))
    return code, report


def reverify(args, observation):
    """Prepare a separate review of changed trust over the same source revision."""
    prior = wire_pin(observation["receipt_digest"])
    new = checked_pin(args.successor_sha256)
    if (args.original_sha256 != prior or new == prior or observation["intake_state"] != "PENDING"
            or not any(wire_pin(c["receipt_digest"]) == new
                       and c["envelope_digest"] == observation["envelope_digest"]
                       for c in observation["conflicts"])):
        raise ExchangeRefusal("Expected the original pending receipt and a recorded trust conflict.")
    original, successor = (retained_receipt(args, pin) for pin in (prior, new))

    def fixed_fields(receipt):
        return {**{k: v for k, v in receipt.items() if k not in ("trust_digest", "receipt_id", "checks")},
                "checks": [r for r in receipt["checks"] if r["check_id"] != "TRUST"]}

    def trust(receipt):
        return [r["status"] for r in receipt["checks"] if r["check_id"] == "TRUST"]

    if (fixed_fields(original) != fixed_fields(successor) or trust(original) != ["UNVERIFIED"]
            or trust(successor) != ["VALID"] or successor["trust_digest"] is None
            or original["bundle_digest"] != observation["bundle_digest"]):
        raise ExchangeRefusal("A change of trust over identical disclosed evidence is required.")
    proposal = {"schema": "syneqis-local-reverification/v1", "intent_id": identity(args),
                "release_version": args.version, "audience": args.audience,
                "predecessor_sha256": prior, "successor_sha256": new,
                "envelope_digest": observation["envelope_digest"],
                "bundle_digest": observation["bundle_digest"],
                "trust_digest": successor["trust_digest"],
                "checks": {item["check_id"]: item["status"] for item in successor["checks"]}}
    data = canonical(proposal)
    pin = sha256(data)
    retain(args, f"reverification-{pin}.json", data)
    return 0, {"state": "REVERIFICATION_REVIEW_REQUIRED", "proposal": proposal,
               "proposal_sha256": pin, "handoff": observation}


def governed(args, cli, observed, pin, receipt):
    """Submit recovered bytes or resolve a trust proposal under native I01 authority."""
    secret = checked_pin(sys.stdin.readline(66).removesuffix("\n"))
    subject = scope_key(args)["subject"]
    scope = {k: subject[k] for k in ("source_system", "tenant", "workspace")}
    common = dict(schema="syneqis-i01-local-request/v1", scope=scope, audience=args.audience,
                  case_id=args.case_id)
    if not args.authority.is_file() or (args.command == "resolve" and not args.history.is_file()):
        raise ExchangeRefusal("Missing native authority or history.")
    if not args.reason.strip():
        raise ExchangeRefusal("Provide a reason for the evidence action.")

    def call(action, **fields):
        packet = canonical(dict(common, session=secret, action=action, **fields))
        result = subprocess.run([cli.with_name("syneqis-evidence-governance"),
                                 args.history, args.authority, args.db],
                                input=packet, capture_output=True, timeout=60, check=False)
        reply = json.loads(result.stdout, object_pairs_hook=unique_fields)
        require_observation(reply["schema"] == "syneqis-i01-local-reply/v1" and not result.stderr)
        body = reply["result"]
        require_observation(result.returncode == 0 or
                            (result.returncode == 20 and set(body) == {"error"}))
        return body

    proposal = None
    if args.command == "register":
        action = "REGISTER" if args.predecessor is None else "SUPERSEDE"
        details = dict(revision=args.version, receipt=receipt, receipt_sha256=pin, expires_at=args.expires_at)
        reason = args.reason
    else:
        proposal = checked_pin(args.proposal_sha256)
        raw = read_private(custody(args) / f"reverification-{proposal}.json")
        if sha256(raw) != proposal:
            raise ExchangeRefusal("Changed proposal.")
        offered = json.loads(raw)
        checked = argparse.Namespace(**vars(args), original_sha256=pin,
                                     successor_sha256=offered["successor_sha256"])
        if reverify(checked, observed)[1]["proposal_sha256"] != proposal:
            raise ExchangeRefusal("Proposal no longer matches the conflict.")
        action = "REVIEW"
        # Resolving trust does not convert an immutable pending intake into
        # received evidence. A corrected release needs a fresh review.
        details = "REVIEW_REQUIRED" if args.decision == "ACCEPT_TRUST" else "GAP"
        reason = f"{args.decision} {proposal} {args.reason}"

    fields = dict(predecessor=args.predecessor, details=details, reason=reason)
    command = "local-" + sha256(canonical(dict(common, action=action, **fields)))
    try:
        if proposal:
            before = call("INSPECT")
            if "error" in before:
                return 20, dict(state="EXCHANGE_REFUSED", reason=before["error"])
            head = before["head"]
            if (not head or head["evidence"]["receipt_sha256"] != pin
                    or head["evidence"]["intent_id"] != identity(args)
                    or (head["command_id"] != command and
                        (head["position"] != args.predecessor or before["expired"]))):
                return 20, dict(state="EXCHANGE_REFUSED", reason="STALE_OR_DIFFERENT_EVIDENCE")
        result = call(action, command_id=command, **fields)
        if "error" in result and result["error"] in {
            "SCOPE", "IDENTITY", "CONFLICT", "INVALID_TRANSITION", "MISSING_PREREQUISITE",
            "BAD_ARGUMENTS", "SHAPE", "LIMIT", "ENCODING"
        }:
            return 20, dict(state="EXCHANGE_REFUSED", reason=result["error"])
        position = result["event_position"]
        event, = call("HISTORY", after=position - 1, limit=1)["events"]
        evidence = event["evidence"]
        require_observation(event["position"] == position and event["command_id"] == command
                            and event["action"] == action and event["reason"] == reason
                            and event["predecessor"] == args.predecessor
                            and evidence["intent_id"] == identity(args) and evidence["receipt_sha256"] == pin
                            and evidence["receipt"] == receipt and evidence["revision"] == args.version
                            and (not proposal or (event["disposition"] == details
                                                  and event["actor"] != evidence["submitter"])))
    except (ValueError, KeyError, TypeError, OSError, subprocess.TimeoutExpired, RecursionError):
        return 30, dict(state="RECONCILE_REQUIRED", command_id=command,
                        reason="Repeat the exact request to recover its native event.")
    return 0, dict(state="TRUST_DECISION_RECORDED" if proposal else "EVIDENCE_REGISTERED",
                   command_id=command, event_position=position, replay=result["replay"],
                   actor=event["actor"], authority_position=event["authority_position"],
                   policy_sha256=event["policy_sha256"], receipt_sha256=pin, handoff=observed,
                   proposal_sha256=proposal, decision=args.decision if proposal else None,
                   recorded_disposition=event["disposition"], authority_granted=False)


def handle(args, cli, verifier):
    scope = ["--audience", args.audience, "--db", args.db]
    if args.command == "receive":
        return receive(args, cli, verifier)
    if args.command == "acknowledge":
        verb = "n10-local-ack" if args.version == "1" else "n10-local-ack-v2"
        code, report = dispatch(args, cli, verb, *scope, "--ack", args.ack, "--ack-sha256", args.ack_sha256)
        if code == 0:
            report.update(state="ACKNOWLEDGEMENT_OBSERVED", handoff=report.pop("observation"))
        return code, report
    code, report = dispatch(args, cli, "n10-handoff-status", *scope, "--version", args.version)
    if code:
        return code, report
    observation = report["observation"]
    pin = wire_pin(observation["receipt_digest"])
    if args.command == "reverify":
        return reverify(args, observation)
    report = {"state": "DURABLE_HANDOFF_OBSERVED", "handoff": observation}
    if args.receipt_sha256 is not None and checked_pin(args.receipt_sha256) != pin:
        return 20, dict(report, state="RECEIPT_PIN_MISMATCH")
    if args.command == "reconcile" and args.ack_sha256 is not None:
        expected = checked_pin(args.ack_sha256)
        if observation["ack_digest"] is None:
            return 30, dict(report, state="RECONCILE_REQUIRED", reason="No acknowledgement is committed.")
        if expected != wire_pin(observation["ack_digest"]):
            return 20, dict(report, state="ACKNOWLEDGEMENT_PIN_MISMATCH")
    try:
        receipt = retained_receipt(args, pin)
    except (OSError, ValueError):
        report["custody"] = "MISSING_OR_INVALID"
        if args.command in ("recover-receipt", "register", "resolve"):
            return 30, dict(report, state="RECEIPT_RECOVERY_REQUIRED")
    else:
        report["custody"] = "RETAINED"
        if args.command in ("register", "resolve"):
            return governed(args, cli, observation, pin, receipt)
        if args.command == "recover-receipt":
            report.update(state="RECEIPT_RECOVERED", receipt=receipt, receipt_sha256=pin,
                          receipt_file=receipt_name(args, pin))
    return 0, report


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--install", type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--version", choices=("1", "2"), required=True)
    parser.add_argument("--audience", choices=("review-full", "review-limited"), required=True)
    commands = parser.add_subparsers(dest="command", required=True)
    intake = commands.add_parser("receive")
    for option in ("bundle", "expected", "policy", "disclosure"):
        intake.add_argument("--" + option, type=Path, required=True)
    intake.add_argument("--as-of", required=True)
    intake.add_argument("--receipt-sha256", required=True)
    intake.add_argument("--trust", type=Path)
    intake.add_argument("--trust-sha256", default="none")
    ack = commands.add_parser("acknowledge")
    ack.add_argument("--ack", type=Path, required=True)
    ack.add_argument("--ack-sha256", required=True)
    status = commands.add_parser("reconcile")
    status.add_argument("--ack-sha256")
    status.add_argument("--receipt-sha256")
    recover = commands.add_parser("recover-receipt")
    recover.add_argument("--receipt-sha256", required=True)
    recheck = commands.add_parser("reverify")
    recheck.add_argument("--original-sha256", required=True)
    recheck.add_argument("--successor-sha256", required=True)
    for operation in ("register", "resolve"):
        cmd = commands.add_parser(operation, help="read one N03 session from standard input")
        cmd.add_argument("--history", required=True, type=Path)
        cmd.add_argument("--authority", required=True, type=Path)
        cmd.add_argument("--case-id", required=True)
        cmd.add_argument("--receipt-sha256", required=True)
        cmd.add_argument("--reason", required=True)
        cmd.add_argument("--predecessor", type=int, required=operation == "resolve")
        if operation == "register":
            cmd.add_argument("--expires-at", required=True)
        else:
            cmd.add_argument("--proposal-sha256", required=True)
            cmd.add_argument("--decision", choices=("ACCEPT_TRUST", "REJECT_TRUST"), required=True)
    return parser.parse_args()


def main():
    args = parse_args()
    install = args.install.resolve()
    try:
        version = installed_programs(install, args.manifest_sha256)
        code, report = handle(args, install / "bin/syneqis-cli", install / "bin/syneqis-verifier")
        report["installation"] = version
    except subprocess.TimeoutExpired:
        code = 30
        report = {"state": "RECONCILE_REQUIRED", "reason": "The native command timed out."}
    except (ValueError, KeyError, TypeError, OSError) as exc:
        code = 20
        report = {"state": "EXCHANGE_REFUSED", "reason": str(exc)}
    report["scope"] = "SYNTHETIC_T04_LOCAL_ONLY"
    report["recipient_review"] = "NOT_INSPECTED"
    report["current_reliance"] = "NOT_INSPECTED"
    report["partner_assessment"] = "NOT_ASSESSED"
    print(json.dumps(report, sort_keys=True))
    return code


if __name__ == "__main__":
    sys.exit(main())
