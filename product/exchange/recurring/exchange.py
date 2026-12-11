#!/usr/bin/env python3
"""Replay the local T04 exchange through the installed verifier and recipient."""

import argparse
import hashlib
import json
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
    for name in ("syneqis-cli", "syneqis-verifier"):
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


def durable_record(result, exit_codes):
    if result.returncode == 30:
        return 30, {"state": "RECONCILE_REQUIRED", "reason": "The recipient could not report durable state."}
    return result.returncode, record(result, exit_codes)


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

    with tempfile.TemporaryDirectory(prefix="syneqis-exchange-") as work:
        receipt = Path(work) / "receipt.json"
        receipt.write_bytes(receipt_bytes)
        intake = run(
            cli, "n10-intake" if args.version == "1" else "n10-intake-v2", *scope, *inputs,
            "--db", args.db, "--receipt", receipt, "--receipt-sha256", args.receipt_sha256,
            "--trust", args.trust if args.trust is not None else "-",
            "--trust-sha256", args.trust_sha256,
        )
        code, observation = durable_record(intake, (0, 10))
        if code == 30:
            return code, observation
        return code, {
            "state": "INTAKE_OBSERVED",
            "verification_receipt": verdict["receipt_id"],
            "intake": observation,
        }


def handle(args, cli, verifier):
    scope = ["--audience", args.audience, "--db", args.db]
    if args.command == "receive":
        return receive(args, cli, verifier)
    if args.command == "acknowledge":
        verb = "n10-local-ack" if args.version == "1" else "n10-local-ack-v2"
        result = run(cli, verb, *scope, "--ack", args.ack, "--ack-sha256", args.ack_sha256)
        code, observation = durable_record(result, (0,))
        if code == 30:
            return code, observation
        return code, {"state": "ACKNOWLEDGEMENT_OBSERVED", "handoff": observation}
    result = run(cli, "n10-handoff-status", *scope, "--version", args.version)
    code, observation = durable_record(result, (0,))
    if code == 30:
        return code, observation
    return code, {"state": "DURABLE_HANDOFF_OBSERVED", "handoff": observation}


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
    commands.add_parser("reconcile")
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
    print(json.dumps(report, sort_keys=True))
    return code


if __name__ == "__main__":
    sys.exit(main())
