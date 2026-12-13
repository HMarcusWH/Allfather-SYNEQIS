"""Rehearse the local synthetic handover on a disposable loopback service."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parent
PROFILE = "f447ec3ce93aa196302897ecbc11dbc672bb9dccea73347a989b2e15584e6c5e"
PHASES = {"fresh": 231, "replay": 227, "challenged": 228, "corrected": 228}
SCOPE = dict(scope="LOCAL_SYNTHETIC", authority_granted=False, partner_assessment="NOT_ASSESSED",
             independent_qualification=False)


class Failure(Exception):
    pass


def require(ok, message):
    if not ok:
        raise Failure(message)


@contextmanager
def service(state, source, previous):
    args = [sys.executable, "-IB", ROOT / "reference_service.py", "--state", state,
            "--port", "0", "--example", source, "--profile", ROOT / "example-profile.json",
            "--profile-sha256", PROFILE]
    if previous:
        args.extend(["--previous-head", previous])
    with subprocess.Popen(args, cwd=state.parent, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as proc:
        try:
            require(select.select([proc.stdout], [], [], 15)[0], "startup timeout")
            raw = proc.stdout.readline(4096)
            require(raw, "startup refused, check the bundled profile and fixtures")
            startup = json.loads(raw)
            require(startup["profile_sha256"] == PROFILE, "unexpected profile")
            yield startup
        finally:
            proc.send_signal(signal.SIGINT)
            try:
                proc.wait(5)
            except subprocess.TimeoutExpired:
                proc.kill()
        require(proc.returncode == 0 and not list(state.glob("session-*.json")), "unclean service shutdown")


def run(folder, script, expected, *args):
    proc = subprocess.run([sys.executable, "-IB", ROOT / script, *args], cwd=folder, capture_output=True,
                          stdin=subprocess.DEVNULL, timeout=60)
    # HELD must remain a non-zero exit for the standalone reconciliation command.
    require(proc.returncode == int(expected == "HELD"), script + " did not return " + expected)
    data = json.loads(proc.stdout)
    require(data["result"] == expected and data["authority_granted"] is False
            and data["partner_assessment"] == "NOT_ASSESSED", "unexpected result from " + script)
    return data


def exercise(folder, phase, startup):
    start = startup["journal_sha256"]
    role = ["--role-file", startup["local_role_file"]]
    config = ["--config", folder / (phase + ".config"), *role]
    scope = ["--port", str(urlsplit(startup["url"]).port), "--channel", startup["channel"],
             "--feed-sha256", startup["feed_sha256"]]
    run(folder, "connection.py", "READY", "setup", *config, *scope,
        "--profile-sha256", PROFILE, "--expect-head", start)
    checkpoint = [] if phase == "fresh" else ["--expect-head", start]
    report = run(folder, "conformance.py", "PASS", *scope, *role, "--phase", phase, *checkpoint)
    head = report["journal_sha256"]
    advanced = phase in ("challenged", "corrected")
    require(report["phase"] == phase and report["scope"] == SCOPE["scope"] and report["resources"] == 37
            and report["checks"] == PHASES[phase] and report["held"] == (21 if advanced else 0)
            and (head != start) == (phase == "fresh"), "unexpected conformance totals or checkpoint")
    inventory = folder / (phase + ".json")
    inventory.write_text(json.dumps(report), encoding="utf-8")
    status = "HELD" if advanced else "MATCH"
    result = run(folder, "connection.py", status, "reconcile", *config, "--inventory", inventory,
                 "--expect-head", head)
    roles = result["roles"]
    require(result["head_matches"] is True and result["matches"] is True and result["journal_sha256"] == head
            and set(roles) == {"intake", "reviewer"}, "inventory or checkpoint mismatch")
    held = [row for role in roles.values() for row in role["held_receipts"]]
    held_pins = {row["receipt_sha256"] for row in held}
    baseline = set(report["receipts"].values())
    require(len(baseline) == 37 and len(report["history"]) == 2 and len(report["current"]) == 38
            and sum(role["current"] for role in roles.values()) == 38
            and sum(role["superseded"] for role in roles.values()) == 1
            and len(held) == (22 if advanced else 0) and len(held_pins & baseline) == report["held"]
            and (report["history"][-1] in held_pins) == advanced, "incorrect hold or history accounting")
    summary = dict(reconciliation=status, journal_sha256=head, checks=report["checks"],
                   baseline_held=report["held"], held=len(held))
    # Export only the minimal inventory accepted by connection.py.
    return summary, dict(journal_sha256=head, current=report["current"])


def rehearse(folder):
    phases, inventories = {}, {}
    head = None
    for phase in PHASES:
        source = "reviewed" if phase in ("fresh", "replay") else phase
        with service(folder / "state", source, head) as startup:
            if head:
                require((startup["journal_sha256"] == head) == (phase == "replay"), "unexpected restart head")
            summary, inventory = exercise(folder, phase, startup)
            if head:
                require(inventory["current"] == inventories["fresh"]["current"], "receipt history changed")
            phases[phase], inventories[phase] = summary, inventory
            head = summary["journal_sha256"]
    return dict(SCOPE, result="PASS", resources=37, current=38, superseded=1,
                conformance_checks=sum(s["checks"] for s in phases.values()), phases=phases), inventories


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--output", type=Path, help="New private directory for the summary and four inventories")
    output = parser.parse_args().output
    os.umask(0o077)
    try:
        if output is not None:
            require(not os.path.lexists(output), "choose a new output directory")
        with TemporaryDirectory() as tmp:
            report, inventories = rehearse(Path(tmp))
        if output is not None:
            output.mkdir(mode=0o700)
            for name, data in dict(inventories, summary=report).items():
                with (output / (name + ".json")).open("x", encoding="utf-8") as target:
                    json.dump(data, target, indent=2)
                    target.write("\n")
    except (Failure, OSError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError, KeyboardInterrupt) as exc:
        reason = str(exc) if isinstance(exc, Failure) else "check bundled files, temporary storage and loopback"
        report = dict(SCOPE, result="FAIL", reason=reason)
    print(json.dumps(report))
    return int(report["result"] != "PASS")


if __name__ == "__main__":
    sys.exit(main())
