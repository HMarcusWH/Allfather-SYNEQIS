#!/usr/bin/env python3
"""Replay one approved local fixture read, refusals and interrupted completion."""

import argparse
from contextlib import ExitStack, closing
import hashlib
import json
import os
from pathlib import Path
import selectors
import sqlite3
import subprocess
import sys


OBJECT_BYTES = b"SYNEQIS synthetic bounded operation OBJ-17\n"
ALLOWED = "T01-allowed"
FOREIGN = "T04-foreign-workspace"
ENTERED = b'{"event":"entered"}\n'
GRANT = ("fixture-source", "tenant-a", "lab-a", "G-1")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(value):
    return hashlib.sha256(value).hexdigest()


def read_rows(database, workspace):
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as reader:
        return reader.execute(
            "SELECT record_kind, request_digest, units, outcome, reason, envelope "
            "FROM fixture_rows WHERE source_system=? AND tenant=? AND workspace=? ORDER BY position",
            ("fixture-source", "tenant-a", workspace),
        ).fetchall()


def run_case(cli, case, database, trace, output, release, enter=None):
    command = [cli, "fixture", "--case", case, "--db", database, "--trace", trace,
               "--snapshot", output, "--release", release]
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        try:
            if enter is not None:
                enter(child)
            stdout, stderr = child.communicate(timeout=20)
        except (ValueError, OSError, subprocess.TimeoutExpired):
            child.kill()
            child.communicate()
            raise
        return child.returncode, stdout, stderr.strip()


def revocation(cli, database, trace, work, release):
    code, _, _ = run_case(cli, FOREIGN, database, trace, work / "seed", release)
    require(code == 0, "Scoped fixture could not provision its synthetic grant.")
    with closing(sqlite3.connect(database)) as store, store:
        changed = store.execute(
            "UPDATE fixture_grants SET grant_state='REVOKED' "
            "WHERE source_system=? AND tenant=? AND workspace=? AND grant_id=? AND grant_state='ADMITTED'",
            GRANT,
        ).rowcount
        require(changed == 1, "The synthetic revocation did not select exactly one grant.")


def observe(cli, mode, root, release):
    work = root / mode
    work.mkdir(mode=0o700)
    trace = work / "trace"
    trace.mkdir(mode=0o700)
    database = work / "source.sqlite3"
    source = work / "OBJ-17"
    source.write_bytes(OBJECT_BYTES)
    live = []
    with ExitStack() as cleanup:
        for name in ("entered", "ack"):
            os.mkfifo(trace / name, mode=0o600)
        entered = os.open(trace / "entered", os.O_RDWR | os.O_NONBLOCK)
        acknowledgement = os.open(trace / "ack", os.O_RDWR | os.O_NONBLOCK)
        cleanup.callback(os.close, entered)
        cleanup.callback(os.close, acknowledgement)

        def at_callback(child):
            with selectors.DefaultSelector() as selector:
                selector.register(entered, selectors.EVENT_READ)
                require(selector.select(timeout=10), "The bounded fixture did not enter its callback.")
                require(os.read(entered, len(ENTERED) + 1) == ENTERED, "Unexpected callback marker.")
            # This observer sees the durable claim and reservation before it
            # serves the single synthetic object to the mock callback.
            rows = read_rows(database, "lab-a")
            require([row[0] for row in rows] == [
                "REQUEST", "CHECKPOINT", "DISPATCH_CLAIM", "ATTEMPT_RESERVATION",
            ] and rows[-1][2] == 1, "Callback began without a durable one-unit attempt.")
            if mode == "interrupted":
                child.terminate()
            else:
                live.append(digest(source.read_bytes()))
                os.write(acknowledgement, b"OK\n")

        if mode == "revoked":
            revocation(cli, database, trace, work, release)
        case = FOREIGN if mode == "out-of-scope" else ALLOWED
        snapshot = work / "snapshot.json"
        status, stdout, stderr = run_case(
            cli, case, database, trace, snapshot, release,
            enter=at_callback if mode in ("permitted", "interrupted") else None,
        )
        if mode == "interrupted":
            require(status < 0 and not snapshot.exists(), "Interrupted read yielded a completion response.")
            retry, _, fault = run_case(cli, case, database, trace, work / "retry.json", release)
            require(retry == 20 and fault == b"INVALID_TRANSITION", "An unresolved claim was dispatched again.")
        else:
            require(status == 0, f"Fixture could not record its result: {stderr.decode(errors='replace')}")
            require(json.loads(stdout)["snapshot_digest"]["hex"] == digest(snapshot.read_bytes()),
                    "Snapshot bytes differ from the installed producer's commitment.")
        try:
            extra = os.read(entered, len(ENTERED))
        except BlockingIOError:
            extra = b""
        require(not extra, "The fixture observed an unpermitted or repeated read.")

    rows = read_rows(database, "lab-b" if mode == "out-of-scope" else "lab-a")
    kinds = [row[0] for row in rows]
    basis = {
        "request_sha256": rows[0][1],
        "records": [
            {"kind": row[0], "sha256": digest(row[-1])} for row in rows
        ],
    }
    if mode == "permitted":
        require(kinds == ["REQUEST", "CHECKPOINT", "DISPATCH_CLAIM", "ATTEMPT_RESERVATION",
                          "MOCK_OBSERVATION", "OUTCOME"] and rows[-1][3] == "ACCEPTED"
                and live == [digest(OBJECT_BYTES)], "The admitted fixture did not perform exactly one read.")
        return dict(basis, completion="ACCEPTED", reads=1, object_sha256=live[0])
    if mode == "interrupted":
        require(kinds == ["REQUEST", "CHECKPOINT", "DISPATCH_CLAIM", "ATTEMPT_RESERVATION"],
                "The interrupted fixture's durable history changed.")
        return dict(basis, completion="UNKNOWN", reads=None, retry="REFUSED")
    require(kinds == ["REQUEST", "CHECKPOINT", "OUTCOME"]
            and rows[-1][3] == "REFUSED" and not live, "A refused fixture entered the read.")
    if mode == "revoked":
        require(rows[-1][4] == "EXECUTION_GRANT_REVOKED", "The revoked fixture did not bind the refusal.")
    return dict(basis, completion="REFUSED", reads=0, reason=rows[-1][4])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--install", type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--out", type=Path, required=True, help="new directory for retained fixture evidence")
    args = parser.parse_args()
    try:
        installation = args.install.resolve()
        manifest_bytes = (installation / "install-manifest.json").read_bytes()
        manifest = json.loads(manifest_bytes)
        require(digest(manifest_bytes) == args.manifest_sha256
                and manifest["schema"] == "syneqis-development-install/v1", "Installation manifest differs.")
        cli = installation / "bin/syneqis-cli"
        require(cli.is_file() and not cli.is_symlink()
                and digest(cli.read_bytes()) == manifest["files"]["bin/syneqis-cli"]["sha256"],
                "Installed CLI differs from the retained manifest.")
        commit = manifest["commit"]
        require(len(commit) == 40 and all(c in "0123456789abcdef" for c in commit), "Invalid release identity.")
        output = args.out.absolute()
        output.mkdir(mode=0o700)
        results = {
            mode: observe(cli, mode, output, "bounded-fixture-" + commit)
            for mode in ("permitted", "out-of-scope", "revoked", "interrupted")
        }
        report = {"scope": "SYNTHETIC_LOCAL_READ_ONLY", "commit": commit,
                  "manifest_sha256": args.manifest_sha256, "scenarios": results}
        with (output / "observations.json").open("x", encoding="utf-8") as file:
            json.dump(report, file, sort_keys=True, indent=2)
            file.write("\n")
        print(json.dumps(report, sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, subprocess.TimeoutExpired) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
