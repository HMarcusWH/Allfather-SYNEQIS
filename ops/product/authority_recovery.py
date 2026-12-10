#!/usr/bin/env python3
"""Capture and restore an owner-held local authority and configuration cut."""

import argparse
from contextlib import closing, contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time


sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if HERE.name == "bin":
    sys.path.insert(0, str(HERE.parent / "share/syneqis/ops"))
else:
    sys.path.insert(0, str(HERE.parents[1] / "tools"))
from atomic_publish import publish_directory
import install_audit as audit


CHECKPOINT = "checkpoint.json"
SNAPSHOT = "authority-snapshot.sqlite3"
DATABASE = "authority.sqlite3"
RECEIPT = "authority-snapshot-receipt.json"
RESTORE_RECEIPT = "authority-restore-receipt.json"
MAX_BYTES = 268_435_456
MAX_JSON = 1_048_576
SIDECARS = ("-wal", "-shm", "-journal")
require = audit.require


def sha256_argument(value):
    require(isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value), "Expected a lowercase SHA-256 digest")
    return value


def absolute_path(value):
    return Path(value).absolute()


@contextmanager
def regular(path, ceiling):
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= ceiling,
                f"Invalid recovery input: {path.name}")
        yield stream


def pinned_json(path, pin):
    with regular(path, MAX_JSON) as stream:
        raw = stream.read(MAX_JSON + 1)
    require(len(raw) <= MAX_JSON and audit.sha256(raw) == sha256_argument(pin), f"SHA-256 differs: {path.name}")
    result = json.loads(raw)
    require(isinstance(result, dict), f"Expected a JSON record: {path.name}")
    return result, raw


def find_sidecars(database):
    return [path for suffix in SIDECARS if os.path.lexists(path := database.with_name(database.name + suffix))]


def bounded_chunks(stream):
    remaining = MAX_BYTES
    while chunk := stream.read(min(65_536, remaining + 1)):
        require(len(chunk) <= remaining, "Authority database exceeds its bounds")
        remaining -= len(chunk)
        yield chunk


def closed_database(database):
    require(not find_sidecars(database), "Recovery copy has SQLite sidecars")
    digest = hashlib.sha256()
    with regular(database, MAX_BYTES) as stream:
        for chunk in bounded_chunks(stream):
            digest.update(chunk)
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        require(db.execute("PRAGMA integrity_check(1)").fetchall() == [("ok",)], "SQLite integrity check failed")
        require(db.execute("SELECT 1 FROM pragma_foreign_key_check LIMIT 1").fetchone() is None,
                "SQLite foreign-key check failed")
    return digest.hexdigest()


def snapshot_database(source, destination):
    with regular(source, MAX_BYTES) as stream:
        require(os.fstat(stream.fileno()).st_uid == os.geteuid(), "Use an authority database owned by the operator")
    for path in find_sidecars(source):
        with regular(path, MAX_BYTES) as stream:
            require(os.fstat(stream.fileno()).st_uid == os.geteuid(), "SQLite sidecar has a different owner")
    with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True, timeout=1)) as db, \
            closing(sqlite3.connect(destination, timeout=1)) as copy:
        db.execute("PRAGMA trusted_schema=OFF")
        size = db.execute("PRAGMA page_size").fetchone()[0]
        deadline = time.monotonic() + 15

        def progress(_status, _remaining, total):
            require(total * size <= MAX_BYTES and time.monotonic() < deadline, "Authority backup exceeded its bounds")

        require(db.execute("PRAGMA page_count").fetchone()[0] * size <= MAX_BYTES, "Authority database exceeds its bounds")
        db.backup(copy, pages=128, progress=progress, sleep=0.025)
        require(copy.execute("PRAGMA journal_mode=DELETE").fetchone() == ("delete",), "Backup did not close its journal")
    destination.chmod(0o400)


def copy_snapshot(source, destination, expected):
    with regular(source, MAX_BYTES) as retained, destination.open("xb") as output:
        for chunk in bounded_chunks(retained):
            output.write(chunk)
    destination.chmod(0o600)
    require(closed_database(destination) == expected, "Restored copy does not match the retained snapshot")


def audit_install(path, expected):
    manifest, _ = pinned_json(path / audit.INVENTORY, expected)
    require(manifest.get("schema") == "syneqis-development-install/v1"
            and isinstance(manifest.get("files"), dict) and "bin/syneqis-configuration" in manifest["files"],
            "Expected a staged installation with the configuration checker")
    audit.check_tree(path, manifest)
    return {"commit": manifest["commit"], "tree": manifest["tree"], "manifest_sha256": expected}


def readback(install, database, checkpoint, expected):
    command = [install / "bin/syneqis-configuration", "verify-recovery-copy", database, checkpoint, expected]
    reply = subprocess.run(command, capture_output=True, stdin=subprocess.DEVNULL, timeout=60,
                           env={"PATH": os.defpath, "LC_ALL": "C"}, check=False)
    require(reply.returncode == 0 and not reply.stderr, "Native selection or decision history verification failed")
    result = json.loads(reply.stdout)
    require(isinstance(result, dict) and result.get("schema") == "syneqis-authority-recovery-observation/v1"
            and result.get("checkpoint_sha256") == expected, "Unexpected native recovery observation")
    return result


@contextmanager
def fresh_output(output, protected):
    output = output.parent.resolve(strict=True) / output.name
    require(not os.path.lexists(output) and not any(output.is_relative_to(path.resolve(strict=True)) for path in protected),
            "Choose a fresh output directory outside recovery inputs")
    with tempfile.TemporaryDirectory(prefix=".syneqis-authority-", dir=output.parent) as temp:
        stage = Path(temp) / "publish"
        stage.mkdir(mode=0o700)
        yield stage
        publish_directory(stage, output)


def write_private(path, raw):
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(0o400)


def write_receipt(path, record):
    raw = (json.dumps(record, sort_keys=True, indent=2) + "\n").encode()
    write_private(path, raw)
    return {**record, "receipt_sha256": audit.sha256(raw)}


def capture(args):
    install = audit_install(args.install, args.manifest_sha256)
    checkpoint = args.checkpoint_sha256
    _, checkpoint_bytes = pinned_json(args.checkpoint, checkpoint)
    with fresh_output(args.out, (args.install, args.database.parent)) as stage:
        snapshot = stage / SNAPSHOT
        write_private(stage / CHECKPOINT, checkpoint_bytes)
        snapshot_database(args.database, snapshot)
        snapshot_pin = closed_database(snapshot)
        observed = readback(args.install, snapshot, stage / CHECKPOINT, checkpoint)
        require(closed_database(snapshot) == snapshot_pin, "Native readback altered the closed snapshot")
        return write_receipt(stage / RECEIPT, {"schema": "syneqis-authority-snapshot/v1", "install": install,
            "checkpoint_sha256": checkpoint, "snapshot_sha256": snapshot_pin, "native_observation": observed})


def restore(args):
    install = audit_install(args.install, args.manifest_sha256)
    retained, _ = pinned_json(args.prepared / RECEIPT, args.snapshot_receipt_sha256)
    require(retained.get("schema") == "syneqis-authority-snapshot/v1" and retained.get("install") == install,
            "Retained snapshot belongs to a different install or recovery profile")
    checkpoint = sha256_argument(retained.get("checkpoint_sha256"))
    expected = sha256_argument(retained.get("snapshot_sha256"))
    snapshot = args.prepared / SNAPSHOT
    _, checkpoint_bytes = pinned_json(args.prepared / CHECKPOINT, checkpoint)
    require(closed_database(snapshot) == expected, "Retained snapshot has changed")
    with fresh_output(args.out, (args.install, args.prepared)) as stage:
        restored = stage / DATABASE
        write_private(stage / CHECKPOINT, checkpoint_bytes)
        copy_snapshot(snapshot, restored, expected)
        observed = readback(args.install, restored, stage / CHECKPOINT, checkpoint)
        require(observed == retained.get("native_observation"), "Restored native history differs")
        require(closed_database(restored) == closed_database(snapshot) == expected, "Recovery copies have changed")
        return write_receipt(stage / RESTORE_RECEIPT, {"schema": "syneqis-authority-restore/v1", "install": install,
            "snapshot_receipt_sha256": args.snapshot_receipt_sha256, "checkpoint_sha256": checkpoint,
            "restored_database_sha256": expected, "native_observation": observed})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="operation", required=True)
    capture_command = commands.add_parser("snapshot", help="capture an exact owner-local SQLite cut")
    restore_command = commands.add_parser("restore", help="restore into a fresh owner-local directory")
    for command in (capture_command, restore_command):
        command.add_argument("--install", required=True, type=absolute_path)
        command.add_argument("--manifest-sha256", required=True, type=sha256_argument)
        command.add_argument("--out", required=True, type=absolute_path)
    capture_command.add_argument("--database", required=True, type=absolute_path)
    capture_command.add_argument("--checkpoint", required=True, type=absolute_path)
    capture_command.add_argument("--checkpoint-sha256", required=True, type=sha256_argument)
    restore_command.add_argument("--prepared", required=True, type=absolute_path)
    restore_command.add_argument("--snapshot-receipt-sha256", required=True, type=sha256_argument)
    capture_command.set_defaults(run=capture)
    restore_command.set_defaults(run=restore)
    args = parser.parse_args()
    try:
        result = args.run(args)
    except (OSError, ValueError, KeyError, RecursionError, sqlite3.Error, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
