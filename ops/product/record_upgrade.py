#!/usr/bin/env python3
"""Prepare and roll back a local native-record store across audited releases."""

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

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "share/syneqis/ops" if HERE.name == "bin" else HERE.parents[1] / "tools"))
import install_audit as audit
from atomic_publish import publish_directory


BACKUP = "prior-records.sqlite"
DATABASE = "records.sqlite"
UPGRADE_RECEIPT = "upgrade-receipt.json"
ROLLBACK_RECEIPT = "rollback-receipt.json"
UPGRADE_SCHEMA = "syneqis-native-record-upgrade/v1"
ROLLBACK_SCHEMA = "syneqis-native-record-rollback/v1"
require = audit.require


def sha256_file(path):
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags), "rb") as stream:
        require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), f"Not a regular file: {path.name}")
        return hashlib.file_digest(stream, "sha256").hexdigest()


def closed_database_digest(path):
    for suffix in ("-wal", "-shm", "-journal"):
        require(not os.path.lexists(path.with_name(path.name + suffix)), f"Unexpected SQLite sidecar: {path.name}{suffix}")
    return sha256_file(path)


def read_pinned_json(path, expected):
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags), "rb") as stream:
        require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), f"Not a regular file: {path.name}")
        raw = stream.read()
    require(audit.sha256(raw) == expected, f"SHA-256 differs: {path.name}")
    value = json.loads(raw)
    require(isinstance(value, dict), f"Expected a JSON record: {path.name}")
    return value


def audit_release(install, manifest_pin):
    manifest = read_pinned_json(install / audit.INVENTORY, manifest_pin)
    require(manifest.get("schema") == "syneqis-development-install/v1", "Invalid install manifest")
    require(isinstance(manifest.get("files"), dict), "Invalid install file inventory")
    require("bin/syneqis-cli" in manifest["files"], "Install is missing syneqis-cli")
    audit.check_tree(install, manifest)
    return {"commit": manifest["commit"], "tree": manifest["tree"], "manifest_sha256": manifest_pin}


def cli(install, command, *args):
    result = subprocess.run([install / "bin/syneqis-cli", command, *args],
                            capture_output=True, stdin=subprocess.DEVNULL, text=True, timeout=60,
                            env={"PATH": os.defpath, "LC_ALL": "C"}, check=False)
    require(result.returncode == 0, f"{command} failed ({result.returncode}): {result.stderr.strip()}")
    value = json.loads(result.stdout)
    require(isinstance(value, dict), f"Invalid {command} result")
    return value


def checkpoint(install, database, expected):
    observed = cli(install, "record-checkpoint", "--db", database)
    require(observed.get("checkpoint_digest") == {"algorithm": "sha256", "profile": "sha256-raw-v1", "hex": expected},
            "Native record checkpoint differs from the retained pin")
    rows = observed.get("rows")
    require(type(rows) is int and rows >= 0, "Invalid checkpoint row count")
    return rows


def backup(database, destination):
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as source, \
            closing(sqlite3.connect(destination)) as target:
        source.backup(target)
        mode = target.execute("PRAGMA journal_mode=DELETE").fetchone()
        require(mode == ("delete",), "Unable to create a standalone SQLite backup")
    destination.chmod(0o600)


def restore(install, source, destination, expected, rows):
    arguments = ("--db", destination, "--source", source, "--checkpoint-sha256", expected)
    first = cli(install, "record-restore", *arguments)
    require(first == {"inserted": rows, "existing": 0}, "Restore inserted the wrong number of rows")
    retry = cli(install, "record-restore", *arguments)
    require(retry == {"inserted": 0, "existing": rows}, "Restore retry changed the record inventory")
    require(checkpoint(install, destination, expected) == rows, "Restored checkpoint row count differs")
    destination.chmod(0o600)
    return {"initial": first, "retry": retry}


@contextmanager
def fresh_output(output, protected):
    require(not os.path.lexists(output), f"Output already exists: {output}")
    output = output.parent.resolve(strict=True) / output.name
    require(all(not output.is_relative_to(path.resolve(strict=True)) for path in protected),
            "Output is inside an input installation or backup directory")
    with tempfile.TemporaryDirectory(prefix=".syneqis-native-record-", dir=output.parent) as temp:
        stage = Path(temp) / "publish"
        stage.mkdir(mode=0o700)
        yield stage
        publish_directory(stage, output)


def write_receipt(path, receipt):
    raw = (json.dumps(receipt, sort_keys=True, indent=2) + "\n").encode("utf-8")
    path.write_bytes(raw)
    path.chmod(0o600)
    return {**receipt, "receipt_sha256": audit.sha256(raw)}


def upgrade(args):
    prior = audit_release(args.prior_install, args.prior_manifest_sha256)
    candidate = audit_release(args.candidate_install, args.candidate_manifest_sha256)
    require(prior["commit"] != candidate["commit"], "Choose different prior and candidate releases")
    expected = args.checkpoint_sha256
    require(stat.S_ISREG(args.database.lstat().st_mode), "Native record database is not a regular file")
    rows = checkpoint(args.prior_install, args.database, expected)
    with fresh_output(args.out, (args.prior_install, args.candidate_install)) as stage:
        prior_copy = stage / BACKUP
        migrated = stage / DATABASE
        backup(args.database, prior_copy)
        require(checkpoint(args.prior_install, prior_copy, expected) == rows, "Backup checkpoint row count differs")
        backup_sha256 = closed_database_digest(prior_copy)
        observation = restore(args.candidate_install, prior_copy, migrated, expected, rows)
        require(closed_database_digest(prior_copy) == backup_sha256, "Candidate restore changed the retained backup")
        result = write_receipt(stage / UPGRADE_RECEIPT, {
            "schema": UPGRADE_SCHEMA, "prior": prior, "candidate": candidate,
            "checkpoint_sha256": expected, "rows": rows, "backup_sha256": backup_sha256,
            "restored_database_sha256": closed_database_digest(migrated), "candidate_restore": observation,
        })
    return result


def rollback(args):
    prior = audit_release(args.prior_install, args.prior_manifest_sha256)
    prepared = read_pinned_json(args.prepared / UPGRADE_RECEIPT, args.upgrade_receipt_sha256)
    require(prepared.get("schema") == UPGRADE_SCHEMA and prepared.get("prior") == prior,
            "Upgrade receipt is pinned to another prior release or schema")
    rows = prepared.get("rows")
    require(type(rows) is int and rows >= 0, "Invalid upgrade row count")
    expected = sha256_argument(prepared.get("checkpoint_sha256"))
    backup_path = args.prepared / BACKUP
    backup_sha256 = closed_database_digest(backup_path)
    require(backup_sha256 == prepared.get("backup_sha256"), "Retained backup SHA-256 differs from the upgrade receipt")
    require(checkpoint(args.prior_install, backup_path, expected) == rows, "Backup checkpoint row count differs")
    with fresh_output(args.out, (args.prior_install, args.prepared)) as stage:
        restored = stage / DATABASE
        observation = restore(args.prior_install, backup_path, restored, expected, rows)
        require(closed_database_digest(backup_path) == backup_sha256, "Rollback changed the retained backup")
        result = write_receipt(stage / ROLLBACK_RECEIPT, {
            "schema": ROLLBACK_SCHEMA, "prior": prior,
            "upgrade_receipt_sha256": args.upgrade_receipt_sha256,
            "checkpoint_sha256": expected, "rows": rows, "backup_sha256": backup_sha256,
            "restored_database_sha256": closed_database_digest(restored), "prior_restore": observation,
        })
    return result


def sha256_argument(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ValueError("Expected a lowercase SHA-256 digest")
    return value


def absolute_path(value):
    return Path(value).absolute()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="operation", required=True)
    prepare = commands.add_parser("upgrade", help="prepare and check a candidate record store beside the prior one")
    recover = commands.add_parser("rollback", help="recover the verified prior cut into a fresh record store")
    for command in (prepare, recover):
        command.add_argument("--prior-install", required=True, type=absolute_path)
        command.add_argument("--prior-manifest-sha256", required=True, type=sha256_argument)
        command.add_argument("--out", required=True, type=absolute_path, help="fresh directory under an existing parent")
    prepare.add_argument("--candidate-install", required=True, type=absolute_path)
    prepare.add_argument("--candidate-manifest-sha256", required=True, type=sha256_argument)
    prepare.add_argument("--database", required=True, type=absolute_path, help="existing native-record database")
    prepare.add_argument("--checkpoint-sha256", required=True, type=sha256_argument, help="retained native checkpoint digest")
    recover.add_argument("--prepared", required=True, type=absolute_path, help="directory published by upgrade")
    recover.add_argument("--upgrade-receipt-sha256", required=True, type=sha256_argument, help="digest retained from upgrade")
    prepare.set_defaults(run=upgrade)
    recover.set_defaults(run=rollback)
    args = parser.parse_args()
    try:
        result = args.run(args)
    except (OSError, ValueError, KeyError, sqlite3.Error, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
