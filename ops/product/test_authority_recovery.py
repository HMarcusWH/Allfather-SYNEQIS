"""Exercise native authority and configuration recovery through an audited install."""

import argparse
from contextlib import closing
import hashlib
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def sha_open_sqlite_main(path):
    # Keep POSIX locks held by the fixture's SQLite descriptors in this process.
    return subprocess.check_output(["sha256sum", "--", path], text=True).split()[0]


def write(path, value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    path.write_bytes(raw)
    return sha(raw)


def run(command, *args, error=None, returncode=0, input_=None):
    result = subprocess.run([command, *args], input=input_, capture_output=True, text=True, timeout=90)
    assert result.returncode == returncode, result
    if error is not None:
        assert error in result.stderr and not result.stdout, result
        return None
    assert not result.stderr, result
    return json.loads(result.stdout)


def observe_authority_recovery(install, root):
    root.mkdir(mode=0o700)
    commands = install / "bin"
    fixture = root / "fixture"
    observed = run(commands / "syneqis-cli", "adaptation-demo", "--out", fixture)
    database = fixture / "authority.sqlite3"
    scope = {"source_system": "demo", "tenant": "synthetic", "workspace": "council-lab"}
    recover = commands / "syneqis-authority-recovery"
    manifest = sha((install / "install-manifest.json").read_bytes())
    common = ["--install", install, "--manifest-sha256", manifest]
    checkpoint = root / "checkpoint.json"
    snapshot = root / "captured"
    restored = root / "restored"
    with closing(sqlite3.connect(database, isolation_level=None)) as live, \
            closing(sqlite3.connect(database, isolation_level=None)) as reader:
        selections = live.execute("""
             SELECT hex(s.digest), c.version, hex(s.predecessor), hex(s.restores)
               FROM adaptation_selections s JOIN adaptation_candidates c ON c.digest=s.candidate
              ORDER BY s.position
        """).fetchall()
        assert [row[1] for row in selections] == ["01", "02", "01"]
        assert selections[-1][0].lower() == observed["rollback_sha256"]
        assert selections[-1][2:] == (selections[1][0], selections[0][0])
        sequence, tip = live.execute("SELECT seq,digest FROM record_ledger ORDER BY seq DESC LIMIT 1").fetchone()
        request = {"schema": "syneqis-authority-recovery-checkpoint/v1", "scope": scope, "slot": "briefing",
                   "selection_head_sha256": observed["rollback_sha256"], "decision_sequence": sequence,
                   "decision_tip_sha256": tip.hex()}
        checkpoint_pin = write(checkpoint, request)
        assert live.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
        live.execute("PRAGMA wal_autocheckpoint=0")
        live.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        # A separate read mark keeps the main file at its prior committed cut.
        reader.execute("BEGIN")
        before = reader.execute("SELECT MAX(position) FROM authority_evaluations").fetchone()[0]
        original_main = sha_open_sqlite_main(database)

        # A normal configuration request records a refused authentication in
        # the WAL while leaving the fixture's selections and decisions intact.
        denial_command = root / "denial.json"
        denial_pin = write(denial_command, {"schema": "syneqis-configuration-command/v1", "operation": "resolve",
            "scope": scope, "details": {"slot": "briefing", "selection_sha256": None,
                "pins": {name: "0" * 64 for name in ("configuration", "prompt", "provider", "schema")}}})
        denial = run(commands / "syneqis-configuration", "execute", database, denial_command, denial_pin,
                     "--session-stdin", input_="0" * 64, returncode=10)
        assert denial["reason"] == "AUTHENTICATION_FAILED" and denial["authority_position"] == before + 1
        wal_size = database.with_name(database.name + "-wal").stat().st_size
        assert sha_open_sqlite_main(database) == original_main and wal_size > 32

        live.execute("BEGIN IMMEDIATE")
        try:
            live.execute("""
                INSERT INTO authority_evaluations
                SELECT position+1,evaluated_at,session_id,actor,generation,policy_digest,source_system,tenant,workspace,
                       permission,'UNCOMMITTED_FIXTURE_CONTROL',matched_roles
                  FROM authority_evaluations WHERE position=?
            """, (before + 1,))
            captured = run(recover, "snapshot", *common, "--database", database, "--checkpoint", checkpoint,
                           "--checkpoint-sha256", checkpoint_pin, "--out", snapshot)
            assert live.in_transaction and sha_open_sqlite_main(database) == original_main
            copied = run(recover, "restore", *common, "--prepared", snapshot,
                         "--snapshot-receipt-sha256", captured["receipt_sha256"], "--out", restored)
        finally:
            live.execute("ROLLBACK")

    assert captured["native_observation"] == copied["native_observation"]
    retained = snapshot / "authority-snapshot.sqlite3"
    output = restored / "authority.sqlite3"
    assert retained.stat().st_ino != output.stat().st_ino
    assert sha(retained.read_bytes()) == sha(output.read_bytes()) == captured["snapshot_sha256"]
    for path in (retained, output):
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
            assert db.execute("SELECT MAX(position) FROM authority_evaluations").fetchone() == (before + 1,)
            assert db.execute("SELECT reason FROM adaptation_attempts WHERE position=?", (before + 1,)).fetchone() == ("AUTHENTICATION_FAILED",)
            assert db.execute("SELECT 1 FROM authority_evaluations WHERE reason='UNCOMMITTED_FIXTURE_CONTROL'").fetchone() is None
            assert db.execute("SELECT seq,digest FROM record_ledger ORDER BY seq DESC LIMIT 1").fetchone() == (sequence, tip)
    versions = copied["native_observation"]["selections"]
    assert [row["version"] for row in versions] == ["01", "02", "01"]
    assert versions[-1]["restore_sha256"] == versions[0]["selection_sha256"]
    assert versions[-1]["predecessor_sha256"] == versions[1]["selection_sha256"]
    assert copied["native_observation"]["decision_tip_sha256"] == tip.hex()

    invalid = root / "invalid-checkpoint"
    refused = root / "must-not-be-published"
    for changed in ({"selection_head_sha256": "0" * 64}, {"decision_tip_sha256": "0" * 64},
                    {"scope": {**scope, "workspace": "foreign"}}):
        invalid_pin = write(invalid, {**request, **changed})
        run(recover, "snapshot", *common, "--database", database, "--checkpoint", invalid,
            "--checkpoint-sha256", invalid_pin, "--out", refused,
            returncode=1, error="Native selection or decision history verification failed")
        assert not refused.exists()
    run(recover, "restore", *common, "--prepared", snapshot, "--snapshot-receipt-sha256", "0" * 64,
        "--out", refused, returncode=1, error="SHA-256 differs")
    assert not refused.exists()
    run(recover, "restore", *common, "--prepared", snapshot, "--snapshot-receipt-sha256", captured["receipt_sha256"],
        "--out", restored, returncode=1, error="fresh output directory")
    altered = root / "altered"
    shutil.copytree(snapshot, altered)
    bad = altered / retained.name
    bad.chmod(0o600)
    with closing(sqlite3.connect(bad)) as corrupted:
        corrupted.execute("PRAGMA user_version=1")
    run(recover, "restore", *common, "--prepared", altered, "--snapshot-receipt-sha256", captured["receipt_sha256"],
        "--out", refused, returncode=1, error="Retained snapshot has changed")
    assert not refused.exists() and sha(retained.read_bytes()) == captured["snapshot_sha256"]
    print(f"N22 authority recovery preserved three selections, {sequence} decision entries and the committed WAL refusal.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("install", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        observe_authority_recovery(args.install.resolve(), Path(temp) / "recovery")
