"""Exercise the normal local authority owner and operator commands after installation."""

import hashlib
import json
from pathlib import Path
import sqlite3
import stat
import subprocess
from contextlib import closing


def observe_operator_authority(cli, work):
    work.mkdir(mode=0o700)
    fixture = Path(__file__).resolve().parents[1] / "product/evidence_governance/tests/fixtures/authority.json"
    policy_digest = hashlib.sha256(fixture.read_bytes()).hexdigest()
    database = work / "authority.sqlite"
    token_file = work / "reviewer.token"
    scoped = ["--source-system", "fixture-source", "--tenant", "tenant-a", "--workspace", "lab-b"]

    def run(command, *args, status=0, token=None):
        result = subprocess.run([cli, "authority-local", command, "--db", database, *args],
                                input=token or b"", capture_output=True, timeout=30, check=False)
        if result.returncode != status:
            raise ValueError(f"{command} returned {result.returncode} instead of {status}: {result.stderr!r}")
        if token and token.strip() in result.stdout + result.stderr:
            raise ValueError("An operator credential appeared in application output.")
        return json.loads(result.stdout) if result.stdout else None

    first = run("install-policy", "--policy", fixture, "--policy-sha256", "0" * 64,
                "--expected-generation", "new", status=20)
    assert first is None and not database.exists()
    installed = ["--policy", fixture, "--policy-sha256", policy_digest]
    assert run("install-policy", *installed, "--expected-generation", "new")["generation"] == 1
    assert stat.S_IMODE(database.stat().st_mode) == 0o600
    run("install-policy", *installed, "--expected-generation", "new", status=20)
    missing = work / "unknown.token"
    args = ["--operator", "reviewer", "--ttl-seconds", "300", "--credential-out", token_file]
    run("issue-session", "--operator", "unknown", "--ttl-seconds", "300", "--credential-out", missing, status=20)
    assert not missing.exists()
    session = run("issue-session", *args)
    token = token_file.read_bytes()
    assert len(token) == 65 and stat.S_IMODE(token_file.stat().st_mode) == 0o600
    assert token.strip().decode() not in json.dumps(session)
    run("issue-session", *args, status=20)
    assert token_file.read_bytes() == token

    granted = run("check-session", *scoped, "--permission", "evidence.read", token=token)
    assert granted["reason"] == "GRANTED" and granted["actor"] == "reviewer"
    foreign = run("check-session", *scoped[:-1], "foreign", "--permission", "evidence.read", token=token, status=20)
    denied = run("check-session", *scoped, "--permission", "approval.decide_exact_artifact", token=token, status=20)
    assert foreign["reason"] == "SCOPE_MISMATCH" and denied["reason"] == "PERMISSION_NOT_GRANTED"
    head = run("arbiter-head", *scoped)
    assert head["revision"] == 0
    run("activate-arbiter-policy", *scoped, "--expected-revision", "0", "--expected-sha256", head["sha256"],
        "--approved-sha256", "1" * 64, status=20)
    assert run("arbiter-head", *scoped) == head

    run("revoke-session", "--session-id", session["session_id"])
    run("revoke-session", "--session-id", session["session_id"])
    revoked = run("check-session", *scoped, "--permission", "evidence.read", token=token, status=20)
    assert revoked["reason"] == "SESSION_REVOKED"
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        assert db.execute("SELECT count(*) FROM authority_sessions").fetchone() == (1,)
        assert db.execute("SELECT count(*) FROM authority_revocations").fetchone() == (1,)
    print("N03 operator authority passed exact installation, private session handoff, scoped checks and durable revocation.")
