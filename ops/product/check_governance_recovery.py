#!/usr/bin/env python3
"""Exercise the P05 and I01 recovery boundaries on disposable installed fixtures."""

import argparse
from contextlib import ExitStack, closing
import hashlib
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile

from record_upgrade import audit_release, backup, closed_database_digest, require

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from check_n10_intake import write_new
from check_n10_versioned_recipient import admitted_receipts, check_inbox, intake
from replay_n10_v2 import projection as v2_projection, trust as v2_trust

SCOPE = {"source_system": "fixture-source", "tenant": "tenant-a", "workspace": "lab-b"}
AUDIENCE = "review-full"
FIXTURES = ROOT / "product/evidence_governance/tests/fixtures"
POLICY_PIN = "7876eacb3e01945ae00ece743c216a91e06dd6b4cca9ee81daf9a3092bd0dd06"
RECEIPT_PINS = {
    "1": "3e177feb212103e1d04b4ef0b43bcab03589def667ac776b30de3eb62be132c0",
    "2": "f8bd41ee8aa4a453c686bf661ed6b10424ae58291f0ccb722be3e8d022a2c7b0",
}
CASES = [(version, AUDIENCE, True) for version in RECEIPT_PINS]
STORES = {"p05": "p05-inbox.sqlite3", "authority": "n03-authority.sqlite3",
          "i01": "i01-history.sqlite3"}
COMMANDS = (
    ("REGISTER", "submitter", "1", "PENDING_REVIEW", None),
    ("REVIEW", "reviewer", "1", "REVIEWED", "SUPPORTED_SCOPED"),
    ("SUPERSEDE", "submitter", "2", "PENDING_REVIEW", None),
    ("REVIEW", "reviewer", "2", "REVIEWED", "SUPPORTED_SCOPED"),
    ("CHALLENGE", "reviewer", "2", "CHALLENGED", None),
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def read_only(path):
    return sqlite3.connect(path.resolve(strict=True).as_uri() + "?mode=ro", uri=True)


def process(args, *, data=None, code=0):
    result = subprocess.run(args, input=data, capture_output=True, timeout=90)
    require(result.returncode == code,
            f"{Path(args[0]).name} exited {result.returncode} instead of {code}")
    return result.stdout


def session_fixture(install, root, rustc):
    library = install / "lib"
    executable = root / "synthetic-session-fixture"
    process([rustc, "--edition", "2021", ROOT / "apps/workbench/governance_test_session.rs",
             "-L", f"dependency={library}",
             "--extern", f"syneqis_identity={library / 'libsyneqis_identity.rlib'}",
             "--extern", f"syneqis_kernel={library / 'libsyneqis_kernel.rlib'}",
             "-o", executable])
    return executable


def provision(program, authority):
    policy = FIXTURES / "authority.json"
    require(sha(policy.read_bytes()) == POLICY_PIN, "Independent synthetic policy pin changed")
    credentials = process([program, authority, policy]).decode("ascii").splitlines()
    require(len(credentials) == 2 and all(len(value) == 64 for value in credentials),
            "Synthetic session provisioning did not return two credentials")
    return dict(zip(("submitter", "reviewer"), credentials))


def service(executable, stores, secret, action, *, code=0, **extra):
    request = {"schema": "syneqis-i01-local-request/v1", "scope": SCOPE,
               "audience": AUDIENCE, "session": secret, "case_id": "recovery-case",
               "action": action, **extra}
    output = process([executable, stores["i01"], stores["authority"], stores["p05"]],
                     data=canonical(request), code=code)
    require(secret.encode("ascii") not in output, "Native response exposed test credential")
    response = json.loads(output)
    require(response["schema"] == "syneqis-i01-local-reply/v1", "Unexpected native response")
    return response["result"]


def read_history(executable, stores, session):
    events = service(executable, stores, session, "HISTORY", after=0, limit=8)["events"]
    head = service(executable, stores, session, "INSPECT")
    require(events and head["head"] == events[-1] and not head["expired"], "Native history/head mismatch")
    return events


def perform_actions(executable, stores, credentials, fixtures):
    previous = None
    for sequence, (action, actor, version, _, disposition) in enumerate(COMMANDS, 1):
        details = disposition
        if action in ("REGISTER", "SUPERSEDE"):
            details = {"revision": version, "receipt": fixtures[(version, AUDIENCE, True)][6],
                       "receipt_sha256": RECEIPT_PINS[version], "expires_at": "2099-01-02T00:00:00.000Z"}
        event = service(executable, stores, credentials[actor], action,
                        command_id=f"fixed-action-{sequence}", predecessor=previous,
                        reason="Synthetic immutable recovery exercise", details=details)
        require(not event["replay"], "Fresh fixture reused a history event")
        previous = event["event_position"]
    return read_history(executable, stores, credentials["reviewer"])


def independent_history(events, stores):
    require(len(events) == len(COMMANDS), "Lost or extra governance history event")
    with closing(read_only(stores["authority"])) as authority, closing(read_only(stores["i01"])) as history:
        prior = None
        for expected, event in zip(COMMANDS, events):
            action, actor, version, status, disposition = expected
            evidence = event["evidence"]
            digest = RECEIPT_PINS[version]
            require((event["action"], event["actor"], evidence["revision"], event["state"],
                     event["disposition"], event["predecessor"]) ==
                    (action, actor, version, status, disposition, prior), "Unexpected fixture lineage")
            require(evidence["receipt_sha256"] == digest and sha(canonical(evidence["receipt"])) == digest,
                    "Independent receipt pin differs from native history")
            readback = history.execute(
                """SELECT predecessor,action,actor,authority_position,audience_authority_position,
                          exact_receipt,receipt_digest FROM governance_events WHERE position=?""",
                (event["position"],)).fetchone()
            require(readback == (prior, action, actor, event["authority_position"],
                                 event["audience_authority_position"], canonical(evidence["receipt"]),
                                 bytes.fromhex(digest)), "Native projection disagrees with archived history")
            observed = authority.execute(
                """SELECT actor,reason,policy_digest,evaluated_at,tenant,workspace
                     FROM authority_evaluations WHERE position=?""",
                (event["authority_position"],)).fetchone()
            require(observed == (actor, "GRANTED", bytes.fromhex(POLICY_PIN), event["evaluated_at"],
                                 SCOPE["tenant"], SCOPE["workspace"]),
                    "Governance action lacks its retained authority observation")
            prior = event["position"]
    return sha(canonical(events))


def cell(value):
    return {"blob": value.hex()} if isinstance(value, bytes) else value


def logical_cut(path):
    with closing(read_only(path)) as db:
        require(db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
                and not db.execute("PRAGMA foreign_key_check").fetchall(),
                "Invalid SQLite cut")
        schema = db.execute("""SELECT name,type,sql FROM sqlite_schema
                               WHERE substr(name,1,7)!='sqlite_' ORDER BY name""").fetchall()
        tables = {}
        for name, kind, _ in schema:
            if kind == "table":
                quoted = '"' + name.replace('"', '""') + '"'
                rows = db.execute("SELECT * FROM " + quoted).fetchall()
                tables[name] = sorted(([cell(value) for value in row] for row in rows), key=canonical)
        cut = {"application": db.execute("PRAGMA application_id").fetchone()[0],
               "version": db.execute("PRAGMA user_version").fetchone()[0],
               "schema": schema, "tables": tables}
    return sha(canonical(cut))


def capture_cuts(sources, root):
    retained = {}
    # All fixture commands have exited. Keep a writer reservation in every
    # source while the independent read-only SQLite backup copies are taken.
    with ExitStack() as barriers:
        for path in sources.values():
            guard = barriers.enter_context(closing(sqlite3.connect(path)))
            guard.execute("BEGIN IMMEDIATE")
        for name, source in sources.items():
            sidecar = source.with_name(source.name + "-wal")
            require(sidecar.is_file() and sidecar.stat().st_size > 32,
                    f"{name}: fixture did not retain WAL pages")
            pinned_cut = logical_cut(source)
            incomplete = root / f"{name}-main-only.sqlite3"
            shutil.copyfile(source, incomplete)
            require(logical_cut(incomplete) != pinned_cut, f"{name}: main-only copy unexpectedly matches")
            saved = root / f"{name}-backup.sqlite3"
            backup(source, saved)
            require(logical_cut(saved) == pinned_cut, f"{name}: archived logical cut differs")
            retained[name] = (saved, closed_database_digest(saved), pinned_cut)
    return retained


def semantic(events):
    # Fresh replay records current authority positions and times. They must
    # never be copied over the old audit history to make the bytes agree.
    return [{key: value for key, value in event.items()
             if key not in {"evaluated_at", "authority_position", "audience_authority_position"}}
            for event in events]


def portable_transfer(cli, governance, cuts, root, original, original_pin):
    root.mkdir(mode=0o700)
    stores = {name: root / filename for name, filename in STORES.items()}
    for name in ("p05", "authority"):
        backup(cuts[name][0], stores[name])
    policy_path = root / "recovery-policy.json"
    policy = json.loads((FIXTURES / "authority.json").read_bytes())
    policy["role_permissions"].append({"role_id": "full-role", "permission_key": "evidence.recover"})
    policy_bytes = canonical(policy)
    policy_path.write_bytes(policy_bytes)
    owner = [cli, "authority-local"]
    database = ["--db", stores["authority"]]
    installed = json.loads(process([*owner, "install-policy", *database, "--policy", policy_path,
                                    "--policy-sha256", sha(policy_bytes), "--expected-generation", "1"]))
    require(installed["generation"] == 2, "Authority restore did not invalidate the former policy generation")
    credential = root / "reviewer.session"
    process([*owner, "issue-session", *database, "--operator", "reviewer", "--ttl-seconds", "300",
             "--credential-out", credential])
    secret = credential.read_text(encoding="ascii").strip()
    archive_path, archive_pin, _ = cuts["i01"]
    pins = {"archive_sha256": archive_pin, "authority_sha256": closed_database_digest(stores["authority"]),
            "inbox_sha256": closed_database_digest(stores["p05"])}
    request = {"schema": "syneqis-i01-custody-recovery/v1", "scope": SCOPE, "session": secret, **pins}
    command = [governance, "recover", stores["i01"], stores["authority"], stores["p05"], archive_path]
    denied = json.loads(process(command, data=canonical({**request, "archive_sha256": "0" * 64}), code=20))
    require(denied["result"]["error"] == "IDENTITY" and not stores["i01"].exists(),
            "Substituted archive pin published a new binding")
    request["authority_sha256"] = closed_database_digest(stores["authority"])
    supplied = process(command, data=canonical(request))
    require(secret.encode("ascii") not in supplied, "Custody response exposed a test credential")
    recovery = json.loads(supplied)["result"]
    require(recovery["custody_transfer"] == 1 and recovery["restored_events"] == len(original),
            "Portable recovery changed the event count or transfer sequence")
    history = read_history(governance, stores, secret)
    require(history == original and independent_history(history, stores) == original_pin,
            "Exact original event bytes or authorization positions changed during transfer")
    reviewed = service(governance, stores, secret, "REVIEW", command_id="review-after-transfer",
                       predecessor=history[-1]["position"], reason="Check operations after exact recovery",
                       details="SUPPORTED_SCOPED")
    require(not reviewed["replay"] and reviewed["event_position"] == history[-1]["position"] + 1,
            "Normal evidence operations did not continue from the restored head")
    return recovery


def witness(install, manifest_pin, rustc):
    identity = audit_release(install, manifest_pin)
    cli = install / "bin/syneqis-cli"
    governance = install / "bin/syneqis-evidence-governance"
    with tempfile.TemporaryDirectory(prefix="syneqis-n22-governance-") as work:
        root = Path(work)
        program = session_fixture(install, root, rustc)
        released = root / "versioned-release"
        process([cli, "release-version-demo", "--out", released])
        source = (released / "source-cut.json").read_bytes()
        v2_inputs = released / "v2-receipts"
        v2_inputs.mkdir(mode=0o700)
        for audience in (AUDIENCE, "review-limited"):
            _, policy = v2_projection(source, audience)
            write_new(v2_inputs / (audience + "-policy.json"), policy)
            write_new(v2_inputs / (audience + "-handoff.json"), v2_trust(audience))
        fixture_root = root / "retained-verifier-inputs"
        fixture_root.mkdir(mode=0o700)
        fixtures = admitted_receipts(cli, released, fixture_root)
        for version, digest in RECEIPT_PINS.items():
            actual = fixtures[(version, AUDIENCE, True)][4].read_bytes()
            require(sha(actual) == digest and actual == (FIXTURES / f"full-v{version}.json").read_bytes(),
                    "Independent retained verifier bytes differ")

        live = {name: root / filename for name, filename in STORES.items()}
        with ExitStack() as stack:
            guards = {name: stack.enter_context(closing(sqlite3.connect(path))) for name, path in live.items()}
            for guard in guards.values():
                require(guard.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",),
                        "Unable to keep fixture database in WAL mode")
                guard.execute("PRAGMA wal_autocheckpoint=0")
                # Pin the initial read snapshot so SQLite cannot fold the
                # later fixture revisions into its main file before capture.
                guard.execute("BEGIN")
                guard.execute("SELECT count(*) FROM sqlite_schema").fetchone()
            for case in CASES:
                intake(cli, live["p05"], case[0], case[1], fixtures[case])
            check_inbox(live["p05"], fixtures, CASES, [], 0)
            credentials = provision(program, live["authority"])
            original = perform_actions(governance, live, credentials, fixtures)
            original_pin = independent_history(original, live)
            cuts = capture_cuts(live, root)
            still_bound = read_history(governance, live, credentials["reviewer"])
            require(independent_history(still_bound, live) == original_pin, "Bound history changed after backup")

        fresh = root / "restored"
        fresh.mkdir(mode=0o700)
        restored = {name: fresh / filename for name, filename in STORES.items()}
        for name, destination in restored.items():
            saved, backup_sha, logical_pin = cuts[name]
            require(closed_database_digest(saved) == backup_sha, "Retained archive changed")
            backup(saved, destination)
            require(logical_cut(destination) == logical_pin, f"{name}: restored logical cut differs")

        check_inbox(restored["p05"], fixtures, CASES, [], 0)
        for case in CASES:
            intake(cli, restored["p05"], case[0], case[1], fixtures[case], wanted="EXISTING")
        require(logical_cut(restored["p05"]) == cuts["p05"][2], "P05 intake replay changed archived rows")
        denial = service(governance, restored, credentials["reviewer"], "INSPECT", code=20)
        require(denial["error"] == "IDENTITY", "Relocated history did not enforce custody")
        require(independent_history(original, restored) == original_pin, "Restored archive lost old linkage")
        require(logical_cut(restored["i01"]) == cuts["i01"][2], "Relocated refusal altered the archive")

        reconstructed = dict(restored, i01=fresh / "new-governance-history.sqlite3")
        replayed = perform_actions(governance, reconstructed, credentials, fixtures)
        replayed_pin = independent_history(replayed, reconstructed)
        require(semantic(replayed) == semantic(original) and replayed_pin != original_pin,
                "Fresh custody did not reproduce evidence semantics with distinct authority")
        require(logical_cut(restored["i01"]) == cuts["i01"][2], "Fresh replay touched archived history")
        transferred = portable_transfer(cli, governance, cuts, root / "portable", original, original_pin)
        require(all(closed_database_digest(item[0]) == item[1] for item in cuts.values()),
                "Recovery changed the retained backups")
        audit_release(install, manifest_pin)
        return {
            "schema": "syneqis-governance-recovery-witness/v1", "install": identity,
            "restored_wal_cuts": {name: {"backup_sha256": item[1], "logical_sha256": item[2]}
                                  for name, item in cuts.items()},
            "original_history_sha256": original_pin, "reconstructed_history_sha256": replayed_pin,
            "receipt_sha256": RECEIPT_PINS, "history_events": len(original),
            "p05_restored_intake": "EXISTING_SAME_RECEIPTS", "original_i01": "NATIVE_HISTORY_PRESERVED",
            "relocated_i01": "NATIVE_CUSTODY_REFUSAL", "fresh_i01": "SYNTHETIC_SEMANTIC_REPLAY",
            "portable_i01": transferred,
            "scope": "LOCAL_SYNTHETIC_RECOVERY_WITNESS",
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--install", type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--rustc", default="rustc")
    args = parser.parse_args()
    print(json.dumps(witness(args.install.resolve(strict=True), args.manifest_sha256, args.rustc),
                     sort_keys=True))


if __name__ == "__main__":
    main()
