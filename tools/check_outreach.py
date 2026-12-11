"""Exercise the installed outreach preview using native authority and revision history."""

import json
from pathlib import Path
import sqlite3
import subprocess

from check_fit_qualification import canonical, digest, execute, require


def observe_outreach(install, work):
    work.mkdir()
    root = Path(__file__).resolve().parents[1]
    cli = install / "bin/syneqis-cli"
    history = install / "bin/syneqis-history"
    lib = install / "lib"
    provision = work / "provision"
    subprocess.run(["rustc", "--edition", "2021", root / "apps/workbench/governance_test_session.rs",
                    "-L", f"dependency={lib}", "--extern", f"syneqis_identity={lib / 'libsyneqis_identity.rlib'}",
                    "--extern", f"syneqis_kernel={lib / 'libsyneqis_kernel.rlib'}", "-o", provision],
                   check=True, timeout=60)
    authority = work / "authority.sqlite"
    policy_path = work / "policy.json"
    policy = json.loads((root / "product/evidence_governance/tests/fixtures/authority.json").read_bytes())
    policy["role_permissions"].append({"role_id": "full-role", "permission_key": "outreach.prepare_local"})
    policy_path.write_bytes(canonical(policy))
    secret = subprocess.check_output([provision, authority, policy_path], timeout=30).splitlines()[0]
    database = work / "consent.sqlite"
    scope = policy["scope"]
    ref = work / "reference.json"
    payload = work / "payload.json"
    request_path = work / "request.json"
    content = work / "content.json"
    message = {"schema": "syneqis-outreach-content/v1", "title": "Fixture note", "body": "Internal draft excerpt."}
    content.write_bytes(canonical(message))

    def add(subject, version, position, grant, prior=None):
        ref.write_bytes(canonical({**scope, "kind": "EVIDENCE", "native_id": subject, "version": version}))
        raw = canonical({"schema": "syneqis-history-observation/v1", "eligible": grant is not None,
                         "effective_at": f"2020-01-0{position}T00:00:00.000Z", "value": grant,
                         "supersedes": prior})
        payload.write_bytes(raw)
        execute(cli, ["record-import", "--db", database, "--identity", ref, "--payload", payload])
        return {"position": position, "payload_sha256": digest(raw)}

    def basis(through):
        snapshot = execute(history, ["checkpoint", database, scope["source_system"], scope["tenant"],
                                     scope["workspace"], str(through)])
        return {"consent_through": through, "consent_cut_sha256": json.loads(snapshot)["prefix_sha256"]}

    def prepare(cut, subject="fixture-organization", token=secret, expected=0, diagnostic=None, **changes):
        raw = canonical({"schema": "syneqis-outreach-request/v1", "scope": scope, "subject": subject,
                         "content_sha256": digest(content.read_bytes()), **cut, **changes})
        request_path.write_bytes(raw)
        args = [cli, "prepare-outreach", "--authority-db", authority, "--consent-db", database,
                "--request", request_path, "--request-sha256", digest(raw), "--content", content]
        done = subprocess.run(args, input=token + b"\n", capture_output=True, timeout=60, check=False)
        require(done.returncode == expected and (diagnostic is None or done.stderr.strip() == diagnostic),
                f"Outreach returned {done.returncode}: {done.stderr!r}")
        require(token not in done.stdout and token not in done.stderr, "outreach disclosed a credential")
        return json.loads(done.stdout) if expected == 0 else None

    grant = {"schema": "syneqis-local-consent/v1", "purpose": "LOCAL_OUTREACH_DRAFT",
             "expires_at": "2099-01-01T00:00:00.000Z"}
    first = add("fixture-organization", "01", 1, grant)
    original = basis(1)
    active = prepare(original)
    require(active["reason"] == "LOCAL_REVIEW_REQUIRED" and active["draft"]["body"] == message["body"],
            "valid consent failed to retain exact draft content")
    require(prepare(original, token=b"0" * 64)["draft"] is None, "invalid operator produced a draft")
    require(prepare(original, scope={**scope, "workspace": "foreign"})["draft"] is None,
            "foreign workspace produced a draft")
    require(prepare(original, subject="unlisted")["reason"] == "CONSENT_MISSING", "missing consent granted")
    prepare(original, expected=20, diagnostic=b"IDENTITY", content_sha256="1" * 64)
    add("fixture-organization", "02", 2, None, first)
    prepare(original, expected=20, diagnostic=b"INCONSISTENT_CUT")
    withdrawn = prepare(basis(2))
    require(withdrawn["reason"] == "CONSENT_WITHDRAWN" and withdrawn["draft"] is None,
            "withdrawal still produced a draft")
    add("expired-organization", "01", 3, {**grant, "expires_at": "2021-01-01T00:00:00.000Z"})
    require(prepare(basis(3), subject="expired-organization")["reason"] == "CONSENT_EXPIRED", "expired consent granted")
    with sqlite3.connect(authority.as_uri() + "?mode=ro", uri=True) as db:
        one = db.execute("SELECT reason, permission FROM authority_evaluations WHERE position=?",
                         (active["authority_position"],)).fetchone()
        require(one == ("GRANTED", "outreach.prepare_local"), "outreach cannot recover its authority evaluation")
    observed_draft = work / "observed-draft.json"
    observed_draft.write_bytes(canonical(active))
    execute(cli, ["adjudication-demo", "--out", work / "native-review", "--evidence", observed_draft,
                  "--evidence-sha256", digest(observed_draft.read_bytes())])
    print("N17 local preparation: exact consent authority, purpose and content, withdrawal, denial, and native review passed.")
