#!/usr/bin/env python3
"""Follow each installed math receipt from proposal through a separately observed local effect."""
import argparse
import copy
import os
import runpy
import shutil
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile

from replay_n10_projection import expected_inventory
from check_n10_intake import observe_receiving


def require(test, message):
    if not test:
        raise ValueError(message)


def run(*args):
    return subprocess.run(args, stdout=subprocess.PIPE, check=True).stdout


def backup(db, destination):
    # SQLite's backup includes committed WAL pages and gives the observer a closed standalone file.
    with closing(sqlite3.connect(destination)) as copy:
        db.backup(copy)
    return hashlib.sha256(destination.read_bytes()).hexdigest()


def read_effect(cli, snapshot, snapshot_pin, history, request):
    return json.loads(run(cli.with_name("syneqis-effect-check"), "--snapshot", snapshot,
                          "--snapshot-sha256", snapshot_pin, "--source-system", "demo",
                          "--tenant", "synthetic", "--workspace", "council-lab",
                          "--request-sha256", request, "--sequence", str(history["sequence"]),
                          "--tip-sha256", history["tip"]))


def observe_intake(cli, receipt, directory, pin):
    report = json.loads(run(cli, "intake-demo", "--out", directory, "--evidence", receipt,
                            "--evidence-sha256", pin))
    require(report["evidence_digest"] == pin, "scheduled intake changed the source digest")
    snapshot = directory / "observer.sqlite3"
    with closing(sqlite3.connect((directory / report["database"]).as_uri() + "?mode=ro", uri=True)) as db:
        snapshot_pin = backup(db, snapshot)
    with closing(sqlite3.connect(snapshot.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        rows = db.execute("""
            SELECT s.request_digest, s.supersedes, s.source_digest, c.payload, c.digest, e.payload,
                   c.source_position, e.attached_at
              FROM monitor_schedules s JOIN decision_evidence e ON e.reference=s.source_reference
              LEFT JOIN monitor_captures c ON c.request_digest=s.request_digest
             ORDER BY s.registered_at
        """).fetchall()
        require(len(rows) == 3, "unexpected number of approved schedules")
    previous = None
    versions = (report, report["captured_correction"], report["correction"])
    for i, (row, version) in enumerate(zip(rows, versions)):
        request, supersedes, source_digest, captured, capture_digest, source_bytes, source_position, attached_at = row
        require(request.hex() == version["request_digest"] and supersedes == previous,
                "wrong correction ancestry")
        require(hashlib.sha256(source_bytes).digest() == source_digest
                and source_digest.hex() == version["evidence_digest"], "source revision changed")
        if i == 0:
            require(source_bytes == receipt.read_bytes(), "original math receipt changed")
            require(report["retry"]["capture_sha256"] == report["capture"]["capture_sha256"],
                    "restarted occurrence changed")
        if i < 2:
            require(captured == source_bytes and source_position == attached_at
                    and capture_digest.hex() == version["capture"]["capture_sha256"], "invalid stored capture")
        else:
            require(captured is None and capture_digest is None, "withheld revision produced a capture")
        approved = read_effect(cli, snapshot, snapshot_pin, report["history"], request.hex())
        require(approved["effect_count"] == 1 and approved["action_sha256"] == version["action_digest"]
                and source_digest.hex() in approved["evidence_sha256"], "capture lacks its approved schedule")
        previous = request


def observe_execution(cli, receipt, directory, pin):
    report = json.loads(run(cli, "approval-demo", "--out", directory,
                            "--evidence", receipt, "--evidence-sha256", pin))
    require(report["evidence_digest"] == pin, "approval used different evidence")
    outcome = {"written": 1, "denied": 0, "revoked": 0, "withheld": 0, "wrong_workspace": 0}
    require(report["scenarios"].keys() == outcome.keys(), "unexpected approval scenarios")
    history = report["history"]
    require(history["reason"] == "VERIFIED" and history["sequence"] == 12, "invalid decision checkpoint")
    snapshot = directory / "observer.sqlite3"
    original = receipt.read_bytes()
    with closing(sqlite3.connect((directory / report["database"]).as_uri() + "?mode=ro", uri=True)) as db:
        snapshot_pin = backup(db, snapshot)
        citations = db.execute("""
            SELECT c.proposal_id, c.payload_digest, e.payload
              FROM decision_citations c JOIN decision_evidence e USING(reference)
              JOIN record_requests r USING(proposal_id)
        """).fetchall()
        require(len(citations) == len(outcome) and {p for p, _, _ in citations} == outcome.keys()
                and all(d.hex() == pin and payload == original for _, d, payload in citations),
                "approval evidence does not match the math receipt")
    for name, count in outcome.items():
        scenario = report["scenarios"][name]
        request = scenario["cases"]["request"]["request_digest"]
        observed = read_effect(cli, snapshot, snapshot_pin, history, request)
        expected = {"schema": "syneqis-effect-observation/v1", "request_sha256": request,
                    "proposal_sha256": scenario["proposal_digest"], "verdict_sha256": scenario["verdict_digest"],
                    "action_sha256": scenario["action_digest"], "sequence": history["sequence"],
                    "tip_sha256": history["tip"], "effect_count": count,
                    "snapshot_sha256": snapshot_pin, "evidence_sha256": [pin],
                    "effect_sha256": scenario["action_digest"] if count else None}
        for field, value in expected.items():
            require(observed[field] == value, f"{name}: independent observation disagrees on {field}")
    written = report["scenarios"]["written"]["cases"]
    require(written["retry"]["reason"] == "ALREADY_RECORDED"
            and written["retry"]["entry_digest"] == written["consume"]["entry_digest"],
            "retry did not return the original execution")


def observe_rfsa(install, directory):
    cli = install / "bin/syneqis-cli"
    verifier = install / "bin/syneqis-rfsa-local-effect"
    report = json.loads(run(cli, "approval-demo", "--out", directory))
    snapshot = directory / "independent-snapshot.sqlite3"
    with closing(sqlite3.connect((directory / report["database"]).as_uri() + "?mode=ro", uri=True)) as db:
        snapshot_pin = backup(db, snapshot)
    model = install / "share/syneqis/rfsa/local-effect-model.json"
    model_pin = hashlib.sha256(model.read_bytes()).hexdigest()
    manifest_raw = (install / "install-manifest.json").read_bytes()
    plan = {"schema": "syneqis-rfsa-local-effect-observation-plan/v1", "model_sha256": model_pin,
            "revision": json.loads(manifest_raw)["commit"], "install_manifest_sha256": hashlib.sha256(manifest_raw).hexdigest(),
            "snapshot_sha256": snapshot_pin, "sequence": report["history"]["sequence"],
            "tip_sha256": report["history"]["tip"],
            "scope": {"source_system": "demo", "tenant": "synthetic", "workspace": "council-lab"},
            "requests": {name: {"request_sha256": scenario["cases"]["request"]["request_digest"],
                                 "action_sha256": scenario["action_digest"]}
                         for name, scenario in report["scenarios"].items()}}
    plan_file = directory / "observation-plan.json"
    raw = json.dumps(plan, sort_keys=True, separators=(",", ":")).encode("ascii")
    plan_file.write_bytes(raw)
    observation = run(verifier, "observe", "--model", model, "--model-sha256", model_pin,
                      "--snapshot", snapshot, "--plan", plan_file, "--plan-sha256", hashlib.sha256(raw).hexdigest())
    result = json.loads(observation)
    checks = {item["case"]: item["model_state"]["effects"] for item in result["observations"]}
    require(checks == {"written": 1, "denied": 0, "revoked": 0, "withheld": 0, "wrong_workspace": 0},
            "RFSA omitted a native approval fixture case or changed its effect count")
    print("RFSA: checked finite local-effect obligation and five exact native scenario observations.")


def review_receipt(cli, receipt, directory):
    original = receipt.read_bytes()
    pin = hashlib.sha256(original).hexdigest()
    review = json.loads(run(cli, "adjudication-demo", "--out", directory,
                            "--evidence", receipt, "--evidence-sha256", pin))
    require(review["evidence_sha256"] == pin, "CLI lost the receipt identity")
    database = (directory / review["database"]).as_uri() + "?mode=ro"
    with closing(sqlite3.connect(database, uri=True)) as db:
        rows = db.execute("""
            SELECT v.verdict, v.next_stage, e.payload, e.payload_digest,
                   v.council_digest, f.envelope, c.payload_digest
              FROM adjudication_verdicts v JOIN adjudication_results f USING(proposal_id)
              JOIN decision_citations c USING(proposal_id)
              JOIN decision_evidence e ON e.reference=c.reference
             ORDER BY v.verdict
        """).fetchall()
        require([(row[0], row[1]) for row in rows] == [
            ("BLOCK", "NO_PROGRESSION"), ("REQUIRE_HUMAN_APPROVAL", "M09_APPROVAL_REQUEST_CREATION")],
            "unexpected adjudication or duplicate verdict")
        for _, _, payload, payload_pin, council_pin, envelope, citation_pin in rows:
            require(payload == original and payload_pin.hex() == pin and citation_pin == payload_pin,
                    "receipt changed between the checker and the decision")
            require(council_pin == hashlib.sha256(envelope).digest(), "verdict cites a different council result")
        require(db.execute("PRAGMA foreign_key_check").fetchall() == [], "invalid audit references")
    observe_execution(cli, receipt, directory.with_name(directory.name + "-execution"), pin)
    observe_intake(cli, receipt, directory.with_name(directory.name + "-intake"), pin)


def observe_release(cli, directory):
    report=json.loads(run(cli,"release-demo","--out",directory))
    require(report["consume"]["reason"]=="LOCAL_RECORD_WRITTEN" and
            report["retry"]["entry_digest"]==report["consume"]["entry_digest"] and
            report["denied"]["reason"]=="APPROVAL_DENIED","incorrect release approval history")
    require(report["release"]["reservation"]["reason"]=="RELEASE_RESERVED" and
            report["release"]["publication"]["reason"]=="RELEASE_PUBLISHED" and
            report["release"]["retry"]["reason"]=="ALREADY_PUBLISHED" and
            report["release"]["retry"]["receipt_sha256"]==report["release"]["publication"]["receipt_sha256"],
            "release reservation/confirmation mismatch")
    snapshot=directory/"observer.sqlite3"
    with closing(sqlite3.connect((directory/report["database"]).as_uri()+"?mode=ro",uri=True)) as db:
        snapshot_pin=backup(db,snapshot)
        rows=db.execute("SELECT request_digest,payload FROM record_effects").fetchall()
        require(len(rows)==1 and rows[0][0].hex()==report["request_sha256"] and
                rows[0][1]==(directory/"approved-plan.json").read_bytes(),"release descriptor not unique")
        for table in ("release_reservations","release_publications"):
            require(db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]==1,"non-unique release state")
        require(db.execute("PRAGMA foreign_key_check").fetchall()==[],"broken release references")
    require(report["scope_refusals"]==4,"isolated scope controls did not pass")
    cut=(directory/"source-cut.json").read_bytes()
    source=json.loads(cut)
    checker=runpy.run_path(str(cli.with_name("syneqis-release-check")))
    require(checker["FROZEN_INVENTORIES"]==expected_inventory(cut),
            "independently reconstructed projection differs from frozen inventory")
    bindings=[checker["frozen_bindings"](a) for a in ("review-full","review-limited")]
    checker["verify_frozen_bindings"](bindings)
    for key in ("manifest_sha256","disclosure_sha256","expected_sha256"):
        changed=copy.deepcopy(bindings)
        changed[1][key]="0"*64
        try:
            checker["verify_frozen_bindings"](changed)
        except ValueError as error:
            require("independently frozen" in str(error),"unexpected plan rejection")
        else:
            raise ValueError("independently wrong audience binding accepted")
    original={r["record_kind"]:r for r in source["records"]}
    root=directory/"release"
    args=[cli.with_name("syneqis-release-check"),"--snapshot",snapshot,
          "--snapshot-sha256",snapshot_pin,"--plan",directory/"approved-plan.json",
          "--source-cut",directory/"source-cut.json","--publication-sha256",report["release"]["publication"]["receipt_sha256"],
          "--request-sha256",report["request_sha256"],"--sequence",str(report["history"]["sequence"]),
          "--tip-sha256",report["history"]["tip"]]
    for audience in ("review-full","review-limited"):
        group=root/audience
        command=[*args,"--release",group,"--audience",audience]
        observation=json.loads(run(*command))
        require(observation["state"]=="CHECKED_LOCAL_PROJECTION" and
                observation["action_sha256"]==report["action_sha256"],"missing origin binding")
        require(observation["inventory_status"]==observation["projection_status"]=="EXACT_FROZEN_FIXTURE_MATCH"
                and observation["origin_trust"]==observation["recipient_acknowledgement"]=="NOT_ASSESSED",
                "projection check collapsed assurance states")
        require(observation["fixture_event_coverage"]=={"expected":3,"present":3 if audience=="review-full" else 1,
                "withheld":0 if audience=="review-full" else 2,"missing":0},"incorrect bounded coverage")
        manifest=json.loads((group/"bundle/manifest.json").read_bytes())
        disclosed={m["identity"]["kind"]:json.loads((group/"bundle"/m["path"]).read_bytes())
                   for m in manifest["members"]}
        if audience=="review-full":
            require(disclosed==original,"full projection changed the source rows")
        else:
            require(set(disclosed)=={"REQUEST"},"unexpected limited member")
            payload=disclosed["REQUEST"]["payload"]
            for field in ("request_ref","request_digest"):
                require(payload[field]==original["REQUEST"]["payload"][field],"allowed field changed")
            for field in ("operation_id","configuration_digest"):
                require(payload[field]=={"state":"WITHHELD","reason_code":"POLICY_FIELD"},"field leaked")
            require({g["reference"]["kind"] for g in manifest["omissions"]
                     if g["code"]=="WITHHELD_KIND"}=={"CHECKPOINT","OUTCOME"},"missing omissions")
            all_bytes=b"".join(p.read_bytes() for p in group.rglob("*") if p.is_file())
            require(b"read-fixture" not in all_bytes and
                    original["REQUEST"]["payload"]["configuration_digest"]["hex"].encode() not in all_bytes,
                    "withheld value escaped the projection")
        # A separate observer must refuse swapped audience, denied request,
        # wrong ledger pin, and tampered policy.
        other="review-limited" if audience=="review-full" else "review-full"
        for flag,value in (("--audience",other),("--request-sha256",report["denied_request_sha256"]),
                           ("--tip-sha256","0"*64),("--publication-sha256","0"*64)):
            changed=list(command)
            changed[changed.index(flag)+1]=value
            require(subprocess.run(changed,capture_output=True,timeout=30).returncode!=0,"substitution accepted")
        policy=group/"disclosure.json"
        previous=policy.read_bytes()
        policy.write_bytes(previous+b" ")
        try:
            require(subprocess.run(command,capture_output=True,timeout=30).returncode!=0,"changed policy accepted")
        finally:
            policy.write_bytes(previous)
        extra=group/"unexpected.txt"
        extra.write_bytes(b"unexpected unmanifested sidecar")
        try:
            require(subprocess.run(command,capture_output=True,timeout=30).returncode!=0,"unmanifested file accepted")
        finally:
            extra.unlink()
        extra.symlink_to(group/"expected.json")
        try:
            require(subprocess.run(command,capture_output=True,timeout=30).returncode!=0,"unmanifested symlink accepted")
        finally:
            extra.unlink()
        # Exercise the actual installed observer, using distinct malformed copies
        # so the legitimate audience tree and its observed checkpoint survive.
        def refused_copy(label, mutate, reason=None):
            bad=directory/("bad-"+audience+"-"+label)
            shutil.copytree(group,bad)
            mutate(bad)
            changed=list(command)
            changed[changed.index("--release")+1]=bad
            refusal=subprocess.run(changed,capture_output=True,timeout=30)
            require(refusal.returncode!=0,"audience inventory mutation accepted: "+label)
            if reason:
                require(reason.encode() in refusal.stderr,"incorrect inventory refusal: "+label)
            shutil.rmtree(bad)
        refused_copy("extra-root",lambda p:(p/"surplus.json").write_text("{}"),"unexpected audience directory member")
        refused_copy("extra-bundle",lambda p:(p/"bundle/surplus.json").write_text("{}"),"unexpected audience directory member")
        refused_copy("extra-empty",lambda p:(p/"bundle/empty").mkdir(),"unexpected audience directory member")
        refused_copy("missing",lambda p:(p/"expected.json").unlink(),"missing audience directory member")
        refused_copy("changed-expected",lambda p:(p/"expected.json").write_text("{}"),"frozen audience member digest mismatch")
        def alias_policy(path, link):
            target=path/"disclosure.json"
            target.unlink()
            link(group/"disclosure.json",target)
        refused_copy("symlink",lambda p:alias_policy(p,os.symlink))
        refused_copy("hardlink",lambda p:alias_policy(p,os.link),"aliased audience member")
        def fifo_policy(path):
            target=path/"disclosure.json"
            target.unlink()
            os.mkfifo(target)
        refused_copy("fifo",fifo_policy,"invalid input size/type")
    print("N10: two checked audience projections, one approval effect and one durable publication receipt; substitution and inventory controls passed.")
    print("N10: independent projection oracle, four isolated scope refusals and sixteen whole-tree adverse controls passed.")
    observe_receiving(cli,root,directory/"recipient-observation")


def check(install, tmp, require_schemas=False, require_browser=False, retain_review_input=None):
    binaries = install / "bin"
    assets = install / "share/syneqis"
    cli = binaries / "syneqis-cli"
    schema = install / "schemas/v1/research-result.schema.json"
    require(not require_schemas or schema.is_file(), "Required analytical schemas were not supplied")
    require(not require_browser or os.environ.get("SYNEQIS_CHROMIUM_BINARY"),
            "Set SYNEQIS_CHROMIUM_BINARY to run the required browser checks")
    host = json.loads(run(binaries / "syneqis-check-host", "--directory", tmp))
    require(host["schema"] == "syneqis-host-observation/v1" and "writer_exclusion" in host["checked"],
            "Installed host check did not confirm SQLite locking")
    subprocess.run([binaries / "syneqis-track-a", "demo", "--work", tmp / "track-a"],
                   check=True, timeout=180)
    exchange = json.loads(run(binaries / "syneqis-exchange-replay", "--work", tmp / "exchange",
                              "--manifest-sha256", hashlib.sha256((install/"install-manifest.json").read_bytes()).hexdigest()))
    require(exchange["acknowledged"] == 9 and exchange["duplicate_imports"] == 0
            and not exchange["authority_granted"] and exchange["partner_assessment"] == "NOT_ASSESSED",
            "Local API replay failed")
    print("Exchange replay verified two scoped connectors and nine receipts after restart.")
    re2 = binaries / "syneqis-re2-check"
    affine = assets / "encabulator/affine"
    certificate = tmp / "affine.json"
    certificate.write_bytes(run(re2, affine / "proof.json", affine / "goal.json", affine / "policy.json"))
    established = json.loads(certificate.read_bytes())
    require(established["status"] == "established" and established["statement"]["value"] == "-9/2",
            "unexpected affine result")
    review_receipt(cli, certificate, tmp / "affine-review")

    operands = assets / "encabulator/rational.json"
    answer = run(re2, "rational-add", operands)
    require(json.loads(answer) == ["7", "30"], "incorrect rational sum")
    # The rational API returns a pair. Retain the original input and output commitments together.
    arithmetic = tmp / "rational-evidence.json"
    arithmetic.write_text(json.dumps({
        "operation": "rational_add", "input_sha256": hashlib.sha256(operands.read_bytes()).hexdigest(),
        "output_sha256": hashlib.sha256(answer).hexdigest(), "value": json.loads(answer),
    }, sort_keys=True))
    review_receipt(cli, arithmetic, tmp / "rational-review")

    ff = binaries / "syneqis-ffbbp-check"
    perm = binaries / "syneqis-permansson"
    fixture = assets / "ffbbp/erasing-channel.json"
    # Exercise both installed FFBBP operations on the same shared channel.
    common = json.loads(fixture.read_bytes())
    del common["labels"]
    common_file = tmp / "common.json"
    common_file.write_text(json.dumps(common))
    common_receipt = tmp / "common-receipt.json"
    common_receipt.write_bytes(run(ff, "common_channel", common_file))
    require(json.loads(run(ff, "common_channel", common_file, "--check", common_receipt))["result"]["output_tv"] == ["0", "1"],
            "shared erasing channel preserved distinguishability")
    review_receipt(cli, common_receipt, tmp / "common-review")
    ff_receipt = tmp / "binary.json"
    ff_receipt.write_bytes(run(ff, "binary_error", fixture))
    result = json.loads(run(ff, "binary_error", fixture, "--check", ff_receipt))["result"]
    require(result["error_left"] == result["error_right"] == ["1", "2"], "incorrect binary error")
    review_receipt(cli, ff_receipt, tmp / "ffbbp-review")

    residence = assets / "permansson/residence.json"
    perm_receipt = tmp / "residence-receipt.json"
    perm_receipt.write_bytes(run(perm, "solve", residence))
    checked = json.loads(run(perm, "check", residence, perm_receipt))
    require(checked["status"] == "PASS" and json.loads(perm_receipt.read_bytes())["optimal_success_probability"] == "1/2",
            "incorrect finite residence result")
    review_receipt(cli, perm_receipt, tmp / "permansson-review")
    observe_release(cli,tmp / "release-review")
    from check_n10_versioned_release import observe_versioned_release
    from check_recurring_exchange import observe_recurring_exchange
    versioned = tmp / "versioned-release-review"
    observe_versioned_release(cli, versioned)
    observe_recurring_exchange(cli, versioned / "checked-releases", tmp / "recurring-exchange")
    recurrence = json.loads(run(cli, "intake-demo", "--recurring", "--out", tmp / "recurrence"))
    second = recurrence["second_occurrence"]
    repeated = recurrence["second_occurrence_after_restart"]
    require(recurrence["first_occurrence"]["reason"] == "OCCURRENCE_EXPIRED"
            and recurrence["third_occurrence"]["reason"] == "NOT_DUE"
            and second["reason"] == "CAPTURED" and repeated["reason"] == "ALREADY_CAPTURED"
            and second["capture_sha256"] == repeated["capture_sha256"],
            "recurring capture did not retain the exact receipt across restart")
    adaptation = json.loads(run(cli, "adaptation-demo", "--out", tmp / "adaptation"))
    require(adaptation["tenant_a_active"] == "01" and adaptation["tenant_a_history"] == "02"
            and adaptation["stale_selection"] == "STALE_SELECTION"
            and adaptation["provider_pin_substitution"] == "CONTENT_PIN_MISMATCH"
            and adaptation["cross_tenant_read"] == "SCOPE_MISMATCH",
            "installed adaptation did not retain versioned tenant boundaries")
    workbench_test = Path(__file__).resolve().parents[1] / "apps/workbench/test_workbench.py"
    subprocess.run([sys.executable, "-B", workbench_test], check=True, timeout=180,
                   env={**os.environ, "SYNEQIS_BIN_DIR": str(binaries)})
    subprocess.run([sys.executable, "-B", workbench_test.with_name("test_governance.py")], check=True, timeout=180,
                   env={**os.environ, "SYNEQIS_BIN_DIR": str(binaries)})
    subprocess.run([sys.executable, "-B", workbench_test.with_name("test_approval.py")], check=True, timeout=180,
                   env={**os.environ, "SYNEQIS_BIN_DIR": str(binaries)})
    if os.environ.get("SYNEQIS_CHROMIUM_BINARY"):
        subprocess.run([sys.executable, "-B", workbench_test.with_name("test_browser.py")], check=True, timeout=180,
                       env={**os.environ, "SYNEQIS_BIN_DIR": str(binaries)})
        print("PASS apps/workbench/test_browser.py")
    else:
        print("SKIP apps/workbench/test_browser.py (SYNEQIS_CHROMIUM_BINARY not set)")
    install_manifest = hashlib.sha256((install / "install-manifest.json").read_bytes()).hexdigest()
    bounded = json.loads(run(binaries / "syneqis-bounded-read-replay", "--install", install,
                             "--manifest-sha256", install_manifest, "--out", tmp / "bounded-read"))
    observed = bounded["scenarios"]
    require(observed["permitted"]["reads"] == 1
            and observed["revoked"]["reads"] == observed["out-of-scope"]["reads"] == 0
            and observed["interrupted"]["completion"] == "UNKNOWN"
            and observed["interrupted"]["retry"] == "REFUSED",
            "bounded read did not preserve refusal and uncertain completion")
    from check_fit_qualification import observe_qualification
    from check_forecast import observe_forecast
    from check_outreach import observe_outreach
    observe_qualification(cli, tmp / "prospect-qualification")
    observe_outreach(install, tmp / "outreach")
    observe_forecast(cli, binaries / "syneqis-forecast-score", tmp / "forecast")
    guides = install / "share/syneqis"
    for guide, binary in [("racr", "syneqis-racr"), ("transition-path", "syneqis-tpt"),
                          ("comparative", "syneqis-comparative-score")]:
        subprocess.run([sys.executable, "-B", guides / guide / "replay.py", binaries / binary],
                       check=True, timeout=60)
    cases = guides / "analysis/artificial-life/examples"
    model, trace = cases / "model.json", cases / "observation.json"
    model_pin, trace_pin = (hashlib.sha256(path.read_bytes()).hexdigest() for path in (model, trace))
    exact = run(binaries / "syneqis-software-queue", model, model_pin, trace, trace_pin)
    require(exact == run(binaries / "syneqis-software-queue", model, model_pin, trace, trace_pin),
            "Installed software queue replay changed.")
    strategy = guides / "analysis/strategic-core/examples"
    plan, measurements = strategy / "plan.json", strategy / "measurements.json"
    plan_pin, measurements_pin = (hashlib.sha256(path.read_bytes()).hexdigest() for path in (plan, measurements))
    comparison = run(binaries / "syneqis-strategy-compare", plan, plan_pin, measurements, measurements_pin)
    require(json.loads(comparison)["status"] == "COMPARED", "Installed local strategy comparison failed.")
    run(binaries / "syneqis-feedback", "--out", tmp / "feedback")
    observe_rfsa(install, tmp / "rfsa")
    exact_revision = json.loads((install / "install-manifest.json").read_bytes())["commit"]
    effect_plan = tmp / "rfsa/observation-plan.json"
    witness_args = (
        binaries / "syneqis-rfsa-core", "--install", install,
        "--install-manifest-sha256", install_manifest, "--revision", exact_revision,
        "--profile", guides / "rfsa/core-profile.json", "--profile-sha256",
        "5a52fc259bd6c2542ad73f7aa172356419c50de7d91767d6d402337ae8dc4431",
        "--effect-sample", effect_plan, hashlib.sha256(effect_plan.read_bytes()).hexdigest(),
        tmp / "rfsa/independent-snapshot.sqlite3")
    assurance = json.loads(run(*witness_args))
    require(isinstance(assurance, dict) and assurance.get("revision") == exact_revision,
            "Installed core assurance observed a different revision.")
    require(all(assurance["correspondence"][f"F{i}"]["status"] == "BOUNDED_SAMPLE_OBSERVED"
                for i in range(1, 7)), "Installed RFSA correspondence sample missing")
    context = tmp / "rfsa/host-assumptions.txt"
    context.write_text("Synthetic local replay assumes a trusted clock, local SQLite locking and closed test data.\n")
    review_args = (*witness_args, "--review-input", tmp / "rfsa", context,
                   hashlib.sha256(context.read_bytes()).hexdigest())
    retained = tmp / "rfsa/review-input.json"
    original = run(*review_args)
    retained.write_bytes(original)
    bundle = json.loads(original)
    require(bundle["witness"] == assurance and bundle["status"] == "REVIEW_INPUT_ONLY"
            and not bundle["authority_granted"] and bundle["qualification"] == "OPEN",
            "Review input differs from the original observations or claims qualification")
    require(original == run(*review_args, "--check-review-input", retained, hashlib.sha256(original).hexdigest()),
            "Installed RFSA review replay changed")
    if retain_review_input is not None:
        with retain_review_input.open("xb") as stream:
            stream.write(original)
    source = Path(__file__).resolve().parents[1]
    subprocess.run([sys.executable, "-B", source / "tools/check_evolution_fixtures.py", install],
                   check=True, timeout=180)
    from check_operator_authority import observe_operator_authority
    observe_operator_authority(cli, tmp / "local-authority-operator")
    subprocess.run([sys.executable, "-B", source / "tools/check_operator_decision.py", cli],
                   check=True, timeout=180)
    subprocess.run([sys.executable, "-B", source / "ops/product/test_authority_recovery.py", install],
                   check=True, timeout=180)
    subprocess.run([sys.executable, "-B", source / "ops/product/check_governance_recovery.py",
                    "--install", install, "--manifest-sha256", install_manifest], check=True, timeout=180)
    subprocess.run([sys.executable, "-B", source / "tools/check_assurance_views.py", "--install", install],
                   check=True, timeout=180)
    subprocess.run([sys.executable, "-B", source / "product/assessment/tests/check_domain_decision.py", binaries],
                   check=True, timeout=180)
    subprocess.run([sys.executable, "-B", source / "analysis/entity-operating-model/test_eom.py"],
                   check=True, timeout=120, env={**os.environ, "SYNEQIS_BIN_DIR": str(binaries)})
    subprocess.run([sys.executable, "-B", source / "modules/intelligence/distribution/test_distribution.py"],
                   check=True, timeout=180, env={**os.environ, "SYNEQIS_INSTALL": str(install)})
    for script in ("analysis/epistemic-compiler/test_claims.py", "analysis/mcm-hmwh/test_diagnostic.py",
                   "research/opica/test_comparison.py", "research/contracts/tests/check_math_review.py"):
        if not schema.is_file():
            require(not require_schemas, "Required analytical schema disappeared")
            print(f"SKIP {script} (optional wire schemas absent)")
            continue
        subprocess.run([sys.executable, "-B", source / script, "--install", install, "--schema", schema],
                       check=True, timeout=120)
        print(f"PASS {script}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("install", type=Path)
    parser.add_argument("--retain-review-input", type=Path, help="retain a new bounded RFSA input outside the install")
    parser.add_argument("--require-schemas", action="store_true", help="fail if analytical schemas are unavailable")
    parser.add_argument("--require-browser", action="store_true", help="fail if browser inputs are unavailable")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        check(args.install.resolve(), Path(temp), args.require_schemas, args.require_browser, args.retain_review_input)
    print("Five installed math receipts checked through council and human approval. "
          "A separate verifier observed 5 single effects and 20 zero-effect requests. "
          "Scheduled intake retained 5 original captures and 5 corrections, and withheld 5 revisions.")
