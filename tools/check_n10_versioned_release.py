"""Installed owner-side corrected release witness and independent byte readback."""
import json
import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path
from replay_n10_projection import SOURCE_PIN,SCOPE,expected_files,encode,sha
from replay_n10_v2 import CORRECTED_PIN,CLOCK,AUDIENCES,PINS,correct,projection,trust,receipt,require
from check_n10_intake import execute,write_new

def observe_versioned_release(cli,out):
    report=json.loads(subprocess.check_output([cli,"release-version-demo","--out",out],timeout=120))
    require(report["schema"]=="syneqis-n10-versioned-release-witness/v1"
        and report["recipient_supersession"]=="NOT_IMPLEMENTED" and not report["new_execution"],
        "versioned release exceeded claim ceiling")
    require({k:v["reason"] for k,v in report["controls"].items()}=={
        "old_approval":"ACTION_NOT_PROPOSED","wrong_predecessor":"PREDECESSOR_PUBLICATION_MISMATCH",
        "missing_predecessor":"PREDECESSOR_PUBLICATION_MISMATCH","duplicate_successor":"SUCCESSOR_ALREADY_RESERVED"},
        "versioned release refusal differs")
    original=(out/"source-cut.json").read_bytes()
    corrected=correct(original)
    require((out/"corrected-source-cut.json").read_bytes()==corrected and
        (out/"corrected-source-retry.json").read_bytes()==corrected,"native corrected cut differs")
    require(report["source_cut_v1"]==SOURCE_PIN and report["source_cut_v2"]==CORRECTED_PIN,"source pins differ")
    with closing(sqlite3.connect((out/"source.sqlite3").as_uri()+"?mode=ro",uri=True)) as db:
        rows=db.execute("SELECT position,version,record_kind,native_id,dispatch,units,envelope FROM fixture_rows ORDER BY position").fetchall()
        wanted=[]
        for raw in (original,corrected):
            for row in json.loads(raw)["records"]:
                ident=row["source_ref"]
                wanted.append((int(row["position"]),ident["version"],ident["kind"],ident["native_id"],None,0,encode(row)))
        require(rows==wanted,"source history or no-execution invariant differs")
        require(db.execute("SELECT count(*) FROM fixture_grants").fetchone()==(1,),"source correction created a grant")
        require(db.execute("SELECT count(*) FROM fixture_grants WHERE workspace='lab-b'").fetchone()==(0,),
                "foreign-workspace grant appeared")
    # Replay the historical ordinary fixture reader after v2 was appended.
    replay=out/"historical-source-replay.json"
    execute([cli,"fixture","--case","T04-foreign-workspace","--db",out/"source.sqlite3",
        "--snapshot",replay,"--trace",out/"source-trace","--release","n10-fixture"],0)
    require(replay.read_bytes()==original,"version-1 cut changed after correction")
    observer=out/"observer.sqlite3"
    with closing(sqlite3.connect((out/report["database"]).as_uri()+"?mode=ro",uri=True)) as db:
        with closing(sqlite3.connect(observer)) as target:db.backup(target)
        require(db.execute("PRAGMA foreign_key_check").fetchall()==[],"broken release history")
        require(db.execute("SELECT count(*) FROM release_reservations").fetchone()==(2,),"unexpected reservations")
        require(db.execute("SELECT count(*) FROM release_publications").fetchone()==(2,),"unexpected publications")
        require(db.execute("SELECT count(*) FROM record_effects").fetchone()==(4,),"approved descriptor effect inventory")
    observer_pin=sha(observer.read_bytes())
    predecessor=None
    for i,raw in enumerate((original,corrected),1):
        name="v"+str(i);version=report[name]
        plan_path=out/name/"approved-plan.json"
        plan_bytes=plan_path.read_bytes()
        bindings=[]
        for audience in AUDIENCES:
            expected=expected_files(original,audience) if i==1 else projection(original,audience)[0]
            root=out/name/"release"/audience
            actual={str(p.relative_to(root)):p.read_bytes() for p in root.rglob("*") if p.is_file()}
            require(actual==expected and all(not p.is_symlink() for p in root.rglob("*")),
                    "versioned projection bytes differ: "+name+"/"+audience)
            directories={str(p.relative_to(root)) for p in root.rglob("*") if p.is_dir()}
            expected_dirs={str(parent) for file in expected for parent in Path(file).parents if str(parent)!="."}
            require(directories==expected_dirs,"unexpected audience directory")
            bindings.append({"audience":audience,"manifest_sha256":sha(expected["bundle/manifest.json"]),
                "disclosure_sha256":sha(expected["disclosure.json"]),"expected_sha256":sha(expected["expected.json"])})
        plan=dict(SCOPE,schema="syneqis-local-release-plan/v"+str(i),
            operation="M20_LOCAL_SYNTHETIC_PROJECTION",source_cut_sha256=sha(raw),audiences=bindings)
        if i==2:
            plan.update(release_lineage="n10-t04-release",release_version="2",predecessor=predecessor)
        require(plan_bytes==encode(plan) and version["action_sha256"]==sha(plan_bytes),"approved plan lineage differs")
        require(version["consume"]["reason"]=="LOCAL_RECORD_WRITTEN" and
            version["consume"]["effect_digest"]==sha(plan_bytes) and version["reservation"]["reason"]=="RELEASE_RESERVED"
            and version["publication"]["reason"]=="RELEASE_PUBLISHED" and version["retry"]["reason"]=="ALREADY_PUBLISHED"
            and version["publication_sha256"]==version["retry"]["receipt_sha256"],"publication/retry differs")
        with closing(sqlite3.connect(observer.as_uri()+"?mode=ro",uri=True)) as db:
            row=db.execute("""SELECT r.action_digest,r.source_reference,r.destination,r.position,r.effect_position,
                 p.position,p.envelope,p.digest,e.payload,e.payload_digest,q.action,d.decision
                 FROM release_reservations r JOIN release_publications p USING(request_digest)
                 JOIN record_effects e USING(request_digest) JOIN record_requests q USING(request_digest)
                 JOIN record_decisions d USING(request_digest) WHERE r.request_digest=?""",
                (bytes.fromhex(version["request_sha256"]),)).fetchone()
            require(row is not None,"missing publication")
            action,source,destination,reserved,effect,published,envelope,pub_digest,payload,effect_pin,approved,decision=row
            require(action.hex()==sha(plan_bytes) and effect_pin==action and payload==plan_bytes==approved
                and decision=="APPROVED" and destination==str((out/name/"release").resolve())
                and effect<reserved<published,"publication history binding differs")
            source_row=db.execute("SELECT payload,payload_digest FROM decision_evidence WHERE reference=?",(source,)).fetchone()
            require(source_row==(raw,bytes.fromhex(sha(raw))),"versioned evidence attachment differs")
            expected_receipt=dict(SCOPE,schema="syneqis-local-publication-receipt/v1",actor="producer",
                request_sha256=version["request_sha256"],action_sha256=sha(plan_bytes),effect_position=effect,
                reservation_position=reserved,publication_position=published)
            require(envelope==encode(expected_receipt) and pub_digest.hex()==sha(envelope)==version["publication_sha256"],
                    "publication receipt differs")
        effect_report=execute([cli.with_name("syneqis-effect-check"),"--snapshot",observer,
            "--snapshot-sha256",observer_pin,"--source-system",SCOPE["source_system"],"--tenant",SCOPE["tenant"],
            "--workspace",SCOPE["workspace"],"--request-sha256",version["request_sha256"],
            "--sequence",str(version["history"]["sequence"]),"--tip-sha256",version["history"]["tip"]],0)
        require(effect_report["effect_count"]==1 and effect_report["effect_sha256"]==sha(plan_bytes)
                and effect_report["evidence_sha256"]==[sha(raw)],"independent effect replay differs")
        if i==1:
            predecessor={"release_version":"1","source_cut_sha256":SOURCE_PIN,"request_sha256":version["request_sha256"],
                "action_sha256":version["action_sha256"],"publication_sha256":version["publication_sha256"]}
    # Exercise the actual independently executable v2 verifier. Keep the
    # existing v1 receiving gate closed, including the same producer release.
    receipts=out/"v2-receipts";receipts.mkdir()
    for audience in AUDIENCES:
        group=out/"v2/release"/audience
        _,policy=projection(original,audience)
        policy_path=receipts/(audience+"-policy.json")
        require(write_new(policy_path,policy)==PINS[audience][3],"v2 verifier policy pin")
        handoff=trust(audience)
        handoff_path=receipts/(audience+"-handoff.json")
        handoff_pin=write_new(handoff_path,handoff)
        cmd=[cli.with_name("syneqis-verifier"),"verify-n10-v2","--audience",audience,"--bundle",group/"bundle",
            "--expected",group/"expected.json","--policy",policy_path,"--disclosure",group/"disclosure.json","--as-of",CLOCK]
        for trusted in (False,True):
            args=cmd+["--trust",handoff_path,"--trust-sha256",handoff_pin] if trusted else cmd
            rc=0 if trusted and audience=="review-full" else 10
            observed=execute(args,rc)
            require(observed==receipt(audience,handoff if trusted else None),"v2 typed receipt differs")
            if trusted:
                receipt_path=receipts/(audience+"-receipt.json")
                receipt_pin=write_new(receipt_path,observed)
                legacy=[cli,"n10-intake","--audience",audience,"--bundle",group/"bundle",
                    "--receipt",receipt_path,"--receipt-sha256",receipt_pin,"--expected",group/"expected.json",
                    "--policy",policy_path,"--trust",handoff_path,"--trust-sha256",handoff_pin,
                    "--db",receipts/(audience+"-refused.sqlite3")]
                require(subprocess.run(legacy,capture_output=True,timeout=30).returncode!=0
                    and not Path(legacy[-1]).exists(),"v1 recipient silently accepted v2")
        wrong=list(cmd);wrong[1]="verify-n10-v1"
        execute(wrong,20)
        wrong=list(cmd);wrong[wrong.index("--bundle")+1]=out/"v1/release"/audience/"bundle"
        execute(wrong,20)
    print("N10 versioned release: two immutable source cuts, two approved publications, four v2 typed receipts, predecessor controls and no recipient promotion passed.")
    from check_n10_versioned_recipient import observe_versioned_recipient
    observe_versioned_recipient(cli,out,out/"versioned-recipient")
