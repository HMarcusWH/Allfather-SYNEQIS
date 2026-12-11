"""Independent installed N10 initial review witness; no live authority or partner claims."""
import hashlib
import json
import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path

SCOPE={"source_system":"fixture-source","tenant":"tenant-a","workspace":"lab-b"}
FULL,LIMITED="review-full","review-limited"
BINDING="n10-t04-required-events:v1"
REVIEW_TIME="2030-01-02T09:33:00.000Z"
FULL_REASON="Exact synthetic full-audience evidence."
LIMITED_REASON="Two required events were withheld."
PENDING_REASON="Origin trust remains unverified."

def require(test,reason):
    if not test:
        raise ValueError(reason)

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")

def digest(raw):
    return hashlib.sha256(raw).digest()

def sha(raw):
    return digest(raw).hex()

def ref(kind,native_id):
    return dict(SCOPE,kind=kind,native_id=native_id,version="1")

def key(audience):
    return {"profile":"syneqis-audience-intake/v1","audience":audience,
            "release_lineage":"n10-t04-release","release_version":"1",
            "subject":ref("REQUEST","RQ-017")}

def intent(audience):
    return "intent-"+sha(canonical(key(audience)))

def review(audience,receipt_pin,actor,status,disposition,reason):
    review_id="review-"+sha(canonical({"intent_id":intent(audience),"binding_id":BINDING}))
    return {"schema_version":"1.0","review_id":review_id,"native_assessment_id":None,
            "reviewer_id":actor,"review_time":REVIEW_TIME,"binding_id":BINDING,
            "receipt_digest":{"algorithm":"sha256","profile":"syneqis-wire-v1","hex":receipt_pin},
            "applicability":"APPLIES","evidence_status":status,"scenario_outcome":"NOT_EVALUATED",
            "formal_claim":"OPEN","deployment_correspondence":"UNESTABLISHED",
            "current_reliance":"UNKNOWN","disposition":disposition,"reason":reason,"predecessor":None}

def binding():
    return {"schema_version":"1.0","binding_id":BINDING,"framework":"SYNTHETIC_T04",
            "framework_edition":"1","control_id":"N10-T04","predicate_id":"required-events",
            "predicate_version":"1","required_evidence":[
                {"kind":kind,"role":"required-event","required_ref":ref(kind,native_id),
                 "mandatory":True,"condition_id":"ALWAYS"}
                for kind,native_id in (("REQUEST","RQ-017"),("CHECKPOINT","CK-1"),("OUTCOME","OUT-1"))],
            "applicability":"APPLIES","review_owner":"recipient-local"}

def policy(remove_full=False):
    actors=(("full-reviewer","full-role"),("limited-reviewer","limited-role"),
            ("other-full-reviewer","full-role"),("no-reviewer","no-role"))
    permissions=[{"role_id":"limited-role","permission_key":"recipient.review.limited"}]
    if not remove_full:
        permissions.insert(0,{"role_id":"full-role","permission_key":"recipient.review.full"})
    return {"schema":"syneqis-m02-local-policy/v1","scope":SCOPE,
            "tenants":[{"tenant_id":SCOPE["tenant"],"status":"ACTIVE"}],
            "operators":[{"operator_id":actor,"tenant_id":SCOPE["tenant"],"status":"ACTIVE"} for actor,_ in actors],
            "workspaces":[{"workspace_id":SCOPE["workspace"],"tenant_id":SCOPE["tenant"],"status":"ACTIVE"}],
            "workspace_memberships":[{"membership_id":"member-"+str(i+1),"tenant_id":SCOPE["tenant"],
                "workspace_id":SCOPE["workspace"],"principal_type":"OPERATOR","principal_id":actor,
                "role_id":role,"status":"ACTIVE","valid_from":"2000-01-01T00:00:00.000Z",
                "valid_until":"9999-12-31T23:59:59.999Z"} for i,(actor,role) in enumerate(actors)],
            "roles":[{"role_id":role,"status":"ACTIVE"} for role in ("full-role","limited-role","no-role")],
            "role_permissions":permissions}

def save(path,value):
    raw=canonical(value)
    with path.open("xb") as stream:
        stream.write(raw)
    return sha(raw)

def snapshot_inbox(path):
    with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True)) as db:
        return {name:db.execute("SELECT * FROM "+name+" ORDER BY 1").fetchall() for name in
            ("intake_intents","intake_events","acknowledgements","review_records","reliance_events")}

def request_hash(audience,receipt_pin,disposition,reason,offered_pin=None,offered_intent=None):
    value={"schema":"syneqis-n10-initial-review/v1","audience":audience,
           "intent_id":offered_intent or intent(audience),"binding_id":BINDING,
           "receipt_pin":receipt_pin,"offered_receipt":offered_pin or receipt_pin,
           "disposition":disposition,"reason":reason}
    return digest(canonical(value))

def check_store(path,receipt_rows,report_cases,expected_cases,policies):
    database=Path(str(path.resolve())+".n10-review.sqlite3")
    with closing(sqlite3.connect(database.as_uri()+"?mode=ro",uri=True)) as db:
        require(db.execute("PRAGMA application_id").fetchone()==(0x53595256,),"wrong recipient authority profile")
        require(db.execute("PRAGMA user_version").fetchone()==(4,),"wrong recipient authority schema")
        require(db.execute("SELECT count(*) FROM recipient_reliance_events").fetchone()==(0,),"implicit reliance event")
        require(db.execute("SELECT count(*) FROM recipient_reliance_attempts").fetchone()==(0,),"implicit reliance attempt")
        require(db.execute("SELECT count(*) FROM recipient_release_supersessions").fetchone()==(0,),"initial review created supersession")
        require(db.execute("SELECT count(*) FROM recipient_supersession_attempts").fetchone()==(0,),"initial review created supersession attempt")
        require(db.execute("SELECT count(*) FROM recipient_review_corrections").fetchone()==(0,),"initial review created a correction")
        require(db.execute("SELECT count(*) FROM recipient_correction_attempts").fetchone()==(0,),"initial review created a correction attempt")
        require(db.execute("PRAGMA integrity_check").fetchone()==("ok",),"review database integrity")
        require(db.execute("PRAGMA foreign_key_check").fetchall()==[],"broken review/authority history")
        cfg=db.execute("SELECT inbox_path,inbox_device,inbox_inode FROM recipient_review_config").fetchall()
        stat=path.stat()
        require(cfg==[(str(path.resolve()),str(stat.st_dev),str(stat.st_ino))],"inbox custody binding differs")
        policy_rows=db.execute("SELECT generation,payload,digest FROM authority_policies ORDER BY generation").fetchall()
        require(policy_rows==[(i+1,canonical(p),digest(canonical(p))) for i,p in enumerate(policies)],
                "policy history differs")
        attempts=db.execute("""SELECT a.authority_position,a.audience,a.offered_intent,a.receipt_pin,a.request_digest,a.result,a.review_id,
                    e.actor,e.permission,e.reason,e.generation,e.source_system,e.tenant,e.workspace
                    FROM recipient_review_attempts a JOIN authority_evaluations e ON e.position=a.authority_position
                    ORDER BY a.authority_position""").fetchall()
        require(len(attempts)==len(expected_cases),"missing or duplicate review attempt")
        require(db.execute("SELECT count(*) FROM authority_evaluations").fetchone()==(len(attempts),),
                "authority and attempt transactions diverged")
        by_position={row[0]:row for row in attempts}
        require(len(by_position)==len(attempts),"duplicate authority position")
        for name,(result,auth_reason,audience,actor,offered_intent,pin,actual_pin,disp,reason,generation,scope) in expected_cases.items():
            case=report_cases[name]
            expected_review=case["review"]
            require(case["result"]==result and case["authority_reason"]==auth_reason
                    and case["actor"]==actor and case["permission"]=="recipient.review."+("full" if audience==FULL else "limited"),
                    "incorrect authority/domain result: "+name)
            position=case["authority_position"]
            require(position in by_position,"missing persisted case: "+name)
            expected_id=None if expected_review is None else expected_review["review_id"]
            row=by_position[position]
            require(row==(position,audience,offered_intent,bytes.fromhex(pin),
                request_hash(audience,pin,disp,reason,actual_pin,offered_intent),result,expected_id,
                actor,case["permission"],auth_reason,generation,scope["source_system"],scope["tenant"],scope["workspace"]),
                "persisted attempt differs: "+name)
            if result not in ("CREATED","EXISTING"):
                require(expected_review is None and case["original_authority_position"] is None,
                        "refusal leaked or returned a review: "+name)
        actual=db.execute("""SELECT r.review_id,r.intent_id,r.audience,r.key_json,r.envelope_digest,r.receipt_digest,
                       r.receipt_json,r.binding_json,r.evidence_status,r.intake_state,r.review_json,r.review_digest,
                       r.request_digest,r.authority_position,e.actor,e.permission,e.reason
                       FROM recipient_initial_reviews r JOIN authority_evaluations e ON e.position=r.authority_position
                       ORDER BY r.intent_id""").fetchall()
        expected=[]
        original_positions={}
        with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True)) as inbox:
            for audience,receipt_path,pin,actor,status,state,disp,reason in receipt_rows:
                obj=review(audience,pin,actor,status,disp,reason)
                creators=[report_cases[name] for name,case in expected_cases.items()
                          if case[0]=="CREATED" and case[2]==audience]
                require(len(creators)==1 and creators[0]["review"]==obj,"wrong created review")
                position=creators[0]["authority_position"]
                original_positions[audience]=position
                require(creators[0]["original_authority_position"]==position,"wrong original authority")
                row=inbox.execute("SELECT envelope_digest FROM intake_intents WHERE intent_id=?",(intent(audience),)).fetchone()
                expected.append((obj["review_id"],intent(audience),audience,canonical(key(audience)),bytes.fromhex(row[0]),
                    bytes.fromhex(pin),receipt_path.read_bytes(),canonical(binding()),status,state,canonical(obj),
                    digest(canonical(obj)),request_hash(audience,pin,disp,reason),position,actor,
                    "recipient.review."+("full" if audience==FULL else "limited"),"GRANTED"))
        require(actual==sorted(expected,key=lambda row:row[1]),"durable review basis or authority differs")
        for name,case in expected_cases.items():
            if case[0]=="EXISTING":
                original=next(row for row in expected if row[2]==case[2])
                require(report_cases[name]["review"]==json.loads(original[10]) and
                        report_cases[name]["original_authority_position"]==original_positions[case[2]],"retry changed original review")
    # Prove update/delete/replacement are refused even on a separate writable
    # SQLite connection configured like the owner. Never commit a mutation.
    with closing(sqlite3.connect(database)) as db:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA recursive_triggers=ON")
        for sql in ("UPDATE recipient_initial_reviews SET review_json=review_json",
                    "DELETE FROM recipient_initial_reviews",
                    "UPDATE recipient_review_attempts SET result=result",
                    "DELETE FROM recipient_review_attempts",
                    "INSERT OR REPLACE INTO recipient_initial_reviews SELECT * FROM recipient_initial_reviews"):
            try:
                db.execute(sql)
            except sqlite3.IntegrityError:
                db.rollback()
            else:
                db.rollback()
                raise ValueError("append-only review history accepted mutation")

def observe_reviews(cli,inbox,pending,cases,work):
    work.mkdir()
    original={path:snapshot_inbox(path) for path in (inbox,pending)}
    current,next_policy=policy(),policy(True)
    first,second=work/"reviewer-policy.json",work/"reviewer-policy-next.json"
    first_pin,second_pin=save(first,current),save(second,next_policy)
    full_path,full_pin,*_=cases[(FULL,"trusted")]
    limited_path,limited_pin,*_=cases[(LIMITED,"trusted")]
    pending_path,pending_pin,*_=cases[(FULL,"untrusted")]
    args=[cli,"n10-review-demo","--db",inbox,"--pending-db",pending,
          "--full-receipt",full_path,"--full-sha256",full_pin,
          "--limited-receipt",limited_path,"--limited-sha256",limited_pin,
          "--pending-receipt",pending_path,"--pending-sha256",pending_pin,
          "--policy",first,"--policy-sha256",first_pin,
          "--next-policy",second,"--next-policy-sha256",second_pin]
    reply=subprocess.run(args,capture_output=True,timeout=120)
    require(reply.returncode==0,"native review witness failed: "+reply.stderr.decode(errors="replace")[:500])
    report=json.loads(reply.stdout)
    require(report["schema"]=="syneqis-n10-review-witness/v1" and report["scope"]=="SYNTHETIC_LOCAL_ONLY"
            and report["direct_legacy_writes_refused"] and report["native_partner_assessment"]=="NOT_ASSESSED"
            and report["current_reliance"]=="UNKNOWN","review witness exceeded its claim ceiling")
    observed=report["cases"]
    full_actor,limited_actor="full-reviewer","limited-reviewer"
    expected={}
    def add(name,result,auth="GRANTED",audience=FULL,actor=full_actor,pin=None,actual=None,
            offered_intent=None,disp=None,reason=None,generation=1,scope=None):
        pin=pin or (full_pin if audience==FULL else limited_pin)
        expected[name]=(result,auth,audience,actor,offered_intent or intent(audience),pin,actual or pin,
            disp or ("SUPPORTED_SCOPED" if audience==FULL else "GAP"),
            reason or (FULL_REASON if audience==FULL else LIMITED_REASON),generation,scope or SCOPE)
    add("wrong_secret","AUTHENTICATION_FAILED","AUTHENTICATION_FAILED",actor=None)
    add("unassigned","PERMISSION_NOT_GRANTED","PERMISSION_NOT_GRANTED",actor="no-reviewer")
    add("full_to_limited","PERMISSION_NOT_GRANTED","PERMISSION_NOT_GRANTED",audience=LIMITED)
    add("limited_to_full","PERMISSION_NOT_GRANTED","PERMISSION_NOT_GRANTED",actor=limited_actor)
    for name,field,value in (("wrong_source","source_system","foreign-source"),
                             ("wrong_tenant","tenant","foreign-tenant"),
                             ("wrong_workspace","workspace","foreign-workspace")):
        add(name,"SCOPE_MISMATCH","SCOPE_MISMATCH",scope=dict(SCOPE,**{field:value}))
    add("revoked","SESSION_REVOKED","SESSION_REVOKED")
    add("wrong_intent","INTENT_SCOPE_MISMATCH",offered_intent=intent(LIMITED))
    add("wrong_receipt_pin","RECEIPT_PIN_MISMATCH",pin="0"*64,actual=full_pin)
    add("substituted_receipt","RECEIPT_BASIS_MISMATCH",pin=limited_pin)
    add("limited_promotion","EVIDENCE_INSUFFICIENT",audience=LIMITED,actor=limited_actor,disp="SUPPORTED_SCOPED")
    race=[observed[name]["result"] for name in ("full_concurrent_a","full_concurrent_b")]
    require(sorted(race)==["CREATED","EXISTING"],"concurrent review was not exactly-once")
    for name,result in zip(("full_concurrent_a","full_concurrent_b"),race):
        add(name,result)
    add("limited_created","CREATED",audience=LIMITED,actor=limited_actor)
    add("restart_retry","EXISTING")
    add("changed_reason","REVIEW_CONFLICT",reason="A competing review decision.")
    add("other_reviewer","REVIEW_CONFLICT",actor="other-full-reviewer")
    add("superseded_session","SESSION_POLICY_SUPERSEDED","SESSION_POLICY_SUPERSEDED",generation=2)
    add("permission_removed","PERMISSION_NOT_GRANTED","PERMISSION_NOT_GRANTED",generation=2)
    add("limited_retry_after_policy","EXISTING",audience=LIMITED,actor=limited_actor,generation=2)
    check_store(inbox,[(FULL,full_path,full_pin,full_actor,"VALID","RECEIVED","SUPPORTED_SCOPED",FULL_REASON),
        (LIMITED,limited_path,limited_pin,limited_actor,"INCOMPLETE","PENDING","GAP",LIMITED_REASON)],
        observed,expected,[current,next_policy])
    main_cases=set(expected)
    expected={}
    add("untrusted_promotion","EVIDENCE_INSUFFICIENT",pin=pending_pin)
    add("missing_intake","INTAKE_MISSING",audience=LIMITED,actor=limited_actor)
    add("untrusted_review","CREATED",pin=pending_pin,disp="REVIEW_REQUIRED",reason=PENDING_REASON)
    check_store(pending,[(FULL,pending_path,pending_pin,full_actor,"UNVERIFIED","PENDING","REVIEW_REQUIRED",PENDING_REASON)],
        observed,expected,[current])
    require(set(observed)==main_cases|set(expected),"unexpected review case inventory")
    for path,before in original.items():
        require(snapshot_inbox(path)==before,"review changed intake, acknowledgement or legacy reliance history")
    print("N10-F06: current audience authority, exact review basis, 24 durable attempts, 3 reviews, concurrent/restart retry, and no reliance promotion passed.")
