"""Independent installed synthetic N10 reliance observer.

The witness must consume actual v1/v2 verified receipts, explicit durable
acknowledgements and a separately pinned owner policy. Expectations are
reconstructed from those inputs, not from product-emitted event bytes.
"""
import json
import sqlite3
from pathlib import Path
from contextlib import closing
from check_n10_versioned_recipient import (
    FULL, FULL_ACTOR, LIMITED_ACTOR, SCOPE, canonical, digest, sha, require,
    key, intent, binding_id, pin_value, root_review, corrected_review,
    policy_for, head, request as selection_request, event as selection_event,
    intake, ack, execute, save, snapshot_inbox, check_inbox,
)

AT="2030-01-02T09:37:00.000Z"
END="2030-01-02T09:40:00.000Z"
COMMON={"scope":"SYNTHETIC_T04_ONLY","audience":FULL,
        "release_lineage":"n10-t04-release"}
ACTIVATE="recipient.reliance.activate.full"
WITHDRAW="recipient.reliance.withdraw.full"
INSPECT="recipient.reliance.inspect.full"

def request(version,fixture,review,ack_pin,reason,command="ACTIVATE",
            selection=None,target=None,target_pin=None):
    return dict(COMMON,schema="syneqis-n10-reliance-request/v1",
        release_version=version,command=command,intent_id=intent(FULL,version),
        receipt_pin=fixture[5],offered_receipt=sha(fixture[4].read_bytes()),
        review_id=review["review_id"],review_pin=sha(canonical(review)),
        trust_pin=fixture[3],offered_trust=sha(fixture[2].read_bytes()),
        acknowledgement_pin=ack_pin,selection_pin=selection,
        target_position=target,target_basis_pin=target_pin,reason=reason)

def basis(version,fixture,review,ack_pin):
    manifest=json.loads((fixture[0]/"bundle/manifest.json").read_bytes())
    members=[m for m in manifest["members"] if m["identity"]==key(FULL,version)["subject"]]
    require(len(members)==1,"reliance envelope identity")
    trust=json.loads(fixture[2].read_bytes())
    return dict(COMMON,schema="syneqis-n10-reliance-basis/v1",
        release_version=version,intent_id=intent(FULL,version),
        review_id=review["review_id"],binding_id=binding_id(version),key=key(FULL,version),
        envelope_digest=pin_value(sha((fixture[0]/"bundle"/members[0]["path"]).read_bytes())),
        receipt_digest=pin_value(fixture[5]),review_digest=pin_value(sha(canonical(review))),
        trust_digest=pin_value(fixture[3]),acknowledgement_digest=pin_value(ack_pin),
        fixture_at=AT,expires_at=min(trust["valid_until"],END))

def evaluate(sql,position,actor,permission,reason,policy_pin):
    row=sql.execute("""SELECT e.actor,e.permission,e.reason,e.generation,e.policy_digest,
        e.source_system,e.tenant,e.workspace,e.evaluated_at,e.session_id,s.actor,s.generation,
        s.issued_at,s.expires_at,e.matched_roles,p.payload,p.digest
        FROM authority_evaluations e
        LEFT JOIN authority_sessions s ON s.session_id=e.session_id
        JOIN authority_policies p ON p.generation=e.generation WHERE e.position=?""",(position,)).fetchone()
    require(row is not None,"missing reliance authority evaluation")
    require(row[:8]==(actor,permission,reason,1,bytes.fromhex(policy_pin),
        SCOPE["source_system"],SCOPE["tenant"],SCOPE["workspace"]),"reliance authority binding")
    when,sid,session_actor,generation,issued,expires,roles,policy_bytes,policy_digest=row[8:]
    require(sha(policy_bytes)==policy_pin and policy_digest==bytes.fromhex(policy_pin),"reliance policy pin")
    if actor is None:
        require(sid is None,"unauthenticated reliance attempt acquired a session")
    else:
        require(sid is not None and session_actor==actor and generation==1
            and issued<=when<expires,"reliance session binding")
    if reason=="GRANTED":
        require(json.loads(roles)==["full-role"],"wrong effective reliance role")
    return when

def check_attempts(sql,cases,reported,policy_pin):
    require(set(reported)==set(cases),"reliance attempt case inventory")
    events={}
    attempts=[]
    for name,(req,prepared,fixture,result,auth,actor,original) in cases.items():
        out=reported[name]
        position=out["authority_position"]
        perm=ACTIVATE if req["command"]=="ACTIVATE" else WITHDRAW
        when=evaluate(sql,position,actor,perm,auth,policy_pin)
        require((out["actor"],out["permission"],out["authority_reason"],out["result"])==
                (actor,perm,auth,result),"reliance response differs: "+name)
        request_raw=canonical(req)
        event_pos=None
        if result=="CREATED":
            event_pos=position
            require(prepared is not None and actor==FULL_ACTOR,"missing expected event basis")
            basis_raw=canonical(prepared);basis_pin=sha(basis_raw)
            ev=dict(COMMON,schema="syneqis-n10-reliance-event/v1",
                release_version=req["release_version"],command=req["command"],
                intent_id=req["intent_id"],review_id=req["review_id"],review_pin=req["review_pin"],
                basis_pin=basis_pin,request_pin=sha(request_raw),selection_pin=req["selection_pin"],
                target_position=req["target_position"],target_basis_pin=req["target_basis_pin"],
                actor=actor,authority_position=position,authority_time=when,policy_generation=1,
                policy_pin=policy_pin,fixture_at=AT,native_partner_assessment="NOT_ASSESSED")
            ev_raw=canonical(ev)
            events[name]=(ev,(position,req["intent_id"],req["release_version"],req["command"],
                req["review_id"],bytes.fromhex(req["review_pin"]),digest(basis_raw),
                req["target_position"],None if req["selection_pin"] is None else bytes.fromhex(req["selection_pin"]),
                basis_raw,fixture[2].read_bytes(),request_raw,digest(request_raw),ev_raw,digest(ev_raw)))
        elif result=="EXISTING":
            require(original in events,"retry lacks exact prior creation")
            ev=events[original][0]
            event_pos=ev["authority_position"]
            require(events[original][1][11]==request_raw,"retry request bytes differ")
        else:
            ev=None
        require(out["event"]==ev and out["original_authority_position"]==event_pos,
                "reliance event or retry ancestry differs: "+name)
        attempts.append((position,request_raw,digest(request_raw),result,event_pos))
    actual=sql.execute("SELECT authority_position,request_json,request_digest,result,event_position FROM recipient_reliance_attempts ORDER BY authority_position").fetchall()
    require(actual==sorted(attempts),"durable reliance attempts differ")
    actual=sql.execute("SELECT authority_position,intent_id,release_version,command,review_id,review_digest,basis_digest,target_position,selection_digest,basis_json,trust_json,request_json,request_digest,event_json,event_digest FROM recipient_reliance_events ORDER BY authority_position").fetchall()
    require(actual==sorted(row for _,row in events.values()),"durable reliance events differ")
    return events

def check_observations(sql,reported,expected,events,policy_pin):
    require(set(reported)==set(expected),"reliance inspection inventory")
    for name,(version,state,activation,cut,clock) in expected.items():
        out=reported[name];position=out["authority_position"]
        auth="SESSION_REVOKED" if state is None else "GRANTED"
        evaluate(sql,position,FULL_ACTOR,INSPECT,auth,policy_pin)
        require(out["authority_reason"]==auth and out["version"]==version and out["fixture_at"]==clock,
                "reliance inspection binding: "+name)
        if state is None:
            require(out["result"]==auth and out["cut"] is None and out["observation"] is None,
                    "denied reliance inspection leaked state")
            continue
        ev=None if activation is None else events[activation][0]
        observation={"state":state,
            "activation_position":None if ev is None or ev["command"]=="PROTECT" else ev["authority_position"],
            "basis_pin":None if ev is None else ev["basis_pin"]}
        require(out["result"]=="OBSERVED" and out["cut"]==(position-1 if cut is None else cut)
            and out["observation"]==observation,"reliance observation differs: "+name)

def observe_reliance(cli,fixtures,work):
    work.mkdir()
    full1,full2=(fixtures[(v,FULL,True)] for v in ("1","2"))
    inbox=work/"reliance.sqlite3";protected=work/"protect.sqlite3"
    for version,fixture in (("1",full1),("2",full2)):
        intake(cli,inbox,version,FULL,fixture)
    intake(cli,protected,"1",FULL,full1)
    ack1,c1=ack(cli,inbox,"1",FULL,full1,work)
    ack2,c2=ack(cli,inbox,"2",FULL,full2,work)
    protect_work=work/"protect-input";protect_work.mkdir()
    ackp,cp=ack(cli,protected,"1",FULL,full1,protect_work)
    for cmd in (c1,c2,cp):
        execute(cmd,0)
    before={db:snapshot_inbox(db) for db in (inbox,protected)}
    ap1,ap2,app=(sha(canonical(a)) for a in (ack1,ack2,ackp))
    policy=policy_for(True)
    for permission in (ACTIVATE,WITHDRAW,INSPECT):
        policy["role_permissions"].append({"role_id":"full-role","permission_key":permission})
    policy_path=work/"policy.json";policy_pin=save(policy_path,policy)
    report=execute([cli,"n10-reliance-demo","--db",inbox,"--protect-db",protected,
        "--v1-full",full1[4],"--v1-full-sha256",full1[5],"--v2-full",full2[4],"--v2-full-sha256",full2[5],
        "--v1-trust",full1[2],"--v1-trust-sha256",full1[3],"--v2-trust",full2[2],"--v2-trust-sha256",full2[3],
        "--v1-ack-sha256",ap1,"--v2-ack-sha256",ap2,"--protect-ack-sha256",app,
        "--policy",policy_path,"--policy-sha256",policy_pin],0)
    require(report["schema"]=="syneqis-n10-reliance-witness/v1"
        and report["native_partner_assessment"]=="NOT_ASSESSED","reliance witness claim ceiling")
    r1=root_review(FULL,"1",full1[5],FULL_ACTOR,"VALID","SUPPORTED_SCOPED","Review the original reliance evidence.")
    r2=root_review(FULL,"2",full2[5],FULL_ACTOR,"VALID","SUPPORTED_SCOPED","Review corrected reliance evidence.")
    r3=dict(corrected_review(FULL,"2",r2,FULL_ACTOR,"Review the corrected human basis again."),disposition="SUPPORTED_SCOPED")
    b1,b2,b3=(basis(v,f,r,a) for v,f,r,a in (("1",full1,r1,ap1),("2",full2,r2,ap2),("2",full2,r3,ap2)))
    bp=basis("1",full1,r1,app)
    pins=[sha(canonical(b)) for b in (b1,b2,b3)]
    p1,p2,p3=(report["attempts"][name]["authority_position"] for name in
              ("activate_v1","activate_v2","activate_fresh_v2"))
    path=Path(str(inbox)+".n10-review.sqlite3")
    with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True)) as sql:
        require(sql.execute("PRAGMA user_version").fetchone()==(4,),"reliance schema")
        require(sql.execute("PRAGMA integrity_check").fetchone()==("ok",) and
                sql.execute("PRAGMA foreign_key_check").fetchall()==[],"reliance integrity")
        roots=sql.execute("SELECT review_id,review_json,review_digest,authority_position FROM recipient_initial_reviews").fetchall()
        require(sorted(row[:3] for row in roots)==sorted((r["review_id"],canonical(r),digest(canonical(r))) for r in (r1,r2)),
                "reliance initial reviews")
        corr=sql.execute("SELECT review_id,review_json,review_digest,authority_position FROM recipient_review_corrections").fetchall()
        require(len(corr)==1 and corr[0][:3]==(r3["review_id"],canonical(r3),digest(canonical(r3))),"reliance corrected review")
        for review in roots:
            evaluate(sql,review[3],FULL_ACTOR,"recipient.review.full","GRANTED",policy_pin)
        evaluate(sql,corr[0][3],FULL_ACTOR,"recipient.correct.full","GRANTED",policy_pin)
        # Reconstruct the exact source-version selection before using its pin.
        sp=report["supersession"]["authority_position"]
        req=selection_request(FULL,head(FULL,"1",full1,r1),head(FULL,"2",full2,r2),"Select corrected evidence before reliance.")
        when=evaluate(sql,sp,FULL_ACTOR,"recipient.supersede.full","GRANTED",policy_pin)
        selection=selection_event(req,FULL_ACTOR,sp,when,(("RECEIVED","VALID"),)*2)
        require(report["supersession"]==selection,"reliance selection event")
        require(sql.execute("SELECT event_json,event_digest,request_digest FROM recipient_release_supersessions").fetchall()==
                [(canonical(selection),digest(canonical(selection)),digest(canonical(req)))],"durable selection")
        selection_pin=sha(canonical(selection))
        q1=request("1",full1,r1,ap1,"Activate original synthetic reliance.")
        q2=request("2",full2,r2,ap2,"Activate corrected synthetic reliance.",selection=selection_pin)
        q3=request("2",full2,r3,ap2,"Activate fresh reviewed basis.",selection=selection_pin)
        w1=dict(q1,command="WITHDRAW",target_position=p1,target_basis_pin=pins[0],reason="Withdraw the superseded original activation.")
        w2=dict(q2,command="WITHDRAW",selection_pin=None,target_position=p2,target_basis_pin=pins[1],reason="Withdraw older corrected activation.")
        w3=dict(q3,command="WITHDRAW",selection_pin=None,target_position=p3,target_basis_pin=pins[2],reason="Withdraw fresh reviewed basis.")
        def case(req,prepared,fixture,result="CREATED",auth="GRANTED",actor=FULL_ACTOR,original=None):
            return req,prepared,fixture,result,auth,actor,original
        cases={
            "wrong_secret":case(q1,b1,full1,"AUTHENTICATION_FAILED","AUTHENTICATION_FAILED",None),
            "limited_actor":case(q1,b1,full1,"PERMISSION_NOT_GRANTED","PERMISSION_NOT_GRANTED",LIMITED_ACTOR),
            "wrong_ack":case(dict(q1,acknowledgement_pin="0"*64),None,full1,"BASIS_PIN_MISMATCH"),
            "v2_before_selection":case(dict(q2,selection_pin=None),b2,full2,"INVALID_RELIANCE_TRANSITION"),
            "activate_v1":case(q1,b1,full1),
            "v1_restart_retry":case(q1,b1,full1,"EXISTING",original="activate_v1"),
            "activate_v2":case(q2,b2,full2),
            "activate_fresh_v2":case(q3,b3,full2),
            "withdraw_old_v2":case(w2,b2,full2),
            "withdraw_fresh_v2":case(w3,b3,full2),
            "withdraw_retry":case(w3,b3,full2,"EXISTING",original="withdraw_fresh_v2"),
            "v2_reactivation_refused":case(dict(q3,reason="Attempt reactivation of withdrawn basis."),b3,full2,"INVALID_RELIANCE_TRANSITION"),
            "withdraw_stale_v1":case(w1,b1,full1),
            "revoked_withdraw_retry":case(w3,b3,full2,"SESSION_REVOKED","SESSION_REVOKED"),
        }
        events=check_attempts(sql,cases,report["attempts"],policy_pin)
        require(len(events)==6 and p1<sp<p2<corr[0][3]<p3,"reliance lifecycle ordering")
        expected={
            "before_activation":("1","UNKNOWN",None,None,AT),
            "v1_current":("1","CURRENT_SCOPED","activate_v1",None,AT),
            "v1_superseded":("1","STALE","activate_v1",None,AT),
            "v2_selected_not_active":("2","UNKNOWN",None,None,AT),
            "v2_current":("2","CURRENT_SCOPED","activate_v2",None,AT),
            "v2_expired":("2","STALE","activate_v2",None,END),
            "v2_review_corrected":("2","STALE","activate_v2",None,AT),
            "fresh_v2_survives_old_withdrawal":("2","CURRENT_SCOPED","activate_fresh_v2",None,AT),
            "v2_withdrawn":("2","WITHDRAWN","activate_fresh_v2",None,AT),
            "v1_withdrawn":("1","WITHDRAWN","activate_v1",None,AT),
            "v1_historical":("1","CURRENT_SCOPED","activate_v1",p1,AT),
            "v2_historical":("2","CURRENT_SCOPED","activate_v2",p2,AT),
            "revoked_inspection":("1",None,None,None,AT),
        }
        check_observations(sql,report["observations"],expected,events,policy_pin)
        require(sql.execute("SELECT count(*) FROM authority_evaluations").fetchone()==(len(cases)+len(expected)+4,),
                "orphan or missing reliance evaluation")
        # A damaged disposable snapshot must fail independent reconciliation.
        with closing(sqlite3.connect(":memory:")) as altered:
            sql.backup(altered)
            for table,column,value,position in (
                ("recipient_reliance_attempts","request_digest",bytes(32),p1),
                ("recipient_reliance_events","basis_digest",bytes(32),p2),
                ("recipient_reliance_events","event_digest",bytes(32),p3),
                ("recipient_reliance_events","selection_digest",bytes(32),p2),
                ("authority_evaluations","permission","recipient.review.full",p1),
                ("authority_evaluations","policy_digest",bytes(32),p2),
            ):
                altered.execute("SAVEPOINT adverse")
                try:
                    altered.execute("DROP TRIGGER "+table+"_no_update")
                    column_position="position" if table=="authority_evaluations" else "authority_position"
                    require(altered.execute(f"UPDATE {table} SET {column}=? WHERE {column_position}=?",(value,position)).rowcount==1,
                            "adverse reliance fixture did not mutate one row")
                    try:
                        check_attempts(altered,cases,report["attempts"],policy_pin)
                    except ValueError:
                        pass
                    else:
                        raise ValueError("observer accepted changed "+table+"."+column)
                finally:
                    altered.execute("ROLLBACK TO adverse");altered.execute("RELEASE adverse")
    path=Path(str(protected)+".n10-review.sqlite3")
    with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True)) as sql:
        qp=request("1",full1,r1,app,"Protect the never-activated exact reviewed basis.",command="PROTECT")
        cases={"protect":case(qp,bp,full1),
            "protect_retry":case(qp,bp,full1,"EXISTING",original="protect"),
            "protected_activation_refused":case(dict(qp,command="ACTIVATE"),bp,full1,"INVALID_RELIANCE_TRANSITION")}
        events=check_attempts(sql,cases,report["protect_attempts"],policy_pin)
        position=events["protect"][0]["authority_position"]
        expected={"before_protection":("1","UNKNOWN",None,None,AT),
            "protected":("1","WITHDRAWN","protect",None,AT),
            "before_protection_historical":("1","UNKNOWN",None,position-1,AT)}
        check_observations(sql,report["protect_observations"],expected,events,policy_pin)
        require(sql.execute("SELECT count(*) FROM recipient_reliance_events WHERE command='ACTIVATE'").fetchone()==(0,),
                "protective withdrawal fabricated activation")
        require(sql.execute("SELECT count(*) FROM authority_evaluations").fetchone()==(len(cases)+len(expected)+1,),
                "orphan protective evaluation")
    for db in (inbox,protected):
        path=Path(str(db)+".n10-review.sqlite3")
        with closing(sqlite3.connect(path)) as sql:
            sql.execute("PRAGMA recursive_triggers=ON");sql.execute("PRAGMA foreign_keys=ON")
            for command in ("UPDATE recipient_reliance_events SET event_json=event_json",
                "DELETE FROM recipient_reliance_events","INSERT OR REPLACE INTO recipient_reliance_events SELECT * FROM recipient_reliance_events",
                "UPDATE recipient_reliance_attempts SET result=result","DELETE FROM recipient_reliance_attempts"):
                try:sql.execute(command)
                except sqlite3.IntegrityError:sql.rollback()
                else:sql.rollback();raise ValueError("reliance history mutation accepted")
        require(snapshot_inbox(db)==before[db],"reliance changed immutable P05 rows")
    check_inbox(inbox,fixtures,[("1",FULL,True),("2",FULL,True)],[ack1,ack2],0)
    check_inbox(protected,fixtures,[("1",FULL,True)],[ackp],0)
    print("N10 reliance: 17 authenticated/denied attempts, seven immutable events, 16 cut observations, six adverse commitment mutations; no P05 changes or partner promotion.")
