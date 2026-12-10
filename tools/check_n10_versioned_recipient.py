"""Independent N10 recipient-version and supersession observer.

Use actual separately verified release packages. Expected identity, review,
request and event bytes are reconstructed here, not inferred from product
stdout. The recipient event is local source-version selection only.
"""
import copy
import json
import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path
from check_n10_intake import (CLOCK as CLOCK1,PINS as PINS1,policy as policy1,
    trust as trust1,expected_receipt as receipt1,execute,write_new)
from replay_n10_v2 import CLOCK as CLOCK2,PINS as PINS2,receipt as receipt2
from check_n10_review import (SCOPE,FULL,LIMITED,canonical,digest,sha,ref,require,
    binding,policy,save,snapshot_inbox)

VERSIONS=("1","2")
AUDIENCES=(FULL,LIMITED)
FULL_ACTOR="full-reviewer"
LIMITED_ACTOR="limited-reviewer"
SUPER_REASON="Select the explicitly corrected source version."
LIMITED_REASON="Select the corrected limited source; coverage remains incomplete."

def native_ref(kind,native_id,version):
    return dict(ref(kind,native_id),version=version)

def key(audience,version):
    return {"profile":"syneqis-audience-intake/v1","audience":audience,
        "release_lineage":"n10-t04-release","release_version":version,
        "subject":native_ref("REQUEST","RQ-017",version)}

def intent(audience,version):
    return "intent-"+sha(canonical(key(audience,version)))

def binding_id(version):
    return "n10-t04-required-events:v"+version

def binding_for(version):
    value=binding()
    value["binding_id"]=binding_id(version)
    value["predicate_version"]=version
    for requirement in value["required_evidence"]:
        requirement["required_ref"]["version"]=version
    return value

def pin_value(pin):
    return {"algorithm":"sha256","profile":"syneqis-wire-v1","hex":pin}

def root_review(audience,version,receipt_pin,actor,status,disposition,reason):
    ident="review-"+sha(canonical({"intent_id":intent(audience,version),"binding_id":binding_id(version)}))
    return {"schema_version":"1.0","review_id":ident,"native_assessment_id":None,
        "reviewer_id":actor,"review_time":"2030-01-02T09:"+("33" if version=="1" else "35")+":00.000Z",
        "binding_id":binding_id(version),"receipt_digest":pin_value(receipt_pin),"applicability":"APPLIES",
        "evidence_status":status,"scenario_outcome":"NOT_EVALUATED","formal_claim":"OPEN",
        "deployment_correspondence":"UNESTABLISHED","current_reliance":"UNKNOWN",
        "disposition":disposition,"reason":reason,"predecessor":None}

def corrected_review(audience,version,prior,actor,reason):
    identity={"profile":"syneqis-n10-review-correction/v1","intent_id":intent(audience,version),
        "binding_id":binding_id(version),"predecessor":prior["review_id"],
        "predecessor_digest":pin_value(sha(canonical(prior))),"sequence":1}
    return dict(prior,review_id="review-"+sha(canonical(identity)),predecessor=prior["review_id"],
        reviewer_id=actor,review_time="2030-01-02T09:"+("34" if version=="1" else "36")+":00.001Z",
        disposition="GAP",reason=reason)

def file_tuple(root,version,audience,work):
    group=root/("v"+version)/"release"/audience
    if version=="1":
        pol=work/(audience+"-v1-policy.json")
        hand=work/(audience+"-v1-handoff.json")
        require(write_new(pol,policy1(audience))==PINS1[audience][3],"v1 policy pin")
        handoff=trust1(audience);hp=write_new(hand,handoff)
    else:
        pol=root/"v2-receipts"/(audience+"-policy.json")
        hand=root/"v2-receipts"/(audience+"-handoff.json")
        handoff=json.loads(hand.read_bytes());hp=sha(hand.read_bytes())
    return group,pol,hand,handoff,hp

def admitted_receipts(cli,root,work):
    fixtures={}
    for version in VERSIONS:
        for audience in AUDIENCES:
            group,pol,hand,handoff,hp=file_tuple(root,version,audience,work)
            base=[cli.with_name("syneqis-verifier"),"verify-n10-v"+version,"--audience",audience,
                "--bundle",group/"bundle","--expected",group/"expected.json","--policy",pol,
                "--disclosure",group/"disclosure.json","--as-of",CLOCK1 if version=="1" else CLOCK2]
            expected=receipt1(audience,handoff) if version=="1" else receipt2(audience,handoff)
            observed=execute(base+["--trust",hand,"--trust-sha256",hp],0 if audience==FULL else 10)
            require(observed==expected,"versioned recipient received nonreference receipt")
            receipt_path=work/(audience+"-v"+version+"-receipt.json")
            rp=write_new(receipt_path,observed)
            fixtures[(version,audience,True)]=(group,pol,hand,hp,receipt_path,rp,observed)
            if version=="2" and audience==FULL:
                observed=execute(base,10)
                require(observed==receipt2(audience,None),"untrusted v2 receipt differs")
                path=work/"v2-untrusted.json";pin=write_new(path,observed)
                fixtures[(version,audience,False)]=(group,pol,"-","none",path,pin,observed)
    return fixtures

def intake_args(cli,db,version,audience,fixture):
    group,policy_path,trust_path,trust_pin,receipt_path,receipt_pin,_=fixture
    return [cli,"n10-intake" if version=="1" else "n10-intake-v2","--audience",audience,
        "--bundle",group/"bundle","--receipt",receipt_path,"--receipt-sha256",receipt_pin,
        "--expected",group/"expected.json","--policy",policy_path,"--trust",trust_path,
        "--trust-sha256",trust_pin,"--db",db]

def intake(cli,db,version,audience,fixture,wanted="CREATED"):
    value=execute(intake_args(cli,db,version,audience,fixture),10 if wanted=="CONFLICT" else 0)
    require(value["intent_id"]==intent(audience,version) and value["release_version"]==version
        and value["subject"]==key(audience,version)["subject"] and value["result"]==wanted
        and value["receipt_digest"]==pin_value(fixture[5]),"wrong immutable recipient version")
    return value

def rejected(args,expected=20):
    run=subprocess.run(args,capture_output=True,timeout=60)
    require(run.returncode==expected,"expected refusal: "+str(args[1:3])+" "+run.stderr.decode(errors="replace")[:200])

def ack(cli,db,version,audience,fixture,work):
    value={"schema_version":"1.0","ack_id":"ack-"+audience+"-v"+version,
        "intake_key":intent(audience,version),"bundle_digest":fixture[6]["bundle_digest"],
        "receipt_digest":pin_value(fixture[5]),"native_record_id":"local-synthetic-"+intent(audience,version),
        "state":"ACKNOWLEDGED","observed_time":"2030-01-02T09:32:00.000Z"}
    path=work/(audience+"-v"+version+"-ack.json");pin=write_new(path,value)
    cmd=[cli,"n10-local-ack" if version=="1" else "n10-local-ack-v2","--audience",audience,
        "--db",db,"--ack",path,"--ack-sha256",pin]
    return value,cmd

def check_inbox(db,fixtures,expected,acks,conflicts):
    with closing(sqlite3.connect(db.resolve().as_uri()+"?mode=ro",uri=True)) as sql:
        require(sql.execute("PRAGMA user_version").fetchone()==(2,),"P05 schema changed")
        require(sql.execute("PRAGMA foreign_key_check").fetchall()==[],"broken P05 references")
        rows=sql.execute("SELECT intent_id,key_json,receipt_digest,state FROM intake_intents ORDER BY intent_id").fetchall()
        wanted=[]
        for version,audience,trusted in expected:
            f=fixtures[(version,audience,trusted)]
            wanted.append((intent(audience,version),canonical(key(audience,version)),f[5],
                "RECEIVED" if trusted and audience==FULL else "PENDING"))
        require(rows==sorted(wanted),"P05 version or state differs")
        actual=sql.execute("SELECT intent_id,ack_json FROM acknowledgements ORDER BY intent_id").fetchall()
        require(actual==sorted((value["intake_key"],canonical(value)) for value in acks),"acknowledgement inherited or changed")
        require(sql.execute("SELECT count(*) FROM intake_events").fetchone()==(conflicts,),"intake conflict inventory")
        for table in ("review_records","reliance_events"):
            require(sql.execute("SELECT count(*) FROM "+table).fetchone()==(0,),"legacy review/reliance writes")

def policy_for(supersede=False):
    p=policy()
    for role,kind in (("full-role","full"),("limited-role","limited")):
        p["role_permissions"].append({"role_id":role,"permission_key":"recipient.correct."+kind})
        if supersede:
            p["role_permissions"].append({"role_id":role,"permission_key":"recipient.supersede."+kind})
    return p

def head(audience,version,fixture,review=None):
    return {"release_version":version,"intent_id":intent(audience,version),
        "receipt_pin":fixture[5],"offered_receipt":fixture[5],
        "review_id":"not-yet-reviewed" if review is None else review["review_id"],
        "review_pin":"0"*64 if review is None else sha(canonical(review))}

def request(audience,prior,next,reason):
    return {"schema":"syneqis-n10-recipient-supersession-request/v1","release_lineage":"n10-t04-release",
        "audience":audience,"predecessor":dict(prior,release_version="1"),
        "successor":dict(next,release_version="2"),"reason":reason}

def event(req,actor,position,when,states):
    identity={"schema":"syneqis-n10-recipient-supersession/v1","release_lineage":"n10-t04-release",
        "audience":req["audience"],"predecessor_intent":req["predecessor"]["intent_id"],
        "successor_intent":req["successor"]["intent_id"]}
    def side(h,state):
        return {"release_version":h["release_version"],"intent_id":h["intent_id"],
            "receipt_sha256":h["receipt_pin"],"review_id":h["review_id"],"review_sha256":h["review_pin"],
            "intake_state":state[0],"evidence_status":state[1]}
    return {"schema":identity["schema"],"event_id":"supersession-"+sha(canonical(identity)),
        "release_lineage":identity["release_lineage"],"audience":req["audience"],
        "predecessor":side(req["predecessor"],states[0]),"successor":side(req["successor"],states[1]),
        "actor":actor,"authority_position":position,"observed_at":when,"reason":req["reason"],
        "current_reliance":"UNKNOWN","native_partner_assessment":"NOT_ASSESSED",
        "producer_publication_authentication":"NOT_ASSESSED"}

def review_case(audience,version,fixture,disposition,reason,actor,*,generation=2,
                result="CREATED",authority="GRANTED",offered_intent=None,predecessor=None,
                review=None):
    """Independent offered-command preimage; version is the selected route,
    not inferred from the offered receipt or intent."""
    request={"schema":"syneqis-n10-initial-review/v1" if predecessor is None else "syneqis-n10-review-correction/v1",
        "audience":audience,"intent_id":offered_intent or intent(audience,version),
        "binding_id":binding_id(version),"receipt_pin":fixture[5],
        "offered_receipt":sha(fixture[4].read_bytes()),"disposition":disposition,"reason":reason}
    if predecessor is not None:
        request.update(predecessor_id=predecessor["review_id"],
            predecessor_pin=sha(canonical(predecessor)))
    permission=("recipient.review." if predecessor is None else "recipient.correct.")+("full" if audience==FULL else "limited")
    return {"request":request,"digest":digest(canonical(request)),"actor":actor,"permission":permission,
        "generation":generation,"result":result,"authority":authority,"review":review}


def check_reviews(sql,roots,corrections,expected_cases,observed,policies):
    # Reconstruct the durable initial and correction records and the exact
    # offered requests, including refused attempts and cross-version pins.
    actual=sql.execute("""SELECT r.intent_id,r.audience,r.key_json,r.envelope_digest,r.receipt_digest,r.receipt_json,
        r.binding_json,r.evidence_status,r.intake_state,r.review_json,r.review_digest,r.request_digest,r.authority_position,
        e.actor,e.permission,e.reason FROM recipient_initial_reviews r
        JOIN authority_evaluations e ON e.position=r.authority_position ORDER BY r.intent_id""").fetchall()
    wanted=[]
    creation_positions={}
    for name,audience,version,fixture,review in roots:
        result=observed[name];position=result["authority_position"]
        require(result["review"]==review and result["original_authority_position"]==position,"initial review bytes")
        manifest=json.loads((fixture[0]/"bundle/manifest.json").read_bytes())
        members=[member for member in manifest["members"] if member["identity"]==key(audience,version)["subject"]]
        require(len(members)==1,"review source envelope identity")
        envelope_pin=digest((fixture[0]/"bundle"/members[0]["path"]).read_bytes())
        wanted.append((intent(audience,version),audience,canonical(key(audience,version)),envelope_pin,bytes.fromhex(fixture[5]),
            fixture[4].read_bytes(),canonical(binding_for(version)),review["evidence_status"],
            "RECEIVED" if review["evidence_status"]=="VALID" else "PENDING",canonical(review),
            digest(canonical(review)),expected_cases[name]["digest"],position,review["reviewer_id"],
            "recipient.review."+("full" if audience==FULL else "limited"),"GRANTED"))
        creation_positions[review["review_id"]]=position
    require(actual==sorted(wanted),"versioned initial review rows differ")
    actual=sql.execute("""SELECT c.review_id,c.root_review_id,c.predecessor_id,c.predecessor_digest,
        c.sequence,c.review_json,c.review_digest,c.request_digest,c.authority_position,e.actor,e.permission,e.reason
        FROM recipient_review_corrections c JOIN authority_evaluations e ON e.position=c.authority_position
        ORDER BY c.review_id""").fetchall()
    wanted=[]
    for name,root,corrected in corrections:
        result=observed[name]
        require(result["review"]==corrected and result["original_authority_position"]==result["authority_position"],"correction bytes")
        wanted.append((corrected["review_id"],root["review_id"],root["review_id"],digest(canonical(root)),1,
            canonical(corrected),digest(canonical(corrected)),expected_cases[name]["digest"],result["authority_position"],
            corrected["reviewer_id"],"recipient.correct.full","GRANTED"))
        creation_positions[corrected["review_id"]]=result["authority_position"]
    require(actual==sorted(wanted),"versioned correction lineage differs")
    queries=(
        ("recipient_review_attempts","",False),
        ("recipient_correction_attempts","a.offered_predecessor,a.predecessor_pin,",True),
    )
    seen=set()
    for table,extra,is_correction in queries:
        rows=sql.execute(f"""SELECT a.authority_position,a.audience,a.offered_intent,{extra}
            a.receipt_pin,a.request_digest,a.result,a.review_id,e.actor,e.permission,e.reason,e.generation,
            e.policy_digest,e.source_system,e.tenant,e.workspace,e.session_id,s.actor,s.generation,
            e.evaluated_at,s.issued_at,s.expires_at
            FROM {table} a JOIN authority_evaluations e ON e.position=a.authority_position
            LEFT JOIN authority_sessions s ON s.session_id=e.session_id""").fetchall()
        by_pos={row[0]:row for row in rows}
        cases={name:case for name,case in expected_cases.items()
            if ("predecessor_id" in case["request"])==is_correction}
        require(len(rows)==len(by_pos)==len(cases),"review attempt inventory differs")
        for name,case in cases.items():
            output=observed[name];pos=output["authority_position"]
            require(pos not in seen and pos in by_pos,"missing or duplicate review authority "+name)
            seen.add(pos)
            req=case["request"];expected=case["review"]
            require(output["result"]==case["result"] and output["authority_reason"]==case["authority"] and
                output["actor"]==case["actor"] and output["permission"]==case["permission"] and
                output["review"]==expected,"versioned review attempt result differs: "+name)
            review_id=None if expected is None else expected["review_id"]
            original=None if expected is None else creation_positions[review_id]
            require(output["original_authority_position"]==original,"review retry/creation ancestry differs")
            prefix=(pos,req["audience"],req["intent_id"])
            if is_correction:
                prefix+=(req["predecessor_id"],bytes.fromhex(req["predecessor_pin"]))
            generation=case["generation"]
            wanted=prefix+(bytes.fromhex(req["receipt_pin"]),case["digest"],case["result"],review_id,
                case["actor"],case["permission"],case["authority"],generation,digest(canonical(policies[generation-1])),
                SCOPE["source_system"],SCOPE["tenant"],SCOPE["workspace"])
            row=by_pos[pos]
            require(row[:len(wanted)]==wanted,"exact versioned attempt commitment differs: "+name)
            session,session_actor,session_generation,evaluated,issued,expires=row[len(wanted):]
            require(session is not None and session_actor==case["actor"] and session_generation==generation
                and issued<=evaluated<expires,"versioned attempt session history differs: "+name)


def check_review_observer_mutations(sql,roots,corrections,cases,observed,policies):
    """Alter only a disposable in-memory backup. A valid-looking result
    label cannot hide a changed commitment, actor, permission or scope."""
    with closing(sqlite3.connect(":memory:")) as altered:
        sql.backup(altered)
        initial=observed["v2_full"]["authority_position"]
        correction=observed["v2_correction"]["authority_position"]
        refused=observed["v1_route_rejects_v2"]["authority_position"]
        mutations=[
            ("recipient_review_attempts","request_digest",bytes(32),refused,"authority_position"),
            ("recipient_review_attempts","receipt_pin",bytes(32),initial,"authority_position"),
            ("recipient_correction_attempts","predecessor_pin",bytes(32),correction,"authority_position"),
            ("recipient_correction_attempts","offered_predecessor","other-review",correction,"authority_position"),
            ("recipient_initial_reviews","request_digest",bytes(32),initial,"authority_position"),
            ("recipient_review_corrections","request_digest",bytes(32),correction,"authority_position"),
            ("authority_evaluations","actor","other-full-reviewer",initial,"position"),
            ("authority_evaluations","permission","recipient.review.limited",initial,"position"),
            ("authority_evaluations","generation",1,initial,"position"),
            ("authority_evaluations","policy_digest",bytes(32),initial,"position"),
            ("authority_evaluations","workspace","foreign-workspace",initial,"position"),
        ]
        for table,column,value,position,key_column in mutations:
            altered.execute("SAVEPOINT adverse")
            try:
                # The actual persistent guard stays intact; this copy is
                # intentionally damaged to challenge the independent observer.
                altered.execute(f"DROP TRIGGER {table}_no_update")
                changed=altered.execute(f"UPDATE {table} SET {column}=? WHERE {key_column}=?",(value,position))
                require(changed.rowcount==1,"adverse review fixture did not mutate one row")
                try:
                    check_reviews(altered,roots,corrections,cases,observed,policies)
                except ValueError:
                    pass
                else:
                    raise RuntimeError("observer accepted changed "+table+"."+column)
            finally:
                altered.execute("ROLLBACK TO adverse")
                altered.execute("RELEASE adverse")


def check_supersessions(sql,expected,observed):
    attempts=sql.execute("""SELECT a.authority_position,a.audience,a.predecessor_intent,a.successor_intent,
        a.request_digest,a.request_json,a.result,a.event_id,e.actor,e.permission,e.reason,e.generation,
        e.source_system,e.tenant,e.workspace,e.evaluated_at FROM recipient_supersession_attempts a
        JOIN authority_evaluations e ON e.position=a.authority_position""").fetchall()
    by_pos={row[0]:row for row in attempts}
    require(len(attempts)==len(expected)==len(by_pos),"supersession attempt inventory")
    records={}
    for name,(result,auth,actor,generation,req,states) in expected.items():
        out=observed[name];pos=out["authority_position"]
        permission="recipient.supersede."+("full" if req["audience"]==FULL else "limited")
        require(out["result"]==result and out["authority_reason"]==auth and out["actor"]==actor
            and out["permission"]==permission,"supersession result differs: "+name)
        row=by_pos[pos]
        raw=canonical(req)
        event_id=None if out["event"] is None else out["event"]["event_id"]
        require(row[:15]==(pos,req["audience"],req["predecessor"]["intent_id"],req["successor"]["intent_id"],
            digest(raw),raw,result,event_id,actor,permission,auth,generation,SCOPE["source_system"],SCOPE["tenant"],SCOPE["workspace"]),
            "durable supersession attempt differs: "+name)
        if result=="CREATED":
            value=event(req,actor,pos,row[15],states)
            require(out["event"]==value and out["original_authority_position"]==pos,"event bytes differ")
            records[value["event_id"]]=(value,req,pos)
        elif result!="EXISTING":
            require(out["event"] is None and out["original_authority_position"] is None,"refusal returned supersession")
    for name,(result,*_) in expected.items():
        if result=="EXISTING":
            out=observed[name];value,req,pos=records[out["event"]["event_id"]]
            require(out["event"]==value and out["original_authority_position"]==pos,"retry changed supersession event")
    wanted=[]
    for ident,(value,req,pos) in records.items():
        p,q=req["predecessor"],req["successor"]
        raw=canonical(value)
        wanted.append((ident,req["audience"],p["intent_id"],q["intent_id"],p["review_id"],bytes.fromhex(p["review_pin"]),
            q["review_id"],bytes.fromhex(q["review_pin"]),raw,digest(raw),digest(canonical(req)),pos))
    actual=sql.execute("""SELECT event_id,audience,predecessor_intent,successor_intent,predecessor_review,
        predecessor_review_digest,successor_review,successor_review_digest,event_json,event_digest,request_digest,
        authority_position FROM recipient_release_supersessions""").fetchall()
    require(sorted(actual)==sorted(wanted),"supersession event history differs")

def observe_versioned_recipient(cli,root,work):
    work.mkdir()
    fixtures=admitted_receipts(cli,root,work)
    inbox=work/"versioned.sqlite3";pending=work/"pending.sqlite3"
    full1,lim1,full2,lim2,untrusted=(fixtures[k] for k in (
        ("1",FULL,True),("1",LIMITED,True),("2",FULL,True),("2",LIMITED,True),("2",FULL,False)))
    for audience,f in ((FULL,full1),(LIMITED,lim1)):
        intake(cli,inbox,"1",audience,f)
    ack1,cmd1=ack(cli,inbox,"1",FULL,full1,work)
    execute(cmd1,0)
    original=snapshot_inbox(inbox)
    for audience,f in ((FULL,full2),(LIMITED,lim2)):
        intake(cli,inbox,"2",audience,f)
        intake(cli,inbox,"2",audience,f,"EXISTING")
    for row in original["intake_intents"]:
        require(row in snapshot_inbox(inbox)["intake_intents"],"historical v1 row changed")
    require(snapshot_inbox(inbox)["acknowledgements"]==original["acknowledgements"],"v2 inherited acknowledgement")
    require(not Path(str(inbox)+".n10-review.sqlite3").exists(),"intake created review ledger")
    rejected(intake_args(cli,inbox,"2",FULL,full1))
    rejected(intake_args(cli,inbox,"1",FULL,full2))
    ack2,cmd2=ack(cli,inbox,"2",FULL,full2,work)
    _,limited_ack=ack(cli,inbox,"2",LIMITED,lim2,work)
    rejected([cmd1[0],"n10-local-ack-v2",*cmd1[2:]])
    rejected([cmd2[0],"n10-local-ack",*cmd2[2:]])
    rejected(limited_ack)
    execute(cmd2,0);execute(cmd2,0)
    intake(cli,pending,"1",FULL,full1)
    intake(cli,pending,"2",FULL,untrusted)
    intake(cli,pending,"2",FULL,full2,"CONFLICT")
    main_inventory=[(v,a,True) for v in VERSIONS for a in AUDIENCES]
    pending_inventory=[("1",FULL,True),("2",FULL,False)]
    check_inbox(inbox,fixtures,main_inventory,[ack1,ack2],0)
    check_inbox(pending,fixtures,pending_inventory,[],1)
    before={db:snapshot_inbox(db) for db in (inbox,pending)}
    current,next_policy=policy_for(),policy_for(True)
    p1,p2=work/"policy.json",work/"policy-next.json"
    p1pin,p2pin=save(p1,current),save(p2,next_policy)
    args=[cli,"n10-versioned-recipient-demo","--db",inbox,"--pending-db",pending]
    for name,f in (("v1-full",full1),("v1-limited",lim1),("v2-full",full2),
                   ("v2-limited",lim2),("v2-untrusted",untrusted)):
        args.extend(["--"+name,f[4],"--"+name+"-sha256",f[5]])
    args+=["--policy",p1,"--policy-sha256",p1pin,"--next-policy",p2,"--next-policy-sha256",p2pin]
    reply=subprocess.run(args,capture_output=True,timeout=180)
    require(reply.returncode==0,"versioned recipient witness failed: "+reply.stderr.decode(errors="replace")[:400])
    report=json.loads(reply.stdout);reviews=report["reviews"];sup=report["supersessions"]
    require(report["schema"]=="syneqis-n10-versioned-recipient-witness/v1"
        and report["current_reliance"]=="UNKNOWN" and report["native_partner_assessment"]=="NOT_ASSESSED",
        "versioned recipient claim ceiling")
    r1=root_review(FULL,"1",full1[5],FULL_ACTOR,"VALID","SUPPORTED_SCOPED","Review the original source version.")
    r2=root_review(FULL,"2",full2[5],FULL_ACTOR,"VALID","SUPPORTED_SCOPED","Review the corrected source version.")
    lr1=root_review(LIMITED,"1",lim1[5],LIMITED_ACTOR,"INCOMPLETE","GAP","Original limited coverage.")
    lr2=root_review(LIMITED,"2",lim2[5],LIMITED_ACTOR,"INCOMPLETE","GAP","Corrected limited coverage remains incomplete.")
    ur2=root_review(FULL,"2",untrusted[5],FULL_ACTOR,"UNVERIFIED","REVIEW_REQUIRED","Untrusted corrected evidence needs review.")
    c1=corrected_review(FULL,"1",r1,FULL_ACTOR,"Correct original human disposition.")
    c2=corrected_review(FULL,"2",r2,FULL_ACTOR,"Correct v2 human disposition.")
    main_roots=[("v1_full",FULL,"1",full1,r1),("v1_limited",LIMITED,"1",lim1,lr1),
        ("v2_full",FULL,"2",full2,r2),("v2_limited",LIMITED,"2",lim2,lr2)]
    main_corrections=[("v1_correction",r1,c1),("v2_correction",r2,c2)]
    review_cases={}
    for name,audience,version,fixture,root in main_roots:
        review_cases[name]=review_case(audience,version,fixture,root["disposition"],root["reason"],
            root["reviewer_id"],generation=1 if version=="1" else 2,review=root)
    review_cases.update({
        "v1_route_rejects_v2":review_case(FULL,"1",full2,"SUPPORTED_SCOPED",r2["reason"],FULL_ACTOR,
            offered_intent=intent(FULL,"2"),result="INTENT_SCOPE_MISMATCH"),
        "v2_route_rejects_v1_receipt":review_case(FULL,"2",full1,"SUPPORTED_SCOPED",r2["reason"],FULL_ACTOR,
            result="RECEIPT_BASIS_MISMATCH"),
        "v2_cross_audience":review_case(LIMITED,"2",lim2,"GAP",lr2["reason"],FULL_ACTOR,
            result="PERMISSION_NOT_GRANTED",authority="PERMISSION_NOT_GRANTED"),
        "v2_limited_promotion":review_case(LIMITED,"2",lim2,"SUPPORTED_SCOPED",lr2["reason"],LIMITED_ACTOR,
            result="EVIDENCE_INSUFFICIENT"),
        "v2_retry":review_case(FULL,"2",full2,"SUPPORTED_SCOPED",r2["reason"],FULL_ACTOR,
            result="EXISTING",review=r2),
        "v1_correction":review_case(FULL,"1",full1,"GAP",c1["reason"],FULL_ACTOR,predecessor=r1,review=c1),
        "v2_correction":review_case(FULL,"2",full2,"GAP",c2["reason"],FULL_ACTOR,predecessor=r2,review=c2),
        "cross_version_correction":review_case(FULL,"2",full2,"GAP",c2["reason"],FULL_ACTOR,
            predecessor=r1,result="PREDECESSOR_NOT_IN_LINEAGE"),
    })
    h1,h2=head(FULL,"1",full1,c1),head(FULL,"2",full2,c2)
    root1=head(FULL,"1",full1,r1)
    no_review=head(FULL,"2",full2)
    full_request=request(FULL,h1,h2,SUPER_REASON)
    initial_request=request(FULL,root1,no_review,SUPER_REASON)
    limited_request=request(LIMITED,head(LIMITED,"1",lim1,lr1),head(LIMITED,"2",lim2,lr2),LIMITED_REASON)
    full_states=(("RECEIVED","VALID"),)*2
    limited_states=(("PENDING","INCOMPLETE"),)*2
    expected={}
    def add(name,result,auth="GRANTED",actor=FULL_ACTOR,generation=2,req=None,states=full_states):
        expected[name]=(result,auth,actor,generation,req or full_request,states)
    add("review_only","PERMISSION_NOT_GRANTED","PERMISSION_NOT_GRANTED",generation=1,req=initial_request)
    add("superseded_session","SESSION_POLICY_SUPERSEDED","SESSION_POLICY_SUPERSEDED",req=initial_request)
    add("missing_v2_review","REVIEW_MISSING",req=initial_request)
    add("wrong_secret","AUTHENTICATION_FAILED","AUTHENTICATION_FAILED",actor=None)
    add("cross_audience","PERMISSION_NOT_GRANTED","PERMISSION_NOT_GRANTED",actor=LIMITED_ACTOR)
    add("reverse","VERSION_OR_AUDIENCE_MISMATCH",req=request(FULL,h2,h1,SUPER_REASON))
    add("cross_audience_intent","VERSION_OR_AUDIENCE_MISMATCH",req=request(FULL,h1,limited_request["successor"],SUPER_REASON))
    add("wrong_receipt_pin","RECEIPT_PIN_MISMATCH",req=request(FULL,h1,dict(h2,receipt_pin="0"*64),SUPER_REASON))
    add("stale_review_head","REVIEW_HEAD_MISMATCH",req=request(FULL,root1,h2,SUPER_REASON))
    add("wrong_review_pin","REVIEW_HEAD_MISMATCH",req=request(FULL,h1,dict(h2,review_pin="0"*64),SUPER_REASON))
    race=[sup[n]["result"] for n in ("race_a","race_b")]
    require(sorted(race)==["CREATED","EXISTING"],"supersession race did not serialize")
    for name,result in zip(("race_a","race_b"),race):add(name,result)
    add("limited_created","CREATED",actor=LIMITED_ACTOR,req=limited_request,states=limited_states)
    add("restart_retry","EXISTING")
    add("changed_reason","SUPERSESSION_CONFLICT",req=dict(full_request,reason="A conflicting supersession request."))
    add("revoked_retry","SESSION_REVOKED","SESSION_REVOKED")
    def check_db(db,roots,corrections,review_cases,expected,policies):
        path=Path(str(db)+".n10-review.sqlite3")
        with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True)) as sql:
            require(sql.execute("PRAGMA user_version").fetchone()==(4,),"SYRV schema")
            require(sql.execute("SELECT count(*) FROM recipient_reliance_events").fetchone()==(0,),"implicit reliance event")
            require(sql.execute("SELECT count(*) FROM recipient_reliance_attempts").fetchone()==(0,),"implicit reliance attempt")
            require(sql.execute("PRAGMA integrity_check").fetchone()==("ok",),"SYRV integrity")
            require(sql.execute("PRAGMA foreign_key_check").fetchall()==[],"broken SYRV history")
            require(sql.execute("SELECT generation,payload,digest FROM authority_policies ORDER BY generation").fetchall()==
                [(i+1,canonical(p),digest(canonical(p))) for i,p in enumerate(policies)],"policy pins differ")
            check_reviews(sql,roots,corrections,review_cases,reviews,policies)
            if db==inbox:
                check_review_observer_mutations(sql,roots,corrections,review_cases,reviews,policies)
            check_supersessions(sql,expected,sup)
            require(sql.execute("SELECT count(*) FROM authority_evaluations").fetchone()==
                (len(review_cases)+len(expected),),"orphan or missing evaluation")
        return path
    main_path=check_db(inbox,main_roots,main_corrections,review_cases,expected,[current,next_policy])
    main_names=set(expected);main_review_names=set(review_cases)
    pending_roots=[("pending_v1",FULL,"1",full1,r1),("pending_v2",FULL,"2",untrusted,ur2)]
    pending_review_cases={
        "pending_v1":review_case(FULL,"1",full1,r1["disposition"],r1["reason"],FULL_ACTOR,generation=1,review=r1),
        "pending_v2":review_case(FULL,"2",untrusted,ur2["disposition"],ur2["reason"],FULL_ACTOR,generation=1,review=ur2),
    }
    pending_request=request(FULL,head(FULL,"1",full1,r1),head(FULL,"2",untrusted,ur2),SUPER_REASON)
    expected={"untrusted_successor":("SUCCESSOR_TRUST_UNVERIFIED","GRANTED",FULL_ACTOR,1,pending_request,
        (("RECEIVED","VALID"),("PENDING","UNVERIFIED")))}
    pending_path=check_db(pending,pending_roots,[],pending_review_cases,expected,[next_policy])
    require(set(sup)==main_names|set(expected) and set(reviews)==main_review_names|set(pending_review_cases),
        "versioned recipient case inventory")
    # Attempt to consume the already-refused untrusted-successor evaluation
    # directly at the durable boundary. All version/head fields are valid;
    # the consumed authority check must still refuse it.
    with closing(sqlite3.connect(pending_path)) as sql:
        sql.execute("PRAGMA foreign_keys=ON");sql.execute("PRAGMA recursive_triggers=ON")
        p,q=pending_request["predecessor"],pending_request["successor"]
        try:
            sql.execute("INSERT INTO recipient_release_supersessions VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                ("forged",FULL,p["intent_id"],q["intent_id"],p["review_id"],bytes.fromhex(p["review_pin"]),
                q["review_id"],bytes.fromhex(q["review_pin"]),b"{}",digest(b"{}"),digest(b"{}"),
                sup["untrusted_successor"]["authority_position"]))
        except sqlite3.IntegrityError:
            sql.rollback()
        else:
            sql.rollback();raise ValueError("consumed supersession authority admitted")
    with closing(sqlite3.connect(main_path)) as sql:
        sql.execute("PRAGMA recursive_triggers=ON");sql.execute("PRAGMA foreign_keys=ON")
        for command in ("UPDATE recipient_release_supersessions SET event_json=event_json",
            "DELETE FROM recipient_release_supersessions",
            "INSERT OR REPLACE INTO recipient_release_supersessions SELECT * FROM recipient_release_supersessions",
            "UPDATE recipient_supersession_attempts SET result=result","DELETE FROM recipient_supersession_attempts"):
            try:sql.execute(command)
            except sqlite3.IntegrityError:sql.rollback()
            else:sql.rollback();raise ValueError("supersession history mutation accepted")
    for db in (inbox,pending):
        require(snapshot_inbox(db)==before[db],"review or supersession changed P05 rows")
    print("N10 versioned recipient: four audience/version identities, independent acknowledgement and reviews, 14 review/correction attempts, 17 supersession attempts, two events, untrusted refusal and no reliance promotion passed.")
    print("N10 versioned review commitments: all offered requests and authority/session bindings independently reconciled; 11 adverse mutations refused.")
    from check_n10_reliance import observe_reliance
    observe_reliance(cli,fixtures,work/"reliance")
