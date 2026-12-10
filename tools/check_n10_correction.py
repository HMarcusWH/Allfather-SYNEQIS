"""Independent installed correction oracle for the fixed N10-F06 lineage."""
import copy
import json
import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path
from check_n10_review import (SCOPE,FULL,LIMITED,BINDING,FULL_REASON,LIMITED_REASON,PENDING_REASON,
    canonical,digest,sha,intent,review,policy,save,require,snapshot_inbox)

FULL_CORRECTION="Correct the original human disposition."
LIMITED_CORRECTION="Retain the limited coverage gap."
ALTERNATIVE="Competing correction of the same predecessor."
SECOND="Second correction in the same lineage."
PENDING_CORRECTION="Origin trust is still unverified."

def pin(value):
    return sha(canonical(value))

def successor(audience,prior,sequence,actor,disposition,reason):
    prior_pin=pin(prior)
    identity={"profile":"syneqis-n10-review-correction/v1","intent_id":intent(audience),
        "binding_id":BINDING,"predecessor":prior["review_id"],
        "predecessor_digest":{"algorithm":"sha256","profile":"syneqis-wire-v1","hex":prior_pin},
        "sequence":sequence}
    value=copy.deepcopy(prior)
    value.update(review_id="review-"+pin(identity),predecessor=prior["review_id"],
        review_time=f"2030-01-02T09:34:00.{sequence:03d}Z",reviewer_id=actor,
        disposition=disposition,reason=reason)
    return value

def correction_hash(case):
    return digest(canonical({"schema":"syneqis-n10-review-correction/v1",
        "audience":case["audience"],"intent_id":case["intent"],"binding_id":BINDING,
        "receipt_pin":case["receipt_pin"],"offered_receipt":case["offered_receipt"],
        "predecessor_id":case["predecessor"],"predecessor_pin":case["predecessor_pin"],
        "disposition":case["disposition"],"reason":case["reason"]}))

def db_path(inbox):
    return Path(str(inbox.resolve())+".n10-review.sqlite3")

def prior_rows(inbox):
    with closing(sqlite3.connect(db_path(inbox).as_uri()+"?mode=ro",uri=True)) as db:
        return {name:db.execute("SELECT * FROM "+name+" ORDER BY 1").fetchall() for name in
            ("authority_policies","authority_sessions","authority_revocations","authority_evaluations",
             "recipient_review_config","recipient_initial_reviews","recipient_review_attempts")}

def check(inbox,before,expected,created,observed,new_policy):
    path=db_path(inbox)
    with closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True)) as db:
        require(db.execute("PRAGMA user_version").fetchone()==(4,),"correction schema")
        require(db.execute("SELECT count(*) FROM recipient_reliance_events").fetchone()==(0,),"implicit reliance event")
        require(db.execute("SELECT count(*) FROM recipient_reliance_attempts").fetchone()==(0,),"implicit reliance attempt")
        require(db.execute("SELECT count(*) FROM recipient_release_supersessions").fetchone()==(0,),"correction created supersession")
        require(db.execute("SELECT count(*) FROM recipient_supersession_attempts").fetchone()==(0,),"correction created supersession attempt")
        require(db.execute("PRAGMA integrity_check").fetchone()==("ok",),"correction integrity")
        require(db.execute("PRAGMA foreign_key_check").fetchall()==[],"correction references")
        for table in ("recipient_review_config","recipient_initial_reviews","recipient_review_attempts"):
            require(db.execute("SELECT * FROM "+table+" ORDER BY 1").fetchall()==before[table],
                    "historical review changed: "+table)
        for table in ("authority_policies","authority_sessions","authority_revocations","authority_evaluations"):
            rows=db.execute("SELECT * FROM "+table+" ORDER BY 1").fetchall()
            require(all(row in rows for row in before[table]),"historical authority changed: "+table)
        policies=db.execute("SELECT generation,payload,digest FROM authority_policies ORDER BY generation").fetchall()
        require(policies[-1]==(len(before["authority_policies"])+1,canonical(new_policy),digest(canonical(new_policy))),
                "new policy binding")
        require(len(policies)==len(before["authority_policies"])+1,"unexpected policy generation")
        rows=db.execute("""SELECT a.authority_position,a.audience,a.offered_intent,a.offered_predecessor,a.predecessor_pin,
            a.receipt_pin,a.request_digest,a.result,a.review_id,e.actor,e.permission,e.reason,e.generation,
            e.source_system,e.tenant,e.workspace FROM recipient_correction_attempts a
            JOIN authority_evaluations e ON e.position=a.authority_position ORDER BY a.authority_position""").fetchall()
        require(len(rows)==len(expected),"correction attempt inventory")
        by_pos={row[0]:row for row in rows}
        require(len(by_pos)==len(expected),"duplicate correction authority position")
        require(db.execute("SELECT count(*) FROM authority_evaluations").fetchone()==
                (len(before["authority_evaluations"])+len(expected),),"orphan correction authority")
        creations={}
        for name,case in expected.items():
            output=observed[name]
            permission="recipient.correct."+("full" if case["audience"]==FULL else "limited")
            require(output["result"]==case["result"] and output["authority_reason"]==case["auth"]
                and output["actor"]==case["actor"] and output["permission"]==permission,
                "correction result differs: "+name)
            position=output["authority_position"]
            wanted=case["review"]
            require(output["review"]==wanted,"correction bytes differ: "+name)
            if wanted is None:
                require(output["original_authority_position"] is None,"denial returned original")
            elif case["result"]=="CREATED":
                require(output["original_authority_position"]==position,"creation authority")
                creations[wanted["review_id"]]=position
            review_id=None if wanted is None else wanted["review_id"]
            s=case["scope"]
            row=(position,case["audience"],case["intent"],case["predecessor"],bytes.fromhex(case["predecessor_pin"]),
                 bytes.fromhex(case["receipt_pin"]),correction_hash(case),case["result"],review_id,case["actor"],
                 permission,case["auth"],case["generation"],s["source_system"],s["tenant"],s["workspace"])
            require(by_pos.get(position)==row,"durable correction attempt differs: "+name)
        wanted=[]
        for name,root,prior,sequence in created:
            case=expected[name]
            obj=case["review"]
            position=creations[obj["review_id"]]
            wanted.append((obj["review_id"],root["review_id"],prior["review_id"],digest(canonical(prior)),
                sequence,canonical(obj),digest(canonical(obj)),correction_hash(case),position))
        actual=db.execute("""SELECT review_id,root_review_id,predecessor_id,predecessor_digest,sequence,
            review_json,review_digest,request_digest,authority_position FROM recipient_review_corrections
            ORDER BY root_review_id,sequence""").fetchall()
        require(actual==sorted(wanted,key=lambda row:(row[1],row[4])),"durable successor chain differs")
        for name,case in expected.items():
            if case["result"]=="EXISTING":
                require(observed[name]["original_authority_position"]==creations[case["review"]["review_id"]],
                        "retry changed original authority")
    with closing(sqlite3.connect(path)) as db:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA recursive_triggers=ON")
        for sql in ("UPDATE recipient_review_corrections SET review_json=review_json",
                    "DELETE FROM recipient_review_corrections",
                    "INSERT OR REPLACE INTO recipient_review_corrections SELECT * FROM recipient_review_corrections",
                    "UPDATE recipient_correction_attempts SET result=result",
                    "DELETE FROM recipient_correction_attempts"):
            try:
                db.execute(sql)
            except sqlite3.IntegrityError:
                db.rollback()
            else:
                db.rollback()
                raise ValueError("correction history mutation accepted")

def observe_corrections(cli,inbox,pending,cases,work):
    work.mkdir()
    original={path:snapshot_inbox(path) for path in (inbox,pending)}
    before={path:prior_rows(path) for path in (inbox,pending)}
    new_policy=policy()
    new_policy["role_permissions"].extend([
        {"role_id":"full-role","permission_key":"recipient.correct.full"},
        {"role_id":"limited-role","permission_key":"recipient.correct.limited"}])
    policy_path=work/"correction-policy.json"
    policy_pin=save(policy_path,new_policy)
    full_path,full_pin,*_=cases[(FULL,"trusted")]
    limited_path,limited_pin,*_=cases[(LIMITED,"trusted")]
    pending_path,pending_pin,*_=cases[(FULL,"untrusted")]
    full_actor,limited_actor="full-reviewer","limited-reviewer"
    root=review(FULL,full_pin,full_actor,"VALID","SUPPORTED_SCOPED",FULL_REASON)
    limited_root=review(LIMITED,limited_pin,limited_actor,"INCOMPLETE","GAP",LIMITED_REASON)
    pending_root=review(FULL,pending_pin,full_actor,"UNVERIFIED","REVIEW_REQUIRED",PENDING_REASON)
    roots=[work/(name+"-prior.json") for name in ("full","limited","pending")]
    root_pins=[save(path,value) for path,value in zip(roots,(root,limited_root,pending_root))]
    args=[cli,"n10-correction-demo","--db",inbox,"--pending-db",pending,
          "--full-receipt",full_path,"--full-sha256",full_pin,
          "--limited-receipt",limited_path,"--limited-sha256",limited_pin,
          "--pending-receipt",pending_path,"--pending-sha256",pending_pin,
          "--full-prior",roots[0],"--full-prior-sha256",root_pins[0],
          "--limited-prior",roots[1],"--limited-prior-sha256",root_pins[1],
          "--pending-prior",roots[2],"--pending-prior-sha256",root_pins[2],
          "--policy",policy_path,"--policy-sha256",policy_pin]
    reply=subprocess.run(args,capture_output=True,timeout=120)
    require(reply.returncode==0,"native correction witness failed: "+reply.stderr.decode(errors="replace")[:500])
    report=json.loads(reply.stdout)
    require(report["schema"]=="syneqis-n10-correction-witness/v1" and report["current_reliance"]=="UNKNOWN"
            and report["native_partner_assessment"]=="NOT_ASSESSED","correction exceeded claim ceiling")
    observed=report["cases"]
    expected={}
    def add(name,result,auth="GRANTED",audience=FULL,actor=full_actor,receipt_pin=None,
            offered_receipt=None,prior=None,predecessor_pin=None,offered_intent=None,
            disposition=None,reason=None,generation=3,scope=None,review_value=None):
        prior=prior or (root if audience==FULL else limited_root)
        receipt_pin=receipt_pin or (full_pin if audience==FULL else limited_pin)
        expected[name]={"result":result,"auth":auth,"audience":audience,"actor":actor,
            "intent":offered_intent or intent(audience),"receipt_pin":receipt_pin,
            "offered_receipt":offered_receipt or receipt_pin,"predecessor":prior["review_id"],
            "predecessor_pin":predecessor_pin or pin(prior),
            "disposition":disposition or ("GAP" if audience==FULL else "REVIEW_REQUIRED"),
            "reason":reason or (FULL_CORRECTION if audience==FULL else LIMITED_CORRECTION),
            "generation":generation,"scope":scope or SCOPE,"review":review_value}
    add("initial_only_permission","PERMISSION_NOT_GRANTED","PERMISSION_NOT_GRANTED",audience=LIMITED,actor=limited_actor,generation=2)
    add("superseded_session","SESSION_POLICY_SUPERSEDED","SESSION_POLICY_SUPERSEDED",audience=LIMITED,actor=limited_actor)
    add("wrong_secret","AUTHENTICATION_FAILED","AUTHENTICATION_FAILED",actor=None)
    add("unassigned","PERMISSION_NOT_GRANTED","PERMISSION_NOT_GRANTED",actor="no-reviewer")
    add("full_to_limited","PERMISSION_NOT_GRANTED","PERMISSION_NOT_GRANTED",audience=LIMITED)
    add("limited_to_full","PERMISSION_NOT_GRANTED","PERMISSION_NOT_GRANTED",actor=limited_actor)
    add("wrong_workspace","SCOPE_MISMATCH","SCOPE_MISMATCH",scope=dict(SCOPE,workspace="foreign-workspace"))
    add("revoked","SESSION_REVOKED","SESSION_REVOKED")
    add("wrong_intent","INTENT_SCOPE_MISMATCH",offered_intent=intent(LIMITED))
    add("wrong_receipt_pin","RECEIPT_PIN_MISMATCH",receipt_pin="0"*64,offered_receipt=full_pin)
    add("substituted_receipt","RECEIPT_BASIS_MISMATCH",receipt_pin=limited_pin)
    add("foreign_predecessor","PREDECESSOR_NOT_IN_LINEAGE",prior=limited_root)
    add("wrong_predecessor_pin","PREDECESSOR_PIN_MISMATCH",predecessor_pin="0"*64)
    add("limited_promotion","EVIDENCE_INSUFFICIENT",audience=LIMITED,actor=limited_actor,disposition="SUPPORTED_SCOPED")
    race=[observed[name]["result"] for name in ("race_a","race_b")]
    require(sorted(race)==["CORRECTION_CONFLICT","CREATED"],"competing correction not serialized")
    alternatives=[(full_actor,"GAP",FULL_CORRECTION),("other-full-reviewer","REVIEW_REQUIRED",ALTERNATIVE)]
    winner_index=race.index("CREATED")
    win_actor,win_disposition,win_reason=alternatives[winner_index]
    winner=successor(FULL,root,1,win_actor,win_disposition,win_reason)
    for i,name in enumerate(("race_a","race_b")):
        actor,disposition,reason=alternatives[i]
        add(name,race[i],actor=actor,disposition=disposition,reason=reason,
            review_value=winner if i==winner_index else None)
    second=successor(FULL,winner,2,full_actor,"GAP",SECOND)
    limited_successor=successor(LIMITED,limited_root,1,limited_actor,"REVIEW_REQUIRED",LIMITED_CORRECTION)
    add("second_created","CREATED",prior=winner,reason=SECOND,review_value=second)
    add("limited_created","CREATED",audience=LIMITED,actor=limited_actor,review_value=limited_successor)
    add("restart_retry","EXISTING",prior=winner,reason=SECOND,review_value=second)
    add("old_exact_retry","EXISTING",actor=win_actor,disposition=win_disposition,reason=win_reason,review_value=winner)
    add("old_changed","CORRECTION_CONFLICT",reason="A new request against a non-head review.")
    check(inbox,before[inbox],expected,[(("race_a","race_b")[winner_index],root,root,1),
        ("second_created",root,winner,2),("limited_created",limited_root,limited_root,1)],observed,new_policy)
    main_names=set(expected)
    expected={}
    pending_successor=successor(FULL,pending_root,1,full_actor,"GAP",PENDING_CORRECTION)
    add("untrusted_promotion","EVIDENCE_INSUFFICIENT",prior=pending_root,receipt_pin=pending_pin,
        disposition="SUPPORTED_SCOPED",reason=PENDING_CORRECTION,generation=2)
    for name,result in (("pending_created","CREATED"),("pending_retry","EXISTING")):
        add(name,result,prior=pending_root,receipt_pin=pending_pin,
            reason=PENDING_CORRECTION,generation=2,review_value=pending_successor)
    check(pending,before[pending],expected,[("pending_created",pending_root,pending_root,1)],observed,new_policy)
    require(set(observed)==main_names|set(expected),"correction case inventory")
    for path,rows in original.items():
        require(snapshot_inbox(path)==rows,"correction changed original intake or acknowledgement")
    print("N10-F06 correction: 24 exact durable attempts, 4 successors, competing correction and restart retry, immutable predecessor, no reliance promotion passed.")
