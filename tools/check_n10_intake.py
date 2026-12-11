#!/usr/bin/env python3
"""Independent public N10/P05 receiving fixture; no private evaluator inputs.

Receipt expectations are derived from the fixed T04 contract, not candidate
stdout. The trust and acknowledgement documents represent separate fictional
custodians for this development test. Neither represents partner acceptance.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
from contextlib import closing

CLOCK = "2030-01-02T09:31:00.000Z"
AUDIENCES = ("review-full", "review-limited")
SCOPE = {"source_system":"fixture-source","tenant":"tenant-a","workspace":"lab-b"}
PINS = {
    "review-full": (
        "e87fa2259e5407c6a593f5e7782adb45cc4c5c4045b7007d4cde7d240e4b04a6",
        "b842935499986d71df51880c00d35052de339ea262cda703ecfd38e610a57028",
        "866d5cf8061febfb40df8b2f7d8bbf892caaed7699b3d12444047959d14bc36e",
        "956632e16acd1e7df760b22ee73ee8c47a3bdca598d4692d4f60c4add24016b1"),
    "review-limited": (
        "c1e1c5aa31163b826e286e1fa74621eed73d89ec8136f97bb54935bca86e83ec",
        "614c2f94bcd1bc420ece674f7a00f626ab33e4808a7f1be17123f40b750c870e",
        "cec006352661728fddbd5bec81118c6bba28b40cd1c14493d8cdfec3316b0ea2",
        "2665ba0032f02e7f4c4cbe3a97bd186f431c87018fe57690412f3fe68108ff50"),
}
def require(test, message):
    if not test:
        raise ValueError(message)

def canon(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def digest(pin):
    return {"algorithm":"sha256","profile":"syneqis-wire-v1","hex":pin}

def ref(kind, native_id):
    return dict(SCOPE,kind=kind,native_id=native_id,version="1")

REQUEST, CHECKPOINT, OUTCOME = (ref("REQUEST","RQ-017"),ref("CHECKPOINT","CK-1"),ref("OUTCOME","OUT-1"))

def policy(audience):
    return {
        "policy_id":"n10-t04-"+audience,"version":"1",
        "supported_schema_versions":["1.0"],"registered_conditions":["N10_T04_AUDIENCE_V1"],
        "required_link":{"from":CHECKPOINT,"to":REQUEST},"freeze_clock":CLOCK,
        "accepted_disclosure_digest":digest(PINS[audience][2]),
        "required_checks":["DISCLOSED_INTEGRITY","TRUST","EXPECTED_COVERAGE","REQUIRED_LINKS"],
        "producer_id":"fixture-source","producer_release":"n10-fixture",
        "limits":{"max_bundle_bytes":1048576,"max_object_bytes":65536,"max_members":32,
                  "max_depth":24,"max_string_bytes":4096,"max_path_bytes":240},
    }

def trust(audience, eligible=True):
    m,e,_,p=PINS[audience]
    return {"schema_version":"1.0","trust_id":"n10-local-custodian-"+audience,
            "producer_id":"fixture-source","producer_release":"n10-fixture",
            "package_digest":digest(m),"expected_set_digest":digest(e),"policy_digest":digest(p),
            "issuer_id":"fixture-review-custodian" if eligible else "unaccepted-custodian",
            "method":"OFFLINE_INDEPENDENT_HANDOFF","valid_until":"2030-01-02T09:40:00.000Z"}

def handoff_cases(audience):
    no_expiry=trust(audience)
    del no_expiry["valid_until"]
    expired=trust(audience)
    expired["valid_until"]=CLOCK
    return (("untrusted",None),("trusted",trust(audience)),
            ("ineligible",trust(audience,False)),("no-expiry",no_expiry),("expired",expired))

def gap(code, detail, reference=None):
    return {"code":code,"reference":reference,"detail":detail,"affected_predicates":[]}

def check_row(name, status, basis, refs, reason=None):
    return {"check_id":name,"status":status,"basis":basis,"checked_refs":refs,"gap":reason}

def expected_receipt(audience, handoff=None):
    m,e,_,p=PINS[audience]
    full=audience==AUDIENCES[0]
    trusted=(handoff is not None and handoff["issuer_id"]=="fixture-review-custodian"
             and handoff.get("valid_until","")>CLOCK)
    expected=[REQUEST,CHECKPOINT,OUTCOME]
    present=expected if full else [REQUEST]
    manifest_order=[OUTCOME,CHECKPOINT,REQUEST] if full else [REQUEST]
    withheld=[] if full else [CHECKPOINT,OUTCOME]
    trust_gap=None if trusted else (gap("EXTERNAL_TRUST_ABSENT","No separate handoff was supplied.")
        if handoff is None else gap("EXTERNAL_TRUST_INELIGIBLE",
            "The supplied handoff could not establish origin for this case."))
    coverage_gap=None if full else gap("N10_REQUIRED_EVENTS_WITHHELD",
        "The frozen denominator includes events withheld from this audience.",CHECKPOINT)
    link_gap=None if full else gap("N10_REQUIRED_LINK_WITHHELD",
        "The required checkpoint-to-request link cannot be checked in this audience.",CHECKPOINT)
    status="VALID" if full else "INCOMPLETE"
    value={
        "schema_version":"1.0","verifier_release":"syneqis-d0-verifier-2.4",
        "bundle_digest":digest(m),"expected_set_digest":digest(e),"policy_digest":digest(p),
        "trust_digest":None if handoff is None else digest(sha(canon(handoff))),
        "observation_time":CLOCK,
        "checks":[
            check_row("DISCLOSED_INTEGRITY","VALID","RECOMPUTED_DISCLOSED",manifest_order),
            check_row("TRUST","VALID" if trusted else "UNVERIFIED",
                      "INDEPENDENTLY_OBSERVED" if trusted else "UNRECOMPUTED",[],trust_gap),
            check_row("EXPECTED_COVERAGE",status,"INDEPENDENTLY_OBSERVED",expected,coverage_gap),
            check_row("REQUIRED_LINKS",status,"RECOMPUTED_DISCLOSED",manifest_order,link_gap),
        ],
        "coverage":{"expected":expected,"present":present,"withheld":withheld,
                    "missing":[],"unexpected":[],"unresolved":[]},
        "limits":[gap("SYNTHETIC_N10_T04_ONLY",
            "Fixed public synthetic T04 audience trace only; no native preimage, live authority, partner receipt or assessment established.")],
    }
    value["receipt_id"]="vr-"+sha(canon(value))
    return value

def namespace(audience):
    return {"profile":"syneqis-audience-intake/v1","audience":audience,
            "release_lineage":"n10-t04-release","release_version":"1","subject":REQUEST}

def intent_id(audience):
    return "intent-"+sha(canon(namespace(audience)))

def write_new(path,value):
    raw=canon(value)
    with path.open("xb") as stream:
        stream.write(raw)
    return sha(raw)

def execute(args, exit_code, *, json_output=True):
    reply=subprocess.run(args,capture_output=True,timeout=60)
    require(reply.returncode==exit_code,
            "unexpected exit "+str(reply.returncode)+" for "+str(args[1:3])+": "+reply.stderr.decode(errors="replace")[:200])
    return json.loads(reply.stdout) if json_output else reply

def refused(args):
    reply=subprocess.run(args,capture_output=True,timeout=60)
    require(reply.returncode!=0,"adverse recipient control accepted")

def prepare_profiles(root, work):
    work.mkdir()
    inputs={}
    for audience in AUDIENCES:
        group=root/audience
        m,e,d,p=PINS[audience]
        for name,pin in (("bundle/manifest.json",m),("expected.json",e),("disclosure.json",d)):
            require(sha((group/name).read_bytes())==pin,"source audience commitment differs")
        policy_file=work/(audience+"-policy.json")
        require(write_new(policy_file,policy(audience))==p,"independent policy digest differs")
        inputs[audience]=(group,policy_file)
    return inputs

def observe_receiving(cli, root, work):
    inputs=prepare_profiles(root,work)
    verifier=cli.with_name("syneqis-verifier")
    cases={}
    for audience,(group,policy_path) in inputs.items():
        cmd=[verifier,"verify-n10-v1","--audience",audience,"--bundle",group/"bundle",
             "--expected",group/"expected.json","--policy",policy_path,
             "--disclosure",group/"disclosure.json","--as-of",CLOCK]
        for name,handoff in handoff_cases(audience):
            argv=list(cmd)
            trust_path="-"
            trust_pin="none"
            if handoff is not None:
                trust_path=work/(audience+"-"+name+"-handoff.json")
                trust_pin=write_new(trust_path,handoff)
                argv += ["--trust",trust_path,"--trust-sha256",trust_pin]
            expected=expected_receipt(audience,handoff)
            rc=0 if audience==AUDIENCES[0] and name=="trusted" else 10
            observed=execute(argv,rc)
            require(observed==expected,"typed receipt differs from independent frozen profile")
            receipt_path=work/(audience+"-"+name+"-receipt.json")
            receipt_pin=write_new(receipt_path,observed)
            cases[(audience,name)]=(receipt_path,receipt_pin,trust_path,trust_pin)
            if handoff is not None:
                bad=list(argv)
                bad[bad.index("--trust-sha256")+1]="0"*64
                require(execute(bad,20)["code"]=="TRUST_BINDING","wrong trust pin accepted")
        other=AUDIENCES[1] if audience==AUDIENCES[0] else AUDIENCES[0]
        bad=list(cmd)
        bad[bad.index("--audience")+1]=other
        execute(bad,20)

    def intake(db,audience,name,expected_exit=0,alter=None):
        group,policy_path=inputs[audience]
        receipt_path,receipt_pin,trust_path,trust_pin=cases[(audience,name)]
        args=[cli,"n10-intake","--audience",audience,"--bundle",group/"bundle",
              "--receipt",receipt_path,"--receipt-sha256",receipt_pin,
              "--expected",group/"expected.json","--policy",policy_path,
              "--trust",trust_path,"--trust-sha256",trust_pin,"--db",db]
        if alter:
            flag,value=alter
            args[args.index(flag)+1]=value
        if expected_exit==20:
            return execute(args,20,json_output=False)
        reply=execute(args,expected_exit)
        require(reply["intent_id"]==intent_id(audience) and reply["subject"]==REQUEST
                and reply["audience"]==audience and reply["release_version"]=="1"
                and reply["receipt_digest"]==digest(receipt_pin)
                and reply["bundle_digest"]==digest(PINS[audience][0]),"intake identity changed")
        return reply

    pending=work/"pending.sqlite3"
    full,limited=AUDIENCES
    untrusted=intake(pending,full,"untrusted")
    require(untrusted["state"]=="PENDING" and untrusted["result"]=="CREATED",
            "untrusted intake became received")
    require(intake(pending,full,"untrusted")["result"]=="EXISTING","restart changed pending identity")
    changed=intake(pending,full,"trusted",10)
    require(changed["state"]=="CONFLICT" and changed["result"]=="CONFLICT",
            "changed verification basis overwrote the original version")
    with closing(sqlite3.connect(pending.as_uri()+"?mode=ro",uri=True)) as db:
        require(db.execute("SELECT state,receipt_digest FROM intake_intents").fetchall()==
                [("PENDING",cases[(full,"untrusted")][1])],"conflict altered predecessor")
        require(db.execute("SELECT count(*) FROM intake_events").fetchone()==(1,),"missing conflict history")
        require(db.execute("SELECT count(*) FROM acknowledgements").fetchone()==(0,),"pending input acknowledged")

    # Optional expiry is legal wire input, but it does not establish trust.
    # A handoff expired exactly at the frozen clock is likewise ineligible.
    for name in ("no-expiry","expired"):
        db_path=work/(name+".sqlite3")
        for audience in AUDIENCES:
            received=intake(db_path,audience,name)
            require(received["state"]=="PENDING" and received["result"]=="CREATED",
                    "ineligible handoff did not remain pending")
        with closing(sqlite3.connect(db_path.as_uri()+"?mode=ro",uri=True)) as db:
            require(db.execute("SELECT state FROM intake_intents ORDER BY intent_id").fetchall()==
                    [("PENDING",),("PENDING",)],"ineligible receipt not preserved")
            require(db.execute("SELECT count(*) FROM acknowledgements").fetchone()==(0,),
                    "ineligible handoff caused acknowledgement")

    inbox=work/"inbox.sqlite3"
    full_intake=intake(inbox,full,"trusted")
    limited_intake=intake(inbox,limited,"trusted")
    require(full_intake["state"]=="RECEIVED" and limited_intake["state"]=="PENDING",
            "trusted limited projection lost its coverage gap")
    require(full_intake["intent_id"]!=limited_intake["intent_id"],"audience collision")
    for audience in AUDIENCES:
        require(intake(inbox,audience,"trusted")["result"]=="EXISTING","identical retry changed intake")
    intake(inbox,full,"trusted",20,("--receipt-sha256","0"*64))
    intake(inbox,full,"trusted",20,("--receipt",cases[(limited,"trusted")][0]))
    intake(inbox,full,"trusted",20,("--bundle",inputs[limited][0]/"bundle"))
    # A disclosure-only report is not a typed verification receipt.
    group,_=inputs[full]
    disclosure=execute([verifier,"verify-disclosure-v1","--bundle",group/"bundle",
                        "--disclosure",group/"disclosure.json","--manifest-sha256",PINS[full][0]],0)
    report=work/"disclosure-only.json"
    write_new(report,disclosure)
    intake(inbox,full,"trusted",20,("--receipt",report))

    def local_ack(audience,receipt_name,filename):
        value={"schema_version":"1.0","ack_id":"ack-n10-"+audience,
               "intake_key":intent_id(audience),"bundle_digest":digest(PINS[audience][0]),
               "receipt_digest":digest(cases[(audience,receipt_name)][1]),
               "native_record_id":"local-synthetic-"+intent_id(audience),
               "state":"ACKNOWLEDGED","observed_time":"2030-01-02T09:32:00.000Z"}
        path=work/filename
        pin=write_new(path,value)
        return path,pin,value

    def ack_args(db,audience,path,pin):
        return [cli,"n10-local-ack","--audience",audience,"--db",db,"--ack",path,"--ack-sha256",pin]

    full_ack,full_pin,full_value=local_ack(full,"trusted","full-ack.json")
    limited_ack,limited_pin,_=local_ack(limited,"trusted","limited-ack.json")
    pending_ack,pending_pin,_=local_ack(full,"untrusted","pending-ack.json")
    refused(ack_args(pending,full,pending_ack,pending_pin))
    refused(ack_args(inbox,limited,limited_ack,limited_pin))
    refused(ack_args(inbox,limited,full_ack,full_pin))
    refused(ack_args(inbox,full,full_ack,"0"*64))
    # A caller cannot turn a fixture acknowledgement into a partner claim.
    native_claim=copy.deepcopy(full_value)
    native_claim["native_record_id"]="claimed-partner-native-record"
    native_claim_path=work/"claimed-native-ack.json"
    refused(ack_args(inbox,full,native_claim_path,write_new(native_claim_path,native_claim)))
    # Correctly shaped, newly pinned receipt which tries to relabel the
    # limited audience's two withheld required records as complete.
    fabricated=copy.deepcopy(expected_receipt(limited,trust(limited)))
    for index in (2,3):
        fabricated["checks"][index]["status"]="VALID"
        fabricated["checks"][index]["gap"]=None
    del fabricated["receipt_id"]
    fabricated["receipt_id"]="vr-"+sha(canon(fabricated))
    fabricated_path=work/"fabricated-complete-limited.json"
    fabricated_pin=write_new(fabricated_path,fabricated)
    group,policy_path=inputs[limited]
    _,_,trust_path,trust_pin=cases[(limited,"trusted")]
    refused([cli,"n10-intake","--audience",limited,"--bundle",group/"bundle",
        "--receipt",fabricated_path,"--receipt-sha256",fabricated_pin,
        "--expected",group/"expected.json","--policy",policy_path,
        "--trust",trust_path,"--trust-sha256",trust_pin,"--db",inbox])
    first=execute(ack_args(inbox,full,full_ack,full_pin),0)
    require(first["state"]=="ACKNOWLEDGED" and first["scope"]=="SYNTHETIC_LOCAL_ONLY"
            and first["native_partner_acknowledgement"]=="NOT_ASSESSED","local acknowledgement overclaimed")
    require(execute(ack_args(inbox,full,full_ack,full_pin),0)==first,"ack replay changed")
    altered=copy.deepcopy(full_value)
    altered["ack_id"]="different-ack"
    bad=work/"changed-ack.json"
    refused(ack_args(inbox,full,bad,write_new(bad,altered)))

    with closing(sqlite3.connect(inbox.as_uri()+"?mode=ro",uri=True)) as db:
        require(db.execute("PRAGMA user_version").fetchone()==(2,),"wrong recipient profile")
        require(db.execute("PRAGMA foreign_key_check").fetchall()==[],"broken intake lineage")
        rows=db.execute("SELECT intent_id,key_json,receipt_digest,state FROM intake_intents ORDER BY intent_id").fetchall()
        wanted=sorted((intent_id(a),canon(namespace(a)),cases[(a,"trusted")][1],
                       "RECEIVED" if a==full else "PENDING") for a in AUDIENCES)
        require(rows==wanted,"durable audience/release identity differs")
        require(db.execute("SELECT intent_id,ack_json FROM acknowledgements").fetchall()==
                [(intent_id(full),canon(full_value))],"acknowledgement not unique or changed")
        for table in ("review_records","reliance_events"):
            require(db.execute("SELECT count(*) FROM "+table).fetchone()==(0,),
                    "acknowledgement created review or reliance state")
    print("R06: ten exact typed receipts; distinct audience intake; pending/conflict history; one synthetic local acknowledgement; no review or reliance promotion.")
    from check_n10_review import observe_reviews
    observe_reviews(cli,inbox,pending,cases,work/"governed-review")
    from check_n10_correction import observe_corrections
    observe_corrections(cli,inbox,pending,cases,work/"governed-correction")

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release",type=Path,required=True)
    parser.add_argument("--work",type=Path,required=True)
    parser.add_argument("--cli",type=Path)
    args=parser.parse_args()
    if args.cli is None:
        prepare_profiles(args.release,args.work)
        for audience in AUDIENCES:
            for name,handoff in handoff_cases(audience):
                write_new(args.work/(audience+"-"+name+"-expected-receipt.json"),expected_receipt(audience,handoff))
        print("Reference-only: frozen policy pins and ten independently constructed expected receipts.")
    else:
        observe_receiving(args.cli.resolve(),args.release.resolve(),args.work.resolve())
