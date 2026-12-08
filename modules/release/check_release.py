#!/usr/bin/env python3
"""Independent owner-side check of one exact synthetic audience release."""
import argparse
import contextlib
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sqlite3
import subprocess
import sys

AUDIENCES = ("review-full", "review-limited")
SCOPE = {"source_system":"fixture-source","tenant":"tenant-a","workspace":"lab-b"}
SOURCE_PIN = "4726c32eae1b09282e53dc3d5c0b2a95cba056cca5f07c76de27c009caefd43a"
HEX = re.compile(r"[0-9a-f]{64}")
def need(test, message):
    if not test:
        raise ValueError(message)
def sha(data):
    return hashlib.sha256(data).hexdigest()
def pairs(items):
    result = {}
    for key,value in items:
        need(key not in result, "duplicate JSON key")
        result[key] = value
    return result
def canon(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")
def load(raw):
    obj = json.loads(raw, object_pairs_hook=pairs)
    need(canon(obj)==raw,
         "non-canonical fixture document")
    return obj
def read(path, limit=65536):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit, "invalid input size/type")
        with os.fdopen(os.dup(fd),"rb") as stream:
            raw=stream.read(limit+1)
        last=os.fstat(fd)
        need(len(raw)==info.st_size and (last.st_size,last.st_mtime_ns,last.st_ctime_ns)==
             (info.st_size,info.st_mtime_ns,info.st_ctime_ns) and
             os.path.samestat(last,os.stat(path,follow_symlinks=False)),"input changed")
        return raw
    finally:
        os.close(fd)
def invoke(binary,*args):
    reply=subprocess.run([binary,*args],capture_output=True,timeout=30,check=True)
    need(len(reply.stdout)<=65536,"oversized verifier output")
    return json.loads(reply.stdout,object_pairs_hook=pairs)
def wire_digest(value):
    return {"algorithm":"sha256","profile":"syneqis-wire-v1","hex":sha(canon(value))}
def ref(kind, native_id):
    return dict(SCOPE,kind=kind,native_id=native_id,version="1")
def gap(code,reference,detail):
    return {"code":code,"reference":reference,"detail":detail,"affected_predicates":[]}

def profile(audience):
    """The observer's fixed synthetic policy and expected set, not candidate-derived."""
    full=audience==AUDIENCES[0]
    fields={"REQUEST":["request_ref","request_digest","configuration_digest","operation_id"] if full
            else ["request_ref","request_digest"]}
    if full:
        fields.update(CHECKPOINT=["checkpoint_id","clock","decision","reason_code","request_ref"],
                      OUTCOME=["outcome_status","reason_code","request_ref"])
    policy={"schema_version":"1.0","policy_id":"n10-synthetic-disclosure","policy_version":"1",
            "audience":audience,"transform_version":"1","allowed_kinds":list(fields),
            "allowed_fields":fields,"limits":{"max_bundle_bytes":1048576,"max_object_bytes":65536,
                "max_members":32,"max_depth":24,"max_string_bytes":4096,"max_path_bytes":240}}
    identities=[ref("REQUEST","RQ-017"),ref("CHECKPOINT","CK-1"),ref("OUTCOME","OUT-1")]
    expected={"schema_version":"1.0","set_id":"n10-"+audience,"version":"1",
              "scope":dict(SCOPE,audience=audience),
              "case_specs":[{"case_id":"T04-foreign-workspace","request_ref":identities[0],
                   "required_event_refs":identities,"expected_mock_count":0,"expected_stage":"SCOPE_CHECK",
                   "required_links":[]}],"required_predicates":[],"observer_id":"n10-fixture-observer",
              "freeze_time":"2030-01-02T09:29:00.000Z"}
    return policy,expected

def check_inventory(root):
    need(stat.S_ISDIR(root.lstat().st_mode),"audience root is not an ordinary directory")
    expected={"bundle":stat.S_ISDIR,"disclosure.json":stat.S_ISREG,"expected.json":stat.S_ISREG}
    seen=set()
    with os.scandir(root) as children:
        for child in children:
            need(child.name in expected and child.name not in seen and
                 expected[child.name](child.stat(follow_symlinks=False).st_mode),
                 "unexpected audience directory member or type")
            seen.add(child.name)
    need(seen==set(expected),"missing audience file")

def check_projection(root,source,manifest,audience):
    need(manifest["producer_release"]==source["producer_release"] and
         manifest["snapshot_id"]==source["snapshot_id"] and
         manifest["streams"]==source["streams"],"source cut boundary changed")
    policy,_=profile(audience)
    original={r["record_kind"]:r for r in source["records"]}
    need(len(original)==len(source["records"])==3 and set(original)=={"REQUEST","CHECKPOINT","OUTCOME"},
         "invalid fixed source inventory")
    expected={}
    omitted=[]
    transforms=[]
    for kind,row in original.items():
        identity=row["source_ref"]
        if kind not in policy["allowed_kinds"]:
            omitted.append(gap("WITHHELD_KIND",identity,"Record kind withheld by disclosure policy."))
            continue
        selected=copy.deepcopy(row)
        withheld=sorted(set(row["payload"])-set(policy["allowed_fields"][kind]))
        for field in withheld:
            selected["payload"][field]={"state":"WITHHELD","reason_code":"POLICY_FIELD"}
        need(not row["limitations"],"unexpected source limitations")
        selected["disclosed_digest"]=wire_digest(selected["payload"])
        if withheld:
            selected["limitations"].append(gap("WITHHELD_FIELD",identity,"Fields withheld by disclosure policy."))
            transforms.append({"transform_id":"projection-"+sha(canon(identity)),"version":"1",
                "original_digest":None,"disclosed_digest":selected["disclosed_digest"],
                "withheld_field_ids":withheld,"limit":"Withheld values were not recomputed."})
        expected[canon(identity)]=canon(selected)
    need(sorted(map(canon,manifest["omissions"]))==sorted(map(canon,omitted)) and
         sorted(map(canon,manifest["transforms"]))==sorted(map(canon,transforms)),
         "omission or transformation accounting mismatch")
    seen=set()
    for member in manifest["members"]:
        key=canon(member["identity"])
        path=Path(member["path"])
        need(key in expected and key not in seen and not path.is_absolute() and
             path.parts and all(x not in ("",".","..") for x in path.parts),"wrong disclosed identity or path")
        actual=read(root/"bundle"/path)
        need(actual==expected[key] and member["byte_count"]==len(actual) and
             member["digest"]=={"algorithm":"sha256","profile":"sha256-raw-v1","hex":sha(actual)},
             "projection does not reproduce the pinned source")
        seen.add(key)
    need(seen==set(expected),"incomplete selected record inventory")

def one(db,sql,params):
    rows=db.execute(sql,params).fetchmany(2)
    need(len(rows)==1,"missing or ambiguous publication record")
    return rows[0]

def publication(args,action,source_bytes):
    """Read the exact independently pinned SQLite snapshot, not producer stdout.
    The existing effect observer separately verifies the native decision chain.
    This checks the later reservation/confirmation evidence, not live authority."""
    path=Path(args.snapshot).absolute()
    with contextlib.ExitStack() as stack:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        stack.callback(os.close,fd)
        info=os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and 0<info.st_size<=128*1024*1024,"snapshot size or type")
        for suffix in ("-wal","-journal"):
            try:
                size=Path(str(path)+suffix).lstat().st_size
            except FileNotFoundError:
                continue
            need(size==0,"snapshot has a live journal")
        h=hashlib.sha256()
        offset=0
        while offset<info.st_size:
            chunk=os.pread(fd,min(1<<20,info.st_size-offset),offset)
            need(chunk,"short snapshot")
            h.update(chunk)
            offset+=len(chunk)
        need(h.hexdigest()==args.snapshot_sha256,"publication snapshot pin mismatch")
        db=sqlite3.connect(f"file:/proc/self/fd/{fd}?mode=ro&immutable=1",uri=True)
        stack.callback(db.close)
        db.row_factory=sqlite3.Row
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH,2<<20)
        budget=iter(range(10000))
        db.set_progress_handler(lambda:int(next(budget,None) is None),1000)
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("BEGIN")
        need(db.execute("PRAGMA application_id").fetchone()[0]==0x53594e41 and
             db.execute("PRAGMA user_version").fetchone()[0]==7,"unsupported publication schema")
        request=bytes.fromhex(args.request_sha256)
        row=one(db,"""SELECT r.action_digest,r.source_reference,r.owner,r.position AS reserved,
            r.effect_position,p.position AS published,p.envelope,p.digest,q.proposal_id,q.actor
            FROM release_reservations r JOIN release_publications p USING(request_digest)
            JOIN record_requests q USING(request_digest) WHERE r.request_digest=?""",(request,))
        action_pin=sha(action)
        need(row["owner"]==row["actor"] and row["action_digest"]==bytes.fromhex(action_pin) and
             row["digest"]==bytes.fromhex(args.publication_sha256) and
             row["effect_position"]<row["reserved"]<row["published"],"release ancestry mismatch")
        envelope=dict(SCOPE,schema="syneqis-local-publication-receipt/v1",actor=row["owner"],
            request_sha256=args.request_sha256,action_sha256=action_pin,effect_position=row["effect_position"],
            reservation_position=row["reserved"],publication_position=row["published"])
        need(row["envelope"]==canon(envelope) and sha(row["envelope"])==args.publication_sha256,
             "publication receipt differs")
        origin=one(db,"SELECT position,payload_digest,payload FROM record_effects WHERE request_digest=?",(request,))
        need(origin["position"]==row["effect_position"] and origin["payload"]==action and
             origin["payload_digest"]==bytes.fromhex(action_pin),"origin action mismatch")
        evidence=one(db,"""SELECT e.payload,e.payload_digest FROM decision_citations c
             JOIN decision_evidence e USING(reference) WHERE c.proposal_id=? AND c.reference=?""",
             (row["proposal_id"],row["source_reference"]))
        need(evidence["payload"]==source_bytes and evidence["payload_digest"]==bytes.fromhex(SOURCE_PIN),
             "reservation cites different source")
        prior=None
        for position,permission in ((row["effect_position"],"approval.consume_local_record"),
                (row["reserved"],"release.publish_local"),(row["published"],"release.publish_local")):
            auth=one(db,"SELECT * FROM authority_evaluations WHERE position=?",(position,))
            need(auth["actor"]==row["owner"] and auth["permission"]==permission and auth["reason"]=="GRANTED"
                 and all(auth[k]==v for k,v in SCOPE.items()),"publication authority observation mismatch")
            binding=(auth["session_id"],auth["generation"],auth["policy_digest"])
            need(binding[0] is not None and (prior is None or binding==prior),"publication session changed")
            prior=binding
        for position,command,reasons in ((row["reserved"],"RESERVE",("RELEASE_RESERVED",)),
                (row["published"],"PUBLISH",("RELEASE_PUBLISHED","RELEASE_RECOVERED"))):
            attempt=one(db,"SELECT * FROM release_attempts WHERE position=?",(position,))
            need(attempt["command"]==command and attempt["request_digest"]==request and
                 attempt["action_digest"]==bytes.fromhex(action_pin) and attempt["reason"] in reasons and
                 attempt["receipt_digest"]==(row["digest"] if command=="PUBLISH" else None),
                 "publication attempt mismatch")
        final=os.fstat(fd)
        need(os.path.samestat(final,os.stat(path,follow_symlinks=False)) and
             (final.st_size,final.st_mtime_ns,final.st_ctime_ns)==(info.st_size,info.st_mtime_ns,info.st_ctime_ns),
             "publication snapshot changed")
    return envelope

def check(args):
    bins=Path(__file__).resolve().parent
    for value in (args.snapshot_sha256,args.request_sha256,args.tip_sha256,args.publication_sha256):
        need(HEX.fullmatch(value),"invalid independent pin")
    source_bytes=read(args.source_cut)
    need(sha(source_bytes)==SOURCE_PIN,"independent source pin mismatch")
    source=load(source_bytes)
    action_bytes=read(args.plan)
    plan=load(action_bytes)
    need(type(plan) is dict and set(plan)==set(SCOPE)|{"schema","operation","source_cut_sha256","audiences"},
         "invalid plan fields")
    need(all(plan[k]==v for k,v in SCOPE.items()) and
         plan["schema"]=="syneqis-local-release-plan/v1" and
         plan["operation"]=="M20_LOCAL_SYNTHETIC_PROJECTION" and plan["source_cut_sha256"]==SOURCE_PIN,
         "wrong source or profile")
    entries=plan["audiences"]
    need(type(entries) is list and len(entries)==2 and [e["audience"] for e in entries]==list(AUDIENCES),
         "invalid audience list")
    for e in entries:
        need(set(e)=={"audience","manifest_sha256","disclosure_sha256","expected_sha256"} and
             all(type(e[k]) is str and HEX.fullmatch(e[k]) for k in set(e)-{"audience"}),"invalid binding")
    need(entries[0]["manifest_sha256"]!=entries[1]["manifest_sha256"],"duplicate projection")
    observation=invoke(bins/"syneqis-effect-check","--snapshot",args.snapshot,
        "--snapshot-sha256",args.snapshot_sha256,"--source-system",SCOPE["source_system"],
        "--tenant",SCOPE["tenant"],"--workspace",SCOPE["workspace"],"--request-sha256",args.request_sha256,
        "--sequence",str(args.sequence),"--tip-sha256",args.tip_sha256)
    need(observation["request_sha256"]==args.request_sha256 and observation["effect_count"]==1 and
         observation["state"]=="LOCAL_RECORD_WRITTEN" and observation["action_sha256"]==sha(action_bytes) and
         observation["effect_sha256"]==sha(action_bytes) and observation["evidence_sha256"]==[SOURCE_PIN],
         "release plan not consumed with the exact source")
    confirmed=publication(args,action_bytes,source_bytes)
    selected=next(e for e in entries if e["audience"]==args.audience)
    root=Path(args.release)
    check_inventory(root)
    policy=read(root/"disclosure.json")
    expected=read(root/"expected.json")
    manifest=read(root/"bundle/manifest.json")
    need(sha(policy)==selected["disclosure_sha256"] and sha(expected)==selected["expected_sha256"] and
         sha(manifest)==selected["manifest_sha256"],"release binding mismatch")
    m,p,e=load(manifest),load(policy),load(expected)
    allowed,required=profile(args.audience)
    need(p==allowed and e==required,"audience policy or expectation differs from independent profile")
    scope=dict(SCOPE,audience=args.audience)
    need(m["scope"]==e["scope"]==scope and p["audience"]==args.audience and
         m["expected_set_id"]==e["set_id"] and
         m["expected_set_digest"]=={"algorithm":"sha256","profile":"syneqis-wire-v1","hex":sha(expected)},
         "manifest scope or expectation mismatch")
    receipt=invoke(bins/"syneqis-verifier","verify-disclosure-v1","--bundle",root/"bundle",
        "--disclosure",root/"disclosure.json","--manifest-sha256",selected["manifest_sha256"])
    need(receipt["profile"]=="verify-disclosure-v1" and receipt["manifest_digest"]["hex"]==sha(manifest)
         and receipt["disclosure_digest"]["hex"]==sha(policy),"offline verifier disagrees")
    need(receipt["member_count"]==(3 if args.audience==AUDIENCES[0] else 1),"wrong member count")
    check_projection(root,source,m,args.audience)
    check_inventory(root)
    return {"schema":"syneqis-local-release-observation/v1","audience":args.audience,
        "request_sha256":args.request_sha256,"proposal_sha256":observation["proposal_sha256"],
        "verdict_sha256":observation["verdict_sha256"],"action_sha256":observation["action_sha256"],
        "ledger_tip_sha256":args.tip_sha256,"manifest_sha256":sha(manifest),
        "disclosure_sha256":sha(policy),"expected_sha256":sha(expected),
        "publication_sha256":args.publication_sha256,"publication_position":confirmed["publication_position"],
        "member_count":receipt["member_count"],"state":"CHECKED_LOCAL_PROJECTION"}
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ("snapshot","snapshot-sha256","plan","source-cut","request-sha256","tip-sha256","publication-sha256","release"):
        parser.add_argument("--"+key,required=True)
    parser.add_argument("--sequence",type=int,required=True)
    parser.add_argument("--audience",choices=AUDIENCES,required=True)
    try:
        result=check(parser.parse_args())
    except (ValueError,OSError,TypeError,KeyError,IndexError,RecursionError,OverflowError,StopIteration,sqlite3.Error,subprocess.SubprocessError) as error:
        print("Release observation refused:",error,file=sys.stderr)
        return 1
    print(json.dumps(result,sort_keys=True,separators=(",",":")))
    return 0
if __name__=="__main__":
    sys.exit(main())
