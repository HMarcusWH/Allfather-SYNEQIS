#!/usr/bin/env python3
"""Independent owner-side check of one exact synthetic audience release."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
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
def load(raw):
    obj = json.loads(raw, object_pairs_hook=pairs)
    need(json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")==raw,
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
             (info.st_size,info.st_mtime_ns,info.st_ctime_ns),"input changed")
        return raw
    finally:
        os.close(fd)
def invoke(binary,*args):
    reply=subprocess.run([binary,*args],capture_output=True,timeout=30,check=True)
    need(len(reply.stdout)<=65536,"oversized verifier output")
    return json.loads(reply.stdout,object_pairs_hook=pairs)
def check(args):
    bins=Path(__file__).resolve().parent
    for value in (args.snapshot_sha256,args.request_sha256,args.tip_sha256):
        need(HEX.fullmatch(value),"invalid independent pin")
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
    selected=next(e for e in entries if e["audience"]==args.audience)
    root=Path(args.release)
    policy=read(root/"disclosure.json")
    expected=read(root/"expected.json")
    manifest=read(root/"bundle/manifest.json")
    need(sha(policy)==selected["disclosure_sha256"] and sha(expected)==selected["expected_sha256"] and
         sha(manifest)==selected["manifest_sha256"],"release binding mismatch")
    m,p,e=load(manifest),load(policy),load(expected)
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
    return {"schema":"syneqis-local-release-observation/v1","audience":args.audience,
        "request_sha256":args.request_sha256,"proposal_sha256":observation["proposal_sha256"],
        "verdict_sha256":observation["verdict_sha256"],"action_sha256":observation["action_sha256"],
        "ledger_tip_sha256":args.tip_sha256,"manifest_sha256":sha(manifest),
        "disclosure_sha256":sha(policy),"expected_sha256":sha(expected),
        "member_count":receipt["member_count"],"state":"CHECKED_LOCAL_PROJECTION"}
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ("snapshot","snapshot-sha256","plan","request-sha256","tip-sha256","release"):
        parser.add_argument("--"+key,required=True)
    parser.add_argument("--sequence",type=int,required=True)
    parser.add_argument("--audience",choices=AUDIENCES,required=True)
    try:
        result=check(parser.parse_args())
    except (ValueError,OSError,TypeError,KeyError,StopIteration,subprocess.SubprocessError) as error:
        print("Release observation refused:",error,file=sys.stderr)
        return 1
    print(json.dumps(result,sort_keys=True,separators=(",",":")))
    return 0
if __name__=="__main__":
    sys.exit(main())
