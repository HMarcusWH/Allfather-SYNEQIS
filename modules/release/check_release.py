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
import tempfile

AUDIENCES = ("review-full", "review-limited")
SCOPE = {"source_system":"fixture-source","tenant":"tenant-a","workspace":"lab-b"}
SOURCE_PIN = "4726c32eae1b09282e53dc3d5c0b2a95cba056cca5f07c76de27c009caefd43a"
HEX = re.compile(r"[0-9a-f]{64}")

# Independent T04 fixture oracle: exact per-audience expected inventory and raw bytes.
# Reproduce from the pinned source cut using tools/replay_n10_projection.py;
# do not learn these commitments from a submitted plan or export.
FROZEN_INVENTORIES = {
    "review-full": {
        "bundle/manifest.json": "e87fa2259e5407c6a593f5e7782adb45cc4c5c4045b7007d4cde7d240e4b04a6",
        "bundle/objects/85be165d/6614841094e08bb1ce9eb0f7c741d4b4cceb6e3ad6bc11b9c1a59492.json": "63f9efeaa57f7d734dd429434f19e8ca1f6b619d9fb65c0f42173567ef69eb67",
        "bundle/objects/86108bf0/d3fbe8ca21fc348ef3ea36c7977f563f445c7dfc3071e7bc24df6661.json": "823f51ee327aa6062e739d0b24ab54a16615454350824e7fab656763fe05fc07",
        "bundle/objects/8ae76919/e0e41db540082416219c8af05e8da1a6996a7e505790f2380c4bcec1.json": "07f6d57f623e9ced4bef444d4a72ac99e2ae0571d4f1477d918ada4dd69156aa",
        "disclosure.json": "866d5cf8061febfb40df8b2f7d8bbf892caaed7699b3d12444047959d14bc36e",
        "expected.json": "b842935499986d71df51880c00d35052de339ea262cda703ecfd38e610a57028"
    },
    "review-limited": {
        "bundle/manifest.json": "c1e1c5aa31163b826e286e1fa74621eed73d89ec8136f97bb54935bca86e83ec",
        "bundle/objects/8ae76919/e0e41db540082416219c8af05e8da1a6996a7e505790f2380c4bcec1.json": "efb13a67e66b2ff7f1ac780ce182746df200d291ef754a6db7f607df5e84f1cc",
        "disclosure.json": "cec006352661728fddbd5bec81118c6bba28b40cd1c14493d8cdfec3316b0ea2",
        "expected.json": "614c2f94bcd1bc420ece674f7a00f626ab33e4808a7f1be17123f40b750c870e"
    }
}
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
def read(path, limit=65536, *, dir_fd=None, single_link=False):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
    try:
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit, "invalid input size/type")
        need(not single_link or info.st_nlink == 1, "aliased audience member")
        with os.fdopen(os.dup(fd),"rb") as stream:
            raw=stream.read(limit+1)
        last=os.fstat(fd)
        need(len(raw)==info.st_size and (last.st_size,last.st_mtime_ns,last.st_ctime_ns,last.st_nlink)==
             (info.st_size,info.st_mtime_ns,info.st_ctime_ns,info.st_nlink) and
             os.path.samestat(last,os.stat(path,dir_fd=dir_fd,follow_symlinks=False)),"input changed")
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

def frozen_bindings(audience):
    inventory = FROZEN_INVENTORIES[audience]
    return {"audience": audience,
            "manifest_sha256": inventory["bundle/manifest.json"],
            "disclosure_sha256": inventory["disclosure.json"],
            "expected_sha256": inventory["expected.json"]}


def verify_frozen_bindings(entries):
    # Both audience commitments must match the independent fixture policy,
    # even if only one audience is being inspected.
    need(entries == [frozen_bindings(a) for a in AUDIENCES],
         "plan differs from independently frozen audience bindings")


def capture_audience(root, audience):
    # Preserve the frozen v1 entry point. Versioned callers must provide
    # their own independently reconstructed exact inventory.
    return capture_inventory(root, FROZEN_INVENTORIES[audience])


def capture_inventory(root, inventory):
    """Capture an exact independently expected tree, including directories.

    Root is an owner-selected path on a trusted local parent. Child traversal
    is descriptor-relative; reject links and all unexpected names. This is
    an observation of captured bytes, not a promise of future immutability.
    The inventory is independent fixture data, never a submitted manifest.
    """
    need(type(inventory) is dict and 0 < len(inventory) <= 64,
         "invalid independent audience inventory")
    tree = {}
    for path, digest in inventory.items():
        need(type(path) is str and type(digest) is str and HEX.fullmatch(digest),
             "invalid independent member commitment")
        branch = tree
        parts = path.split("/")
        need(len(path) <= 240 and len(parts) <= 24 and
             all(part not in ("", ".", "..") and len(part) <= 64 for part in parts),
             "invalid independent member path")
        for part in parts[:-1]:
            branch = branch.setdefault(part, {})
            need(type(branch) is dict, "conflicting independent directory")
        need(parts[-1] not in branch, "conflicting independent member")
        branch[parts[-1]] = None

    captured = {}
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC

    def stamp(fd):
        st = os.fstat(fd)
        return st.st_dev, st.st_ino, st.st_mtime_ns, st.st_ctime_ns

    def walk(fd, expected, prefix):
        before = stamp(fd)
        remaining = set(expected)
        # Stream directory entries; a surplus entry fails without collecting
        # an arbitrarily large untrusted directory listing.
        with os.scandir(fd) as entries:
            for entry in entries:
                name = entry.name
                need(name in remaining, "unexpected audience directory member")
                remaining.remove(name)
                path = prefix + name
                child = expected[name]
                if child is None:
                    raw = read(name, dir_fd=fd, single_link=True)
                    need(sha(raw) == inventory[path], "frozen audience member digest mismatch")
                    captured[path] = raw
                else:
                    child_fd = os.open(name, flags, dir_fd=fd)
                    try:
                        walk(child_fd, child, path + "/")
                    finally:
                        os.close(child_fd)
        need(not remaining, "missing audience directory member")
        need(stamp(fd) == before, "audience directory changed during capture")

    root_fd = os.open(root, flags)
    try:
        walk(root_fd, tree, "")
    finally:
        os.close(root_fd)
    need(set(captured) == set(inventory), "incomplete audience capture")
    return captured


def verify_captured_disclosure(binary, captured, manifest_pin):
    # The standalone verifier reads a private staging tree, not the original
    # mutable paths inspected above. Only captured checked bytes cross this
    # boundary. No undisclosed source bytes or sibling audience are staged.
    with tempfile.TemporaryDirectory(prefix="syneqis-release-check-") as directory:
        root = Path(directory)
        for name, raw in captured.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(raw)
        return invoke(binary, "verify-disclosure-v1", "--bundle", root / "bundle",
                      "--disclosure", root / "disclosure.json",
                      "--manifest-sha256", manifest_pin)


def check_projection(captured,source,manifest,audience):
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
        actual=captured["bundle/"+path.as_posix()]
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
        version = db.execute("PRAGMA user_version").fetchone()[0]
        need(db.execute("PRAGMA application_id").fetchone()[0]==0x53594e41 and
             version in (7, 8, 9, 10),"unsupported publication schema")
        actual = {row["name"] for row in db.execute("PRAGMA main.table_list")
                  if row["type"] == "table" and row["strict"] == 1}
        need({"release_reservations", "release_publications", "release_attempts"} <= actual,
             "unsupported publication tables")
        if version >= 8:
            need({"monitor_occurrences", "monitor_occurrence_attempts"} <= actual, "unsupported recurrence schema")
        if version >= 9:
            need({"adaptation_candidates", "adaptation_assessments", "adaptation_selections",
                  "adaptation_attempts"} <= actual, "unsupported adaptation schema")
        if version >= 10:
            need("briefing_recipient_events" in actual, "unsupported briefing receipt schema")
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
    verify_frozen_bindings(entries)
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
    captured=capture_audience(Path(args.release), args.audience)
    policy=captured["disclosure.json"]
    expected=captured["expected.json"]
    manifest=captured["bundle/manifest.json"]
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
    receipt=verify_captured_disclosure(bins/"syneqis-verifier", captured, selected["manifest_sha256"])
    need(receipt["profile"]=="verify-disclosure-v1" and receipt["manifest_digest"]["hex"]==sha(manifest)
         and receipt["disclosure_digest"]["hex"]==sha(policy),"offline verifier disagrees")
    need(receipt["member_count"]==(3 if args.audience==AUDIENCES[0] else 1),"wrong member count")
    check_projection(captured,source,m,args.audience)
    return {"schema":"syneqis-local-release-observation/v1","audience":args.audience,
        "request_sha256":args.request_sha256,"proposal_sha256":observation["proposal_sha256"],
        "verdict_sha256":observation["verdict_sha256"],"action_sha256":observation["action_sha256"],
        "ledger_tip_sha256":args.tip_sha256,"manifest_sha256":sha(manifest),
        "disclosure_sha256":sha(policy),"expected_sha256":sha(expected),
        "publication_sha256":args.publication_sha256,"publication_position":confirmed["publication_position"],
        "member_count":receipt["member_count"],"state":"CHECKED_LOCAL_PROJECTION",
        "inventory_status":"EXACT_FROZEN_FIXTURE_MATCH",
        "projection_status":"EXACT_FROZEN_FIXTURE_MATCH",
        "fixture_event_coverage":{"expected":3,"present":receipt["member_count"],
                                  "withheld":3-receipt["member_count"],"missing":0},
        "origin_trust":"NOT_ASSESSED","recipient_acknowledgement":"NOT_ASSESSED"}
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
