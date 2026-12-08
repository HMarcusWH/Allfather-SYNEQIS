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
def load(raw):
    obj = json.loads(raw, object_pairs_hook=pairs)
    need(json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")==raw,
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
             (info.st_size,info.st_mtime_ns,info.st_ctime_ns,info.st_nlink),"input changed")
        return raw
    finally:
        os.close(fd)
def invoke(binary,*args):
    reply=subprocess.run([binary,*args],capture_output=True,timeout=30,check=True)
    need(len(reply.stdout)<=65536,"oversized verifier output")
    return json.loads(reply.stdout,object_pairs_hook=pairs)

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
    """Capture only the exact independently expected tree, including directories.

    Root is an owner-selected path on a trusted local parent. Child traversal
    is descriptor-relative; reject links and all unexpected names. This is
    an observation of captured bytes, not a promise of future immutability.
    """
    inventory = FROZEN_INVENTORIES[audience]
    tree = {}
    for path in inventory:
        branch = tree
        parts = path.split("/")
        for part in parts[:-1]:
            branch = branch.setdefault(part, {})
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
    verify_frozen_bindings(entries)
    observation=invoke(bins/"syneqis-effect-check","--snapshot",args.snapshot,
        "--snapshot-sha256",args.snapshot_sha256,"--source-system",SCOPE["source_system"],
        "--tenant",SCOPE["tenant"],"--workspace",SCOPE["workspace"],"--request-sha256",args.request_sha256,
        "--sequence",str(args.sequence),"--tip-sha256",args.tip_sha256)
    need(observation["request_sha256"]==args.request_sha256 and observation["effect_count"]==1 and
         observation["state"]=="LOCAL_RECORD_WRITTEN" and observation["action_sha256"]==sha(action_bytes) and
         observation["effect_sha256"]==sha(action_bytes) and observation["evidence_sha256"]==[SOURCE_PIN],
         "release plan not consumed with the exact source")
    selected=next(e for e in entries if e["audience"]==args.audience)
    captured=capture_audience(Path(args.release), args.audience)
    policy=captured["disclosure.json"]
    expected=captured["expected.json"]
    manifest=captured["bundle/manifest.json"]
    need(sha(policy)==selected["disclosure_sha256"] and sha(expected)==selected["expected_sha256"] and
         sha(manifest)==selected["manifest_sha256"],"release binding mismatch")
    m,p,e=load(manifest),load(policy),load(expected)
    scope=dict(SCOPE,audience=args.audience)
    need(m["scope"]==e["scope"]==scope and p["audience"]==args.audience and
         m["expected_set_id"]==e["set_id"] and
         m["expected_set_digest"]=={"algorithm":"sha256","profile":"syneqis-wire-v1","hex":sha(expected)},
         "manifest scope or expectation mismatch")
    receipt=verify_captured_disclosure(bins/"syneqis-verifier", captured, selected["manifest_sha256"])
    need(receipt["profile"]=="verify-disclosure-v1" and receipt["manifest_digest"]["hex"]==sha(manifest)
         and receipt["disclosure_digest"]["hex"]==sha(policy),"offline verifier disagrees")
    need(receipt["member_count"]==(3 if args.audience==AUDIENCES[0] else 1),"wrong member count")
    return {"schema":"syneqis-local-release-observation/v1","audience":args.audience,
        "request_sha256":args.request_sha256,"proposal_sha256":observation["proposal_sha256"],
        "verdict_sha256":observation["verdict_sha256"],"action_sha256":observation["action_sha256"],
        "ledger_tip_sha256":args.tip_sha256,"manifest_sha256":sha(manifest),
        "disclosure_sha256":sha(policy),"expected_sha256":sha(expected),
        "member_count":receipt["member_count"],"state":"CHECKED_LOCAL_PROJECTION",
        "inventory_status":"EXACT_FROZEN_FIXTURE_MATCH",
        "projection_status":"EXACT_FROZEN_FIXTURE_MATCH",
        "fixture_event_coverage":{"expected":3,"present":receipt["member_count"],
                                  "withheld":3-receipt["member_count"],"missing":0},
        "origin_trust":"NOT_ASSESSED","recipient_acknowledgement":"NOT_ASSESSED"}
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ("snapshot","snapshot-sha256","plan","request-sha256","tip-sha256","release"):
        parser.add_argument("--"+key,required=True)
    parser.add_argument("--sequence",type=int,required=True)
    parser.add_argument("--audience",choices=AUDIENCES,required=True)
    try:
        result=check(parser.parse_args())
    except (ValueError,OSError,TypeError,KeyError,StopIteration,RecursionError,subprocess.SubprocessError) as error:
        print("Release observation refused:",error,file=sys.stderr)
        return 1
    print(json.dumps(result,sort_keys=True,separators=(",",":")))
    return 0
if __name__=="__main__":
    sys.exit(main())
