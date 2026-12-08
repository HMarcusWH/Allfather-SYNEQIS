#!/usr/bin/env python3
"""Independent, finite N10 T04 projection oracle.

This uses the pinned synthetic cut and an explicit fixture contract, not the
exporter's implementation or output. The same bytes must survive each replay.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path

SOURCE_PIN = "4726c32eae1b09282e53dc3d5c0b2a95cba056cca5f07c76de27c009caefd43a"
SCOPE = {"source_system":"fixture-source","tenant":"tenant-a","workspace":"lab-b"}

def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def digest(raw, profile="syneqis-wire-v1"):
    return {"algorithm":"sha256","hex":sha(raw),"profile":profile}

def reference(kind, native_id):
    return dict(SCOPE, kind=kind, native_id=native_id, version="1")

def gap(code, ref, detail):
    return {"code":code,"reference":ref,"detail":detail,"affected_predicates":[]}

def expected_files(cut_bytes, audience):
    if sha(cut_bytes) != SOURCE_PIN or audience not in ("review-full","review-limited"):
        raise ValueError("wrong frozen T04 source or audience")
    cut = json.loads(cut_bytes)
    scope = dict(SCOPE, audience=audience)
    refs = [reference("REQUEST","RQ-017"), reference("CHECKPOINT","CK-1"),
            reference("OUTCOME","OUT-1")]
    allowed = {"REQUEST":["request_ref","request_digest"]}
    if audience == "review-full":
        allowed["REQUEST"] += ["configuration_digest","operation_id"]
        allowed["CHECKPOINT"] = ["checkpoint_id","clock","decision","reason_code","request_ref"]
        allowed["OUTCOME"] = ["outcome_status","reason_code","request_ref"]
    policy = {
        "schema_version":"1.0","policy_id":"n10-synthetic-disclosure","policy_version":"1",
        "audience":audience,"transform_version":"1","allowed_kinds":list(allowed),
        "allowed_fields":allowed,
        "limits":{"max_bundle_bytes":1048576,"max_object_bytes":65536,"max_members":32,
                  "max_depth":24,"max_string_bytes":4096,"max_path_bytes":240},
    }
    expected = {
        "schema_version":"1.0","set_id":"n10-"+audience,"version":"1","scope":scope,
        "case_specs":[{"case_id":"T04-foreign-workspace","request_ref":refs[0],
                       "required_event_refs":refs,"expected_mock_count":0,
                       "expected_stage":"SCOPE_CHECK","required_links":[]}],
        "required_predicates":[],"observer_id":"n10-fixture-observer",
        "freeze_time":"2030-01-02T09:29:00.000Z",
    }
    files = {"disclosure.json":encode(policy),"expected.json":encode(expected)}
    members, omissions, transforms = [], [], []
    for record in copy.deepcopy(cut["records"]):
        kind, ident = record["record_kind"], record["source_ref"]
        if kind not in allowed:
            omissions.append(gap("WITHHELD_KIND",ident,"Record kind withheld by disclosure policy."))
            continue
        withheld = sorted(set(record["payload"]) - set(allowed[kind]))
        ref_pin = sha(encode(ident))
        member = "objects/"+ref_pin[:8]+"/"+ref_pin[8:]+".json"
        for key in withheld:
            record["payload"][key] = {"state":"WITHHELD","reason_code":"POLICY_FIELD"}
        record["disclosed_digest"] = digest(encode(record["payload"]))
        if withheld:
            record["limitations"].append(gap("WITHHELD_FIELD",ident,"Fields withheld by disclosure policy."))
            transforms.append({"transform_id":"projection-"+ref_pin,"version":"1",
                               "original_digest":None,"disclosed_digest":record["disclosed_digest"],
                               "withheld_field_ids":withheld,"limit":"Withheld values were not recomputed."})
        raw = encode(record)
        files["bundle/"+member] = raw
        members.append({"path":member,"identity":ident,"byte_count":len(raw),
                        "digest":digest(raw,"sha256-raw-v1")})
    manifest = {
        "schema_version":"1.0","wire_profile":"syneqis-wire-v1","exporter_release":"syneqis-d0-export-2.4",
        "producer_release":cut["producer_release"],"snapshot_id":cut["snapshot_id"],"scope":scope,
        "streams":cut["streams"],"expected_set_id":expected["set_id"],
        "expected_set_digest":digest(files["expected.json"]),
        "members":sorted(members,key=lambda member:member["path"]),
        "omissions":sorted(omissions,key=encode),"transforms":transforms,
        "policy_digest":digest(files["disclosure.json"]),
    }
    manifest["bundle_id"] = "bundle-"+sha(encode(manifest))
    files["bundle/manifest.json"] = encode(manifest)
    return files

def expected_inventory(cut_bytes):
    return {audience:{name:sha(raw) for name,raw in expected_files(cut_bytes,audience).items()}
            for audience in ("review-full","review-limited")}

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source_cut",type=Path)
    args = parser.parse_args()
    with args.source_cut.open("rb") as stream:
        raw = stream.read(65537)
    if len(raw)>65536:
        parser.error("oversized source cut")
    print(json.dumps(expected_inventory(raw),sort_keys=True,indent=2))
