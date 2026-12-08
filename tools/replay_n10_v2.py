"""Independent fixed T04 source correction and audience projection reference.

Uses the original public cut and the explicit corrected native input, not
candidate stdout. Source limitation normalization is part of the existing
disclosure boundary. This does not infer a new execution or supersession.
"""
import copy
import json
from replay_n10_projection import SOURCE_PIN,SCOPE,encode,sha,digest,gap,expected_files
from check_n10_intake import policy as original_verifier_policy,expected_receipt as original_receipt,trust as original_trust

CORRECTED_PIN="ebeae3593cee899355f92ee2795311a767d02c943f5f96a5a37564cd058ca8cf"
CORRECTION_TIME="2030-01-02T09:30:30.000Z"
CLOCK="2030-01-02T09:31:30.000Z"
AUDIENCES=("review-full","review-limited")
PINS={
    "review-full":("4dc7dad002001632675413a4cdf930948bc49dfa1bba98ddfc75c3b85f22fbb8",
        "124be078ba22b3117d25e559486b0d551b6366ba774e807bc8f37b9efa067e79",
        "866d5cf8061febfb40df8b2f7d8bbf892caaed7699b3d12444047959d14bc36e",
        "9c9e8844af3c71af88fe8a3b3b9bad07f6befb23afbdf448a1b35c499bc301ec"),
    "review-limited":("01df1f0176267832063a3a09bd02625d56ca08c5e286e277f74c6ba5b027f5db",
        "79b04ab8385a508e4b6f4f78bab8fefcca8322fe524a5883efb9529733e07ef4",
        "cec006352661728fddbd5bec81118c6bba28b40cd1c14493d8cdfec3316b0ea2",
        "ea128ff13425cd8c67f0cd2a1199a2fbe3174c7347f745bb373deeb9d8674d73"),
}
def ref(kind,native_id):
    return dict(SCOPE,kind=kind,native_id=native_id,version="2")

REFS=[ref("REQUEST","RQ-017"),ref("CHECKPOINT","CK-1"),ref("OUTCOME","OUT-1")]

def require(ok,reason):
    if not ok: raise ValueError(reason)

def correct(original):
    require(sha(original)==SOURCE_PIN,"wrong original cut")
    cut=json.loads(original)
    incoming={"arguments":{"fixture_id":"OBJ-17"},"configuration":"cfg-a",
        "operation":"read-fixture","principal":"OP-1","prompt":"prompt-a",
        "request_id":"RQ-017","tenant":"tenant-a","workspace":"lab-b"}
    require(digest(encode(incoming),"b02-native-v1")==cut["records"][0]["native_digest"],
            "original request preimage differs")
    require(digest(encode("cfg-a"),"b02-native-v1")==cut["records"][0]["payload"]["configuration_digest"],
            "original configuration preimage differs")
    incoming["configuration"]="cfg-b"
    native=digest(encode(incoming),"b02-native-v1")
    for i,record in enumerate(cut["records"]):
        prior=record["source_ref"]
        record["source_ref"]=REFS[i]
        record["position"]=str(i+4)
        record["envelope_id"]="fixture-"+sha(encode(REFS[i]))
        record["native_digest"]=native
        record["payload"]["request_ref"]=REFS[0]
        if i==0:
            record["payload"]["request_digest"]=native
            record["payload"]["configuration_digest"]=digest(encode("cfg-b"),"b02-native-v1")
        record["links"]=[] if i==0 else [REFS[i-1]]
        record["limitations"]=[gap("SYNTHETIC_SOURCE_CORRECTION",prior,
            "Recorded source correction at 2030-01-02T09:30:30.000Z; original refusal retained; no new execution.")]
        record["disclosed_digest"]=digest(encode(record["payload"]))
    cut["streams"][0].update(start="4",end="6")
    del cut["snapshot_id"]
    cut["snapshot_id"]="snapshot-"+sha(encode(cut))
    raw=encode(cut)
    require(sha(raw)==CORRECTED_PIN,"corrected source reference differs")
    return raw

def projection(original,audience):
    corrected=correct(original)
    cut=json.loads(corrected)
    earlier=expected_files(original,audience)
    policy=json.loads(earlier["disclosure.json"])
    allowed=policy["allowed_fields"]
    expected=json.loads(earlier["expected.json"])
    expected.update(set_id="n10-"+audience+"-v2",version="2",freeze_time=CORRECTION_TIME)
    expected["case_specs"][0].update(request_ref=REFS[0],required_event_refs=REFS)
    files={"disclosure.json":earlier["disclosure.json"],"expected.json":encode(expected)}
    members,omissions,transforms=[],[],[]
    for record in copy.deepcopy(cut["records"]):
        kind,ident=record["record_kind"],record["source_ref"]
        if kind not in allowed:
            omissions.append(gap("WITHHELD_KIND",ident,"Record kind withheld by disclosure policy."))
            continue
        # The existing disclosure boundary strips arbitrary source limitation
        # text but retains the same-scope predecessor reference.
        record["limitations"]=[gap("SOURCE_LIMITATION",item["reference"],"Source limitation retained.")
                               for item in record["limitations"]]
        withheld=sorted(set(record["payload"])-set(allowed[kind]))
        ref_pin=sha(encode(ident))
        member="objects/"+ref_pin[:8]+"/"+ref_pin[8:]+".json"
        for field in withheld:
            record["payload"][field]={"state":"WITHHELD","reason_code":"POLICY_FIELD"}
        record["disclosed_digest"]=digest(encode(record["payload"]))
        if withheld:
            record["limitations"].append(gap("WITHHELD_FIELD",ident,"Fields withheld by disclosure policy."))
            transforms.append({"transform_id":"projection-"+ref_pin,"version":"1",
                "original_digest":None,"disclosed_digest":record["disclosed_digest"],
                "withheld_field_ids":withheld,"limit":"Withheld values were not recomputed."})
        raw=encode(record);files["bundle/"+member]=raw
        members.append({"path":member,"identity":ident,"byte_count":len(raw),
            "digest":digest(raw,"sha256-raw-v1")})
    manifest={"schema_version":"1.0","wire_profile":"syneqis-wire-v1","exporter_release":"syneqis-d0-export-2.4",
        "producer_release":cut["producer_release"],"snapshot_id":cut["snapshot_id"],
        "scope":dict(SCOPE,audience=audience),"streams":cut["streams"],"expected_set_id":expected["set_id"],
        "expected_set_digest":digest(files["expected.json"]),"members":sorted(members,key=lambda m:m["path"]),
        "omissions":sorted(omissions,key=encode),"transforms":transforms,"policy_digest":digest(files["disclosure.json"])}
    manifest["bundle_id"]="bundle-"+sha(encode(manifest))
    files["bundle/manifest.json"]=encode(manifest)
    verifier=original_verifier_policy(audience)
    verifier.update(policy_id="n10-t04-"+audience+"-v2",version="2",
        registered_conditions=["N10_T04_AUDIENCE_V2"],required_link={"from":REFS[1],"to":REFS[0]},
        freeze_clock=CLOCK)
    verifier_bytes=encode(verifier)
    require(tuple(sha(files[n]) for n in ("bundle/manifest.json","expected.json","disclosure.json"))+
        (sha(verifier_bytes),)==PINS[audience],"independent v2 audience commitments differ")
    return files,verifier

def trust(audience):
    value=original_trust(audience)
    m,e,_,p=PINS[audience]
    value.update(trust_id=value["trust_id"]+"-v2",
        package_digest=pin_value(m),expected_set_digest=pin_value(e),policy_digest=pin_value(p))
    return value

def pin_value(pin):
    return {"algorithm":"sha256","profile":"syneqis-wire-v1","hex":pin}

def receipt(audience,handoff):
    # Reuse the frozen v1 status/gap expectations; only exact versioned
    # identities, pins, observation clock and explicit residual differ.
    def versioned(value):
        if isinstance(value,list):return [versioned(x) for x in value]
        if isinstance(value,dict):
            result={k:versioned(v) for k,v in value.items()}
            if set(result)=={"source_system","tenant","workspace","kind","native_id","version"}:
                result["version"]="2"
            return result
        return value
    value=versioned(original_receipt(audience,original_trust(audience) if handoff else None))
    m,e,_,p=PINS[audience]
    value.update(bundle_digest=pin_value(m),expected_set_digest=pin_value(e),policy_digest=pin_value(p),
        trust_digest=None if handoff is None else digest(encode(handoff)),observation_time=CLOCK)
    value["limits"][0]["detail"]="Fixed corrected T04 source revision only; no new execution, supersession, native preimage, partner receipt or assessment established."
    del value["receipt_id"]
    value["receipt_id"]="vr-"+sha(encode(value))
    return value
