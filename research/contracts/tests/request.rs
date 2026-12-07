use std::collections::BTreeMap;
use syneqis_research_contracts::{compare, Error, Hash, ResearchRequest, Submission, TrustPins};
use syneqis_wire::{Api43BE90E95A9E, Limits, WireV1};

fn limits() -> Limits {
    Limits {
        bundle_bytes: 65536,
        object_bytes: 8192,
        members: 32,
        depth: 16,
        string_bytes: 1024,
        path_bytes: 240,
        array_items: 128,
        object_keys: 48,
        component_bytes: 64,
    }
}
fn descriptor(content: &[u8], kind: &str, blobs: &mut BTreeMap<Hash, Vec<u8>>) -> String {
    let hash = WireV1::digest_bytes(content).sha256;
    blobs.insert(hash, content.to_owned());
    let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        r#"{{"digest":{{"algorithm":"sha256","hex":"{hex}","profile":"sha256-raw-v1"}},"format":"{kind}","revision":"1","source":"example"}}"#
    )
}
fn fixture() -> (String, BTreeMap<Hash, Vec<u8>>) {
    let mut blobs = BTreeMap::new();
    let target = descriptor(b"counter", "text", &mut blobs);
    let input = descriptor(b"{}", "json", &mut blobs);
    let model = descriptor(b"model", "text", &mut blobs);
    let policy = format!(
        r#"{{"assumptions":[],"declared_input":{input},"model":{model},"operation_revision":"r1","type":"r00.policy.v1"}}"#
    );
    let policy = descriptor(policy.as_bytes(), "r00.policy.v1", &mut blobs);
    let request = format!(
        r#"{{"type":"r00.request.v1","service":"count","operation":"count.objects","revision":"v1","target":{target},"input":{input},"policy":{policy},"budget":{{"steps":0,"wall_ms":1,"memory_bytes":64,"output_bytes":16}}}}"#
    );
    (request, blobs)
}
#[test]
fn native_request_projects_verified_pins_and_a_stable_identity() {
    let (request, blobs) = fixture();
    let (decoded, digest) =
        ResearchRequest::from_wire(request.as_bytes(), &blobs, &limits()).unwrap();
    assert_eq!(decoded.budget.steps, 0);
    assert_eq!(decoded.model.source, "example");
    assert_eq!(decoded.operation_revision, "r1");
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        hex,
        "2ded7c6213f5cb412339f8b5211139db502455f3965adcf929087a0c7af91535"
    );
    let (_, reformatted) =
        ResearchRequest::from_wire(format!(" \n{}\n", request).as_bytes(), &blobs, &limits())
            .unwrap();
    assert_eq!(digest, reformatted);
}
#[test]
fn refuses_missing_payloads_wrong_bytes_and_invalid_budgets() {
    let (request, mut blobs) = fixture();
    for replacement in [
        "\"wall_ms\":0",
        "\"wall_ms\":-1",
        "\"wall_ms\":9007199254740992",
    ] {
        assert!(ResearchRequest::from_wire(
            request.replace("\"wall_ms\":1", replacement).as_bytes(),
            &blobs,
            &limits()
        )
        .is_err());
    }
    let key = WireV1::digest_bytes(b"model").sha256;
    blobs.remove(&key);
    assert_eq!(
        ResearchRequest::from_wire(request.as_bytes(), &blobs, &limits()).unwrap_err(),
        Error::MissingBytes
    );
    blobs.insert(key, b"swapped".to_vec());
    assert_eq!(
        ResearchRequest::from_wire(request.as_bytes(), &blobs, &limits()).unwrap_err(),
        Error::Binding
    );
}
#[test]
fn operator_pins_are_checked_before_candidate_bindings() {
    let blobs = BTreeMap::new();
    let candidate = Submission {
        request: b"{}",
        catalogue: b"{}",
        report: b"{}",
        result: b"{}",
        receipt: b"{}",
        payloads: &blobs,
    };
    let mut pins = TrustPins {
        catalogue_wire: [1; 32],
        report_raw: [2; 32],
    };
    assert_eq!(
        compare(&candidate, &pins, &limits()).unwrap_err(),
        Error::Catalogue
    );
    pins.catalogue_wire = WireV1::digest_bytes(b"{}").sha256;
    assert_eq!(
        compare(&candidate, &pins, &limits()).unwrap_err(),
        Error::Checker
    );
    let mut cap = limits();
    cap.object_bytes = 1;
    assert_eq!(compare(&candidate, &pins, &cap).unwrap_err(), Error::Limit);
}
