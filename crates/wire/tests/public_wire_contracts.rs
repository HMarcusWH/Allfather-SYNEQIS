use syneqis_wire::{
    Api43BE90E95A9E, ApiC3938B54D1E7, ApiFBD8261435E0, B01Ts, B02Php, Digest, DigestProfile,
    Envelope, Fault, FaultCode, FromCheckedWire, Limits, NativeRef, WireRead, WireV1,
};

const REFERENCE: &str = r#"{"kind":"REQUEST","native_id":"r-17","source_system":"demo","tenant":"north","version":"3","workspace":"desk"}"#;
const REORDERED: &str = r#"{
    "workspace": "desk", "version": "3", "tenant": "north",
    "source_system": "demo", "native_id": "r-17", "kind": "REQUEST"
}"#;
const MISSINGNESS: &str = r#"{
    "schema_version":"1.0", "profile":"b02-native-v1", "envelope_id":"missing-1",
    "source_ref":{"kind":"MISSINGNESS","native_id":"m-1","source_system":"demo","tenant":"north","version":"1","workspace":"desk"},
    "producer_release":"demo-1", "case_id":"case-1", "record_kind":"MISSINGNESS", "transport_class":"SYNTHETIC",
    "payload":{"expected_ref":{"kind":"REQUEST","native_id":"r-17","source_system":"demo","tenant":"north","version":"3","workspace":"desk"},"reason_code":"unavailable"},
    "links":[], "native_digest":null,
    "disclosed_digest":{"algorithm":"sha256","profile":"syneqis-wire-v1","hex":"fb83d4ba2e38d9e9e29f111a99c310d7c4c2e5e36f61a79b0d406f5eadad7e7b"},
    "limitations":[]
}"#;

fn limits() -> Limits {
    Limits {
        bundle_bytes: 8192,
        object_bytes: 4096,
        members: 16,
        depth: 12,
        string_bytes: 512,
        path_bytes: 192,
        array_items: 16,
        object_keys: 32,
        component_bytes: 64,
    }
}

fn accepted<T>(result: Result<T, Fault>) -> T {
    result.unwrap_or_else(|_| panic!("valid public example was rejected"))
}

fn read_ref(input: &str) -> NativeRef {
    accepted(NativeRef::try_from_wire(input.as_bytes(), &limits()))
}

fn hex(digest: &Digest) -> String {
    digest.sha256.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn checked_reference_has_stable_canonical_bytes_and_hash() {
    let reference = read_ref(REORDERED);
    assert_eq!(reference.canonical_wire_bytes(), REFERENCE.as_bytes());
    assert!(reference.same_identity(&read_ref(REFERENCE)));
    let digest = WireV1::digest_checked_wire(&reference);
    assert!(matches!(digest.profile, DigestProfile::Wire));
    // SHA-256 of the UTF-8 bytes in REFERENCE with no trailing newline.
    assert_eq!(
        hex(&digest),
        "9f1ec3545a4d0b775c4c7c80c20782514e721467641f408c1e58c869e352b2ea"
    );
}

#[test]
fn each_component_of_a_native_reference_contributes_to_identity() {
    let reference = read_ref(REFERENCE);
    for (old, new) in [
        ("\"demo\"", "\"other\""),
        ("\"north\"", "\"south\""),
        ("\"desk\"", "null"),
        ("\"REQUEST\"", "\"OUTCOME\""),
        ("\"r-17\"", "\"r-18\""),
        ("\"3\"", "\"4\""),
    ] {
        let changed = read_ref(&REFERENCE.replace(old, new));
        assert!(!reference.same_identity(&changed), "identity ignored {old}");
    }
}

#[test]
fn reference_rejects_duplicate_decoded_keys_and_missing_workspace() {
    let duplicate = REFERENCE.replace(r#""version":"3""#, r#""version":"3","vers\u0069on":"3""#);
    assert!(matches!(
        NativeRef::try_from_wire(duplicate.as_bytes(), &limits()),
        Err(Fault { code: FaultCode::Duplicate, .. })
    ));
    let incomplete = REFERENCE.replace(r#","workspace":"desk""#, "");
    assert!(matches!(
        NativeRef::try_from_wire(incomplete.as_bytes(), &limits()),
        Err(Fault { code: FaultCode::Shape, .. })
    ));
}

#[test]
fn matching_canonical_bytes_keep_their_distinct_digest_tags() {
    let input = br#"{"z":"c","a":2}"#;
    let sorted = br#"{"a":2,"z":"c"}"#;
    let ts = accepted(B01Ts::decode_native_json(input));
    let php = accepted(B02Php::decode_native_json(input));
    let wire = accepted(WireV1::parse_strict(input, &limits()));
    assert_eq!(accepted(B01Ts::canonicalize(&ts)), sorted);
    assert_eq!(accepted(B02Php::canonicalize(&php)), sorted);
    assert_eq!(accepted(WireV1::canonical_wire(&wire, &limits())), sorted);

    let raw_digest = WireV1::digest_bytes(sorted);
    let wire_digest = accepted(WireV1::digest_wire_value(&wire, &limits()));
    let ts_digest = accepted(B01Ts::canonical_digest(&ts));
    let php_digest = accepted(B02Php::canonical_digest(&php));
    assert!(matches!(raw_digest.profile, DigestProfile::Raw));
    assert!(matches!(wire_digest.profile, DigestProfile::Wire));
    assert!(matches!(ts_digest.profile, DigestProfile::NativeCanonical));
    assert!(matches!(php_digest.profile, DigestProfile::NativeCanonical));
    // SHA-256 of the compact ASCII object in sorted, independent of the profile tag.
    for digest in [raw_digest, wire_digest, ts_digest, php_digest] {
        assert_eq!(
            hex(&digest),
            "2fda24a16c1ec72553d646be10d7690e1d0a05c9b91fe2dd2eb0cac0ee6658ac"
        );
    }
}

#[test]
fn native_profiles_respect_their_distinct_unicode_key_order() {
    let input = br#"{"\ue000":"private-use","\ud83d\ude00":"face"}"#;
    let ts_order = "{\"\u{1f600}\":\"face\",\"\u{e000}\":\"private-use\"}";
    let php_order = "{\"\u{e000}\":\"private-use\",\"\u{1f600}\":\"face\"}";
    let ts = accepted(B01Ts::decode_native_json(input));
    let php = accepted(B02Php::decode_native_json(input));
    assert_eq!(accepted(B01Ts::canonicalize(&ts)), ts_order.as_bytes());
    assert_eq!(accepted(B02Php::canonicalize(&php)), php_order.as_bytes());
    assert_eq!(
        hex(&accepted(B01Ts::canonical_digest(&ts))),
        "bbe942fed4259cbf9100ff2f14d228a27357607645a2dfb8d17873105632e799"
    );
    assert_eq!(
        hex(&accepted(B02Php::canonical_digest(&php))),
        "bb3c08888c94fb7069b5d2909cf452b04b21313eb290a7e1ce86face0a264e63"
    );
}

#[test]
fn native_chain_binds_predecessor_and_nul_separator() {
    let ts = accepted(B01Ts::decode_native_json(br#"{"z":"c","a":2}"#));
    let chain = accepted(B01Ts::chain_digest("entry-1", &ts));
    assert!(matches!(chain.profile, DigestProfile::NativeChain));
    // SHA-256 over b"entry-1", one zero byte and the canonical TypeScript JSON.
    assert_eq!(
        hex(&chain),
        "9e77ed39ec798ca7ea98866e27855a322de64368c71f3166b0322e0e8bcce189"
    );
    assert_ne!(chain.sha256, accepted(B01Ts::chain_digest("entry-2", &ts)).sha256);
}

#[test]
fn envelope_requires_its_source_reference_to_have_the_declared_kind() {
    accepted(Envelope::try_from_wire(MISSINGNESS.as_bytes(), &limits()));
    let wrong_kind = MISSINGNESS.replace(r#""kind":"MISSINGNESS""#, r#""kind":"REQUEST""#);
    assert!(matches!(
        Envelope::try_from_wire(wrong_kind.as_bytes(), &limits()),
        Err(Fault { code: FaultCode::Shape, .. })
    ));
}

#[test]
fn envelope_rejects_a_raw_digest_in_the_disclosed_wire_slot() {
    accepted(Envelope::try_from_wire(MISSINGNESS.as_bytes(), &limits()));
    let wrong_profile = MISSINGNESS.replace("syneqis-wire-v1", "sha256-raw-v1");
    assert!(matches!(
        Envelope::try_from_wire(wrong_profile.as_bytes(), &limits()),
        Err(Fault { code: FaultCode::Shape, .. })
    ));
}
