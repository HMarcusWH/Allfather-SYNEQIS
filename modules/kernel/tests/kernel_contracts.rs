use syneqis_kernel::{
    ActionClass, FromCheckedWire, MissionId, NativeDigest, NativeProfile, NativeReceiver,
    NativeRef, PolicyVersion, ProductScope, RawDigest, SourceSystemId, TenantId, Timestamp,
    ValidatedText, WireDigest, WireRead, WorkspaceId,
};
use syneqis_wire::{Fault, FaultCode, Limits, Outcome};

fn accepted<T>(result: Outcome<T>) -> T {
    result.unwrap_or_else(|_| panic!("valid input rejected"))
}

fn limits() -> Limits {
    Limits {
        bundle_bytes: 16384,
        object_bytes: 8192,
        members: 16,
        depth: 16,
        string_bytes: 2048,
        path_bytes: 160,
        array_items: 24,
        object_keys: 32,
        component_bytes: 64,
    }
}

#[test]
fn old_ids_are_opaque_and_new_ids_match_the_donor_uuid_scheme() {
    assert_eq!(
        accepted(MissionId::parse("mission-123")).as_str(),
        "mission-123"
    );
    assert!(MissionId::from_loopia_uuid("mission-123").is_err());
    let exact = "12345678-abcd-4000-a000-000000000001";
    assert_eq!(accepted(MissionId::from_loopia_uuid(exact)).as_str(), exact);
    for wrong in [
        exact.to_uppercase(),
        exact.replace("-4000", "-5000"),
        exact.replace("-a000", "-7000"),
        exact.replace("-", ""),
    ] {
        assert!(MissionId::from_loopia_uuid(&wrong).is_err());
    }
    let first = MissionId::new_v4().unwrap();
    let second = MissionId::new_v4().unwrap();
    assert_ne!(first, second);
    assert_eq!(first, accepted(MissionId::from_loopia_uuid(first.as_str())));
    assert_eq!(accepted(PolicyVersion::parse("001.0")).as_str(), "001.0");
}

#[test]
fn checked_reference_matches_authored_scope_and_retains_opaque_legacy_fields() {
    let mut scope = ProductScope {
        source_system: accepted(SourceSystemId::parse("demo")),
        tenant: accepted(TenantId::parse("north")),
        workspace: Some(accepted(WorkspaceId::parse("desk"))),
    };
    let stored = br#"{"version":"3","workspace":"desk","native_id":"r-17","kind":"REQUEST","tenant":"north","source_system":"demo"}"#;
    let reference = accepted(NativeRef::try_from_wire(stored, &limits()));
    let authored = accepted(scope.record_ref("REQUEST", "r-17", "3", &limits()));
    assert!(reference.same_identity(&authored));
    assert_eq!(WireDigest::of(&reference), WireDigest::of(&authored));
    assert_eq!(
        WireDigest::of(&authored),
        accepted(WireDigest::from_json(stored, &limits()))
    );
    assert_ne!(
        RawDigest::of(stored).as_bytes(),
        WireDigest::of(&authored).as_bytes()
    );

    scope.workspace = None;
    let tenant_wide = accepted(scope.record_ref("REQUEST", "r-17", "3", &limits()));
    assert!(!reference.same_identity(&tenant_wide));
    assert!(matches!(
        scope.record_ref("MISSION", "r-17", "3", &limits()),
        Err(Fault {
            code: FaultCode::Shape,
            ..
        })
    ));
    let opaque = r#"{"kind":"REQUEST","native_id":"résumé / 1","source_system":"old system","tenant":"delta","version":"0003","workspace":null}"#;
    let legacy = accepted(NativeRef::try_from_wire(opaque.as_bytes(), &limits()));
    assert_eq!(opaque.as_bytes(), legacy.canonical_wire_bytes());
}

#[test]
fn timestamps_round_trip_exactly_and_refuse_lossy_inputs() {
    let instant = "2024-02-29T23:59:58.072Z";
    let timestamp = accepted(Timestamp::try_from_text(instant));
    assert_eq!(timestamp.as_str(), instant);
    for invalid in [
        "2023-02-29T23:59:58.072Z",
        "2024-02-29T23:59:58Z",
        "2024-02-29T23:59:58.072+00:00",
    ] {
        assert!(matches!(
            Timestamp::try_from_text(invalid),
            Err(Fault {
                code: FaultCode::Shape,
                ..
            })
        ));
    }
}

#[test]
fn refused_or_unknown_action_classes_have_no_rank() {
    let classes = [
        "OBSERVE",
        "ANALYZE",
        "RELEASE_INTELLIGENCE",
        "PREPARE_EXTERNAL_ACTION",
        "EXECUTE_CONSEQUENTIAL_ACTION",
    ];
    for (i, requested) in classes.iter().enumerate() {
        for (j, ceiling) in classes.iter().enumerate() {
            assert_eq!(
                accepted(ActionClass::parse(requested)) <= accepted(ActionClass::parse(ceiling)),
                i <= j
            );
        }
    }
    for invalid in ["FORBIDDEN", "observe", "", "UNREGISTERED"] {
        assert!(ActionClass::parse(invalid).is_err());
    }
}

fn expect_native(digest: NativeDigest, hex: &str) {
    let stored = accepted(NativeDigest::from_hex(digest.profile(), hex));
    assert!(accepted(stored.matches(&digest)));
}

#[test]
fn canonicalization_preserves_both_native_receivers_and_rejects_profile_mixing() {
    use NativeReceiver::{B01TypeScript as Ts, B02Php as Php};
    let json = br#"{"z":[3,{"y":"two","x":1}],"a":true}"#;
    let canonical = br#"{"a":true,"z":[3,{"x":1,"y":"two"}]}"#;
    let ts = accepted(Ts.canonical_digest(json));
    let php = accepted(Php.canonical_digest(json));
    for receiver in [Ts, Php] {
        assert_eq!(accepted(receiver.canonical_bytes(json)), canonical);
        expect_native(
            accepted(receiver.canonical_digest(json)),
            "e4f3a7d62bdd379a03aedb95244f36f3b1ecf672401e643e4030a757dd9e7747",
        );
    }
    assert_eq!(ts.as_bytes(), php.as_bytes());
    assert!(matches!(
        ts.matches(&php),
        Err(Fault {
            code: FaultCode::Unsupported,
            ..
        })
    ));
    let large = b"10000000000000001";
    expect_native(
        accepted(Ts.canonical_digest(large)),
        "139eb393675707818651f879828a526159209ca3ad3b2f94f9f8ec8c4fb5e610",
    );
    expect_native(
        accepted(Php.canonical_digest(large)),
        "86852d7e54f5f718146fc0941a7ddb658e6d7fbb5c68e897cef2c4e46df7e214",
    );
    assert!(matches!(
        WireDigest::from_json(large, &limits()),
        Err(Fault {
            code: FaultCode::OutOfRange,
            ..
        })
    ));
}

#[test]
fn typed_chains_extend_the_persisted_ascii_hex_and_keep_the_original_receiver() {
    use NativeReceiver::{B01TypeScript as Ts, B02Php as Php};
    let first = br#"{"a":1}"#;
    let next = br#"{"a":2}"#;
    let genesis = "c7261463ebd776f4650b6d0fe942d9cc38c925d90f77d440ab6df8d5dd258c5f";
    for receiver in [Ts, Php] {
        let chain = accepted(receiver.chain(None, first));
        expect_native(chain, genesis);
        let stored = accepted(NativeDigest::from_hex(
            NativeProfile::Chain(receiver),
            genesis,
        ));
        expect_native(
            accepted(receiver.chain(Some(&stored), next)),
            "5eb9bdd9f207ec12c83d36b375c17e67edae2b1d9e7ea777a539e0eb117f34f8",
        );
        expect_native(
            accepted(receiver.replay_chain("prior\x000", first)),
            "660e9d681dc2a201b4cd760ec75308c7e4ea0b0904fd7151cf41e4a0838de071",
        );
        let canonical = accepted(receiver.canonical_digest(first));
        assert!(matches!(
            receiver.chain(Some(&canonical), next),
            Err(Fault {
                code: FaultCode::Unsupported,
                ..
            })
        ));
        assert!(!accepted(
            canonical.matches(&accepted(receiver.canonical_digest(next)))
        ));
        assert!(NativeDigest::from_hex(chain.profile(), &genesis.to_uppercase()).is_err());
    }
    let ts = accepted(Ts.chain(None, first));
    assert!(matches!(
        Php.chain(Some(&ts), next),
        Err(Fault {
            code: FaultCode::Unsupported,
            ..
        })
    ));
}
