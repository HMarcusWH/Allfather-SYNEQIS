//! Public product characterization of the existing v1 grant rule.
use syneqis_source::{Api6B91AE134F61, Grant, GrantEvent, GrantStatus, LifeState, ProducerV1};
use syneqis_wire::{
    Digest, DigestProfile, Fault, FaultCode, FromCheckedWire, Id, Limits, NativeRef, Scope,
    Timestamp, ValidatedText,
};

fn reference(kind: &str) -> NativeRef {
    let wire = format!(
        r#"{{"kind":"{kind}","native_id":"fixture","source_system":"sample","tenant":"test","version":"1","workspace":"lab"}}"#
    );
    NativeRef::try_from_wire(wire.as_bytes(), &Limits::hard())
        .ok()
        .unwrap()
}

fn time(suffix: &str) -> Timestamp {
    Timestamp::try_from_text(&format!("2030-01-01T00:00:{suffix}Z"))
        .ok()
        .unwrap()
}

fn grant() -> Grant {
    let id = |label: &str| Id::try_from_text(label).ok().unwrap();
    let digest = || Digest {
        profile: DigestProfile::NativeCanonical,
        sha256: [0; 32],
    };
    Grant {
        identity: reference("GRANT_DEFINITION"),
        scope: Scope {
            source_system: id("sample"),
            tenant: id("test"),
            workspace: Some(id("lab")),
            audience: None,
        },
        purpose: id("review"),
        principal: id("operator"),
        configuration: digest(),
        definition: digest(),
        valid_from: time("01.000"),
        valid_until: time("02.000"),
        attempt_cap: 1,
    }
}

fn event(position: u64, state: LifeState, when: &str) -> GrantEvent {
    GrantEvent {
        grant: reference("GRANT_DEFINITION"),
        position,
        state,
        at: time(when),
        basis: reference("OWNER_DECISION"),
    }
}

#[test]
fn status_on_each_side_of_expiry() {
    let grant = grant();
    let status = |events: &[GrantEvent], at: &str| {
        ProducerV1::grant_status(&grant, events, &time(at))
            .ok()
            .unwrap()
    };
    for state in [
        LifeState::Suspended,
        LifeState::Revoked,
        LifeState::Admitted,
    ] {
        let mut events = [
            event(1, LifeState::Proposed, "01.000"),
            event(2, state, "01.001"),
        ];
        for _ in 0..2 {
            assert!(matches!(
                status(&events, "00.999"),
                GrantStatus::NotYetValid
            ));
            assert!(matches!(status(&events, "01.000"), GrantStatus::Proposed));
            let latest = events.iter().find(|e| e.position == 2).unwrap();
            assert!(matches!(
                (&latest.state, status(&events, "01.999")),
                (LifeState::Admitted, GrantStatus::Active)
                    | (LifeState::Suspended, GrantStatus::Suspended)
                    | (LifeState::Revoked, GrantStatus::Revoked)
            ));
            for at in ["02.000", "02.001"] {
                assert!(matches!(status(&events, at), GrantStatus::Expired));
            }
            events.reverse();
        }
    }
    let future = [event(1, LifeState::Admitted, "02.001")];
    assert!(matches!(status(&future, "01.999"), GrantStatus::Proposed));
    assert!(matches!(status(&future, "02.001"), GrantStatus::Expired));
}

#[test]
fn conflict_precedes_expiry_only_for_eligible_events() {
    let grant = grant();
    for order in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let history = order.map(|i| match i {
            0 => event(1, LifeState::Admitted, "01.000"),
            1 => event(1, LifeState::Revoked, "02.000"),
            _ => event(2, LifeState::Suspended, "01.001"),
        });
        assert!(matches!(
            ProducerV1::grant_status(&grant, &history, &time("01.999")),
            Ok(GrantStatus::Suspended)
        ));
        for when in ["02.000", "02.001"] {
            assert!(matches!(
                ProducerV1::grant_status(&grant, &history, &time(when)),
                Err(Fault {
                    code: FaultCode::Conflict,
                    ..
                })
            ));
        }
    }
}
