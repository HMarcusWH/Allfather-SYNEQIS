use crate::error::fault;
use crate::*;
use std::collections::BTreeSet;

pub(crate) const REVOKED_REASON: &str = "EXECUTION_GRANT_REVOKED";

pub(crate) fn persisted_revocation(row: &NativeRow) -> bool {
    matches!(&row.fields, NativeValue::Object(fields)
        if matches!(fields.get("grant_state"), Some(Some(NativeValue::Text(state))) if state == "REVOKED"))
}

// Return the owner decision that actually authorized the selected transition.
// A later decision with an identical definition cannot stand in for that basis.
pub(super) fn status_and_basis<'a>(
    grant: &Grant,
    history: &'a [GrantEvent],
    at: &Timestamp,
) -> Outcome<(GrantStatus, Option<&'a NativeRef>)> {
    if grant.valid_from.as_str() >= grant.valid_until.as_str() {
        return Err(fault(FaultCode::Shape));
    }
    let mut positions = BTreeSet::new();
    let mut latest: Option<&GrantEvent> = None;
    for event in history {
        if !event.grant.same_identity(&grant.identity) || event.at.as_str() > at.as_str() {
            continue;
        }
        if !positions.insert(event.position) {
            return Err(fault(FaultCode::Conflict));
        }
        if latest.is_none_or(|prior| prior.position < event.position) {
            latest = Some(event);
        }
    }
    // Preserve the v1 half-open validity window for all consistent histories.
    let status = if at.as_str() < grant.valid_from.as_str() {
        GrantStatus::NotYetValid
    } else if grant.valid_until.is_expired_at(at) {
        GrantStatus::Expired
    } else {
        match latest.map(|event| &event.state) {
            None | Some(LifeState::Proposed) => GrantStatus::Proposed,
            Some(LifeState::Admitted) => GrantStatus::Active,
            Some(LifeState::Suspended) => GrantStatus::Suspended,
            Some(LifeState::Revoked) => GrantStatus::Revoked,
        }
    };
    Ok((status, latest.map(|event| &event.basis)))
}

impl Api6B91AE134F61 for ProducerV1 {
    fn grant_status(grant: &Grant, history: &[GrantEvent], at: &Timestamp) -> Outcome<GrantStatus> {
        status_and_basis(grant, history, at).map(|(status, _)| status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scope::reference;

    fn id(s: &str) -> Id {
        Id::try_from_text(s).ok().unwrap()
    }
    fn at(d: u8) -> Timestamp {
        Timestamp::try_from_text(&format!("2030-01-{d:02}T00:00:00.000Z")).ok().unwrap()
    }
    fn scope() -> Scope {
        Scope { source_system: id("demo"), tenant: id("test"), workspace: Some(id("lab")), audience: None }
    }
    fn grant_ref(name: &str) -> NativeRef {
        reference(&scope(), RecordKind::GrantDefinition, name).ok().unwrap()
    }
    fn grant() -> Grant {
        let digest = || Digest { profile: DigestProfile::NativeCanonical, sha256: [0; 32] };
        Grant {
            identity: grant_ref("G"),
            scope: scope(),
            purpose: id("review"),
            principal: id("operator"),
            configuration: digest(),
            definition: digest(),
            valid_from: at(2),
            valid_until: at(8),
            attempt_cap: 1,
        }
    }
    fn event(position: u64, day: u8, state: LifeState) -> GrantEvent {
        GrantEvent {
            grant: grant_ref("G"),
            position,
            state,
            at: at(day),
            basis: reference(&scope(), RecordKind::OwnerDecision, "OD").ok().unwrap(),
        }
    }

    #[test]
    fn duplicate_position_is_a_conflict_in_every_order() {
        for order in [[1, 1, 2], [1, 2, 1], [2, 1, 1], [1, 3, 1]] {
            let history = order.map(|n| event(n, 2, LifeState::Suspended));
            assert!(matches!(
                ProducerV1::grant_status(&grant(), &history, &at(3)),
                Err(Fault { code: FaultCode::Conflict, .. })
            ));
        }
    }

    #[test]
    fn select_by_position_at_the_cut_with_exclusive_expiry() {
        let status = |h: &[GrantEvent], d| ProducerV1::grant_status(&grant(), h, &at(d)).ok().unwrap();
        assert!(matches!(status(&[], 3), GrantStatus::Proposed));
        let mut history = [
            event(3, 5, LifeState::Revoked),
            event(1, 2, LifeState::Admitted),
            event(2, 4, LifeState::Suspended),
            event(1, 2, LifeState::Proposed),
        ];
        history[3].grant = grant_ref("other");
        for _ in 0..2 {
            assert!(matches!(status(&history, 1), GrantStatus::NotYetValid));
            assert!(matches!(status(&history, 2), GrantStatus::Active));
            assert!(matches!(status(&history, 4), GrantStatus::Suspended));
            assert!(matches!(status(&history, 5), GrantStatus::Revoked));
            assert!(matches!(status(&history, 8), GrantStatus::Expired));
            history.reverse();
        }
        let future = [event(1, 2, LifeState::Admitted), event(1, 5, LifeState::Revoked)];
        assert!(matches!(status(&future, 2), GrantStatus::Active));
    }
}
