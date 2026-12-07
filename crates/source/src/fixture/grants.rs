use crate::error::fault;
use crate::*;

impl Api6B91AE134F61 for ProducerV1 {
    fn grant_status(grant: &Grant, history: &[GrantEvent], at: &Timestamp) -> Outcome<GrantStatus> {
        if grant.valid_from.as_str() >= grant.valid_until.as_str() { return Err(fault(FaultCode::Shape)); }
        if at.as_str() < grant.valid_from.as_str() { return Ok(GrantStatus::NotYetValid); }
        if grant.valid_until.is_expired_at(at) { return Ok(GrantStatus::Expired); }
        let mut latest = None;
        for event in history.iter().filter(|event| event.grant.same_identity(&grant.identity) && event.at.as_str() <= at.as_str()) {
            if latest.is_some_and(|prior: &GrantEvent| prior.position == event.position) {
                return Err(fault(FaultCode::Conflict));
            }
            if latest.is_none_or(|prior: &GrantEvent| prior.position < event.position) { latest = Some(event); }
        }
        Ok(match latest.map(|event| &event.state) {
            None | Some(LifeState::Proposed) => GrantStatus::Proposed,
            Some(LifeState::Admitted) => GrantStatus::Active,
            Some(LifeState::Suspended) => GrantStatus::Suspended,
            Some(LifeState::Revoked) => GrantStatus::Revoked,
        })
    }
}
