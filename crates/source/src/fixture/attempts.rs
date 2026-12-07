use crate::error::fault;
use crate::scope::{copy_scope, reference};
use crate::*;
use super::admission::decision;

impl Api8DCBE76DC2EE for ProducerV1 {
    fn run_fixture_attempt(store: &mut dyn SourceStore, request: &Request, context: &FixtureContext, stop: Stop) -> Outcome<Observation> {
        let admission = ProducerV1::check_fixture(store, request, context, &Id::try_from_text("CK-1")?)?;
        let mut result = Observation { claim: None, reservation: None, observed: None, completion: Completion::Refused };
        if !matches!(admission.decision, Decision::Allow) { return Ok(result); }
        let scope = copy_scope(&request.scope)?;
        let dispatch = ScopedNativeId { source_system: scope.source_system, tenant: scope.tenant,
            workspace: scope.workspace, native_id: Id::try_from_text("D-1")? };
        let claim = match ProducerV1::claim_dispatch(store, &admission, &dispatch, &request.request_digest)? {
            SameKey::Created(claim) => claim,
            SameKey::Existing(claim) => {
                let attempt = reference(&request.scope, RecordKind::AttemptReservation, "AT-1")?;
                let snapshot = ProducerV1::open_snapshot(store, &request.scope)?;
                let mut prior = ProducerV1::inspect_prior_attempt(&snapshot, &attempt)?;
                if let Some(stored) = &prior.claim {
                    if !super::mock_transport::same_claim(stored, &claim) { return Err(fault(FaultCode::Conflict)); }
                } else if prior.reservation.is_some() {
                    return Err(fault(FaultCode::Conflict));
                }
                prior.claim = Some(claim);
                return Ok(prior);
            }
            SameKey::Conflict => return Err(fault(FaultCode::Conflict)),
        };
        result.claim = Some(claim);
        result.completion = Completion::Unknown;
        if matches!(stop, Stop::AfterClaim) { return Ok(result); }
        if !matches!(decision(store, request, context)?, Decision::Allow) { result.completion = Completion::Refused; return Ok(result); }
        let attempt = reference(&request.scope, RecordKind::AttemptReservation, "AT-1")?;
        let grant = context.grant.as_ref().ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
        let claim = result.claim.as_ref().ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
        result.reservation = Some(match ProducerV1::reserve_attempt(store, grant, claim, &attempt, &context.at)? {
            SameKey::Created(reservation) => reservation,
            SameKey::Existing(reservation) => { result.reservation = Some(reservation); return Ok(result); }
            SameKey::Conflict => return Err(fault(FaultCode::Conflict)),
        });
        if matches!(stop, Stop::AfterSpend) || !matches!(decision(store, request, context)?, Decision::Allow) { return Ok(result); }
        let reserved = result.reservation.as_ref().ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
        result.observed = Some(ProducerV1::observe_mock(store, claim, reserved, &Id::try_from_text("fixture-observer")?)?);
        if !matches!(stop, Stop::DuringMock | Stop::AfterReturn) && matches!(decision(store, request, context)?, Decision::Allow) {
            result.completion = Completion::Accepted;
        }
        Ok(result)
    }
}
