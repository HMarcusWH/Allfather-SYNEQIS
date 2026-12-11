use super::admission::recorded_case;
use super::mock_transport::{same_claim, same_dispatch, same_reservation};
use crate::error::fault;
use crate::owned_records::{field, from_native, hex, limits, object, project, string, text, to_native};
use crate::scope::{parse, reference};
use crate::*;

impl Api60DAA188013D for ProducerV1 {
    fn record_outcome(store: &mut dyn SourceStore, request: &Request, observation: &Observation) -> Outcome<Envelope> {
        let identity = reference(&request.scope, RecordKind::Outcome, "OUT-1")?;
        ProducerV1::validate_scoped_ref(&request.scope, &request.identity, RecordKind::Request,
            &ScopeEligibility { tenant_wide_kinds: Vec::new() })?;
        let record = store.inspect(&request.identity)?.ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
        if !matches!(request.request_digest.profile, DigestProfile::NativeCanonical)
            || string(field(&from_native(&record.fields)?, "request_digest")?)? != hex(&request.request_digest) {
            return Err(fault(FaultCode::Conflict));
        }
        let observed_ref = reference(&request.scope, RecordKind::MockObservation, "MO-1")?;
        if let Some(claim) = &observation.claim {
            if !claim.request.same_identity(&request.identity) || claim.digest.sha256 != request.request_digest.sha256 {
                return Err(fault(FaultCode::Identity));
            }
            ProducerV1::validate_scoped_ref(&request.scope, &claim.identity, RecordKind::DispatchClaim,
                &ScopeEligibility { tenant_wide_kinds: Vec::new() })?;
        }
        if let Some(reservation) = &observation.reservation {
            let claim = observation.claim.as_ref().ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
            let snapshot = ProducerV1::open_snapshot(store, &request.scope)?;
            let prior = ProducerV1::inspect_prior_attempt(&snapshot, &reservation.attempt)?;
            if !prior.claim.as_ref().is_some_and(|stored| same_claim(stored, claim))
                || !prior.reservation.as_ref().is_some_and(|stored| same_reservation(stored, reservation))
                || !request.grant.as_ref().is_some_and(|grant| grant.same_identity(&reservation.grant)) {
                return Err(fault(FaultCode::Identity));
            }
            if let Some(observed) = &observation.observed {
                if !prior.observed.as_ref().is_some_and(|stored| stored.attempt.same_identity(&observed.attempt)
                    && same_dispatch(&stored.dispatch, &observed.dispatch) && stored.count == observed.count
                    && stored.observer.as_str() == observed.observer.as_str() && stored.count == 1) {
                    return Err(fault(FaultCode::Identity));
                }
            }
        } else if observation.observed.is_some() {
            return Err(fault(FaultCode::MissingPrerequisite));
        }
        let (status, reason) = match observation.completion {
            Completion::Accepted if observation.observed.is_some() && observation.reservation.is_some() && observation.claim.is_some() => ("ACCEPTED", "EXECUTION_ADMITTED"),
            Completion::Accepted => return Err(fault(FaultCode::InvalidTransition)),
            Completion::Failed => ("FAILED", "EXECUTION_FAILED"),
            Completion::Unknown => ("UNKNOWN", "EXECUTION_RESULT_UNKNOWN"),
            Completion::Refused => ("REFUSED", "EXECUTION_REFUSED"),
        };
        let (parent, parent_id) = if observation.observed.is_some() { (&observed_ref, "MO-1") }
            else if let Some(reservation) = &observation.reservation { (&reservation.attempt, "AT-1") }
            else if let Some(claim) = &observation.claim { (&claim.identity, "CL-1") }
            else { (&request.identity, "RQ-017") };
        let data = object([
            ("payload", object([("request_ref", parse(&request.identity)?), ("outcome_status", text(status)), ("reason_code", text(reason))])),
            ("links", Value::Array(vec![parse(parent)?])), ("case_id", text(&recorded_case(store, request)?)),
            ("request_digest", text(&hex(&request.request_digest))), ("parent", text(parent_id)),
            ("dispatch", observation.claim.as_ref().map_or(Value::Null, |row| text(row.dispatch.native_id.as_str()))),
            ("units", Value::Integer(0)), ("stage", text(if matches!(observation.completion, Completion::Accepted) { "ACCEPT" } else { "COMPLETE" })), ("outcome", text(status)), ("reason", text(reason)),
        ]);
        let row = NativeRow { identity: NativeRef::try_from_wire(identity.canonical_wire_bytes(), &limits())?,
            kind: RecordKind::Outcome, sequence: 0, observed_at: record.observed_at, fields: to_native(data), };
        let mut tx = store.begin()?;
        tx.append(&row)?;
        tx.commit()?;
        project(&store.inspect(&identity)?.ok_or_else(|| fault(FaultCode::Storage))?, Some(RecordKind::Outcome))
    }
}
