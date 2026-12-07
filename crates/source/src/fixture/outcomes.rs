use super::admission::recorded_case;
use crate::error::fault;
use crate::owned_records::{hex, limits, object, project, text, to_native};
use crate::scope::{parse, reference};
use crate::*;

impl Api60DAA188013D for ProducerV1 {
    fn record_outcome(store: &mut dyn SourceStore, request: &Request, observation: &Observation) -> Outcome<Envelope> {
        let identity = reference(&request.scope, RecordKind::Outcome, "OUT-1")?;
        if let Some(existing) = store.inspect(&identity)? { return project(&existing, Some(RecordKind::Outcome)); }
        let (status, reason) = match observation.completion {
            Completion::Accepted if observation.observed.is_some() && observation.reservation.is_some() && observation.claim.is_some() => ("ACCEPTED", "EXECUTION_ADMITTED"),
            Completion::Accepted => return Err(fault(FaultCode::InvalidTransition)),
            Completion::Failed => ("FAILED", "EXECUTION_FAILED"),
            Completion::Unknown => ("UNKNOWN", "EXECUTION_RESULT_UNKNOWN"),
            Completion::Refused => ("REFUSED", "EXECUTION_REFUSED"),
        };
        let record = store.inspect(&request.identity)?.ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
        let (parent, parent_id) = if let Some(reservation) = &observation.reservation { (&reservation.attempt, "AT-1") }
            else if let Some(claim) = &observation.claim { (&claim.identity, "CL-1") }
            else { (&request.identity, "RQ-017") };
        let data = object([
            ("payload", object([("request_ref", parse(&request.identity)?), ("outcome_status", text(status)), ("reason_code", text(reason))])),
            ("links", Value::Array(vec![parse(parent)?])), ("case_id", text(&recorded_case(store, request)?)),
            ("request_digest", text(&hex(&request.request_digest))), ("parent", text(parent_id)),
            ("dispatch", observation.claim.as_ref().map_or(Value::Null, |row| text(row.dispatch.native_id.as_str()))),
            ("units", Value::Integer(0)), ("stage", text("COMPLETE")), ("outcome", text(status)), ("reason", text(reason)),
        ]);
        let row = NativeRow { identity: NativeRef::try_from_wire(identity.canonical_wire_bytes(), &limits())?,
            kind: RecordKind::Outcome, sequence: 0, observed_at: record.observed_at, fields: to_native(data), };
        let mut tx = store.begin()?;
        tx.append(&row)?;
        tx.commit()?;
        project(&store.inspect(&identity)?.ok_or_else(|| fault(FaultCode::Storage))?, Some(RecordKind::Outcome))
    }
}
