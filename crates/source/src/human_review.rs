use crate::error::fault;
use crate::owned_records::{field, number, optional, project, string};
use crate::scope::parse;
use crate::*;

impl ApiD7E00070B63E for ProducerV1 {
    fn project_human_review(
        row: &NativeRow,
        run: &ScopedNativeId,
        revision: u64,
    ) -> Outcome<Envelope> {
        if !matches!(row.kind, RecordKind::HumanReview) {
            return Err(fault(FaultCode::Identity));
        }
        let envelope = project(row, Some(RecordKind::HumanReview))?;
        let document = parse(&envelope)?;
        let identity = field(&document, "source_ref")?;
        if string(field(identity, "source_system")?)? != run.source_system.as_str()
            || string(field(identity, "tenant")?)? != run.tenant.as_str()
            || optional(field(identity, "workspace")?)? != run.workspace.as_ref().map(Id::as_str)
        {
            return Err(fault(FaultCode::Scope));
        }
        let payload = field(&document, "payload")?;
        let run_ref = field(payload, "run_ref")?;
        let revision_value = field(payload, "revision")?;
        if matches!(run_ref, Value::Object(_)) || matches!(revision_value, Value::Object(_)) {
            return Err(fault(FaultCode::MissingPrerequisite));
        }
        if string(run_ref)? != run.native_id.as_str()
            || u64::try_from(number(revision_value)?).ok() != Some(revision)
        {
            return Err(fault(FaultCode::Identity));
        }
        Ok(envelope)
    }
}
