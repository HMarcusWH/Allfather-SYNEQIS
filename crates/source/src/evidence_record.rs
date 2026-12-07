use crate::error::fault;
use crate::owned_records::{field, optional, project, string};
use crate::scope::parse;
use crate::*;

impl Api6B6F7C9D4769 for ProducerV1 {
    fn project_evidence_membership(row: &NativeRow) -> Outcome<Envelope> {
        if !matches!(row.kind, RecordKind::Evidence) {
            return Err(fault(FaultCode::Identity));
        }
        project(row, Some(RecordKind::Evidence))
    }

    fn project_missingness(
        expected: &NativeRef,
        _reason: &Id,
        scope: &Scope,
        _at: &Timestamp,
    ) -> Outcome<Envelope> {
        let identity = parse(expected)?;
        if string(field(&identity, "source_system")?)? != scope.source_system.as_str()
            || string(field(&identity, "tenant")?)? != scope.tenant.as_str()
            || optional(field(&identity, "workspace")?)?
                != scope.workspace.as_ref().map(Id::as_str)
        {
            return Err(fault(FaultCode::Scope));
        }
        // Missingness issuance needs the producer release and case identity.
        // This read-only signature does not supply either in the two-case profile.
        Err(fault(FaultCode::Unsupported))
    }
}
