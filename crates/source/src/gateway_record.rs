use crate::error::fault;
use crate::owned_records::project;
use crate::*;

impl ApiBE8A03FD987C for ProducerV1 {
    fn project_gateway_decision(row: &NativeRow) -> Outcome<Envelope> {
        if !matches!(row.kind, RecordKind::ToolDecision) {
            return Err(fault(FaultCode::Identity));
        }
        project(row, Some(RecordKind::ToolDecision))
    }
}
