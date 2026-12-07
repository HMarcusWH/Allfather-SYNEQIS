use crate::error::fault;
use crate::owned_records::project;
use crate::*;

impl Api5980841768D7 for ProducerV1 {
    fn project_analytical_review(row: &NativeRow) -> Outcome<Envelope> {
        if !matches!(row.kind, RecordKind::AnalyticalReview) {
            return Err(fault(FaultCode::Identity));
        }
        project(row, Some(RecordKind::AnalyticalReview))
    }
}
