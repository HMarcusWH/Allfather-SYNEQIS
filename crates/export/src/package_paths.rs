use crate::disclosure::{as_text, field, hard_limits, hex, read};
use crate::error::fault;
use crate::{Api586245F122CC, ExportV1};
use syneqis_wire::*;

fn kind_name(kind: RecordKind) -> &'static str {
    match kind {
        RecordKind::OwnerDecision => "OWNER_DECISION", RecordKind::GrantDefinition => "GRANT_DEFINITION",
        RecordKind::GrantEvent => "GRANT_EVENT", RecordKind::Request => "REQUEST",
        RecordKind::Checkpoint => "CHECKPOINT", RecordKind::ToolDecision => "TOOL_DECISION",
        RecordKind::DispatchClaim => "DISPATCH_CLAIM", RecordKind::AttemptReservation => "ATTEMPT_RESERVATION",
        RecordKind::MockObservation => "MOCK_OBSERVATION", RecordKind::Outcome => "OUTCOME",
        RecordKind::Evidence => "EVIDENCE", RecordKind::Missingness => "MISSINGNESS",
        RecordKind::HumanReview => "HUMAN_REVIEW", RecordKind::AnalyticalReview => "ANALYTICAL_REVIEW",
        RecordKind::JournalEvent => "JOURNAL_EVENT", RecordKind::LedgerRecord => "LEDGER_RECORD",
        RecordKind::Reliance => "RELIANCE", RecordKind::Reconciliation => "RECONCILIATION",
    }
}

pub(crate) fn member_for_identity(identity: &NativeRef, limits: &Limits) -> Outcome<RelativeMemberPath> {
    let hash = hex(&WireV1::digest_checked_wire(identity));
    let path = format!("objects/{}/{}.json", &hash[..8], &hash[8..]);
    if path.len() > limits.path_bytes as usize
        || path.split('/').any(|part| part.len() > limits.component_bytes as usize)
    {
        return Err(fault(FaultCode::Limit));
    }
    RelativeMemberPath::try_from_text(&path)
}

impl Api586245F122CC for ExportV1 {
    fn checked_member_path(kind: RecordKind, identity: &NativeRef) -> Outcome<RelativeMemberPath> {
        if as_text(field(&read(identity)?, "kind")?)? != kind_name(kind) {
            return Err(fault(FaultCode::Identity));
        }
        member_for_identity(identity, &hard_limits())
    }
}
