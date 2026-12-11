use crate::error::fault;
use crate::owned_records::{field, limits, object, text};
use crate::*;

pub(crate) fn copy_scope(scope: &Scope) -> Outcome<Scope> {
    let id = |x: &Id| Id::try_from_text(x.as_str());
    Ok(Scope {
        source_system: id(&scope.source_system)?, tenant: id(&scope.tenant)?,
        workspace: scope.workspace.as_ref().map(id).transpose()?,
        audience: scope.audience.as_ref().map(id).transpose()?,
    })
}

pub(crate) fn scope_value(scope: &Scope) -> Value {
    object([
        ("source_system", text(scope.source_system.as_str())), ("tenant", text(scope.tenant.as_str())),
        ("workspace", scope.workspace.as_ref().map_or(Value::Null, |v| text(v.as_str()))),
        ("audience", scope.audience.as_ref().map_or(Value::Null, |v| text(v.as_str()))),
    ])
}

pub(crate) fn kind_name(kind: &RecordKind) -> &'static str {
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

pub(crate) fn reference(scope: &Scope, kind: RecordKind, native_id: &str) -> Outcome<NativeRef> {
    let value = object([
        ("source_system", text(scope.source_system.as_str())), ("tenant", text(scope.tenant.as_str())),
        ("workspace", scope.workspace.as_ref().map_or(Value::Null, |v| text(v.as_str()))),
        ("kind", text(kind_name(&kind))), ("native_id", text(native_id)), ("version", text("1")),
    ]);
    NativeRef::try_from_wire(&WireV1::canonical_wire(&value, &limits())?, &limits())
}

pub(crate) fn parse<T: WireRead>(value: &T) -> Outcome<Value> {
    WireV1::parse_strict(value.canonical_wire_bytes(), &limits())
}

pub(crate) fn same_scope(left: &Scope, right: &Scope) -> bool {
    left.source_system.as_str() == right.source_system.as_str()
        && left.tenant.as_str() == right.tenant.as_str()
        && left.workspace.as_ref().map(Id::as_str) == right.workspace.as_ref().map(Id::as_str)
}

impl ApiA7CA26745AF3 for ProducerV1 {
    fn validate_scoped_ref(scope: &Scope, identity: &NativeRef, kind: RecordKind, eligibility: &ScopeEligibility) -> Outcome<()> {
        let identity = parse(identity)?;
        let string = |key| Id::try_from_text(crate::owned_records::string(field(&identity, key)?)?);
        let workspace = match field(&identity, "workspace")? {
            Value::Null => None,
            value => Some(Id::try_from_text(crate::owned_records::string(value)?)?),
        };
        if crate::owned_records::string(field(&identity, "kind")?)? != kind_name(&kind) {
            return Err(fault(FaultCode::Identity));
        }
        let stored = Scope { source_system: string("source_system")?, tenant: string("tenant")?, workspace, audience: None };
        if WireV1::compatible(scope, &stored, kind, eligibility) { Ok(()) } else { Err(fault(FaultCode::Scope)) }
    }
}
