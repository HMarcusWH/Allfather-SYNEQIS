use crate::coverage::MemberIndex;
use crate::native::aggregate;
use crate::verify::{array, decoded, field, native_ref, read_digest, same_digest, string};
use crate::{Api34A8A09ACF34, NativeProofInput, VerifierV1};
use syneqis_wire::{ApiFBD8261435E0, B02Php, Basis, Check, DigestProfile, Envelope, FrozenPackage, Outcome, RecordKind, Status, Value};

fn matches_kind(kind: &RecordKind, name: &str) -> bool {
    matches!((kind, name),
        (RecordKind::OwnerDecision, "OWNER_DECISION") | (RecordKind::GrantDefinition, "GRANT_DEFINITION")
        | (RecordKind::GrantEvent, "GRANT_EVENT") | (RecordKind::Request, "REQUEST")
        | (RecordKind::Checkpoint, "CHECKPOINT") | (RecordKind::ToolDecision, "TOOL_DECISION")
        | (RecordKind::DispatchClaim, "DISPATCH_CLAIM") | (RecordKind::AttemptReservation, "ATTEMPT_RESERVATION")
        | (RecordKind::MockObservation, "MOCK_OBSERVATION") | (RecordKind::Outcome, "OUTCOME")
        | (RecordKind::Evidence, "EVIDENCE") | (RecordKind::Missingness, "MISSINGNESS")
        | (RecordKind::HumanReview, "HUMAN_REVIEW") | (RecordKind::AnalyticalReview, "ANALYTICAL_REVIEW")
        | (RecordKind::JournalEvent, "JOURNAL_EVENT") | (RecordKind::LedgerRecord, "LEDGER_RECORD")
        | (RecordKind::Reliance, "RELIANCE") | (RecordKind::Reconciliation, "RECONCILIATION"))
}

fn gates_match(row: &Value, package: &FrozenPackage) -> Outcome<bool> {
    let payload = field(row, "payload")?;
    let request = native_ref(field(payload, "request_ref")?)?;
    let members = MemberIndex::new(package);
    for gate in array(field(payload, "gate_refs")?)? {
        let gate = native_ref(gate)?;
        let target = members.get(&gate);
        let Some(target) = target else { return Ok(false); };
        let gate_body = decoded(target.envelope())?;
        let gate_payload = field(&gate_body, "payload")?;
        if !field(gate_payload, "request_ref").ok().and_then(|reference| native_ref(reference).ok())
            .is_some_and(|target_request| target_request.same_identity(&request))
        {
            return Ok(false);
        }
    }
    Ok(true)
}

impl Api34A8A09ACF34 for VerifierV1 {
    fn check_decision_integrity(row: &Envelope, witness: &NativeProofInput, package: &FrozenPackage) -> Outcome<Vec<Check>> {
        let row = decoded(row)?;
        let identity = native_ref(field(&row, "source_ref")?)?;
        let kind = string(field(&row, "record_kind")?)?;
        let refs = vec![identity];
        let name = "NATIVE_DECISION";
        if kind == "TOOL_DECISION" && !gates_match(&row, package)? {
            return aggregate(name, Status::Invalid, Basis::IndependentlyObserved, refs);
        }
        if !refs[0].same_identity(&witness.identity) || !matches_kind(&witness.kind, kind) {
            return aggregate(name, Status::Unverified, Basis::Unrecomputed, refs);
        }
        let Some(preimage) = witness.preimage.as_ref() else {
            return aggregate(name, Status::Unverified, Basis::Unrecomputed, refs);
        };
        if !matches!(witness.profile, DigestProfile::NativeCanonical) || matches!(field(&row, "native_digest")?, Value::Null) {
            return aggregate(name, Status::Unverified, Basis::Unrecomputed, refs);
        }
        let declared = read_digest(field(&row, "native_digest")?)?;
        if !matches!(declared.profile, DigestProfile::NativeCanonical) {
            return aggregate(name, Status::Unverified, Basis::Unrecomputed, refs);
        }
        let recomputed = B02Php::canonical_digest(preimage)?;
        let status = if same_digest(&declared, &recomputed) { Status::Valid } else { Status::Invalid };
        aggregate(name, status, Basis::NativeRecomputed, refs)
    }
}
