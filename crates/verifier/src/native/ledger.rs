use super::clone_native;
use super::journal::{
    canonical_digest, cut_size, finish, in_scope, matching_preimage, native_integer, native_string,
    native_value, object, withheld, Verdict,
};
use crate::error::shape;
use crate::verify::{decoded, field, hex, native_ref, number, read_digest, same_digest, string};
use crate::{Api49FCC3B19464, LedgerAnchor, NativeProofInput, VerifierV1};
use syneqis_wire::{
    ApiFBD8261435E0, B02Php, Check, Digest, DigestProfile, Envelope, NativeRef, NativeValue, Outcome,
    RecordKind, Value,
};

const PAYLOAD_FIELDS: [(&str, &str); 15] = [
    ("record_type", "recordType"),
    ("materiality_class", "materialityClass"),
    ("primary_outcome_status", "primaryOutcomeStatus"),
    ("mission_id", "missionId"),
    ("proposal_id", "proposalId"),
    ("proposal_submission_digest", "proposalSubmissionDigest"),
    ("correlation_id", "correlationId"),
    ("safe_decision_summary", "safeDecisionSummary"),
    ("reason_codes", "reasonCodes"),
    ("uncertainty_and_limitation_summary", "uncertaintyAndLimitationSummary"),
    ("severity", "severity"),
    ("incident_evaluation_required", "incidentEvaluationRequired"),
    ("supersedes_or_corrects_decision_record_id", "supersedesOrCorrectsDecisionRecordId"),
    ("current_reliance_status", "currentRelianceStatus"),
    ("record_sequence_number", "recordSequenceNumber"),
];

const REFERENCE_FIELDS: [(&str, &str); 6] = [
    ("reference_role", "referenceRole"),
    ("owner_module_id", "ownerModuleId"),
    ("input_object_type", "inputObjectType"),
    ("input_object_id", "inputObjectId"),
    ("input_object_version_or_digest", "inputObjectVersionOrDigest"),
    ("verification_status_at_record_time", "verificationStatusAtRecordTime"),
];

fn text(value: &str) -> NativeValue {
    NativeValue::Text(value.to_owned())
}

fn nullable_text(value: &NativeValue) -> Outcome<Option<&str>> {
    match value {
        NativeValue::Null => Ok(None),
        value => Ok(Some(native_string(value)?)),
    }
}

fn logical_genesis(preimage: &NativeValue, anchor: &LedgerAnchor) -> Outcome<Option<Digest>> {
    let identity = native_value(preimage, "identity")?;
    let tenant = native_string(native_value(identity, "tenant_id")?)?;
    let workspace = nullable_text(native_value(identity, "workspace_id")?)?;
    if tenant != anchor.scope.tenant.as_str()
        || workspace != anchor.scope.workspace.as_ref().map(|value| value.as_str())
    {
        return Ok(None);
    }
    let environment = native_string(native_value(identity, "environment_class")?)?;
    let stream_key = native_string(native_value(identity, "stream_key")?)?;
    let genesis = object([
        ("kind", text("GENESIS")),
        ("tenantId", text(tenant)),
        ("workspaceId", workspace.map_or(NativeValue::Null, text)),
        ("environmentClass", text(environment)),
        ("streamKey", text(stream_key)),
    ]);
    Ok(Some(canonical_digest(&genesis, DigestProfile::LedgerGenesis)?))
}

fn project_reference(reference: &NativeValue) -> Outcome<(String, NativeValue)> {
    let mut keys = Vec::with_capacity(REFERENCE_FIELDS.len());
    let mut projected = std::collections::BTreeMap::new();
    for (field, alias) in REFERENCE_FIELDS {
        let value = native_value(reference, field)?;
        keys.push(nullable_text(value)?.unwrap_or(""));
        projected.insert(alias.to_owned(), Some(clone_native(value)));
    }
    Ok((keys.join("|"), NativeValue::Object(projected)))
}

fn native_payload(preimage: &NativeValue, sequence: i64) -> Outcome<Option<Digest>> {
    let fields = native_value(preimage, "fields")?;
    if native_integer(native_value(fields, "record_sequence_number")?)? != sequence {
        return Ok(None);
    }
    let mut projected = std::collections::BTreeMap::new();
    for (field, alias) in PAYLOAD_FIELDS {
        projected.insert(alias.to_owned(), Some(clone_native(native_value(fields, field)?)));
    }
    let NativeValue::Array(references) = native_value(preimage, "references")? else {
        return Err(shape());
    };
    let mut references = references.iter().map(project_reference).collect::<Outcome<Vec<_>>>()?;
    references.sort_by(|left, right| left.0.as_bytes().cmp(right.0.as_bytes()));
    projected.insert("references".into(), Some(NativeValue::Array(references.into_iter().map(|(_, value)| value).collect())));
    Ok(Some(canonical_digest(&NativeValue::Object(projected), DigestProfile::LedgerPayload)?))
}

fn chain_digest(stream: &str, sequence: i64, prior: &Digest, payload: &Digest) -> Outcome<Digest> {
    let body = object([
        ("ledgerStreamId", text(stream)),
        ("recordSequenceNumber", NativeValue::Integer(sequence)),
        ("recordPayloadDigest", NativeValue::Text(hex(&payload.sha256))),
    ]);
    let observed = B02Php::chain_digest(&hex(&prior.sha256), &body)?;
    Ok(Digest { profile: DigestProfile::LedgerChain, sha256: observed.sha256 })
}

fn compare_rows(rows: &[Value], refs: &[NativeRef], inputs: &[NativeProofInput], anchor: &LedgerAnchor) -> Outcome<Verdict> {
    if !cut_size(anchor.start, anchor.end, rows.len()) {
        return Ok(Verdict::StructuralMismatch);
    }
    let good_prior = if anchor.start == 1 {
        matches!(anchor.prior.profile, DigestProfile::LedgerGenesis)
    } else {
        matches!(anchor.prior.profile, DigestProfile::LedgerChain)
    };
    if !good_prior {
        return Ok(Verdict::StructuralMismatch);
    }
    let mut admitted: Vec<(i64, Digest, Digest, Digest)> = Vec::with_capacity(rows.len());
    for (offset, row) in rows.iter().enumerate() {
        if string(field(row, "record_kind")?)? != "LEDGER_RECORD" || !in_scope(field(row, "source_ref")?, &anchor.scope)? {
            return Ok(Verdict::StructuralMismatch);
        }
        let body = field(row, "payload")?;
        let stream = field(body, "stream_id")?;
        let sequence = field(body, "sequence")?;
        let prior = field(body, "prior_chain")?;
        let payload = field(body, "payload_digest")?;
        let digest = field(body, "chain_hash")?;
        if [stream, sequence, prior, payload, digest].into_iter().any(withheld) {
            return Ok(Verdict::Unrecomputed);
        }
        let sequence = number(sequence)?;
        let prior = read_digest(prior)?;
        let expected_prior = admitted.last().map_or(&anchor.prior, |(_, _, _, expected)| expected);
        let first_is_genesis = anchor.start == 1 && offset == 0;
        let compatible_prior = if first_is_genesis {
            matches!(prior.profile, DigestProfile::LedgerGenesis)
        } else {
            same_digest(&prior, expected_prior)
        };
        if string(stream)? != anchor.stream.as_str()
            || u64::try_from(sequence).ok() != Some(anchor.start + offset as u64)
            || !compatible_prior
        {
            return Ok(Verdict::StructuralMismatch);
        }
        admitted.push((sequence, prior, read_digest(payload)?, read_digest(digest)?));
    }
    let mut stream_genesis = None;
    let mut tip = None;
    for (index, (((sequence, prior, payload, digest), row), source)) in admitted.into_iter().zip(rows).zip(refs).enumerate() {
        let Some(preimage) = matching_preimage(inputs, source, RecordKind::LedgerRecord, &DigestProfile::LedgerChain) else {
            return Ok(Verdict::Unrecomputed);
        };
        let genesis = match logical_genesis(preimage, anchor) {
            Ok(Some(genesis)) => genesis,
            Ok(None) => return Ok(Verdict::StructuralMismatch),
            Err(_) => return Ok(Verdict::NativeMismatch),
        };
        if index == 0 {
            if anchor.start == 1 && (!same_digest(&genesis, &anchor.prior) || !same_digest(&genesis, &prior)) {
                return Ok(Verdict::NativeMismatch);
            }
            stream_genesis = Some(genesis);
        } else if stream_genesis.as_ref().is_some_and(|first| !same_digest(first, &genesis)) {
            return Ok(Verdict::NativeMismatch);
        }
        let Ok(Some(actual_payload)) = native_payload(preimage, sequence) else {
            return Ok(Verdict::NativeMismatch);
        };
        let Ok(actual) = chain_digest(anchor.stream.as_str(), sequence, &prior, &actual_payload) else {
            return Ok(Verdict::NativeMismatch);
        };
        let native_digest = field(row, "native_digest")?;
        if !same_digest(&payload, &actual_payload)
            || !same_digest(&digest, &actual)
            || (!matches!(native_digest, Value::Null) && !same_digest(&read_digest(native_digest)?, &actual))
        {
            return Ok(Verdict::NativeMismatch);
        }
        tip = Some(actual);
    }
    match tip {
        Some(actual) if same_digest(&actual, &anchor.head) => Ok(Verdict::Valid),
        _ => Ok(Verdict::NativeMismatch),
    }
}

impl Api49FCC3B19464 for VerifierV1 {
    fn verify_ledger(stream: &[Envelope], inputs: &[NativeProofInput], anchor: &LedgerAnchor) -> Outcome<Vec<Check>> {
        let rows = stream.iter().map(decoded).collect::<Outcome<Vec<_>>>()?;
        let refs = rows.iter().map(|row| native_ref(field(row, "source_ref")?)).collect::<Outcome<Vec<_>>>()?;
        let verdict = compare_rows(&rows, &refs, inputs, anchor)?;
        finish("NATIVE_LEDGER", verdict, refs)
    }
}
