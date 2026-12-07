use super::{aggregate, clone_native, native_field};
use crate::error::shape;
use crate::verify::{decoded, field, hex, native_ref, number, read_digest, same_digest, string};
use crate::{ApiE565BAD025CC, JournalAnchor, JournalPredecessor, NativeProofInput, VerifierV1};
use std::mem::discriminant;
use syneqis_wire::{
    ApiFBD8261435E0, B02Php, Basis, Check, Digest, DigestProfile, Envelope, NativeRef, NativeValue,
    Outcome, RecordKind, Scope, Status, Value,
};

pub(super) enum Verdict {
    Valid,
    StructuralMismatch,
    NativeMismatch,
    Unrecomputed,
}

pub(super) fn finish(name: &str, verdict: Verdict, refs: Vec<NativeRef>) -> Outcome<Vec<Check>> {
    let (status, basis) = match verdict {
        Verdict::Valid => (Status::Valid, Basis::NativeRecomputed),
        Verdict::StructuralMismatch => (Status::Invalid, Basis::IndependentlyObserved),
        Verdict::NativeMismatch => (Status::Invalid, Basis::NativeRecomputed),
        Verdict::Unrecomputed => (Status::Unverified, Basis::Unrecomputed),
    };
    aggregate(name, status, basis, refs)
}

pub(super) fn in_scope(source: &Value, scope: &Scope) -> Outcome<bool> {
    let workspace = match field(source, "workspace")? {
        Value::Null => None,
        value => Some(string(value)?),
    };
    Ok(string(field(source, "source_system")?)? == scope.source_system.as_str()
        && string(field(source, "tenant")?)? == scope.tenant.as_str()
        && workspace == scope.workspace.as_ref().map(|value| value.as_str()))
}

pub(super) fn cut_size(start: u64, end: u64, len: usize) -> bool {
    start > 0 && end.checked_sub(start).and_then(|n| n.checked_add(1)) == Some(len as u64)
}

pub(super) fn withheld(value: &Value) -> bool {
    matches!(value, Value::Object(object)
        if matches!(object.get("state"), Some(Value::Text(state)) if state == "WITHHELD"))
}

pub(super) fn matching_preimage<'a>(
    inputs: &'a [NativeProofInput],
    identity: &NativeRef,
    kind: RecordKind,
    profile: &DigestProfile,
) -> Option<&'a NativeValue> {
    let mut matches = inputs.iter().filter(|input| {
        input.identity.same_identity(identity)
            && discriminant(&input.kind) == discriminant(&kind)
            && discriminant(&input.profile) == discriminant(profile)
    });
    let witness = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    witness.preimage.as_ref()
}

pub(super) fn native_value<'a>(source: &'a NativeValue, name: &str) -> Outcome<&'a NativeValue> {
    native_field(source, name).ok_or_else(shape)
}

pub(super) fn native_string(value: &NativeValue) -> Outcome<&str> {
    match value {
        NativeValue::Text(value) => Ok(value),
        _ => Err(shape()),
    }
}

pub(super) fn native_integer(value: &NativeValue) -> Outcome<i64> {
    match value {
        NativeValue::Integer(value) => Ok(*value),
        _ => Err(shape()),
    }
}

pub(super) fn object<const N: usize>(fields: [(&str, NativeValue); N]) -> NativeValue {
    NativeValue::Object(fields.into_iter().map(|(key, value)| (key.to_owned(), Some(value))).collect())
}

pub(super) fn canonical_digest(value: &NativeValue, profile: DigestProfile) -> Outcome<Digest> {
    let digest = B02Php::canonical_digest(value)?;
    Ok(Digest { profile, sha256: digest.sha256 })
}

fn journal_profile(version: i64) -> Outcome<DigestProfile> {
    match version {
        1 => Ok(DigestProfile::JournalOperator),
        2 => Ok(DigestProfile::JournalService),
        _ => Err(shape()),
    }
}

fn predecessor_matches(known: Option<&Digest>, disclosed: &Value) -> Outcome<bool> {
    match (known, disclosed) {
        (None, Value::Null) => Ok(true),
        (Some(known), value) if !matches!(value, Value::Null) => {
            Ok(same_digest(known, &read_digest(value)?))
        }
        _ => Ok(false),
    }
}

fn native_journal_digest(
    preimage: &NativeValue,
    previous: NativeValue,
    version: i64,
    sequence: i64,
    payload_digest: &Digest,
) -> Outcome<Option<Digest>> {
    if native_integer(native_value(preimage, "event_version")?)? != version
        || native_integer(native_value(preimage, "sequence_no")?)? != sequence
    {
        return Ok(None);
    }
    let payload = native_value(preimage, "payload")?;
    if !same_digest(payload_digest, &B02Php::canonical_digest(payload)?) {
        return Ok(None);
    }
    let mut fields = std::collections::BTreeMap::new();
    for (field, source) in [("run_id", "monitor_run_id"), ("kind", "event_kind"), ("at", "recorded_at")] {
        fields.insert(field.to_owned(), Some(NativeValue::Text(native_string(native_value(preimage, source)?)?.to_owned())));
    }
    fields.insert("sequence".into(), Some(NativeValue::Integer(sequence)));
    fields.insert("payload".into(), Some(clone_native(payload)));
    fields.insert("previous_digest".into(), Some(previous));
    let actor = if version == 1 {
        NativeValue::Text(native_string(native_value(preimage, "actor_operator_id")?)?.to_owned())
    } else {
        fields.insert("event_version".into(), Some(NativeValue::Integer(2)));
        object([
            ("type", NativeValue::Text("SERVICE".into())),
            ("service_identity_id", NativeValue::Text(native_string(native_value(preimage, "actor_service_identity_id")?)?.to_owned())),
            ("delegating_operator_id", NativeValue::Text(native_string(native_value(preimage, "delegating_operator_id")?)?.to_owned())),
        ])
    };
    fields.insert("actor".into(), Some(actor));
    Ok(Some(canonical_digest(&NativeValue::Object(fields), journal_profile(version)?)?))
}

fn compare_rows(rows: &[Value], refs: &[NativeRef], inputs: &[NativeProofInput], anchor: &JournalAnchor) -> Outcome<Verdict> {
    if !cut_size(anchor.start, anchor.end, rows.len()) {
        return Ok(Verdict::StructuralMismatch);
    }
    let mut prior = match (&anchor.prior, anchor.start) {
        (JournalPredecessor::GenesisNull, 1) => None,
        (JournalPredecessor::Known(digest), start) if start > 1 && matches!(digest.profile, DigestProfile::JournalOperator | DigestProfile::JournalService) => {
            Some(Digest { profile: if matches!(digest.profile, DigestProfile::JournalOperator) { DigestProfile::JournalOperator } else { DigestProfile::JournalService }, sha256: digest.sha256 })
        }
        _ => return Ok(Verdict::StructuralMismatch),
    };
    let mut admitted = Vec::with_capacity(rows.len());
    for (offset, row) in rows.iter().enumerate() {
        if string(field(row, "record_kind")?)? != "JOURNAL_EVENT" || !in_scope(field(row, "source_ref")?, &anchor.scope)? {
            return Ok(Verdict::StructuralMismatch);
        }
        let payload = field(row, "payload")?;
        let version = field(payload, "event_version")?;
        let sequence = field(payload, "sequence")?;
        let link = field(payload, "prior_digest")?;
        let payload_digest = field(payload, "payload_digest")?;
        let event_digest = field(payload, "event_digest")?;
        if [version, sequence, link, payload_digest, event_digest].into_iter().any(withheld) {
            return Ok(Verdict::Unrecomputed);
        }
        let sequence = number(sequence)?;
        if u64::try_from(sequence).ok() != Some(anchor.start + offset as u64) || !predecessor_matches(prior.as_ref(), link)? {
            return Ok(Verdict::StructuralMismatch);
        }
        let version = number(version)?;
        let profile = journal_profile(version)?;
        let event_digest = read_digest(event_digest)?;
        if discriminant(&event_digest.profile) != discriminant(&profile) {
            return Ok(Verdict::StructuralMismatch);
        }
        admitted.push((version, sequence, profile, link, read_digest(payload_digest)?));
        prior = Some(event_digest);
    }
    let mut tip = None;
    for (((version, sequence, profile, link, payload_digest), row), source) in admitted.into_iter().zip(rows).zip(refs) {
        let Some(preimage) = matching_preimage(inputs, source, RecordKind::JournalEvent, &profile) else {
            return Ok(Verdict::Unrecomputed);
        };
        if native_field(preimage, "monitor_run_id").and_then(|v| native_string(v).ok()) != Some(anchor.stream.as_str()) {
            return Ok(Verdict::StructuralMismatch);
        }
        let previous = match link {
            Value::Null => NativeValue::Null,
            value => NativeValue::Text(hex(&read_digest(value)?.sha256)),
        };
        let compatible = match (&previous, native_field(preimage, "previous_digest")) {
            (NativeValue::Null, Some(NativeValue::Null)) => true,
            (NativeValue::Text(left), Some(NativeValue::Text(right))) => left == right,
            _ => false,
        };
        if !compatible {
            return Ok(Verdict::StructuralMismatch);
        }
        let Ok(Some(actual)) = native_journal_digest(preimage, previous, version, sequence, &payload_digest) else {
            return Ok(Verdict::NativeMismatch);
        };
        let event_digest = read_digest(field(field(row, "payload")?, "event_digest")?)?;
        let native_digest = field(row, "native_digest")?;
        if !same_digest(&event_digest, &actual)
            || (!matches!(native_digest, Value::Null) && !same_digest(&read_digest(native_digest)?, &actual))
        {
            return Ok(Verdict::NativeMismatch);
        }
        tip = Some(actual);
    }
    match (tip, &anchor.head) {
        (Some(actual), Some(wanted)) if same_digest(&actual, wanted) => Ok(Verdict::Valid),
        (Some(_), Some(_)) => Ok(Verdict::NativeMismatch),
        _ => Ok(Verdict::Unrecomputed),
    }
}

impl ApiE565BAD025CC for VerifierV1 {
    fn verify_journal_v1_v2(stream: &[Envelope], inputs: &[NativeProofInput], anchor: &JournalAnchor) -> Outcome<Vec<Check>> {
        let rows = stream.iter().map(decoded).collect::<Outcome<Vec<_>>>()?;
        let refs = rows.iter().map(|row| native_ref(field(row, "source_ref")?)).collect::<Outcome<Vec<_>>>()?;
        let verdict = compare_rows(&rows, &refs, inputs, anchor)?;
        finish("NATIVE_JOURNAL", verdict, refs)
    }
}
