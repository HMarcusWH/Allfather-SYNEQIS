use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use crate::error::fault;
use crate::{Api467D458C9633, ExportV1, LocalDisclosure};
use syneqis_wire::*;

pub(crate) fn hard_limits() -> Limits {
    Limits {
        bundle_bytes: 67_108_864, object_bytes: 1_048_576, members: 4096,
        depth: 32, string_bytes: 16_384, path_bytes: 240, array_items: 4096,
        object_keys: 256, component_bytes: 64,
    }
}

pub(crate) fn as_text(value: &Value) -> Outcome<&str> {
    if let Value::Text(value) = value { Ok(value) } else { Err(fault(FaultCode::Shape)) }
}

pub(crate) fn object_ref(value: &Value) -> Outcome<&BTreeMap<String, Value>> {
    if let Value::Object(value) = value { Ok(value) } else { Err(fault(FaultCode::Shape)) }
}

pub(crate) fn field<'a>(value: &'a Value, key: &str) -> Outcome<&'a Value> {
    object_ref(value)?.get(key).ok_or_else(|| fault(FaultCode::Shape))
}

pub(crate) fn array(value: &Value) -> Outcome<&[Value]> {
    if let Value::Array(values) = value { Ok(values) } else { Err(fault(FaultCode::Shape)) }
}

pub(crate) fn text(value: &str) -> Value { Value::Text(value.to_owned()) }

pub(crate) fn object<const N: usize>(entries: [(&str, Value); N]) -> Value {
    Value::Object(entries.into_iter().map(|(key, value)| (key.to_owned(), value)).collect())
}

pub(crate) fn copied(value: &Value) -> Value {
    match value {
        Value::Null => Value::Null,
        Value::Bool(v) => Value::Bool(*v),
        Value::Integer(v) => Value::Integer(*v),
        Value::Text(v) => text(v),
        Value::Array(v) => Value::Array(v.iter().map(copied).collect()),
        Value::Object(v) => Value::Object(v.iter().map(|(key, value)| (key.clone(), copied(value))).collect()),
    }
}

pub(crate) fn read(record: &impl WireRead) -> Outcome<Value> {
    WireV1::parse_strict(record.canonical_wire_bytes(), &hard_limits())
}

pub(crate) fn policy_limits(policy: &Value) -> Outcome<Limits> {
    let fields = field(policy, "limits")?;
    let integer = |key| match field(fields, key)? {
        Value::Integer(value) => u64::try_from(*value).map_err(|_| fault(FaultCode::Limit)),
        _ => Err(fault(FaultCode::Shape)),
    };
    let small = |key| u32::try_from(integer(key)?).map_err(|_| fault(FaultCode::Limit));
    let limits = Limits {
        bundle_bytes: integer("max_bundle_bytes")?, object_bytes: integer("max_object_bytes")?,
        members: small("max_members")?, depth: small("max_depth")?, string_bytes: small("max_string_bytes")?,
        path_bytes: small("max_path_bytes")?, component_bytes: 64.min(small("max_path_bytes")?), ..hard_limits()
    };
    WireV1::validate_limits(&limits, &hard_limits())?;
    Ok(limits)
}

pub(crate) fn check_transform(policy: &Value) -> Outcome<()> {
    if as_text(field(policy, "transform_version")?)? == "1" {
        Ok(())
    } else {
        Err(fault(FaultCode::Unsupported))
    }
}

pub(crate) fn allowed_kind(policy: &Value, kind: &str) -> Outcome<bool> {
    Ok(array(field(policy, "allowed_kinds")?)?.iter().any(|entry| matches!(entry, Value::Text(name) if name == kind)))
}

pub(crate) fn hex(digest: &Digest) -> String {
    let mut buffer = String::with_capacity(64);
    for byte in digest.sha256 {
        write!(buffer, "{byte:02x}").expect("writing to String is infallible");
    }
    buffer
}

pub(crate) fn digest_value(digest: &Digest, profile: &str) -> Value {
    object([("algorithm", text("sha256")), ("profile", text(profile)), ("hex", text(&hex(digest)))])
}

pub(crate) fn gap(code: &str, reference: Value, detail: &str) -> Value {
    object([
        ("code", text(code)), ("reference", reference), ("detail", text(detail)),
        ("affected_predicates", Value::Array(Vec::new())),
    ])
}

pub(crate) fn project_value(mut record: Value, policy: &Value, limits: &Limits) -> Outcome<LocalDisclosure> {
    let kind = as_text(field(&record, "record_kind")?)?;
    if !allowed_kind(policy, kind)? {
        return Ok(LocalDisclosure { envelope: None, withheld: Vec::new() });
    }
    let allowed = array(field(field(policy, "allowed_fields")?, kind)?)?.iter().map(as_text).collect::<Outcome<BTreeSet<_>>>()?;
    let reference = copied(field(&record, "source_ref")?);
    let Value::Object(ref mut fields) = record else { return Err(fault(FaultCode::Shape)) };
    let payload = fields.get_mut("payload").ok_or_else(|| fault(FaultCode::Shape))?;
    let Value::Object(values) = payload else { return Err(fault(FaultCode::Shape)) };
    let mut withheld = Vec::new();
    for (key, value) in values {
        if !allowed.contains(key.as_str()) {
            *value = object([("state", text("WITHHELD")), ("reason_code", text("POLICY_FIELD"))]);
            withheld.push(Id::try_from_text(key)?);
        }
    }
    let disclosed = WireV1::digest_wire_value(payload, limits)?;
    fields.insert("disclosed_digest".to_owned(), digest_value(&disclosed, "syneqis-wire-v1"));
    let Some(Value::Array(limitations)) = fields.get_mut("limitations") else { return Err(fault(FaultCode::Shape)) };
    for limitation in limitations.iter_mut() {
        let code = if as_text(field(limitation, "code")?)? == "WITHHELD_FIELD" { "WITHHELD_FIELD" } else { "SOURCE_LIMITATION" };
        *limitation = gap(code, copied(field(limitation, "reference")?), "Source limitation retained.");
    }
    if !withheld.is_empty() {
        limitations.push(gap("WITHHELD_FIELD", reference, "Fields withheld by disclosure policy."));
    }
    let bytes = WireV1::canonical_wire(&record, limits)?;
    let envelope = Envelope::try_from_wire(&bytes, limits)?;
    Ok(LocalDisclosure { envelope: Some(envelope), withheld })
}

impl Api467D458C9633 for ExportV1 {
    fn project_for_audience(record: &Envelope, policy: &DisclosurePolicy) -> Outcome<LocalDisclosure> {
        let rules = read(policy)?;
        check_transform(&rules)?;
        let limits = policy_limits(&rules)?;
        project_value(read(record)?, &rules, &limits)
    }
}
