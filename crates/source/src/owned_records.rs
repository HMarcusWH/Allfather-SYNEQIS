use crate::error::fault;
use crate::scope::{kind_name, parse};
use crate::*;

pub(crate) fn limits() -> Limits {
    Limits { bundle_bytes: 64 * 1024 * 1024, object_bytes: 1024 * 1024, members: 4096,
        depth: 32, string_bytes: 16_384, path_bytes: 240, array_items: 4096, object_keys: 256, component_bytes: 64 }
}

pub(crate) fn text(value: &str) -> Value { Value::Text(value.to_owned()) }

pub(crate) fn object<const N: usize>(entries: [(&str, Value); N]) -> Value {
    Value::Object(entries.into_iter().map(|(key, value)| (key.to_owned(), value)).collect())
}

pub(crate) fn field<'a>(value: &'a Value, key: &str) -> Outcome<&'a Value> {
    let Value::Object(entries) = value else { return Err(fault(FaultCode::Shape)) };
    entries.get(key).ok_or_else(|| fault(FaultCode::Shape))
}

pub(crate) fn string(value: &Value) -> Outcome<&str> {
    if let Value::Text(value) = value { Ok(value) } else { Err(fault(FaultCode::Shape)) }
}

pub(crate) fn number(value: &Value) -> Outcome<i64> {
    if let Value::Integer(value) = value { Ok(*value) } else { Err(fault(FaultCode::Shape)) }
}

pub(crate) fn optional(value: &Value) -> Outcome<Option<&str>> {
    match value { Value::Null => Ok(None), Value::Text(text) => Ok(Some(text)), _ => Err(fault(FaultCode::Shape)) }
}

pub(crate) fn from_native(value: &NativeValue) -> Outcome<Value> {
    match value {
        NativeValue::Null => Ok(Value::Null), NativeValue::Bool(x) => Ok(Value::Bool(*x)),
        NativeValue::Integer(x) => Ok(Value::Integer(*x)), NativeValue::Text(x) => Ok(text(x)),
        NativeValue::Array(values) => values.iter().map(from_native).collect::<Outcome<Vec<_>>>().map(Value::Array),
        NativeValue::Object(entries) => entries.iter().filter_map(|(key, value)| value.as_ref().map(|v| (key, v)))
            .map(|(key, value)| Ok((key.to_owned(), from_native(value)?)))
            .collect::<Outcome<_>>().map(Value::Object),
        NativeValue::FiniteFloat(_) => Err(fault(FaultCode::Shape)),
    }
}

pub(crate) fn to_native(value: Value) -> NativeValue {
    match value {
        Value::Null => NativeValue::Null, Value::Bool(x) => NativeValue::Bool(x),
        Value::Integer(x) => NativeValue::Integer(x), Value::Text(x) => NativeValue::Text(x),
        Value::Array(values) => NativeValue::Array(values.into_iter().map(to_native).collect()),
        Value::Object(entries) => NativeValue::Object(entries.into_iter().map(|(key, value)| (key, Some(to_native(value)))).collect()),
    }
}

pub(crate) fn hex(digest: &Digest) -> String {
    use std::fmt::Write;
    let mut value = String::with_capacity(64);
    for byte in digest.sha256 { write!(value, "{byte:02x}").expect("String formatting cannot fail"); }
    value
}

pub(crate) fn digest_from(hexadecimal: &str) -> Outcome<Digest> {
    if hexadecimal.len() != 64 || !hexadecimal.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(fault(FaultCode::Shape));
    }
    let mut sha256 = [0; 32];
    for (index, byte) in sha256.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hexadecimal[index * 2..index * 2 + 2], 16).map_err(|_| fault(FaultCode::Shape))?;
    }
    Ok(Digest { profile: DigestProfile::NativeCanonical, sha256 })
}

pub(crate) fn digest_value(value: &Digest, profile: &str) -> Value {
    object([("algorithm", text("sha256")), ("profile", text(profile)), ("hex", text(&hex(value)))])
}

pub(crate) fn checked(value: &Value) -> Outcome<Envelope> {
    Envelope::try_from_wire(&WireV1::canonical_wire(value, &limits())?, &limits())
}

pub(crate) fn make_envelope(row: &NativeRow, position: i64, release: &str, data: &Value) -> Outcome<Envelope> {
    let payload = field(data, "payload")?;
    let payload_bytes = WireV1::canonical_wire(payload, &limits())?;
    let payload = WireV1::parse_strict(&payload_bytes, &limits())?;
    let disclosed = WireV1::digest_wire_value(&payload, &limits())?;
    let request_digest = digest_from(string(field(data, "request_digest")?)?)?;
    let source_ref = parse(&row.identity)?;
    let identity = WireV1::digest_checked_wire(&row.identity);
    let links = WireV1::parse_strict(&WireV1::canonical_wire(field(data, "links")?, &limits())?, &limits())?;
    checked(&object([
        ("schema_version", text("1.0")), ("profile", text("b02-native-v1")),
        ("envelope_id", text(&format!("fixture-{}", hex(&identity)))),
        ("source_ref", source_ref), ("producer_release", text(release)),
        ("case_id", text(string(field(data, "case_id")?)?)), ("record_kind", text(kind_name(&row.kind))),
        ("event_time", text(row.observed_at.as_str())), ("position", text(&position.to_string())),
        ("transport_class", text("SYNTHETIC")), ("payload", payload), ("links", links),
        ("native_digest", digest_value(&request_digest, "b02-native-v1")),
        ("disclosed_digest", digest_value(&disclosed, "syneqis-wire-v1")),
        ("limitations", Value::Array(Vec::new())),
    ]))
}

pub(crate) fn project(row: &NativeRow, kind: Option<RecordKind>) -> Outcome<Envelope> {
    let data = from_native(&row.fields)?;
    let envelope = field(&data, "envelope")?;
    if let Some(expected) = kind {
        if string(field(envelope, "record_kind")?)? != kind_name(&expected) {
            return Err(fault(FaultCode::Identity));
        }
    }
    if WireV1::canonical_wire(field(envelope, "source_ref")?, &limits())? != row.identity.canonical_wire_bytes() {
        return Err(fault(FaultCode::Identity));
    }
    checked(envelope)
}

impl Api5032B92D0E97 for ProducerV1 {
    fn project_owned_record(row: &NativeRow) -> Outcome<Envelope> { project(row, None) }
}
