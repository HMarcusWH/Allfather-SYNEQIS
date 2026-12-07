use std::collections::{BTreeMap, BTreeSet};

use crate::error::fault;
use crate::{Api79AE0833C1C6, IntakeState, Prerequisites, RecipientV1};
use syneqis_wire::*;

pub(crate) fn limits() -> Limits {
    Limits {
        bundle_bytes: 67_108_864, object_bytes: 1_048_576, members: 4096,
        depth: 32, string_bytes: 16_384, path_bytes: 240, array_items: 4096,
        object_keys: 256, component_bytes: 64,
    }
}

pub(crate) fn object(value: &Value) -> Outcome<&BTreeMap<String, Value>> {
    if let Value::Object(fields) = value { Ok(fields) } else { Err(fault(FaultCode::Shape)) }
}

pub(crate) fn array(value: &Value) -> Outcome<&[Value]> {
    if let Value::Array(values) = value { Ok(values) } else { Err(fault(FaultCode::Shape)) }
}

pub(crate) fn field<'a>(value: &'a Value, key: &str) -> Outcome<&'a Value> {
    object(value)?.get(key).ok_or_else(|| fault(FaultCode::Shape))
}

pub(crate) fn as_text(value: &Value) -> Outcome<&str> {
    if let Value::Text(text) = value { Ok(text) } else { Err(fault(FaultCode::Shape)) }
}

pub(crate) fn optional_text(value: &Value) -> Outcome<Option<&str>> {
    if matches!(value, Value::Null) { Ok(None) } else { as_text(value).map(Some) }
}

pub(crate) fn copied(value: &Value) -> Value {
    match value {
        Value::Null => Value::Null, Value::Bool(v) => Value::Bool(*v), Value::Integer(v) => Value::Integer(*v),
        Value::Text(v) => Value::Text(v.clone()), Value::Array(v) => Value::Array(v.iter().map(copied).collect()),
        Value::Object(v) => Value::Object(v.iter().map(|(key, value)| (key.clone(), copied(value))).collect()),
    }
}

pub(crate) fn read(record: &impl WireRead) -> Outcome<Value> {
    WireV1::parse_strict(record.canonical_wire_bytes(), &limits())
}

pub(crate) fn wire_bytes(value: &Value) -> Outcome<Vec<u8>> {
    WireV1::canonical_wire(value, &limits())
}

pub(crate) fn hexadecimal(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut value = String::with_capacity(64);
    for &byte in bytes {
        value.push(HEX[usize::from(byte >> 4)] as char);
        value.push(HEX[usize::from(byte & 15)] as char);
    }
    value
}

pub(crate) fn digest_from(value: &Value) -> Outcome<Digest> {
    if as_text(field(value, "algorithm")?)? != "sha256" {
        return Err(fault(FaultCode::Identity));
    }
    let profile = match as_text(field(value, "profile")?)? {
        "syneqis-wire-v1" => DigestProfile::Wire,
        "sha256-raw-v1" => DigestProfile::Raw,
        "b02-native-v1" => DigestProfile::NativeCanonical,
        "b02-chain-v1" => DigestProfile::NativeChain,
        "b02-journal-v1" => DigestProfile::JournalOperator,
        "b02-journal-v2" => DigestProfile::JournalService,
        "b02-m10-genesis-v1" => DigestProfile::LedgerGenesis,
        "b02-m10-payload-v1" => DigestProfile::LedgerPayload,
        "b02-m10-chain-v1" => DigestProfile::LedgerChain,
        _ => return Err(fault(FaultCode::Identity)),
    };
    let bytes = as_text(field(value, "hex")?)?;
    if bytes.len() != 64 || !bytes.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(fault(FaultCode::Identity));
    }
    let mut sha256 = [0; 32];
    for (index, out) in sha256.iter_mut().enumerate() {
        *out = u8::from_str_radix(&bytes[index * 2..index * 2 + 2], 16).map_err(|_| fault(FaultCode::Identity))?;
    }
    Ok(Digest { profile, sha256 })
}

pub(crate) fn same_digest(left: &Digest, right: &Digest) -> bool {
    std::mem::discriminant(&left.profile) == std::mem::discriminant(&right.profile) && left.sha256 == right.sha256
}

pub(crate) fn same_optional(left: Option<&Digest>, right: Option<&Digest>) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(left), Some(right)) => same_digest(left, right),
        _ => false,
    }
}

pub(crate) fn receipt_state(value: &Value) -> Outcome<IntakeState> {
    let checks = array(field(value, "checks")?)?;
    let order = ["DISCLOSED_INTEGRITY", "TRUST", "EXPECTED_COVERAGE", "REQUIRED_LINKS"];
    if checks.len() != order.len() {
        return Err(fault(FaultCode::Identity));
    }
    let mut complete = true;
    for (entry, expected) in checks.iter().zip(order) {
        let id = as_text(field(entry, "check_id")?)?;
        let status = as_text(field(entry, "status")?)?;
        let basis = as_text(field(entry, "basis")?)?;
        if id != expected || !matches!(status, "VALID" | "INCOMPLETE" | "UNVERIFIED") {
            return Err(fault(FaultCode::Identity));
        }
        let compatible = match expected {
            "DISCLOSED_INTEGRITY" => status == "VALID" && basis == "RECOMPUTED_DISCLOSED",
            "TRUST" if status == "VALID" => basis == "INDEPENDENTLY_OBSERVED" && !matches!(field(value, "trust_digest")?, Value::Null),
            "TRUST" => basis == "UNRECOMPUTED",
            "EXPECTED_COVERAGE" => basis == "INDEPENDENTLY_OBSERVED",
            "REQUIRED_LINKS" => basis == "RECOMPUTED_DISCLOSED",
            _ => false,
        };
        if !compatible {
            return Err(fault(FaultCode::Identity));
        }
        complete &= status == "VALID";
    }
    Ok(if complete { IntakeState::Received } else { IntakeState::Pending })
}

pub(crate) fn ref_set(value: &Value) -> Outcome<BTreeSet<Vec<u8>>> {
    let records = array(value)?;
    let result = records.iter().map(wire_bytes).collect::<Outcome<BTreeSet<_>>>()?;
    if result.len() != records.len() { return Err(fault(FaultCode::Identity)); }
    Ok(result)
}

pub(crate) fn verify_coverage(package: &FrozenPackage, value: &Value) -> Outcome<()> {
    let coverage = field(value, "coverage")?;
    let expected = ref_set(field(coverage, "expected")?)?;
    let present = ref_set(field(coverage, "present")?)?;
    let unexpected = ref_set(field(coverage, "unexpected")?)?;
    let actual: BTreeSet<_> = package.members().iter().map(|member| member.identity().canonical_wire_bytes().to_vec()).collect();
    if present != expected.intersection(&actual).cloned().collect()
        || unexpected != actual.difference(&expected).cloned().collect()
    {
        return Err(fault(FaultCode::Identity));
    }
    let absent: BTreeSet<_> = expected.difference(&actual).cloned().collect();
    let mut accounted = BTreeSet::new();
    for key in ["missing", "withheld", "unresolved"] {
        for item in ref_set(field(coverage, key)?)? {
            if !absent.contains(&item) || !accounted.insert(item) {
                return Err(fault(FaultCode::Identity));
            }
        }
    }
    if accounted != absent { return Err(fault(FaultCode::Identity)); }
    Ok(())
}

impl Api79AE0833C1C6 for RecipientV1 {
    fn bind_receipt(package: &FrozenPackage, receipt: &Receipt, expect: &Prerequisites) -> Outcome<ReceiptInputs> {
        let receipt_value = read(receipt)?;
        let manifest = read(package.manifest())?;
        let bundle = WireV1::digest_manifest(package.manifest())?;
        let expected = digest_from(field(&receipt_value, "expected_set_digest")?)?;
        let policy = digest_from(field(&receipt_value, "policy_digest")?)?;
        let trust = match field(&receipt_value, "trust_digest")? {
            Value::Null => None,
            value => Some(digest_from(value)?),
        };
        if !same_digest(&bundle, &digest_from(field(&receipt_value, "bundle_digest")?)?)
            || !same_digest(&expected, &digest_from(field(&manifest, "expected_set_digest")?)?)
            || !same_digest(&expected, &expect.expected) || !same_digest(&policy, &expect.policy)
            || !same_optional(trust.as_ref(), expect.trust.as_ref())
            || as_text(field(&receipt_value, "verifier_release")?)? != expect.verifier_release.as_str()
            || as_text(field(&receipt_value, "observation_time")?)? != expect.observed_at.as_str()
        {
            return Err(fault(FaultCode::Identity));
        }
        let mut fields: BTreeMap<_,_> = object(&receipt_value)?.iter().map(|(key, value)| (key.clone(), copied(value))).collect();
        let id = fields.remove("receipt_id").ok_or_else(|| fault(FaultCode::Identity))?;
        let typed = WireV1::digest_wire_value(&Value::Object(fields), &limits())?;
        if as_text(&id)? != format!("vr-{}", hexadecimal(&typed.sha256)) {
            return Err(fault(FaultCode::Identity));
        }
        receipt_state(&receipt_value)?;
        Ok(ReceiptInputs {
            bundle, expected, policy, trust,
            verifier: Id::try_from_text(expect.verifier_release.as_str())?,
            at: Timestamp::try_from_text(expect.observed_at.as_str())?,
        })
    }
}
