mod journal;
mod ledger;

use crate::error::fault;
use crate::verify::{decoded, field, id, number, string};
use crate::{Api59E2EB4D4779, VerifierV1};
use syneqis_wire::{Basis, Check, DigestProfile, Envelope, FaultCode, Gap, NativeRef, NativeValue, Outcome, Status};

impl Api59E2EB4D4779 for VerifierV1 {
    fn select_native_profile(envelope: &Envelope) -> Outcome<DigestProfile> {
        let envelope = decoded(envelope)?;
        match string(field(&envelope, "record_kind")?)? {
            "JOURNAL_EVENT" => match number(field(field(&envelope, "payload")?, "event_version")?)? {
                1 => Ok(DigestProfile::JournalOperator),
                2 => Ok(DigestProfile::JournalService),
                _ => Err(fault(FaultCode::Unsupported)),
            },
            "LEDGER_RECORD" => Ok(DigestProfile::LedgerChain),
            _ => Err(fault(FaultCode::Unsupported)),
        }
    }
}

pub(crate) fn native_field<'a>(value: &'a NativeValue, key: &str) -> Option<&'a NativeValue> {
    if let NativeValue::Object(fields) = value {
        fields.get(key)?.as_ref()
    } else {
        None
    }
}

pub(crate) fn clone_native(value: &NativeValue) -> NativeValue {
    match value {
        NativeValue::Null => NativeValue::Null,
        NativeValue::Bool(x) => NativeValue::Bool(*x),
        NativeValue::Integer(x) => NativeValue::Integer(*x),
        NativeValue::FiniteFloat(x) => NativeValue::FiniteFloat(*x),
        NativeValue::Text(x) => NativeValue::Text(x.clone()),
        NativeValue::Array(items) => NativeValue::Array(items.iter().map(clone_native).collect()),
        NativeValue::Object(fields) => NativeValue::Object(
            fields.iter().map(|(key, item)| (key.clone(), item.as_ref().map(clone_native))).collect(),
        ),
    }
}

pub(crate) fn aggregate(name: &str, status: Status, basis: Basis, refs: Vec<NativeRef>) -> Outcome<Vec<Check>> {
    let gap = match status {
        Status::Valid => None,
        Status::Unverified => Some(Gap {
            code: id("NATIVE_WITNESS_UNAVAILABLE")?, reference: None,
            detail: "The matching native witness or its preimage is unavailable.".to_owned(),
            affected_predicates: vec![id(name)?],
        }),
        _ => Some(Gap {
            code: id("NATIVE_STREAM_MISMATCH")?, reference: None,
            detail: "The supplied cut or its native digest does not match the observed stream.".to_owned(),
            affected_predicates: vec![id(name)?],
        }),
    };
    Ok(vec![Check { id: id(name)?, status, basis, refs, gap }])
}
