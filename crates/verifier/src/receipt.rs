use crate::verify::{decoded, digest_value, hex, obj, text, wire_digest, HARD};
use crate::{Api75FC300C36DF, VerifierV1};
use syneqis_wire::{
    ApiC3938B54D1E7, Basis, Check, Coverage, FromCheckedWire, Gap, NativeRef, Outcome, Receipt,
    ReceiptInputs, Status, Value, WireV1,
};

pub(crate) const RELEASE: &str = "syneqis-d0-verifier-2.4";

fn refs(values: &[NativeRef]) -> Outcome<Value> {
    Ok(Value::Array(values.iter().map(decoded).collect::<Outcome<Vec<_>>>()?))
}

fn gap(value: &Gap) -> Outcome<Value> {
    Ok(obj([
        ("code", text(value.code.as_str())),
        ("reference", value.reference.as_ref().map(decoded).transpose()?.unwrap_or(Value::Null)),
        ("detail", text(&value.detail)),
        ("affected_predicates", Value::Array(value.affected_predicates.iter().map(|x| text(x.as_str())).collect())),
    ]))
}

fn check(value: &Check) -> Outcome<Value> {
    let status = match value.status {
        Status::Valid => "VALID",
        Status::Invalid => "INVALID",
        Status::Incomplete => "INCOMPLETE",
        Status::Unverified => "UNVERIFIED",
        Status::NotApplicable => "NOT_APPLICABLE",
        Status::OperationalError => "OPERATIONAL_ERROR",
    };
    let basis = match value.basis {
        Basis::NativeRecomputed => "RECOMPUTED_NATIVE",
        Basis::DisclosedRecomputed => "RECOMPUTED_DISCLOSED",
        Basis::ProducerAttested => "PRODUCER_ATTESTED",
        Basis::IndependentlyObserved => "INDEPENDENTLY_OBSERVED",
        Basis::Unrecomputed => "UNRECOMPUTED",
    };
    Ok(obj([
        ("check_id", text(value.id.as_str())),
        ("status", text(status)),
        ("basis", text(basis)),
        ("checked_refs", refs(&value.refs)?),
        ("gap", value.gap.as_ref().map(gap).transpose()?.unwrap_or(Value::Null)),
    ]))
}

impl Api75FC300C36DF for VerifierV1 {
    fn make_receipt(checks: &[Check], coverage: &Coverage, inputs: &ReceiptInputs, residuals: &[Gap]) -> Outcome<Receipt> {
        if inputs.verifier.as_str() != RELEASE {
            return Err(crate::error::fault(syneqis_wire::FaultCode::Identity));
        }
        let coverage = obj([
            ("expected", refs(&coverage.expected)?),
            ("present", refs(&coverage.present)?),
            ("missing", refs(&coverage.missing)?),
            ("withheld", refs(&coverage.withheld)?),
            ("unexpected", refs(&coverage.unexpected)?),
            ("unresolved", refs(&coverage.unresolved)?),
        ]);
        let mut receipt = obj([
            ("schema_version", text("1.0")),
            ("verifier_release", text(RELEASE)),
            ("bundle_digest", digest_value(&inputs.bundle)),
            ("policy_digest", digest_value(&inputs.policy)),
            ("expected_set_digest", digest_value(&inputs.expected)),
            ("trust_digest", inputs.trust.as_ref().map(digest_value).unwrap_or(Value::Null)),
            ("observation_time", text(inputs.at.as_str())),
            ("checks", Value::Array(checks.iter().map(check).collect::<Outcome<Vec<_>>>()?)),
            ("coverage", coverage),
            ("limits", Value::Array(residuals.iter().map(gap).collect::<Outcome<Vec<_>>>()?)),
        ]);
        let digest = hex(&wire_digest(&receipt)?.sha256);
        if let Value::Object(fields) = &mut receipt {
            fields.insert("receipt_id".to_owned(), text(&format!("vr-{digest}")));
        }
        Receipt::try_from_wire(&WireV1::canonical_wire(&receipt, &HARD)?, &HARD)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use syneqis_wire::{Api43BE90E95A9E, Fault, FaultCode, Id, Timestamp, ValidatedText};

    #[test]
    fn caller_cannot_replace_the_verifier_release() {
        let inputs = ReceiptInputs {
            bundle: WireV1::digest_bytes(b"bundle"),
            expected: WireV1::digest_bytes(b"expected"),
            policy: WireV1::digest_bytes(b"policy"),
            trust: None,
            verifier: Id::try_from_text("different-release").ok().unwrap(),
            at: Timestamp::try_from_text("2030-01-02T09:30:00.000Z").ok().unwrap(),
        };
        let empty = Coverage {
            expected: vec![], present: vec![], missing: vec![],
            withheld: vec![], unexpected: vec![], unresolved: vec![],
        };
        assert!(matches!(VerifierV1::make_receipt(&[], &empty, &inputs, &[]),
            Err(Fault { code: FaultCode::Identity, .. })));
    }
}
