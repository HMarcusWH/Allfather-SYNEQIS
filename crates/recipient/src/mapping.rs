use crate::error::fault;
use crate::receipt_binding::{array, as_text, field, limits, object, optional_text, read, ref_set, wire_bytes};
use crate::{Api5CE92036E095, PredicateDraft, RecipientV1};
use syneqis_wire::*;

pub(crate) fn status_name(status: &Status) -> &'static str {
    match status {
        Status::Valid => "VALID",
        Status::Invalid => "INVALID",
        Status::Incomplete => "INCOMPLETE",
        Status::Unverified => "UNVERIFIED",
        Status::NotApplicable => "NOT_APPLICABLE",
        Status::OperationalError => "OPERATIONAL_ERROR",
    }
}

fn same_scope(left: &Value, right: &Value) -> Outcome<bool> {
    Ok(as_text(field(left, "source_system")?)? == as_text(field(right, "source_system")?)?
        && as_text(field(left, "tenant")?)? == as_text(field(right, "tenant")?)?
        && optional_text(field(left, "workspace")?)? == optional_text(field(right, "workspace")?)?)
}

fn receipt_result(receipt: &Value) -> Outcome<(Status, Option<&'static str>)> {
    let order = ["DISCLOSED_INTEGRITY", "TRUST", "EXPECTED_COVERAGE", "REQUIRED_LINKS"];
    let checks = array(field(receipt, "checks")?)?;
    if checks.len() != order.len() {
        return Err(fault(FaultCode::Identity));
    }
    let mut statuses = Vec::with_capacity(order.len());
    for (check, id) in checks.iter().zip(order) {
        if as_text(field(check, "check_id")?)? != id {
            return Err(fault(FaultCode::Identity));
        }
        let status = as_text(field(check, "status")?)?;
        if !matches!(status, "VALID" | "INVALID" | "OPERATIONAL_ERROR" | "INCOMPLETE" | "UNVERIFIED")
            || (status == "VALID" && id == "TRUST" && matches!(field(receipt, "trust_digest")?, Value::Null))
        {
            return Err(fault(FaultCode::Identity));
        }
        statuses.push(status);
    }
    let outcome = if statuses.contains(&"INVALID") {
        (Status::Invalid, Some("INVALID_RECEIPT"))
    } else if statuses.contains(&"OPERATIONAL_ERROR") {
        (Status::OperationalError, Some("OPERATIONAL_ERROR"))
    } else if statuses.contains(&"INCOMPLETE") {
        (Status::Incomplete, Some("INCOMPLETE_RECEIPT"))
    } else if statuses.contains(&"UNVERIFIED") {
        (Status::Unverified, Some("UNVERIFIED_RECEIPT"))
    } else {
        (Status::Valid, None)
    };
    Ok(outcome)
}

impl Api5CE92036E095 for RecipientV1 {
    fn evaluate_binding(binding: &Binding, subject: &NativeRef, receipt: &Receipt, at: &Timestamp) -> Outcome<PredicateDraft> {
        let binding = read(binding)?;
        let subject_value = read(subject)?;
        let receipt_value = read(receipt)?;
        let coverage = field(&receipt_value, "coverage")?;
        let present = ref_set(field(coverage, "present")?)?;
        if !present.contains(subject.canonical_wire_bytes()) {
            return Err(fault(FaultCode::Scope));
        }
        let receipt_result = receipt_result(&receipt_value)?;
        let requirements = array(field(&binding, "required_evidence")?)?;
        let mut unknown_condition = false;
        let mut missing_evidence = false;
        for requirement in requirements {
            let reference = field(requirement, "required_ref")?;
            if !matches!(reference, Value::Null) && !same_scope(reference, &subject_value)? {
                return Err(fault(FaultCode::Scope));
            }
            if !matches!(field(requirement, "mandatory")?, Value::Bool(true)) {
                continue;
            }
            if as_text(field(requirement, "condition_id")?)? != "ALWAYS" {
                unknown_condition = true;
                continue;
            }
            let kind = as_text(field(requirement, "kind")?)?;
            let use_ref = if matches!(reference, Value::Null) { &subject_value } else { reference };
            if as_text(field(use_ref, "kind")?)? != kind || !present.contains(&wire_bytes(use_ref)?) {
                missing_evidence = true;
            }
        }
        let expires_at = object(&binding)?.get("expires_at").map(as_text).transpose()?;
        let (status, gap) = match as_text(field(&binding, "applicability")?)? {
            "DOES_NOT_APPLY" => (Status::NotApplicable, None),
            "UNDETERMINED" => (Status::Unverified, Some("APPLICABILITY_UNKNOWN")),
            _ if expires_at.is_some_and(|time| at.as_str() >= time) =>
                (Status::Unverified, Some("BINDING_EXPIRED")),
            _ if unknown_condition => (Status::Unverified, Some("UNSUPPORTED_CONDITION")),
            _ if missing_evidence => (Status::Incomplete, Some("MISSING_REQUIRED_EVIDENCE")),
            _ => receipt_result,
        };
        Ok(PredicateDraft {
            binding: Id::try_from_text(as_text(field(&binding, "binding_id")?)?)?,
            subject: NativeRef::try_from_wire(subject.canonical_wire_bytes(), &limits())?,
            receipt: WireV1::digest_checked_wire(receipt),
            status,
            gaps: gap.map(Id::try_from_text).transpose()?.into_iter().collect(),
        })
    }
}
