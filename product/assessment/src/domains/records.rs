use std::collections::BTreeMap;

use super::{clock, count, declaration, optional, optional_value, supported, Cut, Evidence, Projection, Versioned};
use crate::population::id;
use crate::{array, fault, fields, get, object, text};
use syneqis_wire::{FaultCode, Outcome, Timestamp, ValidatedText, Value};

pub(super) fn exception(facts: &Value, cut: &Cut, evidence: &Evidence<'_>) -> Outcome<Projection> {
    let map = fields(facts, 6)?;
    let policy = Versioned::parse(get(map, "policy")?)?;
    let requested = Versioned::parse(get(map, "requested_scope")?)?;
    let reviewed = optional(get(map, "reviewed_scope")?, Versioned::parse)?;
    let expires_at = clock(map, "expires_at")?;
    let disposition = declaration(map, "declared_disposition", &["REQUESTED", "REJECTED", "APPROVED"])?;
    let reason = optional(get(map, "justification")?, |entry| match entry {
        Value::Text(reason) if reason.len() <= 512 => Ok(reason.trim()),
        Value::Text(_) => Err(fault(FaultCode::Limit)),
        _ => Err(fault(FaultCode::Shape)),
    })?.filter(|reason| !reason.is_empty());

    let state = match (reviewed.as_ref(), disposition) {
        (Some(reviewed), _) if *reviewed != requested => "SCOPE_CHANGED",
        (_, "REJECTED") => "DECLARED_REJECTED",
        _ if expires_at.as_str() <= cut.end.as_str() => "EXPIRED",
        _ if reason.is_none() => "MISSING_JUSTIFICATION",
        _ if !supported(evidence, &["compensating-control", "risk"]) => "COMPENSATION_UNRESOLVED",
        (None, _) | (_, "REQUESTED") => "DISPOSITION_UNOBSERVED",
        _ if !supported(evidence, &["disposition"]) => "DISPOSITION_UNRESOLVED",
        _ => "DECLARED_DISPOSITION_LINKED",
    };
    Ok(Projection { state, details: object([
        ("policy", policy.value()), ("requested_scope", requested.value()),
        ("reviewed_scope", optional_value(reviewed.as_ref(), Versioned::value)),
        ("expires_at", text(expires_at.as_str())), ("declared_disposition", text(disposition)),
        ("has_justification", Value::Bool(reason.is_some())),
    ]) })
}

struct Training {
    assignment: Versioned,
    course: Versioned,
}

impl Training {
    fn parse(value: &Value) -> Outcome<Self> {
        let map = fields(value, 2)?;
        Ok(Self { assignment: Versioned::parse(get(map, "assignment")?)?, course: Versioned::parse(get(map, "course")?)? })
    }

    fn value(&self) -> Value {
        object([("assignment", self.assignment.value()), ("course", self.course.value())])
    }
}

pub(super) fn personnel(facts: &Value, cut: &Cut, evidence: &Evidence<'_>) -> Outcome<Projection> {
    let map = fields(facts, 6)?;
    declaration(map, "origin", &["SYNTHETIC"])?;
    let group = Versioned::parse(get(map, "group")?)?;
    let requested = Training::parse(get(map, "required_training")?)?;
    let observed = optional(get(map, "observed_training")?, Training::parse)?;
    let expiry = clock(map, "expires_at")?;
    let mut identities = BTreeMap::new();
    for candidate in array(map, "candidates")? {
        let row = fields(candidate, 2)?;
        let subject = id(row, "synthetic_subject")?;
        let status = declaration(row, "status", &["ACTIVE", "REMOVED"])?;
        if identities.insert(subject, status).is_some() {
            return Err(fault(FaultCode::Duplicate));
        }
    }

    let state = if identities.is_empty() {
        "EMPTY_SCOPE"
    } else if identities.len() != 1 {
        "AMBIGUOUS_IDENTITY"
    } else if identities.values().next() == Some(&"REMOVED") {
        "REMOVED_SUBJECT"
    } else if expiry.as_str() <= cut.end.as_str() {
        "EXPIRED"
    } else {
        match observed.as_ref() {
            None => "TRAINING_UNOBSERVED",
            Some(observed) if observed.assignment != requested.assignment || observed.course != requested.course =>
                "TRAINING_REVISION_MISMATCH",
            Some(_) if !supported(evidence, &["assignment"]) => "EVIDENCE_UNRESOLVED",
            Some(_) => "APPLICABILITY_LINKED",
        }
    };
    Ok(Projection { state, details: object([
        ("group", group.value()), ("candidate_count", count(identities.len())),
        ("required_training", requested.value()),
        ("observed_training", optional_value(observed.as_ref(), Training::value)),
        ("expires_at", text(expiry.as_str())),
    ]) })
}

pub(super) fn document(facts: &Value, cut: &Cut, evidence: &Evidence<'_>) -> Outcome<Projection> {
    let map = fields(facts, 5)?;
    let requirement = Versioned::parse(get(map, "requirement")?)?;
    let required = Versioned::parse(get(map, "required_artifact")?)?;
    let observed = optional(get(map, "observed_artifact")?, Versioned::parse)?;
    let snooze = optional(get(map, "snoozed_until")?, |value| match value {
        Value::Text(value) => Timestamp::try_from_text(value),
        _ => Err(fault(FaultCode::Shape)),
    })?;
    let declared = declaration(map, "declared_state", &["MISSING", "LINKED", "FULFILLED", "SNOOZED"])?;
    let state = match (declared, observed.as_ref(), snooze.as_ref()) {
        ("SNOOZED", _, None) => "SNOOZE_UNOBSERVED",
        ("SNOOZED", _, Some(snooze)) if snooze.as_str() > cut.end.as_str() => "DECLARED_SNOOZED",
        ("SNOOZED", _, Some(_)) => "SNOOZE_EXPIRED",
        ("MISSING", None, _) => "DECLARED_MISSING",
        ("MISSING", Some(_), _) => "DECLARATION_DIVERGES",
        (_, None, _) => "ARTIFACT_UNOBSERVED",
        (_, Some(observed), _) if *observed != required => "ARTIFACT_REVISION_MISMATCH",
        _ if !supported(evidence, &["artifact"]) => "EVIDENCE_UNRESOLVED",
        ("FULFILLED", _, _) => "DECLARED_FULFILLMENT_LINKED",
        _ => "DECLARED_LINK_CHECKED",
    };
    Ok(Projection { state, details: object([
        ("requirement", requirement.value()), ("required_artifact", required.value()),
        ("observed_artifact", optional_value(observed.as_ref(), Versioned::value)),
        ("declared_state", text(declared)),
        ("snoozed_until", optional_value(snooze.as_ref(), |cut| text(cut.as_str()))),
    ]) })
}
