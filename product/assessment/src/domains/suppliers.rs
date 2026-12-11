use std::collections::BTreeSet;

use super::{clock, count, declaration, optional, optional_value, supported, Cut, Evidence, Projection, Versioned};
use crate::population::id;
use crate::{array, fault, fields, get, object, text};
use syneqis_wire::{FaultCode, Outcome, Timestamp, Value};

pub(super) fn identity(facts: &Value, evidence: &Evidence<'_>) -> Outcome<Projection> {
    let map = fields(facts, 5)?;
    let service = Versioned::parse(get(map, "service")?)?;
    let expected = Versioned::parse(get(map, "expected_supplier")?)?;
    let dependency = optional(get(map, "dependency")?, Versioned::parse)?;
    let edge = declaration(map, "edge_state", &["CURRENT", "UNKNOWN", "SUPERSEDED"])?;
    let mut candidates = BTreeSet::new();
    for candidate in array(map, "supplier_candidates")? {
        if !candidates.insert(Versioned::parse(candidate)?) {
            return Err(fault(FaultCode::Duplicate));
        }
    }
    let state = match (candidates.len(), dependency.as_ref(), edge) {
        (_, _, "SUPERSEDED") => "SUPERSEDED_DEPENDENCY",
        (_, None, _) | (_, _, "UNKNOWN") => "DEPENDENCY_UNOBSERVED",
        (0, _, _) => "SUPPLIER_UNOBSERVED",
        (1, _, _) if !candidates.contains(&expected) => "SUPPLIER_REVISION_MISMATCH",
        (1, _, _) if !supported(evidence, &["dependency"]) => "EVIDENCE_UNRESOLVED",
        (1, _, _) => "DEPENDENCY_LINKED",
        _ => "AMBIGUOUS_SUPPLIER",
    };
    Ok(Projection { state, details: object([
        ("service", service.value()), ("expected_supplier", expected.value()),
        ("dependency", optional_value(dependency.as_ref(), Versioned::value)), ("edge_state", text(edge)),
        ("candidate_count", count(candidates.len())),
        ("supplier_candidates", Value::Array(candidates.iter().map(Versioned::value).collect())),
    ]) })
}

struct DatedReference {
    revision: Versioned,
    at: Timestamp,
}

impl DatedReference {
    fn parse(value: &Value, field: &str) -> Outcome<Self> {
        let map = fields(value, 2)?;
        Ok(Self { revision: Versioned::parse(get(map, "revision")?)?, at: clock(map, field)? })
    }

    fn value(&self, field: &str) -> Value {
        object([("revision", self.revision.value()), (field, text(self.at.as_str()))])
    }
}

struct CompletedReview {
    revision: Versioned,
    scheduled_for: Timestamp,
    completed_at: Timestamp,
}

impl CompletedReview {
    fn parse(value: &Value) -> Outcome<Self> {
        let map = fields(value, 3)?;
        Ok(Self {
            revision: Versioned::parse(get(map, "revision")?)?, scheduled_for: clock(map, "scheduled_for")?,
            completed_at: clock(map, "completed_at")?,
        })
    }

    fn value(&self) -> Value {
        object([
            ("revision", self.revision.value()), ("scheduled_for", text(self.scheduled_for.as_str())),
            ("completed_at", text(self.completed_at.as_str())),
        ])
    }
}

pub(super) fn lifecycle(facts: &Value, cut: &Cut, evidence: &Evidence<'_>) -> Outcome<Projection> {
    let map = fields(facts, 7)?;
    let supplier = Versioned::parse(get(map, "supplier")?)?;
    let due = clock(map, "review_due_at")?;
    let review = optional(get(map, "review")?, CompletedReview::parse)?;
    let contract = optional(get(map, "contract")?, |entry| DatedReference::parse(entry, "expires_at"))?;
    let questionnaire = optional(get(map, "questionnaire")?, Versioned::parse)?;
    let risk = declaration(map, "declared_risk", &["UNASSESSED", "ACCEPTED", "MITIGATED"])?;
    let lifecycle = declaration(map, "declared_lifecycle", &["PENDING", "APPROVED", "ACTIVE", "INACTIVE"])?;
    if review.as_ref().is_some_and(|row| row.completed_at.as_str() >= cut.end.as_str()) {
        return Err(fault(FaultCode::InconsistentCut));
    }
    let review_status = match review.as_ref() {
        Some(row) if row.scheduled_for.as_str() != due.as_str() => "REVIEW_CYCLE_MISMATCH",
        Some(_) => "COMPLETED",
        None if due.as_str() <= cut.end.as_str() => "DUE",
        _ => "NOT_DUE",
    };
    let contract_status = match contract.as_ref() {
        None => "UNOBSERVED",
        Some(row) if row.at.as_str() <= cut.end.as_str() => "EXPIRED",
        _ => "CURRENT",
    };
    let state = match (review_status, contract_status, &questionnaire, risk) {
        ("REVIEW_CYCLE_MISMATCH", ..) => "REVIEW_CYCLE_MISMATCH",
        ("DUE", _, _, _) => "REVIEW_DUE",
        (_, "UNOBSERVED", _, _) => "CONTRACT_UNOBSERVED",
        (_, "EXPIRED", _, _) => "CONTRACT_EXPIRED",
        (_, _, None, _) => "QUESTIONNAIRE_UNOBSERVED",
        (_, _, _, "UNASSESSED") => "RISK_UNASSESSED",
        ("NOT_DUE", _, _, _) => "REVIEW_NOT_OBSERVED",
        _ if !supported(evidence, &["review", "contract", "risk"]) => "EVIDENCE_UNRESOLVED",
        _ => "DECLARATIONS_LINKED",
    };
    Ok(Projection { state, details: object([
        ("supplier", supplier.value()), ("review_due_at", text(due.as_str())), ("review_status", text(review_status)),
        ("review", optional_value(review.as_ref(), CompletedReview::value)),
        ("contract", optional_value(contract.as_ref(), |entry| entry.value("expires_at"))),
        ("contract_status", text(contract_status)),
        ("questionnaire", optional_value(questionnaire.as_ref(), Versioned::value)),
        ("declared_risk", text(risk)), ("declared_lifecycle", text(lifecycle)),
    ]) })
}

struct Observation {
    source: Versioned,
    supplier: Versioned,
    observed_at: Timestamp,
    value: String,
}

impl Observation {
    fn parse(value: &Value) -> Outcome<Self> {
        let row = fields(value, 4)?;
        Ok(Self {
            source: Versioned::parse(get(row, "source")?)?, supplier: Versioned::parse(get(row, "supplier")?)?,
            observed_at: clock(row, "observed_at")?, value: id(row, "observation")?,
        })
    }

    fn value(&self) -> Value {
        object([
            ("source", self.source.value()), ("supplier", self.supplier.value()),
            ("observed_at", text(self.observed_at.as_str())), ("observation", text(&self.value)),
        ])
    }
}

pub(super) fn change(facts: &Value, cut: &Cut, evidence: &Evidence<'_>) -> Outcome<Projection> {
    let map = fields(facts, 4)?;
    declaration(map, "origin", &["SYNTHETIC"])?;
    let prior = optional(get(map, "baseline")?, Observation::parse)?;
    let current = optional(get(map, "current")?, Observation::parse)?;
    let confidence = declaration(map, "source_confidence", &["CONFIRMED", "UNCERTAIN", "UNOBSERVED"])?;
    if current.as_ref().is_some_and(|row| !cut.contains(&row.observed_at))
        || prior.as_ref().is_some_and(|row| row.observed_at.as_str() >= cut.end.as_str())
    {
        return Err(fault(FaultCode::InconsistentCut));
    }
    let state = match (prior.as_ref(), current.as_ref()) {
        (None, _) => "MISSING_BASELINE",
        (_, None) => "MISSING_CURRENT",
        (Some(prior), Some(current)) if prior.source.id != current.source.id || prior.supplier != current.supplier =>
            "INCOMPARABLE_PROVENANCE",
        (Some(prior), Some(current)) if prior.source == current.source
            || prior.observed_at.as_str() >= current.observed_at.as_str() => return Err(fault(FaultCode::InconsistentCut)),
        _ if confidence != "CONFIRMED" => "SOURCE_UNCERTAIN",
        _ if !supported(evidence, &["baseline", "current"]) => "EVIDENCE_UNRESOLVED",
        (Some(prior), Some(current)) if prior.value == current.value => "STABLE",
        _ => "CHANGE_REVIEW_PROPOSED",
    };
    Ok(Projection { state, details: object([
        ("origin", text("SYNTHETIC")), ("source_confidence", text(confidence)),
        ("baseline", optional_value(prior.as_ref(), Observation::value)),
        ("current", optional_value(current.as_ref(), Observation::value)),
    ]) })
}
