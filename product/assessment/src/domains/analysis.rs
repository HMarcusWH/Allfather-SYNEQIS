use super::{clock, count, optional, optional_value, supported, Cut, Evidence, Projection, Versioned};
use crate::population::id;
use crate::{fault, fields, get, number, object, string, text};
use syneqis_wire::{FaultCode, Outcome, Timestamp, Value};

struct Signal {
    source: Versioned,
    recorded_at: Timestamp,
    value: Option<i64>,
}

impl Signal {
    fn parse(value: &Value) -> Outcome<Self> {
        let row = fields(value, 3)?;
        Ok(Self {
            source: Versioned::parse(get(row, "source")?)?, recorded_at: clock(row, "recorded_at")?,
            value: optional(get(row, "value")?, integer)?,
        })
    }

    fn value(&self) -> Value {
        object([
            ("source", self.source.value()), ("recorded_at", text(self.recorded_at.as_str())),
            ("value", self.value.map_or(Value::Null, Value::Integer)),
        ])
    }
}

pub(super) fn drift(facts: &Value, cut: &Cut, evidence: &Evidence<'_>) -> Outcome<Projection> {
    let map = fields(facts, 3)?;
    let baseline = optional(get(map, "baseline")?, Signal::parse)?;
    let current = optional(get(map, "current")?, Signal::parse)?;
    let expectation = optional(get(map, "expected")?, |entry| match entry {
        Value::Text(value) if matches!(value.as_str(), "STABLE" | "DRIFT") => Ok(value.as_str()),
        _ => Err(fault(FaultCode::Shape)),
    })?;
    if current.as_ref().is_some_and(|sample| !cut.contains(&sample.recorded_at))
        || baseline.as_ref().is_some_and(|sample| sample.recorded_at.as_str() >= cut.end.as_str())
    {
        return Err(fault(FaultCode::InconsistentCut));
    }
    let measured = match (&baseline, &current) {
        (None, _) => "MISSING_BASELINE",
        (_, None) => "MISSING_CURRENT",
        (Some(prior), Some(now)) => {
            if prior.source.id != now.source.id {
                "INCOMPARABLE_SOURCE"
            } else if prior.source == now.source || prior.recorded_at.as_str() >= now.recorded_at.as_str() {
                return Err(fault(FaultCode::InconsistentCut));
            } else if !supported(evidence, &["baseline", "current"]) {
                "EVIDENCE_UNRESOLVED"
            } else {
                match (prior.value, now.value) {
                    (None, _) => "MISSING_BASELINE",
                    (_, None) => "MISSING_CURRENT",
                    (Some(a), Some(b)) if a == b => "STABLE",
                    _ => "DRIFT",
                }
            }
        }
    };
    let comparison = match expectation {
        None => "EXPECTATION_UNOBSERVED",
        Some(want) if measured == want => "MATCH",
        Some(_) if matches!(measured, "STABLE" | "DRIFT") => "MISMATCH",
        _ => "UNRESOLVED",
    };
    Ok(Projection { state: measured, details: object([
        ("baseline", optional_value(baseline.as_ref(), Signal::value)),
        ("current", optional_value(current.as_ref(), Signal::value)),
        ("expected", expectation.map_or(Value::Null, text)), ("comparison", text(comparison)),
    ]) })
}

struct Estimate {
    likelihood: i64,
    impact: i64,
}

impl Estimate {
    fn parse(value: &Value) -> Outcome<Self> {
        let row = fields(value, 2)?;
        let result = Self { likelihood: number(row, "likelihood")?, impact: number(row, "impact")? };
        if !(1..=5).contains(&result.likelihood) || !(1..=5).contains(&result.impact) {
            return Err(fault(FaultCode::OutOfRange));
        }
        Ok(result)
    }

    fn product(&self) -> i64 { self.likelihood * self.impact }

    fn value(&self) -> Value {
        object([("likelihood", Value::Integer(self.likelihood)), ("impact", Value::Integer(self.impact))])
    }
}

pub(super) fn risk(facts: &Value, evidence: &Evidence<'_>) -> Outcome<Projection> {
    let map = fields(facts, 7)?;
    let template = Versioned::parse(get(map, "template")?)?;
    let assumptions = Versioned::parse(get(map, "assumptions")?)?;
    let formula = string(map, "formula")?;
    if formula.is_empty() || formula.len() > 64 {
        return Err(fault(FaultCode::Shape));
    }
    let inherent = optional(get(map, "inherent")?, Estimate::parse)?;
    let residual = optional(get(map, "residual")?, Estimate::parse)?;
    let base_display = optional(get(map, "displayed_inherent")?, integer)?;
    let after_display = optional(get(map, "displayed_residual")?, integer)?;
    let comparable = formula == "local-risk-grid/v1";
    let base = inherent.as_ref().filter(|_| comparable && supported(evidence, &["assumptions"]))
        .map(Estimate::product);
    let after = residual.as_ref().filter(|_| base.is_some() && supported(evidence, &["treatment"]))
        .map(Estimate::product);
    let mismatch = matches!((base, base_display), (Some(actual), Some(want)) if actual != want)
        || matches!((after, after_display), (Some(actual), Some(want)) if actual != want);
    let state = match (comparable, base, after, base_display, after_display, mismatch) {
        (false, ..) => "UNSUPPORTED_FORMULA",
        (_, _, _, _, _, true) => "SCORE_MISMATCH",
        (_, None, ..) if inherent.is_none() => "MISSING_INHERENT",
        (_, None, ..) => "ASSUMPTIONS_UNRESOLVED",
        (_, _, None, ..) if residual.is_none() => "MISSING_RESIDUAL",
        (_, _, None, ..) => "TREATMENT_UNRESOLVED",
        (_, _, _, Some(_), Some(_), _) => "SCORES_MATCH",
        _ => "DISPLAY_UNOBSERVED",
    };
    Ok(Projection { state, details: object([
        ("scenario_template", template.value()), ("assumptions", assumptions.value()),
        ("formula", text(formula)),
        ("inherent", estimate(inherent.as_ref(), base, base_display)),
        ("residual", estimate(residual.as_ref(), after, after_display)),
    ]) })
}

fn estimate(declared: Option<&Estimate>, computed: Option<i64>, displayed: Option<i64>) -> Value {
    object([
        ("inputs", optional_value(declared, Estimate::value)),
        ("computed", computed.map_or(Value::Null, Value::Integer)),
        ("displayed", displayed.map_or(Value::Null, Value::Integer)),
    ])
}

pub(super) fn rule(facts: &Value, evidence: &Evidence<'_>) -> Outcome<Projection> {
    let map = fields(facts, 5)?;
    let obligation = Versioned::parse(get(map, "obligation")?)?;
    let rule = fields(get(map, "rule")?, 3)?;
    let revision = Versioned::parse(get(rule, "revision")?)?;
    let operator = id(rule, "operator")?;
    let bound = number(rule, "bound")?;
    let input_basis = Versioned::parse(get(map, "input_basis")?)?;
    let input = optional(get(map, "input")?, integer)?;
    let expected = optional(get(map, "expected")?, boolean)?;
    let observed = match (operator.as_str(), input) {
        ("AT_MOST", Some(input)) => Some(input <= bound),
        ("AT_LEAST", Some(input)) => Some(input >= bound),
        ("EQUALS", Some(input)) => Some(input == bound),
        _ => None,
    };
    let state = match (observed, expected) {
        _ if !matches!(operator.as_str(), "AT_MOST" | "AT_LEAST" | "EQUALS") => "UNSUPPORTED_RULE",
        (None, _) => "MISSING_INPUT",
        (_, None) => "MISSING_EXPECTATION",
        _ if !supported(evidence, &["rule", "expectation"]) => "EVIDENCE_UNRESOLVED",
        (Some(actual), Some(expected)) if actual != expected => "PROPERTY_FAILED",
        _ => "PROPERTY_MATCHES",
    };
    Ok(Projection { state, details: object([
        ("obligation", obligation.value()), ("rule", revision.value()), ("operator", text(&operator)),
        ("bound", Value::Integer(bound)), ("input_basis", input_basis.value()),
        ("input", input.map_or(Value::Null, Value::Integer)),
        ("expected", expected.map_or(Value::Null, Value::Bool)),
        ("observed", observed.map_or(Value::Null, Value::Bool)),
        ("cases_compared", count(usize::from(matches!(state, "PROPERTY_FAILED" | "PROPERTY_MATCHES")))),
    ]) })
}

fn integer(value: &Value) -> Outcome<i64> {
    match value {
        Value::Integer(value) => Ok(*value), _ => Err(fault(FaultCode::Shape)),
    }
}

fn boolean(value: &Value) -> Outcome<bool> {
    match value {
        Value::Bool(value) => Ok(*value), _ => Err(fault(FaultCode::Shape)),
    }
}
