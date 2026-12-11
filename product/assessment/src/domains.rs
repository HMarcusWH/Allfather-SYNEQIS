//! Product-owned frozen input and output grains for local assessments.

mod analysis;
mod records;
mod suppliers;

use std::collections::BTreeMap;

use syneqis_kernel::{ProductScope, RawDigest};
use syneqis_recipient::governed_review::Audience;
use syneqis_wire::{FaultCode, Outcome, Timestamp, ValidatedText, Value};

use super::population::{id, scope, ReviewLink};
use super::{array, fault, fields, get, number, object, string, text, Object};

pub(super) struct Cut {
    pub start: Timestamp,
    pub end: Timestamp,
}

impl Cut {
    fn contains(&self, moment: &Timestamp) -> bool {
        self.start.as_str() <= moment.as_str() && moment.as_str() < self.end.as_str()
    }
}

pub(super) struct Population<'a> {
    pub id: String,
    pub revision: String,
    pub edition: String,
    pub scope: ProductScope,
    pub audience: Audience,
    pub domain: Domain,
    pub cut: Cut,
    pub members: BTreeMap<String, Member<'a>>,
}

pub(super) struct Member<'a> {
    pub facts: &'a Value,
    pub evidence: BTreeMap<String, ReviewLink>,
}

impl<'a> Population<'a> {
    pub fn parse(value: &'a Value) -> Outcome<Self> {
        let map = fields(value, 10)?;
        if string(map, "schema")? != "syneqis-assessment-domain-population/v1" {
            return Err(fault(FaultCode::Unsupported));
        }
        let domain = Domain::parse(string(map, "integration")?)?;
        let cut = Cut { start: clock(map, "window_start")?, end: clock(map, "window_end")? };
        if cut.start.as_str() >= cut.end.as_str() {
            return Err(fault(FaultCode::InconsistentCut));
        }
        let scope = scope(get(map, "scope")?)?;
        if scope.workspace.is_none() {
            return Err(fault(FaultCode::Scope));
        }
        let rows = array(map, "members")?;
        if rows.len() > 64 {
            return Err(fault(FaultCode::Limit));
        }
        let mut members = BTreeMap::new();
        for row in rows {
            let member = fields(row, 3)?;
            let mut evidence = BTreeMap::new();
            for citation in array(member, "evidence")? {
                let citation = fields(citation, 5)?;
                let role = id(citation, "role")?;
                if !domain.roles().contains(&role.as_str()) {
                    return Err(fault(FaultCode::Shape));
                }
                let link = ReviewLink {
                    case_id: id(citation, "case")?, position: number(citation, "position")?,
                    receipt: RawDigest::from_hex(string(citation, "receipt_sha256")?)?,
                    predicate: id(citation, "predicate")?,
                };
                if link.position <= 0 {
                    return Err(fault(FaultCode::OutOfRange));
                }
                if evidence.insert(role, link).is_some() {
                    return Err(fault(FaultCode::Duplicate));
                }
            }
            let member = Member { facts: get(member, "facts")?, evidence };
            if members.insert(id(fields(row, 3)?, "subject")?, member).is_some() {
                return Err(fault(FaultCode::Duplicate));
            }
        }
        Ok(Self {
            id: id(map, "assessment")?, revision: id(map, "revision")?, edition: id(map, "catalogue_edition")?,
            scope, audience: Audience::parse(string(map, "audience")?)?, domain, cut, members,
        })
    }
}

#[derive(Clone, Copy)]
pub(super) enum Domain {
    Drift,
    Risk,
    Rule,
    Exception,
    Personnel,
    Document,
    Vendor,
    Lifecycle,
    Change,
}

impl Domain {
    const ALL: [Self; 9] = [Self::Drift, Self::Risk, Self::Rule, Self::Exception, Self::Personnel,
        Self::Document, Self::Vendor, Self::Lifecycle, Self::Change];

    fn parse(name: &str) -> Outcome<Self> {
        Self::ALL.into_iter().find(|domain| domain.ip() == name).ok_or_else(|| fault(FaultCode::Unsupported))
    }

    pub fn ip(self) -> &'static str {
        match self {
            Self::Drift => "IP-004", Self::Risk => "IP-019", Self::Rule => "IP-023",
            Self::Exception => "IP-025", Self::Personnel => "IP-027", Self::Document => "IP-028",
            Self::Vendor => "IP-029", Self::Lifecycle => "IP-030", Self::Change => "IP-031",
        }
    }

    pub fn grain(self) -> &'static str {
        match self {
            Self::Drift => "POSTURE_SIGNAL", Self::Risk => "TENANT_RISK", Self::Rule => "RULE_TEST_CASE",
            Self::Exception => "EXCEPTION_REVISION", Self::Personnel => "TRAINING_ASSIGNMENT",
            Self::Document => "DOCUMENT_REQUIREMENT", Self::Vendor => "SERVICE_DEPENDENCY",
            Self::Lifecycle => "SUPPLIER_REVIEW", Self::Change => "SUPPLIER_OBSERVATION_PAIR",
        }
    }

    fn roles(self) -> &'static [&'static str] {
        match self {
            Self::Drift => &["baseline", "current"], Self::Risk => &["assumptions", "treatment"],
            Self::Rule => &["rule", "expectation"], Self::Exception => &["compensating-control", "risk", "disposition"],
            Self::Personnel => &["assignment"], Self::Document => &["artifact"], Self::Vendor => &["dependency"],
            Self::Lifecycle => &["review", "contract", "risk"], Self::Change => &["baseline", "current"],
        }
    }

    pub fn assess(self, facts: &Value, cut: &Cut, evidence: &Evidence<'_>) -> Outcome<Projection> {
        match self {
            Self::Drift => analysis::drift(facts, cut, evidence), Self::Risk => analysis::risk(facts, evidence),
            Self::Rule => analysis::rule(facts, evidence), Self::Exception => records::exception(facts, cut, evidence),
            Self::Personnel => records::personnel(facts, cut, evidence), Self::Document => records::document(facts, cut, evidence),
            Self::Vendor => suppliers::identity(facts, evidence), Self::Lifecycle => suppliers::lifecycle(facts, cut, evidence),
            Self::Change => suppliers::change(facts, cut, evidence),
        }
    }
}

type Evidence<'a> = BTreeMap<&'a str, &'static str>;

pub(super) struct Projection {
    pub state: &'static str,
    pub details: Value,
}

fn supported(evidence: &Evidence<'_>, roles: &[&str]) -> bool {
    roles.iter().all(|role| evidence.get(role) == Some(&"SUPPORTED_SCOPED"))
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct Versioned {
    id: String,
    version: String,
}

impl Versioned {
    fn parse(value: &Value) -> Outcome<Self> {
        let row = fields(value, 2)?;
        Ok(Self { id: id(row, "id")?, version: id(row, "version")? })
    }

    fn value(&self) -> Value {
        object([("id", text(&self.id)), ("version", text(&self.version))])
    }
}

fn optional<'a, T>(value: &'a Value, parse: impl FnOnce(&'a Value) -> Outcome<T>) -> Outcome<Option<T>> {
    if matches!(value, Value::Null) { Ok(None) } else { parse(value).map(Some) }
}

fn optional_value<T>(value: Option<&T>, encode: impl FnOnce(&T) -> Value) -> Value {
    value.map_or(Value::Null, encode)
}

fn clock(map: &Object, key: &str) -> Outcome<Timestamp> {
    Timestamp::try_from_text(string(map, key)?)
}

fn declaration<'a>(map: &'a Object, key: &str, allowed: &[&str]) -> Outcome<&'a str> {
    let value = string(map, key)?;
    if !allowed.contains(&value) {
        return Err(fault(FaultCode::Shape));
    }
    Ok(value)
}

fn count(value: usize) -> Value {
    Value::Integer(value as i64)
}
