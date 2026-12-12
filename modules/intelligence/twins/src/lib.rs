//! Read-only entity and relationship projection over a verified temporal cut.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use syneqis_history::{as_text, fault, object, report_with_digest, text, Head, Revision, Snapshot};
use syneqis_wire::{FaultCode, Id, Outcome, ValidatedText, Value};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Identity<'a> {
    Organization(&'a str),
    Relationship { from: &'a str, to: &'a str, predicate: &'a str },
}

enum Fact<'a> {
    Organization { key: &'a str, label: &'a str },
    Relationship { from: &'a str, to: &'a str, predicate: &'a str },
}

impl<'a> Fact<'a> {
    fn identity(&self) -> Identity<'a> {
        match *self {
            Self::Organization { key, .. } => Identity::Organization(key),
            Self::Relationship { from, to, predicate } => Identity::Relationship { from, to, predicate },
        }
    }

    fn parse(value: &'a Value) -> Outcome<Option<Self>> {
        let Value::Object(fields) = value else { return Err(fault(FaultCode::Shape)); };
        let parsed = match fields.get("type") {
            Some(Value::Text(kind)) if kind == "organization" => {
                if fields.len() != 3 { return Err(fault(FaultCode::Shape)); }
                let key = as_text(fields, "identity_key")?;
                let label = as_text(fields, "label")?;
                Id::try_from_text(key)?;
                if label.trim().is_empty() || label.len() > 256 || label.chars().any(char::is_control) {
                    return Err(fault(FaultCode::Shape));
                }
                Self::Organization { key, label }
            }
            Some(Value::Text(kind)) if kind == "relationship" => {
                if fields.len() != 4 { return Err(fault(FaultCode::Shape)); }
                let from = as_text(fields, "from")?;
                let to = as_text(fields, "to")?;
                let predicate = as_text(fields, "predicate")?;
                for id in [from, to, predicate] {
                    Id::try_from_text(id)?;
                }
                if from == to { return Err(fault(FaultCode::Shape)); }
                Self::Relationship { from, to, predicate }
            }
            _ => return Ok(None),
        };
        Ok(Some(parsed))
    }
}

fn history_pins(snapshot: &Snapshot, subject: &str) -> Value {
    Value::Array(snapshot.revisions(subject).expect("known subject").iter().map(Revision::provenance).collect())
}

fn hold(subject: &str, reason: &str, versions: Value) -> Value {
    object([
        ("id", text(subject)),
        ("reason", text(reason)),
        ("versions", versions),
    ])
}

fn stable_identity(snapshot: &Snapshot, subject: &str, identity: Identity<'_>) -> Outcome<bool> {
    let history = snapshot.revisions(subject).expect("known subject");
    for revision in history.iter().filter_map(Revision::historical_value) {
        let Some(prior) = Fact::parse(revision)? else { return Ok(false); };
        if prior.identity() != identity { return Ok(false); }
    }
    Ok(true)
}

/// Expose bounded organization and relationship records under their verified
/// history basis. Unresolved identity, version and endpoint claims are held.
pub fn project(snapshot: &Snapshot) -> Outcome<Value> {
    let mut organizations = Vec::new();
    let mut relation_candidates = Vec::new();
    let mut held = Vec::new();
    let mut owners = BTreeMap::<&str, Vec<&str>>::new();
    let mut relation_keys = BTreeMap::<(&str, &str, &str), usize>::new();

    for subject in snapshot.subjects() {
        let head = snapshot.head(subject).expect("known subject");
        let (revision, value) = match head {
            Head::Current(revision, value) => (revision, value),
            Head::Ineligible(_) => {
                held.push(hold(subject, "INELIGIBLE", history_pins(snapshot, subject)));
                continue;
            }
            Head::Ambiguous(_) => {
                held.push(hold(subject, "AMBIGUOUS_HEAD_HOLD", history_pins(snapshot, subject)));
                continue;
            }
        };
        let Some(fact) = Fact::parse(value)? else { continue; };
        if !stable_identity(snapshot, subject, fact.identity())? {
            held.push(hold(subject, "IDENTITY_CHANGED_HOLD", history_pins(snapshot, subject)));
            continue;
        }
        match fact {
            Fact::Organization { key, label } => {
                owners.entry(key).or_default().push(subject);
                organizations.push((subject, key, label, revision));
            }
            Fact::Relationship { from, to, predicate } => {
                *relation_keys.entry((from, to, predicate)).or_default() += 1;
                relation_candidates.push((subject, from, to, predicate, revision));
            }
        }
    }

    let mut admitted_entities = BTreeSet::new();
    let mut entities = Vec::new();
    for (subject, key, label, revision) in organizations {
        let versions = history_pins(snapshot, subject);
        if owners[key].len() != 1 {
            held.push(hold(subject, "AMBIGUOUS_IDENTITY_KEY", versions));
            continue;
        }
        admitted_entities.insert(subject);
        entities.push(object([
            ("id", text(subject)),
            ("identity_key", text(key)),
            ("label", text(label)),
            ("current", revision.provenance()),
            ("versions", versions),
        ]));
    }

    let mut relationships = Vec::new();
    for (subject, from, to, predicate, revision) in relation_candidates {
        let versions = history_pins(snapshot, subject);
        if relation_keys[&(from, to, predicate)] != 1 {
            held.push(hold(subject, "AMBIGUOUS_RELATIONSHIP_KEY", versions));
            continue;
        }
        if !admitted_entities.contains(from) || !admitted_entities.contains(to) {
            held.push(hold(subject, "ENDPOINT_UNRESOLVED", versions));
            continue;
        }
        relationships.push(object([
            ("id", text(subject)),
            ("from", text(from)),
            ("to", text(to)),
            ("predicate", text(predicate)),
            ("current", revision.provenance()),
            ("versions", versions),
        ]));
    }

    report_with_digest(object([
        ("schema", text("syneqis-twin-read-model/v1")),
        ("basis", snapshot.basis()?),
        ("entities", Value::Array(entities)),
        ("relationships", Value::Array(relationships)),
        ("held", Value::Array(held)),
    ]))
}

/// Resolve a displayed name without silently conflating distinct organizations.
/// A caller may disambiguate by exact stable key. Competing heads sharing that
/// key remain a hold even if a different spelling would hide the collision.
pub fn resolve(snapshot: &Snapshot, label: &str, key: Option<&str>) -> Outcome<Value> {
    if label.trim().is_empty() || label.len() > 256 || label.chars().any(char::is_control) {
        return Err(fault(FaultCode::Shape));
    }
    if let Some(key) = key {
        Id::try_from_text(key)?;
    }

    let mut owners = BTreeMap::<&str, usize>::new();
    let mut matches = Vec::new();
    for subject in snapshot.subjects() {
        let (heads, certain) = match snapshot.head(subject).expect("known subject") {
            Head::Current(revision, _) => (vec![revision], true),
            Head::Ambiguous(heads) => (heads, false),
            Head::Ineligible(_) => continue,
        };
        for revision in heads {
            let Some(value) = revision.historical_value() else { continue; };
            let Some(Fact::Organization { key: candidate, label: name }) = Fact::parse(value)?
                else { continue; };
            *owners.entry(candidate).or_default() += 1;
            if name == label && key.is_none_or(|selected| selected == candidate) {
                let stable = certain && stable_identity(snapshot, subject, Identity::Organization(candidate))?;
                matches.push((subject, candidate, revision, stable));
            }
        }
    }
    let status = match matches.as_slice() {
        [] => "UNOBSERVED",
        [(_, candidate, _, true)] if owners[candidate] == 1 => "RESOLVED",
        _ => "AMBIGUOUS",
    };
    let candidates = matches.into_iter().map(|(subject, candidate, revision, stable)| object([
        ("subject", text(subject)),
        ("identity_key", text(candidate)),
        ("effective_at", text(revision.effective_at())),
        ("position", Value::Integer(revision.position())),
        ("unique_stable_head", Value::Bool(stable && owners[candidate] == 1)),
    ])).collect();
    report_with_digest(object([
        ("schema", text("syneqis-twin-selection/v1")),
        ("basis", snapshot.basis()?),
        ("label", text(label)),
        ("identity_key", key.map_or(Value::Null, text)),
        ("status", text(status)),
        ("candidates", Value::Array(candidates)),
    ]))
}
