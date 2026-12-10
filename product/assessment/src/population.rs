use std::collections::{BTreeMap, BTreeSet};

use syneqis_kernel::{ProductScope, RawDigest, SourceSystemId, TenantId, WorkspaceId};
use syneqis_recipient::governed_review::Audience;
use syneqis_wire::{FaultCode, Id, Outcome, Timestamp, ValidatedText, Value};

use super::{array, fault, fields, get, number, string, Object};

pub(super) struct Population {
    pub id: String,
    pub revision: String,
    pub edition: String,
    pub scope: ProductScope,
    pub audience: Audience,
    pub start: Timestamp,
    pub end: Timestamp,
    pub controls: Vec<Control>,
    pub findings: BTreeMap<String, BTreeSet<String>>,
}

pub(super) struct Control {
    pub id: String,
    pub predicate: String,
    pub applicable: bool,
    pub weight: i64,
    pub review: Option<ReviewLink>,
}

pub(super) struct ReviewLink {
    pub case_id: String,
    pub position: i64,
    pub receipt: RawDigest,
    pub predicate: String,
}

impl Population {
    pub fn parse(value: &Value) -> Outcome<Self> {
        let map = fields(value, 10)?;
        if string(map, "schema")? != "syneqis-assessment-population/v1" {
            return Err(fault(FaultCode::Unsupported));
        }
        let start = Timestamp::try_from_text(string(map, "window_start")?)?;
        let end = Timestamp::try_from_text(string(map, "window_end")?)?;
        if start.as_str() >= end.as_str() {
            return Err(fault(FaultCode::InconsistentCut));
        }
        let scope = scope(get(map, "scope")?)?;
        let mut controls = BTreeMap::new();
        let mut citations = BTreeSet::new();
        for row in array(map, "controls")? {
            let item = fields(row, 5)?;
            let control_id = id(item, "control")?;
            let predicate = id(item, "predicate")?;
            let applicable = match get(item, "applicable")? {
                Value::Bool(value) => *value,
                _ => return Err(fault(FaultCode::Shape)),
            };
            let weight = number(item, "weight")?;
            if !(1..=1_000_000).contains(&weight) {
                return Err(fault(FaultCode::OutOfRange));
            }
            let review = match get(item, "review")? {
                Value::Null => None,
                value if applicable => {
                    let citation = fields(value, 3)?;
                    let link = ReviewLink {
                        case_id: self::id(citation, "case")?,
                        position: number(citation, "position")?,
                        receipt: RawDigest::from_hex(string(citation, "receipt_sha256")?)?,
                        predicate: predicate.clone(),
                    };
                    if link.position <= 0 {
                        return Err(fault(FaultCode::OutOfRange));
                    }
                    if !citations.insert((link.case_id.clone(), link.position)) {
                        return Err(fault(FaultCode::Duplicate));
                    }
                    Some(link)
                }
                _ => return Err(fault(FaultCode::Shape)),
            };
            if controls.insert(control_id.clone(), Control { id: control_id, predicate, applicable, weight, review }).is_some() {
                return Err(fault(FaultCode::Duplicate));
            }
        }
        let mut findings = BTreeMap::new();
        for row in array(map, "findings")? {
            let item = fields(row, 2)?;
            let mut members = BTreeSet::new();
            for member in array(item, "controls")? {
                let control = id_value(member)?;
                if !controls.contains_key(&control) {
                    return Err(fault(FaultCode::MissingPrerequisite));
                }
                if !members.insert(control) {
                    return Err(fault(FaultCode::Duplicate));
                }
            }
            if findings.insert(id(item, "finding")?, members).is_some() {
                return Err(fault(FaultCode::Duplicate));
            }
        }
        Ok(Self {
            id: id(map, "assessment")?,
            revision: id(map, "revision")?,
            edition: id(map, "catalogue_edition")?,
            scope,
            audience: Audience::parse(string(map, "audience")?)?,
            start,
            end,
            controls: controls.into_values().collect(),
            findings,
        })
    }
}

pub(super) fn scope(value: &Value) -> Outcome<ProductScope> {
    let map = fields(value, 3)?;
    Ok(ProductScope {
        source_system: SourceSystemId::parse(string(map, "source_system")?)?,
        tenant: TenantId::parse(string(map, "tenant")?)?,
        workspace: match get(map, "workspace")? {
            Value::Null => None,
            Value::Text(value) => Some(WorkspaceId::parse(value)?),
            _ => return Err(fault(FaultCode::Shape)),
        },
    })
}

pub(super) fn id(map: &Object, key: &str) -> Outcome<String> {
    Id::try_from_text(string(map, key)?).map(|id| id.as_str().to_owned())
}

pub(super) fn id_value(value: &Value) -> Outcome<String> {
    if let Value::Text(value) = value {
        Id::try_from_text(value).map(|id| id.as_str().to_owned())
    } else {
        Err(fault(FaultCode::Shape))
    }
}
