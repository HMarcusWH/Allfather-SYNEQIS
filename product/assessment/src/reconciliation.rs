use std::collections::BTreeSet;

use syneqis_kernel::RawDigest;
use syneqis_wire::{FaultCode, Outcome, Timestamp, ValidatedText, Value};

use super::population::{id, id_value, scope, Population};
use super::{array, fault, fields, get, number, object, string, text};

#[derive(Clone, Copy)]
enum Grain {
    ApplicableControl,
    AssessedControl,
    Finding,
    FindingMembership,
}

impl Grain {
    fn parse(value: &str) -> Outcome<Self> {
        match value {
            "APPLICABLE_CONTROL" => Ok(Self::ApplicableControl),
            "ASSESSED_CONTROL" => Ok(Self::AssessedControl),
            "FINDING" => Ok(Self::Finding),
            "FINDING_MEMBERSHIP" => Ok(Self::FindingMembership),
            _ => Err(fault(FaultCode::Unsupported)),
        }
    }

    fn expected_rows(self, population: &Population, assessed: &[&str]) -> BTreeSet<Member> {
        match self {
            Self::ApplicableControl => population.controls.iter().filter(|row| row.applicable)
                .map(|row| Member::Id(row.id.to_owned())).collect(),
            Self::AssessedControl => assessed.iter()
                .map(|id| Member::Id((*id).to_owned())).collect(),
            Self::Finding => population.findings.keys().cloned().map(Member::Id).collect(),
            Self::FindingMembership => population.findings.iter()
                .flat_map(|(finding, controls)| controls.iter().map(|control| {
                    Member::Membership(finding.to_owned(), control.to_owned())
                })).collect(),
        }
    }

    fn parse_member(self, value: &Value) -> Outcome<Member> {
        match self {
            Self::FindingMembership => {
                let map = fields(value, 2)?;
                Ok(Member::Membership(id(map, "finding")?, id(map, "control")?))
            }
            _ => Ok(Member::Id(id_value(value)?)),
        }
    }
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
enum Member {
    Id(String),
    Membership(String, String),
}

impl Member {
    fn value(&self) -> Value {
        match self {
            Self::Id(id) => text(id),
            Self::Membership(finding, control) => object([
                ("finding", text(finding)),
                ("control", text(control)),
            ]),
        }
    }
}

pub(super) fn compare(
    population: &Population,
    population_pin: RawDigest,
    value: &Value,
    assessed: &[&str],
) -> Outcome<Value> {
    let report = fields(value, 2)?;
    if string(report, "schema")? != "syneqis-assessment-reports/v1" {
        return Err(fault(FaultCode::Unsupported));
    }
    let mut names = BTreeSet::new();
    let mut rows = Vec::new();
    for row in array(report, "exports")? {
        let input = fields(row, 12)?;
        let name = id(input, "name")?;
        if !names.insert(name.clone()) {
            return Err(fault(FaultCode::Duplicate));
        }
        let grain_name = string(input, "grain")?;
        let grain = Grain::parse(grain_name)?;
        let count = number(input, "count")?;
        if count < 0 {
            return Err(fault(FaultCode::OutOfRange));
        }
        let report_start = Timestamp::try_from_text(string(input, "window_start")?)?;
        let report_end = Timestamp::try_from_text(string(input, "window_end")?)?;
        if report_start.as_str() >= report_end.as_str() {
            return Err(fault(FaultCode::InconsistentCut));
        }
        let claimed = RawDigest::from_hex(string(input, "population_sha256")?)?;
        let mismatch = [
            ("population", population_pin != claimed),
            ("assessment", population.id != id(input, "assessment")?),
            ("revision", population.revision != id(input, "revision")?),
            ("catalogue_edition", population.edition != id(input, "catalogue_edition")?),
            ("scope", population.scope != scope(get(input, "scope")?)?),
            ("audience", population.audience.as_str() != string(input, "audience")?),
            ("window_start", population.start.as_str() != report_start.as_str()),
            ("window_end", population.end.as_str() != report_end.as_str()),
        ].into_iter().filter(|(_, different)| *different).map(|(field, _)| text(field))
            .collect::<Vec<_>>();
        let expected = grain.expected_rows(population, assessed);
        let expected_count = expected.len() as i64;
        let observed = match get(input, "members")? {
            Value::Null => None,
            Value::Array(values) => Some(values.iter().map(|member| grain.parse_member(member))
                .collect::<Outcome<Vec<_>>>()?),
            _ => return Err(fault(FaultCode::Shape)),
        };
        let comparable = mismatch.is_empty();
        let details = if comparable {
            compare_rows(&expected, count, observed)
        } else {
            object([
                ("status", text("INCOMPARABLE")),
                ("basis_differences", Value::Array(mismatch)),
            ])
        };
        rows.push(object([
            ("name", text(&name)),
            ("grain", text(grain_name)),
            ("expected_count", if comparable { Value::Integer(expected_count) } else { Value::Null }),
            ("reported_count", Value::Integer(count)),
            ("comparison", details),
        ]));
    }
    Ok(Value::Array(rows))
}

fn compare_rows(
    expected: &BTreeSet<Member>,
    offered_count: i64,
    rows: Option<Vec<Member>>,
) -> Value {
    let count_matches = offered_count == expected.len() as i64;
    let Some(rows) = rows else {
        return object([("status", text(if count_matches {
            "COUNT_MATCH_MEMBERS_UNOBSERVED"
        } else {
            "COUNT_MISMATCH_MEMBERS_UNOBSERVED"
        }))]);
    };
    let row_count = rows.len() as i64;
    let observed = rows.into_iter().collect::<BTreeSet<_>>();
    let duplicates = row_count - observed.len() as i64;
    let missing = expected.difference(&observed).map(Member::value).collect::<Vec<_>>();
    let unexpected = observed.difference(expected).map(Member::value).collect::<Vec<_>>();
    let status = if count_matches && missing.is_empty() && unexpected.is_empty() && duplicates == 0 {
        "MATCH"
    } else {
        "DISCREPANCY"
    };
    object([
        ("status", text(status)),
        ("observed_rows", Value::Integer(row_count)),
        ("duplicate_rows", Value::Integer(duplicates)),
        ("missing_members", Value::Array(missing)),
        ("unexpected_members", Value::Array(unexpected)),
    ])
}
