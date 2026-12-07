//! Validation over the bounded 02 value model and the pinned 03 assertions.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::marker::PhantomData;

use crate::error::fault;
use crate::manifest::valid_path;
use crate::references::identity;
use crate::timestamps::valid_timestamp;
use crate::{
    Ack, Api8DE4DBF420FA, Api9A93412D984A, ApiC3938B54D1E7, Binding, CaseSpec, Certificate,
    CheckedDocument, ContractKind, DisclosurePolicy, Envelope, ExpectedSet, FaultCode,
    FromCheckedWire, HandoffTrust, Limits, Manifest, NativeRef, Outcome, Receipt, ResearchResult,
    Review, Snapshot, Validated, Value, WireV1,
};

#[derive(Clone, Copy)]
enum Kind {
    Array,
    Bool,
    Integer,
    Null,
    Object,
    Text,
}

#[derive(Clone, Copy)]
enum Literal {
    Integer(i64),
    Null,
    Text(&'static str),
}

#[derive(Clone, Copy)]
enum TextFormat {
    Hex,
    Path,
    Timestamp,
}

#[derive(Clone, Copy)]
enum Rule {
    Ref(usize),
    Type(Kind),
    Const(Literal),
    Enum(&'static [Literal]),
    All(&'static [usize]),
    Any(&'static [usize]),
    One(&'static [usize]),
    Conditional(usize, usize),
    Format(TextFormat),
    StringBounds(Option<usize>, Option<usize>),
    NumberBounds(Option<i64>, Option<i64>),
    ArrayBounds(Option<usize>, Option<usize>),
    Items(usize),
    Contains(usize),
    Unique,
    Properties(&'static [(&'static str, usize)], bool),
    Required(&'static [&'static str]),
}

fn matches_type(kind: Kind, value: &Value) -> bool {
    matches!(
        (kind, value),
        (Kind::Array, Value::Array(_))
            | (Kind::Bool, Value::Bool(_))
            | (Kind::Integer, Value::Integer(_))
            | (Kind::Null, Value::Null)
            | (Kind::Object, Value::Object(_))
            | (Kind::Text, Value::Text(_))
    )
}

fn matches_literal(literal: Literal, value: &Value) -> bool {
    match (literal, value) {
        (Literal::Integer(expected), Value::Integer(actual)) => expected == *actual,
        (Literal::Text(expected), Value::Text(actual)) => expected == actual,
        (Literal::Null, Value::Null) => true,
        _ => false,
    }
}

fn matches_format(format: TextFormat, text: &str) -> bool {
    match format {
        TextFormat::Hex => text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        TextFormat::Path => valid_path(text),
        TextFormat::Timestamp => valid_timestamp(text),
    }
}

fn within<T: Ord>(value: T, low: Option<T>, high: Option<T>) -> bool {
    low.is_none_or(|bound| value >= bound) && high.is_none_or(|bound| value <= bound)
}

/// The discriminant participates in comparison, so e.g. `true` and `1` do not
/// compare equal. Maps are already ordered by key in the bounded value model.
#[derive(Clone, Copy)]
struct Structural<'a>(&'a Value);

impl Structural<'_> {
    fn rank(self) -> u8 {
        match self.0 {
            Value::Null => 0,
            Value::Bool(_) => 1,
            Value::Integer(_) => 2,
            Value::Text(_) => 3,
            Value::Array(_) => 4,
            Value::Object(_) => 5,
        }
    }
}

impl Ord for Structural<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.rank().cmp(&other.rank()).then_with(|| match (self.0, other.0) {
            (Value::Bool(left), Value::Bool(right)) => left.cmp(right),
            (Value::Integer(left), Value::Integer(right)) => left.cmp(right),
            (Value::Text(left), Value::Text(right)) => left.cmp(right),
            (Value::Array(left), Value::Array(right)) => {
                left.iter().map(Structural).cmp(right.iter().map(Structural))
            }
            (Value::Object(left), Value::Object(right)) => left
                .iter()
                .map(|(key, value)| (key, Structural(value)))
                .cmp(right.iter().map(|(key, value)| (key, Structural(value)))),
            _ => Ordering::Equal,
        })
    }
}

impl PartialOrd for Structural<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Structural<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for Structural<'_> {}

fn accepts(schema: usize, value: &Value) -> bool {
    SCHEMAS[schema].iter().all(|rule| matches_rule(*rule, value))
}

fn matches_rule(rule: Rule, value: &Value) -> bool {
    match (rule, value) {
        (Rule::Ref(node), value) => accepts(node, value),
        (Rule::Type(kind), value) => matches_type(kind, value),
        (Rule::Const(literal), value) => matches_literal(literal, value),
        (Rule::Enum(literals), value) => literals.iter().any(|&item| matches_literal(item, value)),
        (Rule::All(nodes), value) => nodes.iter().all(|&node| accepts(node, value)),
        (Rule::Any(nodes), value) => nodes.iter().any(|&node| accepts(node, value)),
        (Rule::One(nodes), value) => {
            nodes.iter().filter(|&&node| accepts(node, value)).take(2).count() == 1
        }
        (Rule::Conditional(condition, then), value) => {
            !accepts(condition, value) || accepts(then, value)
        }
        (Rule::Format(format), Value::Text(text)) => matches_format(format, text),
        (Rule::StringBounds(low, high), Value::Text(text)) => within(text.chars().count(), low, high),
        (Rule::NumberBounds(low, high), Value::Integer(number)) => within(*number, low, high),
        (Rule::ArrayBounds(low, high), Value::Array(items)) => within(items.len(), low, high),
        (Rule::Items(node), Value::Array(items)) => items.iter().all(|item| accepts(node, item)),
        (Rule::Contains(node), Value::Array(items)) => items.iter().any(|item| accepts(node, item)),
        (Rule::Unique, Value::Array(items)) => {
            let mut seen = BTreeSet::new();
            items.iter().all(|item| seen.insert(Structural(item)))
        }
        (Rule::Properties(properties, closed), Value::Object(fields)) => {
            fields.iter().all(|(name, child)| {
                match properties.iter().find(|(property, _)| property == name) {
                    Some((_, node)) => accepts(*node, child),
                    None => !closed,
                }
            })
        }
        (Rule::Required(required), Value::Object(fields)) => {
            required.iter().all(|name| fields.contains_key(*name))
        }
        // These assertions apply to their own JSON type. Type restrictions are
        // expressed independently by the originating schema node.
        _ => true,
    }
}

pub(crate) fn field<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
    match value {
        Value::Object(fields) => fields.get(name),
        _ => None,
    }
}

pub(crate) fn text_field<'a>(value: &'a Value, name: &str) -> Option<&'a str> {
    match field(value, name)? {
        Value::Text(text) => Some(text.as_str()),
        _ => None,
    }
}

fn rows<'a>(value: &'a Value, name: &str) -> Outcome<&'a [Value]> {
    match field(value, name) {
        Some(Value::Array(rows)) => Ok(rows),
        _ => Err(fault(FaultCode::Shape)),
    }
}

fn unique_identities(rows: &[Value], name: &str) -> Outcome<()> {
    let mut identities = BTreeSet::new();
    for row in rows {
        let identity = field(row, name)
            .and_then(identity)
            .ok_or_else(|| fault(FaultCode::Shape))?;
        if !identities.insert(identity) {
            return Err(fault(FaultCode::Identity));
        }
    }
    Ok(())
}

fn check_manifest(value: &Value, limits: &Limits) -> Outcome<()> {
    let members = rows(value, "members")?;
    for member in members {
        let path = text_field(member, "path").ok_or_else(|| fault(FaultCode::Shape))?;
        if path.len() > limits.path_bytes as usize
            || path.split('/').any(|part| part.len() > limits.component_bytes as usize)
        {
            return Err(fault(FaultCode::Limit));
        }
    }
    unique_identities(members, "identity")?;

    let mut prior = None;
    let mut folded = BTreeSet::new();
    for member in members {
        let path = text_field(member, "path").ok_or_else(|| fault(FaultCode::Shape))?;
        if prior.is_some_and(|earlier| earlier >= path)
            || path.eq_ignore_ascii_case("manifest.json")
            || !folded.insert(path.to_ascii_lowercase())
        {
            return Err(fault(FaultCode::InvalidPath));
        }
        prior = Some(path);
    }
    Ok(())
}

fn check_snapshot(value: &Value) -> Outcome<()> {
    let records = rows(value, "records")?;
    unique_identities(records, "source_ref")?;

    let scope = field(value, "scope").ok_or_else(|| fault(FaultCode::Shape))?;
    let source = text_field(scope, "source_system").ok_or_else(|| fault(FaultCode::Shape))?;
    let tenant = text_field(scope, "tenant").ok_or_else(|| fault(FaultCode::Shape))?;
    let workspace = text_field(scope, "workspace");
    if text_field(value, "source_system") != Some(source) {
        return Err(fault(FaultCode::Scope));
    }
    for record in records {
        let identity = field(record, "source_ref")
            .and_then(identity)
            .ok_or_else(|| fault(FaultCode::Shape))?;
        if identity.source_system != source
            || identity.tenant != tenant
            || identity.workspace.is_some_and(|stored| Some(stored) != workspace)
        {
            return Err(fault(FaultCode::Scope));
        }
    }
    Ok(())
}

pub(crate) fn seal<T>(value: &Value, limits: &Limits) -> Outcome<CheckedDocument<T>> {
    Ok(CheckedDocument {
        canonical_wire_bytes: WireV1::canonical_wire(value, limits)?,
        marker: PhantomData,
    })
}

pub(crate) fn decode_value<T>(
    kind: ContractKind,
    bytes: &[u8],
    limits: &Limits,
) -> Outcome<(CheckedDocument<T>, Value)> {
    let value = WireV1::parse_strict(bytes, limits)?;
    if !matches!(kind, ContractKind::NativeRef)
        && text_field(&value, "schema_version").is_some_and(|version| version != "1.0")
    {
        return Err(fault(FaultCode::Unsupported));
    }
    if !accepts(schema_root(&kind), &value) {
        return Err(fault(FaultCode::Shape));
    }
    match kind {
        ContractKind::Manifest => check_manifest(&value, limits)?,
        ContractKind::Snapshot => check_snapshot(&value)?,
        _ => {}
    }
    let checked = seal(&value, limits)?;
    Ok((checked, value))
}

pub(crate) fn decode<T>(
    kind: ContractKind,
    bytes: &[u8],
    limits: &Limits,
) -> Outcome<CheckedDocument<T>> {
    decode_value(kind, bytes, limits).map(|(document, _)| document)
}

macro_rules! routes {
    ($($kind:ident => $checked:ident => $result:ident),+ $(,)?) => {
        $(
            impl FromCheckedWire for $checked {
                fn try_from_wire(bytes: &[u8], limits: &Limits) -> Outcome<Self> {
                    decode(ContractKind::$kind, bytes, limits)
                }
            }
        )+
        pub(crate) fn dispatch(kind: ContractKind, bytes: &[u8], limits: &Limits) -> Outcome<Validated> {
            match kind {
                $(ContractKind::$kind => $checked::try_from_wire(bytes, limits).map(Validated::$result),)+
            }
        }
    };
}

routes!(
    NativeRef => NativeRef => NativeRef,
    Envelope => Envelope => Envelope,
    Snapshot => Snapshot => Snapshot,
    Manifest => Manifest => Manifest,
    ExpectedSet => ExpectedSet => ExpectedSet,
    Trust => HandoffTrust => Trust,
    Receipt => Receipt => Receipt,
    Binding => Binding => Binding,
    Review => Review => Review,
    Ack => Ack => Ack,
    DisclosurePolicy => DisclosurePolicy => Policy,
    CaseSpec => CaseSpec => Case,
    ResearchResult => ResearchResult => Research,
    Certificate => Certificate => Certificate,
);

impl Api9A93412D984A for WireV1 {
    fn validate_contract(kind: ContractKind, bytes: &[u8], limits: &Limits) -> Outcome<Validated> {
        dispatch(kind, bytes, limits)
    }
}

impl Api8DE4DBF420FA for WireV1 {
    fn validate_contract(kind: ContractKind, bytes: &[u8], limits: &Limits) -> Outcome<Validated> {
        dispatch(kind, bytes, limits)
    }
}

// Compiled assertions from the pinned 03 schema resources.
fn schema_root(kind: &ContractKind) -> usize {
    match kind {
        ContractKind::NativeRef => 6,
        ContractKind::Envelope => 403,
        ContractKind::Snapshot => 419,
        ContractKind::Manifest => 433,
        ContractKind::ExpectedSet => 441,
        ContractKind::Trust => 444,
        ContractKind::Receipt => 469,
        ContractKind::Binding => 473,
        ContractKind::Review => 480,
        ContractKind::Ack => 483,
        ContractKind::DisclosurePolicy => 633,
        ContractKind::CaseSpec => 637,
        ContractKind::ResearchResult => 652,
        ContractKind::Certificate => 653,
    }
}

#[rustfmt::skip]
static SCHEMAS: &[&[Rule]] = &[
    &[Rule::Type(Kind::Text), Rule::StringBounds(Some(1), Some(16384))], // 0
    &[Rule::Ref(0)], // 1
    &[Rule::Type(Kind::Null)], // 2
    &[Rule::Any(&[1, 2])], // 3
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("OWNER_DECISION"), Literal::Text("GRANT_DEFINITION"), Literal::Text("GRANT_EVENT"), Literal::Text("REQUEST"), Literal::Text("CHECKPOINT"), Literal::Text("TOOL_DECISION"), Literal::Text("DISPATCH_CLAIM"), Literal::Text("ATTEMPT_RESERVATION"), Literal::Text("MOCK_OBSERVATION"), Literal::Text("OUTCOME"), Literal::Text("EVIDENCE"), Literal::Text("MISSINGNESS"), Literal::Text("HUMAN_REVIEW"), Literal::Text("ANALYTICAL_REVIEW"), Literal::Text("JOURNAL_EVENT"), Literal::Text("LEDGER_RECORD"), Literal::Text("RELIANCE"), Literal::Text("RECONCILIATION")])], // 4
    &[Rule::Ref(4)], // 5
    &[Rule::Type(Kind::Object), Rule::Properties(&[("source_system", 1), ("tenant", 1), ("workspace", 3), ("kind", 5), ("native_id", 1), ("version", 1)], true), Rule::Required(&["source_system", "tenant", "workspace", "kind", "native_id", "version"])], // 6
    &[Rule::Const(Literal::Text("OWNER_DECISION"))], // 7
    &[Rule::Properties(&[("record_kind", 7)], false), Rule::Required(&["record_kind"])], // 8
    &[Rule::Const(Literal::Text("WITHHELD"))], // 9
    &[Rule::Type(Kind::Object), Rule::Properties(&[("state", 9), ("reason_code", 1)], true), Rule::Required(&["state", "reason_code"])], // 10
    &[Rule::Ref(10)], // 11
    &[Rule::Properties(&[("decision_ref", 11)], false), Rule::Required(&["decision_ref"])], // 12
    &[Rule::Properties(&[("grant_definition_digest", 11)], false), Rule::Required(&["grant_definition_digest"])], // 13
    &[Rule::Properties(&[("decision_status", 11)], false), Rule::Required(&["decision_status"])], // 14
    &[Rule::Properties(&[("scope", 11)], false), Rule::Required(&["scope"])], // 15
    &[Rule::Any(&[12, 13, 14, 15])], // 16
    &[Rule::Properties(&[("payload", 16)], false)], // 17
    &[Rule::Const(Literal::Text("WITHHELD_FIELD"))], // 18
    &[Rule::Properties(&[("code", 18)], false), Rule::Required(&["code"])], // 19
    &[Rule::Contains(19)], // 20
    &[Rule::Properties(&[("limitations", 20)], false)], // 21
    &[Rule::Conditional(17, 21)], // 22
    &[Rule::Ref(6)], // 23
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("OWNER_DECISION")])], // 24
    &[Rule::Properties(&[("kind", 24)], false)], // 25
    &[Rule::All(&[23, 25])], // 26
    &[Rule::One(&[26, 11])], // 27
    &[Rule::Const(Literal::Text("sha256"))], // 28
    &[Rule::Ref(28)], // 29
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("syneqis-wire-v1"), Literal::Text("sha256-raw-v1"), Literal::Text("b02-native-v1"), Literal::Text("b02-chain-v1"), Literal::Text("b02-journal-v1"), Literal::Text("b02-journal-v2"), Literal::Text("b02-m10-genesis-v1"), Literal::Text("b02-m10-payload-v1"), Literal::Text("b02-m10-chain-v1")])], // 30
    &[Rule::Type(Kind::Text), Rule::Format(TextFormat::Hex), Rule::StringBounds(Some(64), Some(64))], // 31
    &[Rule::Ref(31)], // 32
    &[Rule::Type(Kind::Object), Rule::Properties(&[("algorithm", 29), ("profile", 30), ("hex", 32)], true), Rule::Required(&["algorithm", "profile", "hex"])], // 33
    &[Rule::Ref(33)], // 34
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("b02-native-v1")])], // 35
    &[Rule::Properties(&[("profile", 35)], false)], // 36
    &[Rule::All(&[34, 36])], // 37
    &[Rule::One(&[37, 11])], // 38
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("APPROVE"), Literal::Text("REJECT"), Literal::Text("DEFER")])], // 39
    &[Rule::One(&[39, 11])], // 40
    &[Rule::Type(Kind::Object), Rule::Properties(&[("source_system", 1), ("tenant", 1), ("workspace", 3), ("audience", 3)], true), Rule::Required(&["source_system", "tenant", "workspace", "audience"])], // 41
    &[Rule::Ref(41)], // 42
    &[Rule::One(&[42, 11])], // 43
    &[Rule::Type(Kind::Object), Rule::Properties(&[("decision_ref", 27), ("grant_definition_digest", 38), ("decision_status", 40), ("scope", 43)], true), Rule::Required(&["decision_ref", "grant_definition_digest", "decision_status", "scope"])], // 44
    &[Rule::Ref(44)], // 45
    &[Rule::All(&[22]), Rule::Properties(&[("payload", 45), ("source_ref", 26)], false)], // 46
    &[Rule::Conditional(8, 46)], // 47
    &[Rule::Const(Literal::Text("GRANT_DEFINITION"))], // 48
    &[Rule::Properties(&[("record_kind", 48)], false), Rule::Required(&["record_kind"])], // 49
    &[Rule::Properties(&[("grant_ref", 11)], false), Rule::Required(&["grant_ref"])], // 50
    &[Rule::Properties(&[("purpose", 11)], false), Rule::Required(&["purpose"])], // 51
    &[Rule::Properties(&[("principal_ref", 11)], false), Rule::Required(&["principal_ref"])], // 52
    &[Rule::Properties(&[("configuration_digest", 11)], false), Rule::Required(&["configuration_digest"])], // 53
    &[Rule::Properties(&[("valid_from", 11)], false), Rule::Required(&["valid_from"])], // 54
    &[Rule::Properties(&[("valid_until", 11)], false), Rule::Required(&["valid_until"])], // 55
    &[Rule::Properties(&[("attempt_cap", 11)], false), Rule::Required(&["attempt_cap"])], // 56
    &[Rule::Any(&[50, 51, 52, 53, 54, 55, 56])], // 57
    &[Rule::Properties(&[("payload", 57)], false)], // 58
    &[Rule::Conditional(58, 21)], // 59
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("GRANT_DEFINITION")])], // 60
    &[Rule::Properties(&[("kind", 60)], false)], // 61
    &[Rule::All(&[23, 61])], // 62
    &[Rule::One(&[62, 11])], // 63
    &[Rule::One(&[1, 11])], // 64
    &[Rule::Type(Kind::Text), Rule::Format(TextFormat::Timestamp), Rule::StringBounds(Some(24), Some(24))], // 65
    &[Rule::Ref(65)], // 66
    &[Rule::One(&[66, 11])], // 67
    &[Rule::Type(Kind::Integer), Rule::NumberBounds(Some(0), Some(9007199254740991))], // 68
    &[Rule::Ref(68)], // 69
    &[Rule::One(&[69, 11])], // 70
    &[Rule::Type(Kind::Object), Rule::Properties(&[("grant_ref", 63), ("purpose", 64), ("principal_ref", 64), ("configuration_digest", 38), ("valid_from", 67), ("valid_until", 67), ("attempt_cap", 70)], true), Rule::Required(&["grant_ref", "purpose", "principal_ref", "configuration_digest", "valid_from", "valid_until", "attempt_cap"])], // 71
    &[Rule::Ref(71)], // 72
    &[Rule::All(&[59]), Rule::Properties(&[("payload", 72), ("source_ref", 62)], false)], // 73
    &[Rule::Conditional(49, 73)], // 74
    &[Rule::Const(Literal::Text("GRANT_EVENT"))], // 75
    &[Rule::Properties(&[("record_kind", 75)], false), Rule::Required(&["record_kind"])], // 76
    &[Rule::Properties(&[("sequence", 11)], false), Rule::Required(&["sequence"])], // 77
    &[Rule::Properties(&[("lifecycle_state", 11)], false), Rule::Required(&["lifecycle_state"])], // 78
    &[Rule::Properties(&[("event_time", 11)], false), Rule::Required(&["event_time"])], // 79
    &[Rule::Any(&[50, 77, 78, 79])], // 80
    &[Rule::Properties(&[("payload", 80)], false)], // 81
    &[Rule::Conditional(81, 21)], // 82
    &[Rule::Type(Kind::Integer), Rule::NumberBounds(Some(1), Some(9007199254740991))], // 83
    &[Rule::Ref(83)], // 84
    &[Rule::One(&[84, 11])], // 85
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("PROPOSED"), Literal::Text("ADMITTED"), Literal::Text("SUSPENDED"), Literal::Text("REVOKED")])], // 86
    &[Rule::One(&[86, 11])], // 87
    &[Rule::Type(Kind::Object), Rule::Properties(&[("grant_ref", 63), ("sequence", 85), ("lifecycle_state", 87), ("event_time", 67)], true), Rule::Required(&["grant_ref", "sequence", "lifecycle_state", "event_time"])], // 88
    &[Rule::Ref(88)], // 89
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("GRANT_EVENT")])], // 90
    &[Rule::Properties(&[("kind", 90)], false)], // 91
    &[Rule::All(&[23, 91])], // 92
    &[Rule::All(&[82]), Rule::Properties(&[("payload", 89), ("source_ref", 92)], false)], // 93
    &[Rule::Conditional(76, 93)], // 94
    &[Rule::Const(Literal::Text("REQUEST"))], // 95
    &[Rule::Properties(&[("record_kind", 95)], false), Rule::Required(&["record_kind"])], // 96
    &[Rule::Properties(&[("request_ref", 11)], false), Rule::Required(&["request_ref"])], // 97
    &[Rule::Properties(&[("request_digest", 11)], false), Rule::Required(&["request_digest"])], // 98
    &[Rule::Properties(&[("operation_id", 11)], false), Rule::Required(&["operation_id"])], // 99
    &[Rule::Any(&[97, 98, 99, 53])], // 100
    &[Rule::Properties(&[("payload", 100)], false)], // 101
    &[Rule::Conditional(101, 21)], // 102
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("REQUEST")])], // 103
    &[Rule::Properties(&[("kind", 103)], false)], // 104
    &[Rule::All(&[23, 104])], // 105
    &[Rule::One(&[105, 11])], // 106
    &[Rule::Type(Kind::Object), Rule::Properties(&[("request_ref", 106), ("request_digest", 38), ("operation_id", 64), ("configuration_digest", 38)], true), Rule::Required(&["request_ref", "request_digest", "operation_id", "configuration_digest"])], // 107
    &[Rule::Ref(107)], // 108
    &[Rule::All(&[102]), Rule::Properties(&[("payload", 108), ("source_ref", 105)], false)], // 109
    &[Rule::Conditional(96, 109)], // 110
    &[Rule::Const(Literal::Text("CHECKPOINT"))], // 111
    &[Rule::Properties(&[("record_kind", 111)], false), Rule::Required(&["record_kind"])], // 112
    &[Rule::Properties(&[("checkpoint_id", 11)], false), Rule::Required(&["checkpoint_id"])], // 113
    &[Rule::Properties(&[("decision", 11)], false), Rule::Required(&["decision"])], // 114
    &[Rule::Properties(&[("reason_code", 11)], false), Rule::Required(&["reason_code"])], // 115
    &[Rule::Properties(&[("clock", 11)], false), Rule::Required(&["clock"])], // 116
    &[Rule::Any(&[97, 113, 114, 115, 116])], // 117
    &[Rule::Properties(&[("payload", 117)], false)], // 118
    &[Rule::Conditional(118, 21)], // 119
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("ALLOW"), Literal::Text("REFUSE")])], // 120
    &[Rule::One(&[120, 11])], // 121
    &[Rule::Type(Kind::Object), Rule::Properties(&[("request_ref", 106), ("checkpoint_id", 64), ("decision", 121), ("reason_code", 64), ("clock", 67)], true), Rule::Required(&["request_ref", "checkpoint_id", "decision", "reason_code", "clock"])], // 122
    &[Rule::Ref(122)], // 123
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("CHECKPOINT")])], // 124
    &[Rule::Properties(&[("kind", 124)], false)], // 125
    &[Rule::All(&[23, 125])], // 126
    &[Rule::All(&[119]), Rule::Properties(&[("payload", 123), ("source_ref", 126)], false)], // 127
    &[Rule::Conditional(112, 127)], // 128
    &[Rule::Const(Literal::Text("TOOL_DECISION"))], // 129
    &[Rule::Properties(&[("record_kind", 129)], false), Rule::Required(&["record_kind"])], // 130
    &[Rule::Properties(&[("gate_refs", 11)], false), Rule::Required(&["gate_refs"])], // 131
    &[Rule::Properties(&[("no_dispatch_confirmed", 11)], false), Rule::Required(&["no_dispatch_confirmed"])], // 132
    &[Rule::Any(&[97, 12, 131, 114, 132])], // 133
    &[Rule::Properties(&[("payload", 133)], false)], // 134
    &[Rule::Conditional(134, 21)], // 135
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("TOOL_DECISION")])], // 136
    &[Rule::Properties(&[("kind", 136)], false)], // 137
    &[Rule::All(&[23, 137])], // 138
    &[Rule::One(&[138, 11])], // 139
    &[Rule::Type(Kind::Array), Rule::ArrayBounds(None, Some(4096)), Rule::Items(126)], // 140
    &[Rule::One(&[140, 11])], // 141
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("ALLOW"), Literal::Text("DENY"), Literal::Text("HOLD_FOR_REVIEW"), Literal::Text("REQUIRE_APPROVAL")])], // 142
    &[Rule::One(&[142, 11])], // 143
    &[Rule::Type(Kind::Bool)], // 144
    &[Rule::One(&[144, 11])], // 145
    &[Rule::Type(Kind::Object), Rule::Properties(&[("request_ref", 106), ("decision_ref", 139), ("gate_refs", 141), ("decision", 143), ("no_dispatch_confirmed", 145)], true), Rule::Required(&["request_ref", "decision_ref", "gate_refs", "decision", "no_dispatch_confirmed"])], // 146
    &[Rule::Ref(146)], // 147
    &[Rule::All(&[135]), Rule::Properties(&[("payload", 147), ("source_ref", 138)], false)], // 148
    &[Rule::Conditional(130, 148)], // 149
    &[Rule::Const(Literal::Text("DISPATCH_CLAIM"))], // 150
    &[Rule::Properties(&[("record_kind", 150)], false), Rule::Required(&["record_kind"])], // 151
    &[Rule::Properties(&[("dispatch_ref", 11)], false), Rule::Required(&["dispatch_ref"])], // 152
    &[Rule::Properties(&[("claim_ref", 11)], false), Rule::Required(&["claim_ref"])], // 153
    &[Rule::Properties(&[("commit_position", 11)], false), Rule::Required(&["commit_position"])], // 154
    &[Rule::Any(&[152, 98, 153, 154])], // 155
    &[Rule::Properties(&[("payload", 155)], false)], // 156
    &[Rule::Conditional(156, 21)], // 157
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("DISPATCH_CLAIM")])], // 158
    &[Rule::Properties(&[("kind", 158)], false)], // 159
    &[Rule::All(&[23, 159])], // 160
    &[Rule::One(&[160, 11])], // 161
    &[Rule::Type(Kind::Object), Rule::Properties(&[("dispatch_ref", 64), ("request_digest", 38), ("claim_ref", 161), ("commit_position", 85)], true), Rule::Required(&["dispatch_ref", "request_digest", "claim_ref", "commit_position"])], // 162
    &[Rule::Ref(162)], // 163
    &[Rule::All(&[157]), Rule::Properties(&[("payload", 163), ("source_ref", 160)], false)], // 164
    &[Rule::Conditional(151, 164)], // 165
    &[Rule::Const(Literal::Text("ATTEMPT_RESERVATION"))], // 166
    &[Rule::Properties(&[("record_kind", 166)], false), Rule::Required(&["record_kind"])], // 167
    &[Rule::Properties(&[("attempt_ref", 11)], false), Rule::Required(&["attempt_ref"])], // 168
    &[Rule::Properties(&[("spent_units", 11)], false), Rule::Required(&["spent_units"])], // 169
    &[Rule::Any(&[168, 50, 152, 169, 154])], // 170
    &[Rule::Properties(&[("payload", 170)], false)], // 171
    &[Rule::Conditional(171, 21)], // 172
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("ATTEMPT_RESERVATION")])], // 173
    &[Rule::Properties(&[("kind", 173)], false)], // 174
    &[Rule::All(&[23, 174])], // 175
    &[Rule::One(&[175, 11])], // 176
    &[Rule::Type(Kind::Object), Rule::Properties(&[("attempt_ref", 176), ("grant_ref", 63), ("dispatch_ref", 64), ("spent_units", 85), ("commit_position", 85)], true), Rule::Required(&["attempt_ref", "grant_ref", "dispatch_ref", "spent_units", "commit_position"])], // 177
    &[Rule::Ref(177)], // 178
    &[Rule::All(&[172]), Rule::Properties(&[("payload", 178), ("source_ref", 175)], false)], // 179
    &[Rule::Conditional(167, 179)], // 180
    &[Rule::Const(Literal::Text("MOCK_OBSERVATION"))], // 181
    &[Rule::Properties(&[("record_kind", 181)], false), Rule::Required(&["record_kind"])], // 182
    &[Rule::Properties(&[("observer_ref", 11)], false), Rule::Required(&["observer_ref"])], // 183
    &[Rule::Properties(&[("observed_count", 11)], false), Rule::Required(&["observed_count"])], // 184
    &[Rule::Any(&[152, 168, 183, 184])], // 185
    &[Rule::Properties(&[("payload", 185)], false)], // 186
    &[Rule::Conditional(186, 21)], // 187
    &[Rule::Type(Kind::Object), Rule::Properties(&[("dispatch_ref", 64), ("attempt_ref", 176), ("observer_ref", 64), ("observed_count", 70)], true), Rule::Required(&["dispatch_ref", "attempt_ref", "observer_ref", "observed_count"])], // 188
    &[Rule::Ref(188)], // 189
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("MOCK_OBSERVATION")])], // 190
    &[Rule::Properties(&[("kind", 190)], false)], // 191
    &[Rule::All(&[23, 191])], // 192
    &[Rule::All(&[187]), Rule::Properties(&[("payload", 189), ("source_ref", 192)], false)], // 193
    &[Rule::Conditional(182, 193)], // 194
    &[Rule::Const(Literal::Text("OUTCOME"))], // 195
    &[Rule::Properties(&[("record_kind", 195)], false), Rule::Required(&["record_kind"])], // 196
    &[Rule::Properties(&[("outcome_status", 11)], false), Rule::Required(&["outcome_status"])], // 197
    &[Rule::Any(&[97, 197, 115])], // 198
    &[Rule::Properties(&[("payload", 198)], false)], // 199
    &[Rule::Conditional(199, 21)], // 200
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("ACCEPTED"), Literal::Text("REFUSED"), Literal::Text("FAILED"), Literal::Text("UNKNOWN")])], // 201
    &[Rule::One(&[201, 11])], // 202
    &[Rule::Type(Kind::Object), Rule::Properties(&[("request_ref", 106), ("outcome_status", 202), ("reason_code", 64)], true), Rule::Required(&["request_ref", "outcome_status", "reason_code"])], // 203
    &[Rule::Ref(203)], // 204
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("OUTCOME")])], // 205
    &[Rule::Properties(&[("kind", 205)], false)], // 206
    &[Rule::All(&[23, 206])], // 207
    &[Rule::All(&[200]), Rule::Properties(&[("payload", 204), ("source_ref", 207)], false)], // 208
    &[Rule::Conditional(196, 208)], // 209
    &[Rule::Const(Literal::Text("EVIDENCE"))], // 210
    &[Rule::Properties(&[("record_kind", 210)], false), Rule::Required(&["record_kind"])], // 211
    &[Rule::Properties(&[("evidence_ref", 11)], false), Rule::Required(&["evidence_ref"])], // 212
    &[Rule::Properties(&[("content_digest", 11)], false), Rule::Required(&["content_digest"])], // 213
    &[Rule::Properties(&[("source_ref", 11)], false), Rule::Required(&["source_ref"])], // 214
    &[Rule::Any(&[212, 213, 214])], // 215
    &[Rule::Properties(&[("payload", 215)], false)], // 216
    &[Rule::Conditional(216, 21)], // 217
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("EVIDENCE")])], // 218
    &[Rule::Properties(&[("kind", 218)], false)], // 219
    &[Rule::All(&[23, 219])], // 220
    &[Rule::One(&[220, 11])], // 221
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("sha256-raw-v1")])], // 222
    &[Rule::Properties(&[("profile", 222)], false)], // 223
    &[Rule::All(&[34, 223])], // 224
    &[Rule::One(&[224, 11])], // 225
    &[Rule::One(&[23, 11])], // 226
    &[Rule::Type(Kind::Object), Rule::Properties(&[("evidence_ref", 221), ("content_digest", 225), ("source_ref", 226)], true), Rule::Required(&["evidence_ref", "content_digest", "source_ref"])], // 227
    &[Rule::Ref(227)], // 228
    &[Rule::All(&[217]), Rule::Properties(&[("payload", 228), ("source_ref", 220)], false)], // 229
    &[Rule::Conditional(211, 229)], // 230
    &[Rule::Const(Literal::Text("MISSINGNESS"))], // 231
    &[Rule::Properties(&[("record_kind", 231)], false), Rule::Required(&["record_kind"])], // 232
    &[Rule::Properties(&[("expected_ref", 11)], false), Rule::Required(&["expected_ref"])], // 233
    &[Rule::Any(&[233, 115])], // 234
    &[Rule::Properties(&[("payload", 234)], false)], // 235
    &[Rule::Conditional(235, 21)], // 236
    &[Rule::Type(Kind::Object), Rule::Properties(&[("expected_ref", 226), ("reason_code", 64)], true), Rule::Required(&["expected_ref", "reason_code"])], // 237
    &[Rule::Ref(237)], // 238
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("MISSINGNESS")])], // 239
    &[Rule::Properties(&[("kind", 239)], false)], // 240
    &[Rule::All(&[23, 240])], // 241
    &[Rule::All(&[236]), Rule::Properties(&[("payload", 238), ("source_ref", 241)], false)], // 242
    &[Rule::Conditional(232, 242)], // 243
    &[Rule::Const(Literal::Text("HUMAN_REVIEW"))], // 244
    &[Rule::Properties(&[("record_kind", 244)], false), Rule::Required(&["record_kind"])], // 245
    &[Rule::Properties(&[("review_ref", 11)], false), Rule::Required(&["review_ref"])], // 246
    &[Rule::Properties(&[("reviewer_ref", 11)], false), Rule::Required(&["reviewer_ref"])], // 247
    &[Rule::Properties(&[("run_ref", 11)], false), Rule::Required(&["run_ref"])], // 248
    &[Rule::Properties(&[("candidate_digest", 11)], false), Rule::Required(&["candidate_digest"])], // 249
    &[Rule::Properties(&[("revision", 11)], false), Rule::Required(&["revision"])], // 250
    &[Rule::Properties(&[("stage", 11)], false), Rule::Required(&["stage"])], // 251
    &[Rule::Properties(&[("definition_digest", 11)], false), Rule::Required(&["definition_digest"])], // 252
    &[Rule::Properties(&[("cursor", 11)], false), Rule::Required(&["cursor"])], // 253
    &[Rule::Properties(&[("review_time", 11)], false), Rule::Required(&["review_time"])], // 254
    &[Rule::Any(&[246, 247, 248, 249, 250, 251, 252, 253, 114, 254])], // 255
    &[Rule::Properties(&[("payload", 255)], false)], // 256
    &[Rule::Conditional(256, 21)], // 257
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("HUMAN_REVIEW")])], // 258
    &[Rule::Properties(&[("kind", 258)], false)], // 259
    &[Rule::All(&[23, 259])], // 260
    &[Rule::One(&[260, 11])], // 261
    &[Rule::Type(Kind::Object), Rule::Properties(&[("review_ref", 261), ("reviewer_ref", 64), ("run_ref", 64), ("candidate_digest", 38), ("revision", 70), ("stage", 64), ("definition_digest", 38), ("cursor", 64), ("decision", 40), ("review_time", 67)], true), Rule::Required(&["review_ref", "reviewer_ref", "run_ref", "candidate_digest", "revision", "stage", "definition_digest", "cursor", "decision", "review_time"])], // 262
    &[Rule::Ref(262)], // 263
    &[Rule::All(&[257]), Rule::Properties(&[("payload", 263), ("source_ref", 260)], false)], // 264
    &[Rule::Conditional(245, 264)], // 265
    &[Rule::Const(Literal::Text("ANALYTICAL_REVIEW"))], // 266
    &[Rule::Properties(&[("record_kind", 266)], false), Rule::Required(&["record_kind"])], // 267
    &[Rule::Properties(&[("assessment_ref", 11)], false), Rule::Required(&["assessment_ref"])], // 268
    &[Rule::Properties(&[("role", 11)], false), Rule::Required(&["role"])], // 269
    &[Rule::Properties(&[("result", 11)], false), Rule::Required(&["result"])], // 270
    &[Rule::Any(&[268, 269, 249, 270])], // 271
    &[Rule::Properties(&[("payload", 271)], false)], // 272
    &[Rule::Conditional(272, 21)], // 273
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("ANALYTICAL_REVIEW")])], // 274
    &[Rule::Properties(&[("kind", 274)], false)], // 275
    &[Rule::All(&[23, 275])], // 276
    &[Rule::One(&[276, 11])], // 277
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("SUPPORTED_SCOPED"), Literal::Text("GAP"), Literal::Text("REVIEW_REQUIRED"), Literal::Text("NOT_APPLICABLE"), Literal::Text("PENDING_NATIVE")])], // 278
    &[Rule::Ref(278)], // 279
    &[Rule::One(&[279, 11])], // 280
    &[Rule::Type(Kind::Object), Rule::Properties(&[("assessment_ref", 277), ("role", 64), ("candidate_digest", 38), ("result", 280)], true), Rule::Required(&["assessment_ref", "role", "candidate_digest", "result"])], // 281
    &[Rule::Ref(281)], // 282
    &[Rule::All(&[273]), Rule::Properties(&[("payload", 282), ("source_ref", 276)], false)], // 283
    &[Rule::Conditional(267, 283)], // 284
    &[Rule::Const(Literal::Text("JOURNAL_EVENT"))], // 285
    &[Rule::Properties(&[("record_kind", 285)], false), Rule::Required(&["record_kind"])], // 286
    &[Rule::Properties(&[("event_version", 11)], false), Rule::Required(&["event_version"])], // 287
    &[Rule::Properties(&[("prior_digest", 11)], false), Rule::Required(&["prior_digest"])], // 288
    &[Rule::Properties(&[("payload_digest", 11)], false), Rule::Required(&["payload_digest"])], // 289
    &[Rule::Properties(&[("event_digest", 11)], false), Rule::Required(&["event_digest"])], // 290
    &[Rule::Any(&[287, 77, 288, 289, 290])], // 291
    &[Rule::Properties(&[("payload", 291)], false)], // 292
    &[Rule::Conditional(292, 21)], // 293
    &[Rule::Const(Literal::Integer(1))], // 294
    &[Rule::Properties(&[("event_version", 294)], false), Rule::Required(&["event_version"])], // 295
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("b02-journal-v1")])], // 296
    &[Rule::Properties(&[("profile", 296)], false)], // 297
    &[Rule::All(&[34, 297])], // 298
    &[Rule::One(&[298, 11])], // 299
    &[Rule::Properties(&[("event_digest", 299)], false)], // 300
    &[Rule::Conditional(295, 300)], // 301
    &[Rule::Const(Literal::Integer(2))], // 302
    &[Rule::Properties(&[("event_version", 302)], false), Rule::Required(&["event_version"])], // 303
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("b02-journal-v2")])], // 304
    &[Rule::Properties(&[("profile", 304)], false)], // 305
    &[Rule::All(&[34, 305])], // 306
    &[Rule::One(&[306, 11])], // 307
    &[Rule::Properties(&[("event_digest", 307)], false)], // 308
    &[Rule::Conditional(303, 308)], // 309
    &[Rule::Enum(&[Literal::Integer(1), Literal::Integer(2)])], // 310
    &[Rule::One(&[310, 11])], // 311
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("b02-journal-v1"), Literal::Text("b02-journal-v2")])], // 312
    &[Rule::Properties(&[("profile", 312)], false)], // 313
    &[Rule::All(&[34, 313])], // 314
    &[Rule::Any(&[314, 2])], // 315
    &[Rule::One(&[315, 11])], // 316
    &[Rule::One(&[314, 11])], // 317
    &[Rule::Type(Kind::Object), Rule::All(&[301, 309]), Rule::Properties(&[("event_version", 311), ("sequence", 85), ("prior_digest", 316), ("payload_digest", 38), ("event_digest", 317)], true), Rule::Required(&["event_version", "sequence", "prior_digest", "payload_digest", "event_digest"])], // 318
    &[Rule::Ref(318)], // 319
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("JOURNAL_EVENT")])], // 320
    &[Rule::Properties(&[("kind", 320)], false)], // 321
    &[Rule::All(&[23, 321])], // 322
    &[Rule::All(&[293]), Rule::Properties(&[("payload", 319), ("source_ref", 322)], false)], // 323
    &[Rule::Conditional(286, 323)], // 324
    &[Rule::Const(Literal::Text("LEDGER_RECORD"))], // 325
    &[Rule::Properties(&[("record_kind", 325)], false), Rule::Required(&["record_kind"])], // 326
    &[Rule::Properties(&[("stream_id", 11)], false), Rule::Required(&["stream_id"])], // 327
    &[Rule::Properties(&[("prior_chain", 11)], false), Rule::Required(&["prior_chain"])], // 328
    &[Rule::Properties(&[("chain_hash", 11)], false), Rule::Required(&["chain_hash"])], // 329
    &[Rule::Any(&[327, 77, 289, 328, 329])], // 330
    &[Rule::Properties(&[("payload", 330)], false)], // 331
    &[Rule::Conditional(331, 21)], // 332
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("b02-m10-payload-v1")])], // 333
    &[Rule::Properties(&[("profile", 333)], false)], // 334
    &[Rule::All(&[34, 334])], // 335
    &[Rule::One(&[335, 11])], // 336
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("b02-m10-genesis-v1"), Literal::Text("b02-m10-chain-v1")])], // 337
    &[Rule::Properties(&[("profile", 337)], false)], // 338
    &[Rule::All(&[34, 338])], // 339
    &[Rule::One(&[339, 11])], // 340
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("b02-m10-chain-v1")])], // 341
    &[Rule::Properties(&[("profile", 341)], false)], // 342
    &[Rule::All(&[34, 342])], // 343
    &[Rule::One(&[343, 11])], // 344
    &[Rule::Type(Kind::Object), Rule::Properties(&[("stream_id", 64), ("sequence", 85), ("payload_digest", 336), ("prior_chain", 340), ("chain_hash", 344)], true), Rule::Required(&["stream_id", "sequence", "payload_digest", "prior_chain", "chain_hash"])], // 345
    &[Rule::Ref(345)], // 346
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("LEDGER_RECORD")])], // 347
    &[Rule::Properties(&[("kind", 347)], false)], // 348
    &[Rule::All(&[23, 348])], // 349
    &[Rule::All(&[332]), Rule::Properties(&[("payload", 346), ("source_ref", 349)], false)], // 350
    &[Rule::Conditional(326, 350)], // 351
    &[Rule::Const(Literal::Text("RELIANCE"))], // 352
    &[Rule::Properties(&[("record_kind", 352)], false), Rule::Required(&["record_kind"])], // 353
    &[Rule::Properties(&[("as_of_sequence", 11)], false), Rule::Required(&["as_of_sequence"])], // 354
    &[Rule::Properties(&[("current_status", 11)], false), Rule::Required(&["current_status"])], // 355
    &[Rule::Any(&[12, 354, 355])], // 356
    &[Rule::Properties(&[("payload", 356)], false)], // 357
    &[Rule::Conditional(357, 21)], // 358
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("CURRENT_SCOPED"), Literal::Text("STALE"), Literal::Text("WITHDRAWN"), Literal::Text("UNKNOWN")])], // 359
    &[Rule::Ref(359)], // 360
    &[Rule::One(&[360, 11])], // 361
    &[Rule::Type(Kind::Object), Rule::Properties(&[("decision_ref", 226), ("as_of_sequence", 70), ("current_status", 361)], true), Rule::Required(&["decision_ref", "as_of_sequence", "current_status"])], // 362
    &[Rule::Ref(362)], // 363
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("RELIANCE")])], // 364
    &[Rule::Properties(&[("kind", 364)], false)], // 365
    &[Rule::All(&[23, 365])], // 366
    &[Rule::All(&[358]), Rule::Properties(&[("payload", 363), ("source_ref", 366)], false)], // 367
    &[Rule::Conditional(353, 367)], // 368
    &[Rule::Const(Literal::Text("RECONCILIATION"))], // 369
    &[Rule::Properties(&[("record_kind", 369)], false), Rule::Required(&["record_kind"])], // 370
    &[Rule::Properties(&[("observed_status", 11)], false), Rule::Required(&["observed_status"])], // 371
    &[Rule::Properties(&[("basis_ref", 11)], false), Rule::Required(&["basis_ref"])], // 372
    &[Rule::Any(&[168, 371, 372])], // 373
    &[Rule::Properties(&[("payload", 373)], false)], // 374
    &[Rule::Conditional(374, 21)], // 375
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("OBSERVED"), Literal::Text("ABSENT_CONFIRMED"), Literal::Text("UNKNOWN")])], // 376
    &[Rule::One(&[376, 11])], // 377
    &[Rule::Type(Kind::Object), Rule::Properties(&[("attempt_ref", 176), ("observed_status", 377), ("basis_ref", 226)], true), Rule::Required(&["attempt_ref", "observed_status", "basis_ref"])], // 378
    &[Rule::Ref(378)], // 379
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("RECONCILIATION")])], // 380
    &[Rule::Properties(&[("kind", 380)], false)], // 381
    &[Rule::All(&[23, 381])], // 382
    &[Rule::All(&[375]), Rule::Properties(&[("payload", 379), ("source_ref", 382)], false)], // 383
    &[Rule::Conditional(370, 383)], // 384
    &[Rule::Const(Literal::Text("1.0"))], // 385
    &[Rule::Const(Literal::Text("b02-native-v1"))], // 386
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("SYNTHETIC"), Literal::Text("UNKNOWN"), Literal::Text("NATIVE_REPORTED")])], // 387
    &[Rule::Ref(387)], // 388
    &[Rule::Type(Kind::Object)], // 389
    &[Rule::Type(Kind::Array), Rule::ArrayBounds(None, Some(4096)), Rule::Items(23)], // 390
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("b02-native-v1"), Literal::Text("b02-chain-v1"), Literal::Text("b02-journal-v1"), Literal::Text("b02-journal-v2"), Literal::Text("b02-m10-genesis-v1"), Literal::Text("b02-m10-payload-v1"), Literal::Text("b02-m10-chain-v1")])], // 391
    &[Rule::Properties(&[("profile", 391)], false)], // 392
    &[Rule::All(&[34, 392])], // 393
    &[Rule::Any(&[393, 2])], // 394
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("syneqis-wire-v1")])], // 395
    &[Rule::Properties(&[("profile", 395)], false)], // 396
    &[Rule::All(&[34, 396])], // 397
    &[Rule::Any(&[23, 2])], // 398
    &[Rule::Type(Kind::Array), Rule::ArrayBounds(None, Some(4096)), Rule::Items(1)], // 399
    &[Rule::Type(Kind::Object), Rule::Properties(&[("code", 1), ("reference", 398), ("detail", 1), ("affected_predicates", 399)], true), Rule::Required(&["code", "reference", "detail", "affected_predicates"])], // 400
    &[Rule::Ref(400)], // 401
    &[Rule::Type(Kind::Array), Rule::ArrayBounds(None, Some(4096)), Rule::Items(401)], // 402
    &[Rule::Type(Kind::Object), Rule::All(&[47, 74, 94, 110, 128, 149, 165, 180, 194, 209, 230, 243, 265, 284, 324, 351, 368, 384]), Rule::Properties(&[("schema_version", 385), ("profile", 386), ("envelope_id", 1), ("source_ref", 23), ("producer_release", 1), ("case_id", 1), ("record_kind", 5), ("event_time", 66), ("position", 1), ("transport_class", 388), ("payload", 389), ("links", 390), ("native_digest", 394), ("disclosed_digest", 397), ("limitations", 402)], true), Rule::Required(&["schema_version", "profile", "envelope_id", "source_ref", "producer_release", "case_id", "record_kind", "transport_class", "payload", "links", "native_digest", "disclosed_digest", "limitations"])], // 403
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("CONSISTENT_READ"), Literal::Text("IMMUTABLE_VECTOR")])], // 404
    &[Rule::Ref(404)], // 405
    &[Rule::Const(Literal::Text("EMPTY_VERIFIED"))], // 406
    &[Rule::Properties(&[("status", 406)], false), Rule::Required(&["status"])], // 407
    &[Rule::Const(Literal::Integer(0))], // 408
    &[Rule::Const(Literal::Null)], // 409
    &[Rule::Properties(&[("count", 408), ("start", 409), ("end", 409)], false)], // 410
    &[Rule::Conditional(407, 410)], // 411
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("PRESENT"), Literal::Text("EMPTY_VERIFIED"), Literal::Text("MISSING"), Literal::Text("WITHHELD")])], // 412
    &[Rule::Ref(412)], // 413
    &[Rule::Type(Kind::Object), Rule::All(&[411]), Rule::Properties(&[("owner", 1), ("stream_id", 1), ("start", 3), ("end", 3), ("count", 69), ("status", 413)], true), Rule::Required(&["owner", "stream_id", "start", "end", "count", "status"])], // 414
    &[Rule::Ref(414)], // 415
    &[Rule::Type(Kind::Array), Rule::ArrayBounds(None, Some(4096)), Rule::Items(415)], // 416
    &[Rule::Ref(403)], // 417
    &[Rule::Type(Kind::Array), Rule::ArrayBounds(None, Some(4096)), Rule::Items(417)], // 418
    &[Rule::Type(Kind::Object), Rule::Properties(&[("schema_version", 385), ("snapshot_id", 1), ("source_system", 1), ("producer_release", 1), ("scope", 42), ("cut_kind", 405), ("streams", 416), ("records", 418), ("unresolved", 402)], true), Rule::Required(&["schema_version", "snapshot_id", "source_system", "producer_release", "scope", "cut_kind", "streams", "records", "unresolved"])], // 419
    &[Rule::Const(Literal::Text("syneqis-wire-v1"))], // 420
    &[Rule::Ref(415)], // 421
    &[Rule::Type(Kind::Array), Rule::ArrayBounds(None, Some(4096)), Rule::Items(421)], // 422
    &[Rule::Type(Kind::Text), Rule::Format(TextFormat::Path), Rule::StringBounds(Some(1), Some(240))], // 423
    &[Rule::Ref(423)], // 424
    &[Rule::Ref(68), Rule::NumberBounds(None, Some(1048576))], // 425
    &[Rule::Type(Kind::Object), Rule::Properties(&[("path", 424), ("identity", 23), ("byte_count", 425), ("digest", 224)], true), Rule::Required(&["path", "identity", "byte_count", "digest"])], // 426
    &[Rule::Ref(426)], // 427
    &[Rule::Type(Kind::Array), Rule::ArrayBounds(None, Some(4096)), Rule::Items(427)], // 428
    &[Rule::Any(&[34, 2])], // 429
    &[Rule::Type(Kind::Object), Rule::Properties(&[("transform_id", 1), ("version", 1), ("original_digest", 429), ("disclosed_digest", 397), ("withheld_field_ids", 399), ("limit", 1)], true), Rule::Required(&["transform_id", "version", "original_digest", "disclosed_digest", "withheld_field_ids", "limit"])], // 430
    &[Rule::Ref(430)], // 431
    &[Rule::Type(Kind::Array), Rule::ArrayBounds(None, Some(4096)), Rule::Items(431)], // 432
    &[Rule::Type(Kind::Object), Rule::Properties(&[("schema_version", 385), ("bundle_id", 1), ("exporter_release", 1), ("producer_release", 1), ("snapshot_id", 1), ("scope", 42), ("expected_set_id", 1), ("expected_set_digest", 397), ("wire_profile", 420), ("streams", 422), ("members", 428), ("omissions", 402), ("transforms", 432), ("policy_digest", 397)], true), Rule::Required(&["schema_version", "bundle_id", "exporter_release", "producer_release", "snapshot_id", "scope", "expected_set_id", "expected_set_digest", "wire_profile", "streams", "members", "omissions", "transforms", "policy_digest"])], // 433
    &[Rule::Type(Kind::Array), Rule::ArrayBounds(None, Some(4096)), Rule::Items(23), Rule::Unique], // 434
    &[Rule::Type(Kind::Object), Rule::Properties(&[("kind", 5), ("role", 1), ("required_ref", 398), ("mandatory", 144), ("condition_id", 1)], true), Rule::Required(&["kind", "role", "required_ref", "mandatory", "condition_id"])], // 435
    &[Rule::Ref(435)], // 436
    &[Rule::Type(Kind::Array), Rule::ArrayBounds(None, Some(4096)), Rule::Items(436)], // 437
    &[Rule::Type(Kind::Object), Rule::Properties(&[("case_id", 1), ("request_ref", 105), ("required_event_refs", 434), ("expected_mock_count", 69), ("expected_stage", 1), ("required_links", 437)], true), Rule::Required(&["case_id", "request_ref", "required_event_refs", "expected_mock_count", "expected_stage", "required_links"])], // 438
    &[Rule::Ref(438)], // 439
    &[Rule::Type(Kind::Array), Rule::ArrayBounds(Some(1), Some(4096)), Rule::Items(439)], // 440
    &[Rule::Type(Kind::Object), Rule::Properties(&[("schema_version", 385), ("set_id", 1), ("version", 1), ("scope", 42), ("case_specs", 440), ("required_predicates", 399), ("observer_id", 1), ("freeze_time", 66)], true), Rule::Required(&["schema_version", "set_id", "version", "scope", "case_specs", "required_predicates", "observer_id", "freeze_time"])], // 441
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("OFFLINE_INDEPENDENT_HANDOFF"), Literal::Text("UNVERIFIED")])], // 442
    &[Rule::Ref(442)], // 443
    &[Rule::Type(Kind::Object), Rule::Properties(&[("schema_version", 385), ("trust_id", 1), ("producer_id", 1), ("producer_release", 1), ("package_digest", 397), ("expected_set_digest", 397), ("policy_digest", 397), ("issuer_id", 1), ("method", 443), ("valid_until", 66)], true), Rule::Required(&["schema_version", "trust_id", "producer_id", "producer_release", "package_digest", "expected_set_digest", "policy_digest", "issuer_id", "method"])], // 444
    &[Rule::Any(&[397, 2])], // 445
    &[Rule::Const(Literal::Text("INVALID"))], // 446
    &[Rule::Properties(&[("status", 446)], false), Rule::Required(&["status"])], // 447
    &[Rule::Properties(&[("gap", 401)], false)], // 448
    &[Rule::Conditional(447, 448)], // 449
    &[Rule::Const(Literal::Text("INCOMPLETE"))], // 450
    &[Rule::Properties(&[("status", 450)], false), Rule::Required(&["status"])], // 451
    &[Rule::Conditional(451, 448)], // 452
    &[Rule::Const(Literal::Text("UNVERIFIED"))], // 453
    &[Rule::Properties(&[("status", 453)], false), Rule::Required(&["status"])], // 454
    &[Rule::Conditional(454, 448)], // 455
    &[Rule::Const(Literal::Text("OPERATIONAL_ERROR"))], // 456
    &[Rule::Properties(&[("status", 456)], false), Rule::Required(&["status"])], // 457
    &[Rule::Conditional(457, 448)], // 458
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("VALID"), Literal::Text("INVALID"), Literal::Text("INCOMPLETE"), Literal::Text("UNVERIFIED"), Literal::Text("NOT_APPLICABLE"), Literal::Text("OPERATIONAL_ERROR")])], // 459
    &[Rule::Ref(459)], // 460
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("RECOMPUTED_NATIVE"), Literal::Text("RECOMPUTED_DISCLOSED"), Literal::Text("PRODUCER_ATTESTED"), Literal::Text("INDEPENDENTLY_OBSERVED"), Literal::Text("UNRECOMPUTED")])], // 461
    &[Rule::Ref(461)], // 462
    &[Rule::Any(&[401, 2])], // 463
    &[Rule::Type(Kind::Object), Rule::All(&[449, 452, 455, 458]), Rule::Properties(&[("check_id", 1), ("status", 460), ("checked_refs", 390), ("basis", 462), ("gap", 463)], true), Rule::Required(&["check_id", "status", "checked_refs", "basis", "gap"])], // 464
    &[Rule::Ref(464)], // 465
    &[Rule::Type(Kind::Array), Rule::ArrayBounds(Some(1), Some(4096)), Rule::Items(465)], // 466
    &[Rule::Type(Kind::Object), Rule::Properties(&[("expected", 434), ("present", 434), ("missing", 434), ("withheld", 434), ("unexpected", 434), ("unresolved", 434)], true), Rule::Required(&["expected", "present", "missing", "withheld", "unexpected", "unresolved"])], // 467
    &[Rule::Ref(467)], // 468
    &[Rule::Type(Kind::Object), Rule::Properties(&[("schema_version", 385), ("receipt_id", 1), ("verifier_release", 1), ("policy_digest", 397), ("bundle_digest", 397), ("expected_set_digest", 397), ("trust_digest", 445), ("checks", 466), ("coverage", 468), ("observation_time", 66), ("limits", 402)], true), Rule::Required(&["schema_version", "receipt_id", "verifier_release", "policy_digest", "bundle_digest", "expected_set_digest", "trust_digest", "checks", "coverage", "observation_time", "limits"])], // 469
    &[Rule::Type(Kind::Array), Rule::ArrayBounds(Some(1), Some(4096)), Rule::Items(436)], // 470
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("APPLIES"), Literal::Text("DOES_NOT_APPLY"), Literal::Text("UNDETERMINED")])], // 471
    &[Rule::Ref(471)], // 472
    &[Rule::Type(Kind::Object), Rule::Properties(&[("schema_version", 385), ("binding_id", 1), ("framework", 1), ("framework_edition", 1), ("control_id", 1), ("predicate_id", 1), ("predicate_version", 1), ("required_evidence", 470), ("applicability", 472), ("review_owner", 1), ("expires_at", 66)], true), Rule::Required(&["schema_version", "binding_id", "framework", "framework_edition", "control_id", "predicate_id", "predicate_version", "required_evidence", "applicability", "review_owner"])], // 473
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("EXPECTED_OBSERVED"), Literal::Text("EXPECTED_NOT_OBSERVED"), Literal::Text("NOT_EVALUATED"), Literal::Text("UNKNOWN")])], // 474
    &[Rule::Ref(474)], // 475
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("OPEN"), Literal::Text("MODEL_CHECKED"), Literal::Text("INVALID"), Literal::Text("UNVERIFIED")])], // 476
    &[Rule::Ref(476)], // 477
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("UNESTABLISHED"), Literal::Text("SUPPORTED_SCOPED"), Literal::Text("INVALID"), Literal::Text("STALE")])], // 478
    &[Rule::Ref(478)], // 479
    &[Rule::Type(Kind::Object), Rule::Properties(&[("schema_version", 385), ("review_id", 1), ("native_assessment_id", 3), ("reviewer_id", 1), ("review_time", 66), ("binding_id", 1), ("receipt_digest", 397), ("applicability", 472), ("evidence_status", 460), ("scenario_outcome", 475), ("formal_claim", 477), ("deployment_correspondence", 479), ("current_reliance", 360), ("disposition", 279), ("reason", 1), ("predecessor", 3)], true), Rule::Required(&["schema_version", "review_id", "native_assessment_id", "reviewer_id", "review_time", "binding_id", "receipt_digest", "applicability", "evidence_status", "scenario_outcome", "formal_claim", "deployment_correspondence", "current_reliance", "disposition", "reason", "predecessor"])], // 480
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("RECEIVED"), Literal::Text("PENDING"), Literal::Text("ACKNOWLEDGED"), Literal::Text("QUARANTINED"), Literal::Text("CONFLICT"), Literal::Text("CORRECTED"), Literal::Text("WITHDRAWN")])], // 481
    &[Rule::Ref(481)], // 482
    &[Rule::Type(Kind::Object), Rule::Properties(&[("schema_version", 385), ("ack_id", 1), ("intake_key", 1), ("bundle_digest", 397), ("receipt_digest", 397), ("native_record_id", 3), ("state", 482), ("observed_time", 66), ("reason", 1)], true), Rule::Required(&["schema_version", "ack_id", "intake_key", "bundle_digest", "receipt_digest", "native_record_id", "state", "observed_time"])], // 483
    &[Rule::Required(&["OWNER_DECISION"])], // 484
    &[Rule::Properties(&[("allowed_fields", 484)], false)], // 485
    &[Rule::Contains(7)], // 486
    &[Rule::Properties(&[("allowed_kinds", 486)], false)], // 487
    &[Rule::Conditional(485, 487)], // 488
    &[Rule::Conditional(487, 485)], // 489
    &[Rule::Required(&["GRANT_DEFINITION"])], // 490
    &[Rule::Properties(&[("allowed_fields", 490)], false)], // 491
    &[Rule::Contains(48)], // 492
    &[Rule::Properties(&[("allowed_kinds", 492)], false)], // 493
    &[Rule::Conditional(491, 493)], // 494
    &[Rule::Conditional(493, 491)], // 495
    &[Rule::Required(&["GRANT_EVENT"])], // 496
    &[Rule::Properties(&[("allowed_fields", 496)], false)], // 497
    &[Rule::Contains(75)], // 498
    &[Rule::Properties(&[("allowed_kinds", 498)], false)], // 499
    &[Rule::Conditional(497, 499)], // 500
    &[Rule::Conditional(499, 497)], // 501
    &[Rule::Required(&["REQUEST"])], // 502
    &[Rule::Properties(&[("allowed_fields", 502)], false)], // 503
    &[Rule::Contains(95)], // 504
    &[Rule::Properties(&[("allowed_kinds", 504)], false)], // 505
    &[Rule::Conditional(503, 505)], // 506
    &[Rule::Conditional(505, 503)], // 507
    &[Rule::Required(&["CHECKPOINT"])], // 508
    &[Rule::Properties(&[("allowed_fields", 508)], false)], // 509
    &[Rule::Contains(111)], // 510
    &[Rule::Properties(&[("allowed_kinds", 510)], false)], // 511
    &[Rule::Conditional(509, 511)], // 512
    &[Rule::Conditional(511, 509)], // 513
    &[Rule::Required(&["TOOL_DECISION"])], // 514
    &[Rule::Properties(&[("allowed_fields", 514)], false)], // 515
    &[Rule::Contains(129)], // 516
    &[Rule::Properties(&[("allowed_kinds", 516)], false)], // 517
    &[Rule::Conditional(515, 517)], // 518
    &[Rule::Conditional(517, 515)], // 519
    &[Rule::Required(&["DISPATCH_CLAIM"])], // 520
    &[Rule::Properties(&[("allowed_fields", 520)], false)], // 521
    &[Rule::Contains(150)], // 522
    &[Rule::Properties(&[("allowed_kinds", 522)], false)], // 523
    &[Rule::Conditional(521, 523)], // 524
    &[Rule::Conditional(523, 521)], // 525
    &[Rule::Required(&["ATTEMPT_RESERVATION"])], // 526
    &[Rule::Properties(&[("allowed_fields", 526)], false)], // 527
    &[Rule::Contains(166)], // 528
    &[Rule::Properties(&[("allowed_kinds", 528)], false)], // 529
    &[Rule::Conditional(527, 529)], // 530
    &[Rule::Conditional(529, 527)], // 531
    &[Rule::Required(&["MOCK_OBSERVATION"])], // 532
    &[Rule::Properties(&[("allowed_fields", 532)], false)], // 533
    &[Rule::Contains(181)], // 534
    &[Rule::Properties(&[("allowed_kinds", 534)], false)], // 535
    &[Rule::Conditional(533, 535)], // 536
    &[Rule::Conditional(535, 533)], // 537
    &[Rule::Required(&["OUTCOME"])], // 538
    &[Rule::Properties(&[("allowed_fields", 538)], false)], // 539
    &[Rule::Contains(195)], // 540
    &[Rule::Properties(&[("allowed_kinds", 540)], false)], // 541
    &[Rule::Conditional(539, 541)], // 542
    &[Rule::Conditional(541, 539)], // 543
    &[Rule::Required(&["EVIDENCE"])], // 544
    &[Rule::Properties(&[("allowed_fields", 544)], false)], // 545
    &[Rule::Contains(210)], // 546
    &[Rule::Properties(&[("allowed_kinds", 546)], false)], // 547
    &[Rule::Conditional(545, 547)], // 548
    &[Rule::Conditional(547, 545)], // 549
    &[Rule::Required(&["MISSINGNESS"])], // 550
    &[Rule::Properties(&[("allowed_fields", 550)], false)], // 551
    &[Rule::Contains(231)], // 552
    &[Rule::Properties(&[("allowed_kinds", 552)], false)], // 553
    &[Rule::Conditional(551, 553)], // 554
    &[Rule::Conditional(553, 551)], // 555
    &[Rule::Required(&["HUMAN_REVIEW"])], // 556
    &[Rule::Properties(&[("allowed_fields", 556)], false)], // 557
    &[Rule::Contains(244)], // 558
    &[Rule::Properties(&[("allowed_kinds", 558)], false)], // 559
    &[Rule::Conditional(557, 559)], // 560
    &[Rule::Conditional(559, 557)], // 561
    &[Rule::Required(&["ANALYTICAL_REVIEW"])], // 562
    &[Rule::Properties(&[("allowed_fields", 562)], false)], // 563
    &[Rule::Contains(266)], // 564
    &[Rule::Properties(&[("allowed_kinds", 564)], false)], // 565
    &[Rule::Conditional(563, 565)], // 566
    &[Rule::Conditional(565, 563)], // 567
    &[Rule::Required(&["JOURNAL_EVENT"])], // 568
    &[Rule::Properties(&[("allowed_fields", 568)], false)], // 569
    &[Rule::Contains(285)], // 570
    &[Rule::Properties(&[("allowed_kinds", 570)], false)], // 571
    &[Rule::Conditional(569, 571)], // 572
    &[Rule::Conditional(571, 569)], // 573
    &[Rule::Required(&["LEDGER_RECORD"])], // 574
    &[Rule::Properties(&[("allowed_fields", 574)], false)], // 575
    &[Rule::Contains(325)], // 576
    &[Rule::Properties(&[("allowed_kinds", 576)], false)], // 577
    &[Rule::Conditional(575, 577)], // 578
    &[Rule::Conditional(577, 575)], // 579
    &[Rule::Required(&["RELIANCE"])], // 580
    &[Rule::Properties(&[("allowed_fields", 580)], false)], // 581
    &[Rule::Contains(352)], // 582
    &[Rule::Properties(&[("allowed_kinds", 582)], false)], // 583
    &[Rule::Conditional(581, 583)], // 584
    &[Rule::Conditional(583, 581)], // 585
    &[Rule::Required(&["RECONCILIATION"])], // 586
    &[Rule::Properties(&[("allowed_fields", 586)], false)], // 587
    &[Rule::Contains(369)], // 588
    &[Rule::Properties(&[("allowed_kinds", 588)], false)], // 589
    &[Rule::Conditional(587, 589)], // 590
    &[Rule::Conditional(589, 587)], // 591
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("decision_ref"), Literal::Text("grant_definition_digest"), Literal::Text("decision_status"), Literal::Text("scope")])], // 592
    &[Rule::Type(Kind::Array), Rule::ArrayBounds(None, Some(4096)), Rule::Items(592), Rule::Unique], // 593
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("grant_ref"), Literal::Text("purpose"), Literal::Text("principal_ref"), Literal::Text("configuration_digest"), Literal::Text("valid_from"), Literal::Text("valid_until"), Literal::Text("attempt_cap")])], // 594
    &[Rule::Type(Kind::Array), Rule::ArrayBounds(None, Some(4096)), Rule::Items(594), Rule::Unique], // 595
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("grant_ref"), Literal::Text("sequence"), Literal::Text("lifecycle_state"), Literal::Text("event_time")])], // 596
    &[Rule::Type(Kind::Array), Rule::ArrayBounds(None, Some(4096)), Rule::Items(596), Rule::Unique], // 597
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("request_ref"), Literal::Text("request_digest"), Literal::Text("operation_id"), Literal::Text("configuration_digest")])], // 598
    &[Rule::Type(Kind::Array), Rule::ArrayBounds(None, Some(4096)), Rule::Items(598), Rule::Unique], // 599
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("request_ref"), Literal::Text("checkpoint_id"), Literal::Text("decision"), Literal::Text("reason_code"), Literal::Text("clock")])], // 600
    &[Rule::Type(Kind::Array), Rule::ArrayBounds(None, Some(4096)), Rule::Items(600), Rule::Unique], // 601
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("request_ref"), Literal::Text("decision_ref"), Literal::Text("gate_refs"), Literal::Text("decision"), Literal::Text("no_dispatch_confirmed")])], // 602
    &[Rule::Type(Kind::Array), Rule::ArrayBounds(None, Some(4096)), Rule::Items(602), Rule::Unique], // 603
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("dispatch_ref"), Literal::Text("request_digest"), Literal::Text("claim_ref"), Literal::Text("commit_position")])], // 604
    &[Rule::Type(Kind::Array), Rule::ArrayBounds(None, Some(4096)), Rule::Items(604), Rule::Unique], // 605
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("attempt_ref"), Literal::Text("grant_ref"), Literal::Text("dispatch_ref"), Literal::Text("spent_units"), Literal::Text("commit_position")])], // 606
    &[Rule::Type(Kind::Array), Rule::ArrayBounds(None, Some(4096)), Rule::Items(606), Rule::Unique], // 607
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("dispatch_ref"), Literal::Text("attempt_ref"), Literal::Text("observer_ref"), Literal::Text("observed_count")])], // 608
    &[Rule::Type(Kind::Array), Rule::ArrayBounds(None, Some(4096)), Rule::Items(608), Rule::Unique], // 609
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("request_ref"), Literal::Text("outcome_status"), Literal::Text("reason_code")])], // 610
    &[Rule::Type(Kind::Array), Rule::ArrayBounds(None, Some(4096)), Rule::Items(610), Rule::Unique], // 611
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("evidence_ref"), Literal::Text("content_digest"), Literal::Text("source_ref")])], // 612
    &[Rule::Type(Kind::Array), Rule::ArrayBounds(None, Some(4096)), Rule::Items(612), Rule::Unique], // 613
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("expected_ref"), Literal::Text("reason_code")])], // 614
    &[Rule::Type(Kind::Array), Rule::ArrayBounds(None, Some(4096)), Rule::Items(614), Rule::Unique], // 615
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("review_ref"), Literal::Text("reviewer_ref"), Literal::Text("run_ref"), Literal::Text("candidate_digest"), Literal::Text("revision"), Literal::Text("stage"), Literal::Text("definition_digest"), Literal::Text("cursor"), Literal::Text("decision"), Literal::Text("review_time")])], // 616
    &[Rule::Type(Kind::Array), Rule::ArrayBounds(None, Some(4096)), Rule::Items(616), Rule::Unique], // 617
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("assessment_ref"), Literal::Text("role"), Literal::Text("candidate_digest"), Literal::Text("result")])], // 618
    &[Rule::Type(Kind::Array), Rule::ArrayBounds(None, Some(4096)), Rule::Items(618), Rule::Unique], // 619
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("event_version"), Literal::Text("sequence"), Literal::Text("prior_digest"), Literal::Text("payload_digest"), Literal::Text("event_digest")])], // 620
    &[Rule::Type(Kind::Array), Rule::ArrayBounds(None, Some(4096)), Rule::Items(620), Rule::Unique], // 621
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("stream_id"), Literal::Text("sequence"), Literal::Text("payload_digest"), Literal::Text("prior_chain"), Literal::Text("chain_hash")])], // 622
    &[Rule::Type(Kind::Array), Rule::ArrayBounds(None, Some(4096)), Rule::Items(622), Rule::Unique], // 623
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("decision_ref"), Literal::Text("as_of_sequence"), Literal::Text("current_status")])], // 624
    &[Rule::Type(Kind::Array), Rule::ArrayBounds(None, Some(4096)), Rule::Items(624), Rule::Unique], // 625
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("attempt_ref"), Literal::Text("observed_status"), Literal::Text("basis_ref")])], // 626
    &[Rule::Type(Kind::Array), Rule::ArrayBounds(None, Some(4096)), Rule::Items(626), Rule::Unique], // 627
    &[Rule::Type(Kind::Object), Rule::Properties(&[("OWNER_DECISION", 593), ("GRANT_DEFINITION", 595), ("GRANT_EVENT", 597), ("REQUEST", 599), ("CHECKPOINT", 601), ("TOOL_DECISION", 603), ("DISPATCH_CLAIM", 605), ("ATTEMPT_RESERVATION", 607), ("MOCK_OBSERVATION", 609), ("OUTCOME", 611), ("EVIDENCE", 613), ("MISSINGNESS", 615), ("HUMAN_REVIEW", 617), ("ANALYTICAL_REVIEW", 619), ("JOURNAL_EVENT", 621), ("LEDGER_RECORD", 623), ("RELIANCE", 625), ("RECONCILIATION", 627)], true), Rule::Required(&[])], // 628
    &[Rule::Ref(628)], // 629
    &[Rule::Type(Kind::Array), Rule::ArrayBounds(None, Some(4096)), Rule::Items(5), Rule::Unique], // 630
    &[Rule::Type(Kind::Object), Rule::Properties(&[("max_bundle_bytes", 84), ("max_object_bytes", 84), ("max_members", 84), ("max_depth", 84), ("max_string_bytes", 84), ("max_path_bytes", 84)], true), Rule::Required(&["max_bundle_bytes", "max_object_bytes", "max_members", "max_depth", "max_string_bytes", "max_path_bytes"])], // 631
    &[Rule::Ref(631)], // 632
    &[Rule::Type(Kind::Object), Rule::All(&[488, 489, 494, 495, 500, 501, 506, 507, 512, 513, 518, 519, 524, 525, 530, 531, 536, 537, 542, 543, 548, 549, 554, 555, 560, 561, 566, 567, 572, 573, 578, 579, 584, 585, 590, 591]), Rule::Properties(&[("schema_version", 385), ("policy_id", 1), ("policy_version", 1), ("audience", 1), ("allowed_fields", 629), ("allowed_kinds", 630), ("limits", 632), ("transform_version", 1)], true), Rule::Required(&["schema_version", "policy_id", "policy_version", "audience", "allowed_fields", "allowed_kinds", "limits", "transform_version"])], // 633
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("P1:T01"), Literal::Text("P1:T02"), Literal::Text("P1:T03"), Literal::Text("P1:T04"), Literal::Text("P1:T05"), Literal::Text("P1:T06"), Literal::Text("P1:T07"), Literal::Text("P1:T08"), Literal::Text("P1:T09"), Literal::Text("P1:T10"), Literal::Text("P1:T11"), Literal::Text("P1:T12")])], // 634
    &[Rule::Type(Kind::Object), Rule::Properties(&[("scenario_id", 1), ("variant_id", 1)], true), Rule::Required(&["scenario_id", "variant_id"])], // 635
    &[Rule::Ref(635)], // 636
    &[Rule::Type(Kind::Object), Rule::Properties(&[("schema_version", 385), ("case_id", 1), ("parent_test_id", 634), ("fixture_clock", 66), ("fixture_input", 636), ("source_profile", 386), ("expected_ref", 1)], true), Rule::Required(&["schema_version", "case_id", "parent_test_id", "fixture_clock", "fixture_input", "source_profile", "expected_ref"])], // 637
    &[Rule::Const(Literal::Text("CHECKED_SCOPED"))], // 638
    &[Rule::Properties(&[("result_status", 638)], false), Rule::Required(&["result_status"])], // 639
    &[Rule::ArrayBounds(Some(1), None)], // 640
    &[Rule::Properties(&[("checker_release", 1), ("output_ref", 1), ("receipt_refs", 640)], false)], // 641
    &[Rule::Conditional(639, 641)], // 642
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("ESTABLISHED"), Literal::Text("OPEN"), Literal::Text("DEFEATED"), Literal::Text("NOT_APPLICABLE")])], // 643
    &[Rule::Ref(643)], // 644
    &[Rule::Type(Kind::Object), Rule::Properties(&[("id", 1), ("statement", 1), ("status", 644), ("evidence_ref", 3)], true), Rule::Required(&["id", "statement", "status", "evidence_ref"])], // 645
    &[Rule::Ref(645)], // 646
    &[Rule::Type(Kind::Array), Rule::ArrayBounds(None, Some(4096)), Rule::Items(646)], // 647
    &[Rule::Type(Kind::Object), Rule::Properties(&[("steps", 69), ("wall_ms", 84), ("output_bytes", 84), ("memory_bytes", 84)], true), Rule::Required(&["steps", "wall_ms", "output_bytes", "memory_bytes"])], // 648
    &[Rule::Ref(648)], // 649
    &[Rule::Type(Kind::Text), Rule::Enum(&[Literal::Text("CHECKED_SCOPED"), Literal::Text("INCOMPLETE"), Literal::Text("INVALID"), Literal::Text("EXHAUSTED"), Literal::Text("UNVERIFIED")])], // 650
    &[Rule::Ref(650)], // 651
    &[Rule::Type(Kind::Object), Rule::All(&[642]), Rule::Properties(&[("schema_version", 385), ("result_id", 1), ("service_id", 1), ("service_release", 1), ("operation_id", 1), ("target_digest", 34), ("input_digest", 34), ("assumptions", 647), ("resource_budget", 649), ("result_status", 651), ("output_ref", 3), ("checker_release", 3), ("receipt_refs", 399), ("residuals", 402)], true), Rule::Required(&["schema_version", "result_id", "service_id", "service_release", "operation_id", "target_digest", "input_digest", "assumptions", "resource_budget", "result_status", "output_ref", "checker_release", "receipt_refs", "residuals"])], // 652
    &[Rule::Type(Kind::Object), Rule::Properties(&[("schema_version", 385), ("certificate_id", 1), ("claim_id", 1), ("statement_digest", 34), ("model_digest", 34), ("source_revision", 1), ("toolchain", 1), ("assumptions", 647), ("axiom_report_digest", 34), ("checker_receipt_digest", 34), ("implementation_correspondence", 479), ("deployment_correspondence", 479), ("reliance", 360), ("residuals", 402)], true), Rule::Required(&["schema_version", "certificate_id", "claim_id", "statement_digest", "model_digest", "source_revision", "toolchain", "assumptions", "axiom_report_digest", "checker_receipt_digest", "implementation_correspondence", "deployment_correspondence", "reliance", "residuals"])], // 653
];
