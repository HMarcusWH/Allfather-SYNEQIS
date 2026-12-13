use std::collections::{BTreeMap, BTreeSet};

use syneqis_kernel::{
    utc_millis, NativeRef, OperatorId, ProductScope, ProposalId, RawDigest, Timestamp, ValidatedText, WireRead,
};
use syneqis_proposals::Citation;
use syneqis_wire::{ApiC3938B54D1E7, Fault, FaultCode, Id, Limits, Outcome, Value, WireV1};

pub(super) const MAX_BYTES: usize = 16_384;
const MAX_FACTS: usize = 16;
const MAX_FACT_BYTES: usize = 240;
const OBSERVATION_SCHEMA: &str = "syneqis-competition-observation/v1";
const BRIEFING_SCHEMA: &str = "syneqis-competition-briefing-input/v1";
const CAPTURE_V1: &str = "syneqis-synthetic-intake-capture/v1";
const CAPTURE_V2: &str = "syneqis-synthetic-intake-capture/v2";

type Facts = BTreeMap<String, String>;
type Fields = BTreeMap<String, Value>;

pub(super) fn fault(code: FaultCode) -> Fault {
    Fault { code, locus: None }
}

fn shape() -> Fault {
    fault(FaultCode::Shape)
}

fn scope_values(scope: &ProductScope) -> Outcome<Fields> {
    let workspace = scope.workspace.as_ref().ok_or_else(|| fault(FaultCode::Scope))?;
    Ok(Fields::from([
        ("source_system".into(), text(scope.source_system.as_str())),
        ("tenant".into(), text(scope.tenant.as_str())),
        ("workspace".into(), text(workspace.as_str())),
    ]))
}

pub(super) fn scope_bytes(scope: &ProductScope) -> Outcome<Vec<u8>> {
    encode(scope_values(scope)?)
}

fn text(value: &str) -> Value {
    Value::Text(value.to_owned())
}

pub fn hex(digest: &RawDigest) -> String {
    digest.as_bytes().iter().map(|byte| format!("{byte:02x}")).collect()
}

fn pin(digest: &RawDigest) -> Value {
    text(&hex(digest))
}

fn encode(fields: Fields) -> Outcome<Vec<u8>> {
    WireV1::canonical_wire(&Value::Object(fields), &Limits::hard())
}

fn decode(bytes: &[u8]) -> Outcome<Fields> {
    if bytes.len() > MAX_BYTES {
        return Err(fault(FaultCode::Limit));
    }
    let value = WireV1::parse_strict(bytes, &Limits::hard())?;
    if WireV1::canonical_wire(&value, &Limits::hard())? != bytes {
        return Err(fault(FaultCode::Encoding));
    }
    let Value::Object(fields) = value else {
        return Err(shape());
    };
    Ok(fields)
}

fn string<'a>(fields: &'a Fields, key: &str) -> Outcome<&'a str> {
    match fields.get(key) {
        Some(Value::Text(value)) => Ok(value),
        _ => Err(shape()),
    }
}

fn integer(fields: &Fields, key: &str) -> Outcome<i64> {
    match fields.get(key) {
        Some(Value::Integer(value)) => Ok(*value),
        _ => Err(shape()),
    }
}

fn timestamp<'a>(fields: &'a Fields, key: &str) -> Outcome<&'a str> {
    let value = string(fields, key)?;
    Timestamp::try_from_text(value)?;
    Ok(value)
}

/// Author a complete local competition observation before it enters native intake.
pub fn observation_bytes(
    competitor: &str,
    facts: &BTreeMap<String, String>,
) -> Outcome<Vec<u8>> {
    Id::try_from_text(competitor)?;
    if facts.len() > MAX_FACTS {
        return Err(fault(FaultCode::Limit));
    }
    for (name, value) in facts {
        Id::try_from_text(name)?;
        if value.len() > MAX_FACT_BYTES || value.trim().is_empty()
            || value.chars().any(char::is_control)
        {
            return Err(shape());
        }
    }
    encode(Fields::from([
        ("schema".into(), text(OBSERVATION_SCHEMA)),
        ("competitor".into(), text(competitor)),
        ("complete".into(), Value::Bool(true)),
        ("facts".into(), Value::Object(facts.iter().map(|(name, value)| {
            (name.clone(), text(value))
        }).collect())),
    ]))
}

const OBSERVATION_V2: &str = "syneqis-competition-observation/v2";

/// Terms describe the declared source permission at capture. They cannot
/// authorize acquisition, publication or any downstream effect.
struct Terms {
    raw: Vec<u8>,
    uncertain: BTreeSet<String>,
    expires: String,
}

fn parse_terms(raw: Fields, facts: &Facts, captured: &str) -> Outcome<Terms> {
    if raw.len() != 6 || string(&raw, "purpose")? != "LOCAL_COMPETITION_REVIEW" {
        return Err(fault(FaultCode::Scope));
    }
    RawDigest::from_hex(string(&raw, "permission_sha256")?)?;
    let expires = timestamp(&raw, "expires_at")?.to_owned();
    if timestamp(&raw, "valid_from")? > captured || expires.as_str() <= captured
        || timestamp(&raw, "effective_at")? > captured
    {
        return Err(fault(FaultCode::InvalidTransition));
    }
    let Some(Value::Array(names)) = raw.get("uncertain") else { return Err(shape()); };
    let mut uncertain = BTreeSet::new();
    for name in names {
        let Value::Text(name) = name else { return Err(shape()); };
        if !facts.contains_key(name) || !uncertain.insert(name.clone()) {
            return Err(shape());
        }
    }
    Ok(Terms { raw: encode(raw)?, uncertain, expires })
}

fn parse_observation(payload: &[u8], captured: &str) -> Outcome<(String, Facts, Option<Terms>)> {
    let mut fields = decode(payload)?;
    let terms = match string(&fields, "schema")? {
        OBSERVATION_SCHEMA => None,
        OBSERVATION_V2 => {
            let Some(Value::Object(terms)) = fields.remove("terms") else { return Err(shape()); };
            fields.insert("schema".into(), text(OBSERVATION_SCHEMA));
            Some(terms)
        }
        _ => return Err(fault(FaultCode::Unsupported)),
    };
    let competitor = string(&fields, "competitor")?.to_owned();
    if !matches!(fields.get("complete"), Some(Value::Bool(true))) {
        return Err(fault(FaultCode::MissingPrerequisite));
    }
    let Some(Value::Object(facts)) = fields.get("facts") else {
        return Err(shape());
    };
    let facts = facts.iter().map(|(name, value)| match value {
        Value::Text(value) => Ok((name.clone(), value.clone())),
        _ => Err(shape()),
    }).collect::<Outcome<Facts>>()?;
    if observation_bytes(&competitor, &facts)? != encode(fields)? {
        return Err(shape());
    }
    let terms = terms.map(|raw| parse_terms(raw, &facts, captured)).transpose()?;
    Ok((competitor, facts, terms))
}

/// Bytes already selected from a scoped N09 capture and its independently held hash.
#[derive(Clone, Copy)]
pub struct CaptureInput<'a> {
    pub receipt: &'a [u8],
    pub expected_capture: &'a RawDigest,
    pub payload: &'a [u8],
}

pub(super) struct Observation {
    pub capture: RawDigest,
    pub request: RawDigest,
    pub reference: NativeRef,
    pub source: RawDigest,
    pub source_id: String,
    pub predecessor_request: Option<RawDigest>,
    pub observed_at: String,
    pub owner: OperatorId,
    pub position: i64,
    pub source_position: i64,
    pub competitor: String,
    facts: Facts,
    terms: Option<Terms>,
}

impl Observation {
    pub(super) fn checked(scope: &ProductScope, input: CaptureInput<'_>) -> Outcome<Self> {
        if input.receipt.len() > MAX_BYTES || input.payload.len() > MAX_BYTES {
            return Err(fault(FaultCode::Limit));
        }
        if RawDigest::of(input.receipt) != *input.expected_capture {
            return Err(fault(FaultCode::Conflict));
        }
        let fields = decode(input.receipt)?;
        for (key, expected) in scope_values(scope)? {
            let Value::Text(expected) = expected else { return Err(shape()); };
            if string(&fields, &key)? != expected {
                return Err(fault(FaultCode::Scope));
            }
        }
        if string(&fields, "route")? != "M15_SYNTHETIC_EVIDENCE" {
            return Err(fault(FaultCode::Unsupported));
        }
        let observed_at = timestamp(&fields, "captured_at")?.to_owned();
        let predecessor_request = predecessor(&fields, &observed_at)?;
        let position = integer(&fields, "position")?;
        let source_position = integer(&fields, "source_position")?;
        if source_position <= 0 || position <= source_position {
            return Err(shape());
        }
        let request = RawDigest::from_hex(string(&fields, "request_sha256")?)?;
        RawDigest::from_hex(string(&fields, "action_sha256")?)?;
        let owner = OperatorId::parse(string(&fields, "owner")?)?;
        let source = RawDigest::from_hex(string(&fields, "source_sha256")?)?;
        if RawDigest::of(input.payload) != source {
            return Err(fault(FaultCode::Conflict));
        }
        let value = fields.get("source").ok_or_else(shape)?;
        let Value::Object(source_fields) = value else { return Err(shape()); };
        let source_id = string(source_fields, "native_id")?;
        let version = string(source_fields, "version")?;
        let reference = scope.record_ref("EVIDENCE", source_id, version, &Limits::hard())?;
        if WireV1::canonical_wire(value, &Limits::hard())? != reference.canonical_wire_bytes() {
            return Err(fault(FaultCode::Scope));
        }
        let (competitor, facts, terms) = parse_observation(input.payload, &observed_at)?;
        Ok(Self {
            capture: *input.expected_capture,
            request,
            reference,
            source,
            source_id: source_id.into(),
            predecessor_request,
            observed_at,
            owner,
            position,
            source_position,
            competitor,
            facts,
            terms,
        })
    }

    pub(super) fn stream(&self) -> Outcome<RawDigest> {
        let key = encode(Fields::from([
            ("schema".into(), text("syneqis-competition-stream/v1")),
            ("source_id".into(), text(&self.source_id)),
        ]))?;
        Ok(RawDigest::of(&key))
    }

    pub(super) fn follows(&self, before: &Self) -> bool {
        self.competitor == before.competitor
            && self.terms.is_some() == before.terms.is_some()
            && self.observed_at >= before.observed_at
            && self.position > before.position
            && self.source_position > before.source_position
            && self.predecessor_request.is_none_or(|request| {
                request == before.request && self.owner == before.owner
            })
    }
}

fn predecessor(fields: &Fields, observed_at: &str) -> Outcome<Option<RawDigest>> {
    match string(fields, "schema")? {
        CAPTURE_V1 if fields.len() == 15 => {
            if observed_at < timestamp(fields, "due_at")? {
                return Err(shape());
            }
            match fields.get("supersedes_request_sha256") {
                Some(Value::Null) => Ok(None),
                Some(Value::Text(value)) => RawDigest::from_hex(value).map(Some),
                _ => Err(shape()),
            }
        }
        CAPTURE_V2 if fields.len() == 17 => {
            let due = utc_millis(string(fields, "first_due_at")?)?;
            let expiry = utc_millis(string(fields, "first_expires_at")?)?;
            let observed = utc_millis(observed_at)?;
            let occurrence = integer(fields, "occurrence")?;
            let offset = integer(fields, "scheduled_offset_ms")?;
            let duration = expiry - due;
            if duration <= 0 || !(1..=32).contains(&occurrence)
                || !(0..3_600_000).contains(&offset) || duration + offset > 3_600_000
                || (occurrence == 1) != (offset == 0)
                || (occurrence > 1 && (offset % (occurrence - 1) != 0
                    || offset / (occurrence - 1) < duration))
                || expiry + offset > utc_millis("9999-12-31T23:59:59.999Z")?
                || !(due + offset..expiry + offset).contains(&observed)
            {
                return Err(shape());
            }
            Ok(None)
        }
        _ => Err(fault(FaultCode::Unsupported)),
    }
}

/// Canonical company change and exact source citations for native N04 admission.
pub struct Briefing {
    content: Vec<u8>,
    prior_reference: NativeRef,
    prior_source: RawDigest,
    current_reference: NativeRef,
    current_source: RawDigest,
    pub(super) expires: Option<String>,
}

impl Briefing {
    pub fn content(&self) -> &[u8] {
        &self.content
    }

    pub fn digest(&self) -> RawDigest {
        RawDigest::of(&self.content)
    }

    /// Keep the N04 proposal identity stable when submitting the same signal again.
    pub fn proposal_id(&self) -> Outcome<ProposalId> {
        ProposalId::parse(&hex(&self.digest()))
    }

    pub fn citations(&self) -> [Citation<'_>; 2] {
        [
            Citation { reference: &self.prior_reference, digest: &self.prior_source },
            Citation { reference: &self.current_reference, digest: &self.current_source },
        ]
    }
}

fn commitment(observation: &Observation) -> Outcome<Value> {
    let mut result = Fields::from([
        ("capture_sha256".into(), pin(&observation.capture)),
        ("source_sha256".into(), pin(&observation.source)),
        ("reference".into(), WireV1::parse_strict(
            observation.reference.canonical_wire_bytes(), &Limits::hard(),
        )?),
    ]);
    if let Some(terms) = &observation.terms {
        result.insert("terms".into(), WireV1::parse_strict(&terms.raw, &Limits::hard())?);
        result.insert("captured_at".into(), text(&observation.observed_at));
        result.insert("source_position".into(), Value::Integer(observation.source_position));
        result.insert("capture_position".into(), Value::Integer(observation.position));
    }
    Ok(Value::Object(result))
}

pub(super) fn briefing(
    scope: &ProductScope, before: Observation, after: Observation,
) -> Outcome<Option<Briefing>> {
    let names = before.facts.keys().chain(after.facts.keys()).collect::<BTreeSet<_>>();
    let mut changes = Vec::new();
    for name in names {
        let old = before.facts.get(name);
        let new = after.facts.get(name);
        let old_uncertain = before.terms.as_ref().is_some_and(|t| t.uncertain.contains(name));
        let new_uncertain = after.terms.as_ref().is_some_and(|t| t.uncertain.contains(name));
        if old == new && old_uncertain == new_uncertain {
            continue;
        }
        let mut delta = Fields::from([
            ("name".into(), text(name)),
            ("before".into(), old.map_or(Value::Null, |value| text(value))),
            ("after".into(), new.map_or(Value::Null, |value| text(value))),
        ]);
        if after.terms.is_some() {
            delta.insert("before_uncertain".into(), Value::Bool(old_uncertain));
            delta.insert("after_uncertain".into(), Value::Bool(new_uncertain));
        }
        changes.push(Value::Object(delta));
    }
    if changes.is_empty() {
        return Ok(None);
    }
    let mut fields = scope_values(scope)?;
    fields.extend(Fields::from([
        ("schema".into(), text(BRIEFING_SCHEMA)),
        ("status".into(), text("AWAITING_ADJUDICATION")),
        ("competitor".into(), text(&after.competitor)),
        ("before".into(), commitment(&before)?),
        ("after".into(), commitment(&after)?),
        ("correction".into(), Value::Bool(after.predecessor_request.is_some())),
        ("changes".into(), Value::Array(changes)),
    ]));
    let expires = match (&before.terms, &after.terms) {
        (Some(a), Some(b)) => {
            fields.insert("schema".into(), text("syneqis-competition-briefing-input/v2"));
            fields.insert("status".into(), text("LOCAL_REVIEW_ONLY"));
            Some(std::cmp::min(&a.expires, &b.expires).clone())
        }
        (None, None) => None,
        _ => return Err(fault(FaultCode::InvalidTransition)),
    };
    let content = encode(fields)?;
    if content.len() > MAX_BYTES {
        return Err(fault(FaultCode::Limit));
    }
    Ok(Some(Briefing {
        content,
        prior_reference: before.reference,
        prior_source: before.source,
        current_reference: after.reference,
        current_source: after.source,
        expires,
    }))
}
