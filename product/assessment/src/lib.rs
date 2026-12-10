//! Reproducible product-local assessment of frozen evidence populations.
#![forbid(unsafe_code)]

mod population;
mod reconciliation;

use std::collections::BTreeMap;
use std::path::Path;

use population::{Population, ReviewLink};
use syneqis_evidence_governance::{Event, Governance, State};
use syneqis_identity::local::{LocalAuthority, SessionSecret};
use syneqis_kernel::RawDigest;
use syneqis_recipient::governed_review::{Audience, Disposition};
use syneqis_storage::records::{ImportRecord, RecordStore};
use syneqis_wire::{
    ApiC3938B54D1E7, Fault, FaultCode, Limits, NativeRef, Outcome, Timestamp, Value,
    WireRead, WireV1,
};

pub struct FrozenInput<'a> {
    pub bytes: &'a [u8],
    pub sha256: RawDigest,
}

impl FrozenInput<'_> {
    fn parse(&self) -> Outcome<Value> {
        if RawDigest::of(self.bytes) != self.sha256 {
            return Err(fault(FaultCode::Identity));
        }
        WireV1::parse_strict(self.bytes, &Limits::hard())
    }
}

/// Holds the local product's existing N03 and I01 services. Only the local
/// owner selects the filesystem paths and provisions the session.
pub struct Assessment {
    authority: LocalAuthority,
    governance: Governance,
}

impl Assessment {
    pub fn open(authority: &Path, governance: &Path, inbox: &Path) -> Outcome<Self> {
        let governance = Governance::open(governance, authority, inbox)?;
        Ok(Self {
            authority: LocalAuthority::open(authority)?,
            governance,
        })
    }

    /// Recompute a descriptive evidence-coverage metric over one frozen cut.
    /// No cutoff, risk decision or native disposition is inferred.
    pub fn compute(
        &mut self,
        session: &SessionSecret,
        population: FrozenInput<'_>,
        report: FrozenInput<'_>,
    ) -> Outcome<AssessmentReceipt> {
        let input = Population::parse(&population.parse()?)?;
        let report_value = report.parse()?;
        let read = self.authority.evaluate(session, &input.scope, "evidence.read")?;
        let audience_permission = match input.audience {
            Audience::Full => "recipient.review.full",
            Audience::Limited => "recipient.review.limited",
        };
        let audience = self.authority.evaluate(session, &input.scope, audience_permission)?;
        if !read.may_request()
            || !audience.may_request()
            || read.actor != audience.actor
            || read.policy_digest != audience.policy_digest
            || read.generation != audience.generation
            || read.scope != input.scope
            || audience.scope != input.scope
        {
            return Err(fault(FaultCode::Scope));
        }
        if input.end.as_str() > read.evaluated_at.as_str() {
            return Err(fault(FaultCode::InconsistentCut));
        }

        let mut totals = Totals::default();
        let mut rows = Vec::new();
        let mut assessed = Vec::new();
        for control in &input.controls {
            let evidence = control
                .review
                .as_ref()
                .map(|link| self.review(session, &input, link))
                .transpose()?;
            let status = match (&control.applicable, &evidence) {
                (false, _) => "EXCLUDED",
                (true, None) => "UNOBSERVED",
                (true, Some(event)) => evidence_status(event, &input.end),
            };
            totals.observe(status, control.weight)?;
            if matches!(status, "SUPPORTED_SCOPED" | "GAP") {
                assessed.push(control.id.as_str());
            }
            rows.push(object([
                ("control", text(&control.id)),
                ("predicate", text(&control.predicate)),
                ("weight", Value::Integer(control.weight)),
                ("status", text(status)),
                (
                    "review",
                    evidence.as_ref().map(provenance).transpose()?.unwrap_or(Value::Null),
                ),
            ]));
        }
        let reconciliation =
            reconciliation::compare(&input, population.sha256, &report_value, &assessed)?;
        let identity = input.scope.record_ref(
            "EVIDENCE",
            &format!("i02:{}", input.id),
            &input.revision,
            &Limits::hard(),
        )?;
        let identity_value = WireV1::parse_strict(identity.canonical_wire_bytes(), &Limits::hard())?;
        let content = object([
            ("schema", text("syneqis-assessment-receipt/v1")),
            ("identity", identity_value),
            ("audience", text(input.audience.as_str())),
            ("catalogue_edition", text(&input.edition)),
            ("window_start", text(input.start.as_str())),
            ("window_end", text(input.end.as_str())),
            ("population_sha256", text(&hex(population.sha256))),
            ("report_sha256", text(&hex(report.sha256))),
            ("metric", totals.value()),
            ("controls", Value::Array(rows)),
            ("reconciliation", reconciliation),
            ("native_assessment", text("NOT_ASSESSED")),
        ]);
        Ok(AssessmentReceipt {
            identity,
            bytes: WireV1::canonical_wire(&content, &Limits::hard())?,
        })
    }

    fn review(
        &mut self,
        session: &SessionSecret,
        population: &Population,
        link: &ReviewLink,
    ) -> Outcome<Event> {
        let mut events = self.governance.history(
            session, &population.scope, population.audience, &link.case_id,
            link.position - 1, 2,
        )?.into_iter();
        let event = events.next().ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
        if event.position != link.position || event.evidence.receipt_digest != link.receipt {
            return Err(fault(FaultCode::Identity));
        }
        if event.evidence.binding_id != link.predicate {
            return Err(fault(FaultCode::Identity));
        }
        if event.evaluated_at.as_str() >= population.end.as_str()
            || events.next().is_some_and(|next| next.evaluated_at.as_str() < population.end.as_str())
        {
            return Err(fault(FaultCode::InconsistentCut));
        }
        Ok(event)
    }
}

/// A checked receipt persists via the normal immutable product record store.
pub struct AssessmentReceipt {
    identity: NativeRef,
    bytes: Vec<u8>,
}

impl AssessmentReceipt {
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn sha256(&self) -> RawDigest {
        RawDigest::of(&self.bytes)
    }

    /// An exact retry is recognized by N02. A different cut or report cannot
    /// overwrite an earlier receipt at the same six-field identity.
    pub fn retain(&self, store: &mut RecordStore) -> Outcome<()> {
        store.import(&[ImportRecord {
            reference: self.identity.canonical_wire_bytes(),
            payload: &self.bytes,
        }], &Limits::hard())?;
        Ok(())
    }

    /// Check the outside pin and current independently recomputed bytes
    /// against the retained original, using the same scoped identity.
    pub fn verify(&self, store: &mut RecordStore, expected: RawDigest) -> Outcome<()> {
        if self.sha256() != expected {
            return Err(fault(FaultCode::Identity));
        }
        let retained = store.get(&self.identity)?.ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
        if retained.reference != self.identity.canonical_wire_bytes()
            || retained.payload != self.bytes
        {
            return Err(fault(FaultCode::InconsistentCut));
        }
        Ok(())
    }
}

fn evidence_status(event: &Event, end: &Timestamp) -> &'static str {
    match (event.state, event.disposition) {
        (State::Withdrawn, _) => "WITHDRAWN",
        (State::Challenged, _) => "CHALLENGED",
        _ if event.expired_at(end) => "EXPIRED",
        (State::Reviewed, Some(Disposition::SupportedScoped))
            if event.evidence.evidence_status == "VALID" && event.evidence.intake_state == "RECEIVED" =>
        {
            "SUPPORTED_SCOPED"
        }
        (State::Reviewed, Some(Disposition::Gap)) => "GAP",
        _ => "REVIEW_REQUIRED",
    }
}

fn provenance(event: &Event) -> Outcome<Value> {
    let source = WireV1::parse_strict(&event.evidence.subject, &Limits::hard())?;
    Ok(object([
        ("subject", source),
        ("intent", text(&event.evidence.intent_id)),
        ("binding", text(&event.evidence.binding_id)),
        ("receipt_sha256", text(&hex(event.evidence.receipt_digest))),
        ("event_position", Value::Integer(event.position)),
        ("event_time", text(&event.evaluated_at)),
        ("actor", text(&event.actor)),
        ("authority_position", Value::Integer(event.authority_position)),
        ("audience_authority_position", Value::Integer(event.audience_authority_position)),
        ("policy_generation", Value::Integer(event.policy_generation)),
        ("policy_sha256", text(&hex(event.policy_digest))),
        ("intake_state", text(&event.evidence.intake_state)),
        ("evidence_status", text(&event.evidence.evidence_status)),
        ("disposition", event.disposition.map(|value| text(value.as_str())).unwrap_or(Value::Null)),
        ("expires_at", text(&event.evidence.expires_at)),
    ]))
}

#[derive(Default)]
struct Totals {
    eligible: i64,
    supported: i64,
    observed: i64,
    excluded: i64,
    applicable_weight: i64,
    supported_weight: i64,
}

impl Totals {
    fn observe(&mut self, status: &str, weight: i64) -> Outcome<()> {
        if status == "EXCLUDED" {
            self.excluded += 1;
            return Ok(());
        }
        self.eligible += 1;
        self.applicable_weight = self.applicable_weight.checked_add(weight)
            .ok_or_else(|| fault(FaultCode::Limit))?;
        if matches!(status, "SUPPORTED_SCOPED" | "GAP") {
            self.observed += 1;
        }
        if status == "SUPPORTED_SCOPED" {
            self.supported += 1;
            self.supported_weight += weight;
        }
        Ok(())
    }

    fn value(self) -> Value {
        let share = if self.applicable_weight > 0 {
            object([
                ("numerator", Value::Integer(self.supported_weight)),
                ("denominator", Value::Integer(self.applicable_weight)),
            ])
        } else {
            Value::Null
        };
        object([
            ("profile", text("local-supported-weight/v1")),
            ("applicable", Value::Integer(self.eligible)),
            ("excluded", Value::Integer(self.excluded)),
            ("assessed", Value::Integer(self.observed)),
            ("unresolved", Value::Integer(self.eligible - self.observed)),
            ("supported", Value::Integer(self.supported)),
            ("supported_share", share),
        ])
    }
}

type Object = BTreeMap<String, Value>;

fn object<const N: usize>(entries: [(&str, Value); N]) -> Value {
    Value::Object(entries.into_iter().map(|(key, value)| (key.to_owned(), value)).collect())
}

fn text(value: &str) -> Value {
    Value::Text(value.to_owned())
}

fn fields(value: &Value, size: usize) -> Outcome<&Object> {
    if let Value::Object(map) = value {
        if map.len() == size {
            return Ok(map);
        }
    }
    Err(fault(FaultCode::Shape))
}

fn get<'a>(map: &'a Object, key: &str) -> Outcome<&'a Value> {
    map.get(key).ok_or_else(|| fault(FaultCode::Shape))
}

fn string<'a>(map: &'a Object, key: &str) -> Outcome<&'a str> {
    if let Value::Text(text) = get(map, key)? {
        return Ok(text);
    }
    Err(fault(FaultCode::Shape))
}

fn number(map: &Object, key: &str) -> Outcome<i64> {
    if let Value::Integer(number) = get(map, key)? {
        return Ok(*number);
    }
    Err(fault(FaultCode::Shape))
}

fn array<'a>(map: &'a Object, key: &str) -> Outcome<&'a [Value]> {
    if let Value::Array(values) = get(map, key)? {
        return Ok(values);
    }
    Err(fault(FaultCode::Shape))
}

fn hex(digest: RawDigest) -> String {
    use std::fmt::Write as _;
    let mut output = String::with_capacity(64);
    for byte in digest.as_bytes() {
        write!(output, "{byte:02x}").expect("writing to a String cannot fail");
    }
    output
}

fn fault(code: FaultCode) -> Fault {
    Fault { code, locus: None }
}
