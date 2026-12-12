//! Reproducible product-local assessment of frozen evidence populations.
#![forbid(unsafe_code)]

mod domains;
mod population;
mod reconciliation;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use population::{Population, ReviewLink};
use syneqis_evidence_governance::{Event, Governance, State};
use syneqis_identity::local::{Evaluation, LocalAuthority, SessionSecret};
use syneqis_kernel::{ProductScope, RawDigest};
use syneqis_recipient::governed_review::{Audience, Disposition};
use syneqis_storage::records::{ImportRecord, RecordStore};
use syneqis_storage::SqliteSession;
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
    history_path: PathBuf,
}

impl Assessment {
    pub fn open(authority: &Path, governance: &Path, inbox: &Path) -> Outcome<Self> {
        let service = Governance::open(governance, authority, inbox)?;
        Ok(Self {
            authority: LocalAuthority::open(authority)?,
            governance: service,
            history_path: governance.canonicalize().map_err(|_| fault(FaultCode::Io))?,
        })
    }

    fn reserve_history_cut(&self) -> Outcome<SqliteSession> {
        let mut history = SqliteSession::open(&self.history_path)?;
        // Use the writer's I01-before-N03 order. A writer that already obtained
        // its action timestamp must finish before the cut can be observed. New
        // writers wait without obtaining their N03 timestamp. The reservation
        // makes no history writes and drops on every return path.
        history.execute("BEGIN IMMEDIATE", &[])?;
        Ok(history)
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
        let _history_cut = self.reserve_history_cut()?;
        let read = self.authorize(session, &input.scope, input.audience)?;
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
                .map(|link| self.review(session, &input.scope, input.audience, &input.end, link))
                .transpose()?;
            // The local reviewer evaluated only the N10 fixture. A caller's
            // catalogue label cannot repurpose that review for another claim.
            if evidence.is_some() && !matches!(
                (input.edition.as_str(), control.id.as_str()),
                ("fixture-edition-1", "control-1") | ("SYNTHETIC_T04", "N10-T04")
            ) {
                return Err(fault(FaultCode::Identity));
            }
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

    fn authorize(
        &mut self, session: &SessionSecret, scope: &ProductScope, audience: Audience,
    ) -> Outcome<Evaluation> {
        let read = self.authority.evaluate(session, scope, "evidence.read")?;
        let permission = match audience {
            Audience::Full => "recipient.review.full",
            Audience::Limited => "recipient.review.limited",
        };
        let audience = self.authority.evaluate(session, scope, permission)?;
        if !read.may_request()
            || !audience.may_request()
            || read.actor != audience.actor
            || read.policy_digest != audience.policy_digest
            || read.generation != audience.generation
            || read.scope != *scope
            || audience.scope != *scope
        {
            return Err(fault(FaultCode::Scope));
        }
        Ok(read)
    }

    fn review(
        &mut self,
        session: &SessionSecret,
        scope: &ProductScope,
        audience: Audience,
        end: &Timestamp,
        link: &ReviewLink,
    ) -> Outcome<Event> {
        let mut events = self.governance.history(
            session, scope, audience, &link.case_id, link.position - 1, 2,
        )?.into_iter();
        let event = events.next().ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
        if event.position != link.position || event.evidence.receipt_digest != link.receipt {
            return Err(fault(FaultCode::Identity));
        }
        if event.evidence.binding_id != link.predicate {
            return Err(fault(FaultCode::Identity));
        }
        if event.evaluated_at.as_str() >= end.as_str()
            || events.next().is_some_and(|next| next.evaluated_at.as_str() < end.as_str())
        {
            return Err(fault(FaultCode::InconsistentCut));
        }
        Ok(event)
    }

    /// Recompute a local domain assessment from its exact requested population.
    pub fn compute_domain(
        &mut self, session: &SessionSecret, population: FrozenInput<'_>,
    ) -> Outcome<DomainReceipt> {
        let value = population.parse()?;
        let input = domains::Population::parse(&value)?;
        let _history_cut = self.reserve_history_cut()?;
        let read = self.authorize(session, &input.scope, input.audience)?;
        if input.cut.end.as_str() > read.evaluated_at.as_str() {
            return Err(fault(FaultCode::InconsistentCut));
        }

        let mut rows = Vec::new();
        let mut states = BTreeMap::<&str, i64>::new();
        for (subject, member) in &input.members {
            let mut observed = Vec::new();
            let mut evidence = BTreeMap::new();
            for (role, citation) in &member.evidence {
                let event = self.review(session, &input.scope, input.audience, &input.cut.end, citation)?;
                let status = evidence_status(&event, &input.cut.end);
                evidence.insert(role.as_str(), status);
                observed.push(object([
                    ("role", text(role)), ("case", text(&citation.case_id)),
                    ("status", text(status)), ("provenance", provenance(&event)?),
                ]));
            }
            let outcome = input.domain.assess(member.facts, &input.cut, &evidence)?;
            *states.entry(outcome.state).or_default() += 1;
            rows.push(object([
                ("subject", text(subject)), ("state", text(outcome.state)),
                ("details", outcome.details), ("evidence", Value::Array(observed)),
            ]));
        }
        let identity = input.scope.record_ref(
            "EVIDENCE", &format!("i02-domain:{}:{}", input.domain.ip(), input.id), &input.revision,
            &Limits::hard(),
        )?;
        let basis = input.scope.record_ref(
            "EVIDENCE", &format!("i02-basis:{}:{}", input.domain.ip(), input.id), &input.revision,
            &Limits::hard(),
        )?;
        let content = object([
            ("schema", text("syneqis-assessment-domain-receipt/v1")),
            ("identity", identity_json(&identity)?), ("basis", identity_json(&basis)?),
            ("integration", text(input.domain.ip())), ("grain", text(input.domain.grain())),
            ("audience", text(input.audience.as_str())), ("catalogue_edition", text(&input.edition)),
            ("window_start", text(input.cut.start.as_str())), ("window_end", text(input.cut.end.as_str())),
            ("population_sha256", text(&hex(population.sha256))),
            ("population_count", Value::Integer(input.members.len() as i64)),
            ("counts_by_state", Value::Object(states.into_iter().map(|(state, n)| (state.to_owned(), Value::Integer(n))).collect())),
            ("members", Value::Array(rows)), ("native_assessment", text("NOT_ASSESSED")),
        ]);
        Ok(DomainReceipt {
            receipt: AssessmentReceipt { identity, bytes: WireV1::canonical_wire(&content, &Limits::hard())? },
            basis,
            raw: population.bytes.to_vec(),
            scope: input.scope,
        })
    }

    /// Observe the existing approved local record pinned to this assessment.
    /// The caller verifies the exact retained receipt before this readback.
    pub fn observe_domain_decision(
        &mut self, session: &SessionSecret, receipt: &DomainReceipt, store: &mut RecordStore,
        expected: RawDigest, sequence: i64, tip: &RawDigest,
    ) -> Outcome<Vec<u8>> {
        receipt.verify(store, expected)?;
        let history = self.authority.verify_decision_history(session, &receipt.scope, sequence, tip)?;
        let raw = history.entry.filter(|_| history.reason == "VERIFIED")
            .ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
        let entry = WireV1::parse_strict(&raw, &Limits::hard())?;
        let fields = fields(&entry, 12)?;
        let action = RawDigest::of(&receipt.decision_action()?);
        if string(fields, "event")? != "LOCAL_RECORD_WRITTEN" {
            return Err(fault(FaultCode::InvalidTransition));
        }
        if RawDigest::from_hex(string(fields, "effect_sha256")?)? != action {
            return Err(fault(FaultCode::Identity));
        }
        WireV1::canonical_wire(&object([
            ("schema", text("syneqis-assessment-domain-decision-observation/v1")),
            ("identity", identity_json(&receipt.receipt.identity)?),
            ("assessment_sha256", text(&hex(expected))), ("action_sha256", text(&hex(action))),
            ("ledger_entry_sha256", text(&hex(*tip))), ("entry", entry),
            ("native_assessment", text("NOT_ASSESSED")),
        ]), &Limits::hard())
    }
}

/// A checked receipt persists via the normal immutable product record store.
pub struct AssessmentReceipt {
    identity: NativeRef,
    bytes: Vec<u8>,
}

/// A checked assessment and the exact source population it interpreted.
pub struct DomainReceipt {
    receipt: AssessmentReceipt,
    basis: NativeRef,
    raw: Vec<u8>,
    scope: ProductScope,
}

impl DomainReceipt {
    pub fn as_bytes(&self) -> &[u8] {
        self.receipt.as_bytes()
    }

    pub fn sha256(&self) -> RawDigest {
        self.receipt.sha256()
    }

    pub fn retain(&self, store: &mut RecordStore) -> Outcome<()> {
        store.import(&[
            ImportRecord { reference: self.basis.canonical_wire_bytes(), payload: &self.raw },
            ImportRecord { reference: self.receipt.identity.canonical_wire_bytes(), payload: self.as_bytes() },
        ], &Limits::hard())?;
        Ok(())
    }

    pub fn verify(&self, store: &mut RecordStore, expected: RawDigest) -> Outcome<()> {
        self.receipt.verify(store, expected)?;
        let basis = store.get(&self.basis)?.ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
        if basis.reference != self.basis.canonical_wire_bytes() || basis.payload != self.raw {
            return Err(fault(FaultCode::InconsistentCut));
        }
        Ok(())
    }

    /// Canonical local action bytes for the normal N04/N06 review path.
    pub fn decision_action(&self) -> Outcome<Vec<u8>> {
        WireV1::canonical_wire(&object([
            ("schema", text("syneqis-assessment-domain-local-action/v1")),
            ("identity", identity_json(&self.receipt.identity)?),
            ("assessment_sha256", text(&hex(self.sha256()))),
        ]), &Limits::hard())
    }
}

fn identity_json(identity: &NativeRef) -> Outcome<Value> {
    WireV1::parse_strict(identity.canonical_wire_bytes(), &Limits::hard())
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
