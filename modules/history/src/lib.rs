//! Revision-bound temporal views over the native evidence record store.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use syneqis_kernel::{NativeRef, ProductScope, RawDigest, Timestamp, ValidatedText};
use syneqis_storage::records::{RecordStore, StoredRecord};
use syneqis_wire::{ApiC3938B54D1E7, Fault, FaultCode, FromCheckedWire, Limits, Outcome, Value, WireV1};

const PREFIX_DOMAIN: &[u8] = b"syneqis-history-prefix/v1\0";
const MAX_ROWS: i64 = 512;
const MAX_RECORD_BYTES: usize = 65_536;

pub struct Capture {
    scope: ProductScope,
    records: Vec<StoredRecord>,
    digest: RawDigest,
}

pub struct Window {
    start: Timestamp,
    end: Timestamp,
    inclusive_end: bool,
}

impl Window {
    /// UTC and half-open. State is reconstructed just before the end.
    pub fn parse(start: &str, end: &str) -> Outcome<Self> {
        Self::checked(start, end, false)
    }

    /// State through the supplied UTC instant, including observations effective then.
    pub fn through(start: &str, as_of: &str) -> Outcome<Self> {
        Self::checked(start, as_of, true)
    }

    fn checked(start: &str, end: &str, inclusive_end: bool) -> Outcome<Self> {
        let start = Timestamp::try_from_text(start)?;
        let end = Timestamp::try_from_text(end)?;
        if start.as_str() > end.as_str() || (!inclusive_end && start.as_str() == end.as_str()) {
            return Err(fault(FaultCode::BadArguments));
        }
        Ok(Self { start, end, inclusive_end })
    }

    fn through_end(&self, time: &Timestamp) -> bool {
        time.as_str() < self.end.as_str() || (self.inclusive_end && time.as_str() == self.end.as_str())
    }

    fn contains(&self, time: &Timestamp) -> bool {
        self.start.as_str() <= time.as_str() && self.through_end(time)
    }
}

struct Previous {
    position: i64,
    payload: RawDigest,
}

pub struct Revision {
    id: String,
    version: String,
    position: i64,
    effective_at: Timestamp,
    reference: RawDigest,
    payload: RawDigest,
    previous: Option<Previous>,
    value: Option<Value>,
}

impl Revision {
    pub fn position(&self) -> i64 { self.position }
    pub fn version(&self) -> &str { &self.version }
    pub fn effective_at(&self) -> &str { self.effective_at.as_str() }
    pub fn historical_value(&self) -> Option<&Value> { self.value.as_ref() }

    pub fn provenance(&self) -> Value {
        let previous = self.previous.as_ref().map(|prior| object([
            ("position", Value::Integer(prior.position)),
            ("payload_sha256", digest_value(prior.payload)),
        ])).unwrap_or(Value::Null);
        object([
            ("position", Value::Integer(self.position)),
            ("version", text(&self.version)),
            ("effective_at", text(self.effective_at.as_str())),
            ("reference_sha256", digest_value(self.reference)),
            ("payload_sha256", digest_value(self.payload)),
            ("supersedes", previous),
            ("eligible", Value::Bool(self.value.is_some())),
        ])
    }
}

pub enum Head<'a> {
    Current(&'a Revision, &'a Value),
    Ineligible(&'a Revision),
    Ambiguous(Vec<&'a Revision>),
}

impl Head<'_> {
    fn named(&self) -> (&'static str, Vec<&Revision>) {
        match self {
            Self::Current(revision, _) => ("CURRENT", vec![revision]),
            Self::Ineligible(revision) => ("INELIGIBLE", vec![revision]),
            Self::Ambiguous(revisions) => ("AMBIGUOUS_HEAD_HOLD", revisions.clone()),
        }
    }
}

pub struct Snapshot {
    scope: ProductScope,
    digest: RawDigest,
    rows: i64,
    window: Window,
    history: BTreeMap<String, Vec<Revision>>,
}

impl Capture {
    /// Read exactly the requested prefix of the append-only native store.
    /// Reconstruct only after an independently expected commitment matches.
    pub fn read(store: &mut RecordStore, scope: ProductScope, through: i64) -> Outcome<Self> {
        if !(0..=MAX_ROWS).contains(&through) {
            return Err(fault(FaultCode::Limit));
        }
        let scope_bytes = canonical(&scope_value(&scope)?)?;
        let mut preimage = Vec::from(PREFIX_DOMAIN);
        preimage.extend_from_slice(&(scope_bytes.len() as u64).to_be_bytes());
        preimage.extend_from_slice(&scope_bytes);
        preimage.extend_from_slice(&through.to_be_bytes());
        let mut records = Vec::with_capacity(through as usize);
        for position in 1..=through {
            let record = store.next_after(position - 1)?
                .ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
            if record.position != position {
                return Err(fault(FaultCode::InconsistentCut));
            }
            if record.payload.len() > MAX_RECORD_BYTES || record.reference.len() > MAX_RECORD_BYTES {
                return Err(fault(FaultCode::Limit));
            }
            let reference = native_reference(&record.reference, &scope)?;
            if as_text(&reference, "kind")? != "EVIDENCE" {
                return Err(fault(FaultCode::Unsupported));
            }
            preimage.extend_from_slice(&position.to_be_bytes());
            preimage.extend_from_slice(RawDigest::of(&record.reference).as_bytes());
            preimage.extend_from_slice(RawDigest::of(&record.payload).as_bytes());
            records.push(record);
        }
        Ok(Self { scope, records, digest: RawDigest::of(&preimage) })
    }

    pub fn digest(&self) -> RawDigest { self.digest }

    pub fn checkpoint(&self) -> Outcome<Value> {
        Ok(object([
            ("schema", text("syneqis-history-checkpoint/v1")),
            ("scope", scope_value(&self.scope)?),
            ("through", Value::Integer(self.records.len() as i64)),
            ("prefix_sha256", digest_value(self.digest)),
        ]))
    }

    pub fn reconstruct(self, expected: RawDigest, window: Window) -> Outcome<Snapshot> {
        if expected != self.digest {
            return Err(fault(FaultCode::Identity));
        }
        let rows = self.records.len() as i64;
        let mut seen = Vec::<Revision>::with_capacity(self.records.len());
        for record in self.records {
            let revision = parse_revision(record, &self.scope)?;
            if let Some(previous) = &revision.previous {
                let ancestor = seen.get((previous.position - 1) as usize)
                    .ok_or_else(|| fault(FaultCode::InvalidTransition))?;
                if ancestor.id != revision.id || ancestor.payload != previous.payload
                    || ancestor.effective_at.as_str() > revision.effective_at.as_str()
                {
                    return Err(fault(FaultCode::InvalidTransition));
                }
            }
            seen.push(revision);
        }
        let mut history = BTreeMap::<String, Vec<Revision>>::new();
        for revision in seen {
            if window.through_end(&revision.effective_at) {
                history.entry(revision.id.clone()).or_default().push(revision);
            }
        }
        Ok(Snapshot { scope: self.scope, digest: self.digest, rows, window, history })
    }
}

impl Snapshot {
    pub fn subjects(&self) -> impl Iterator<Item = &str> {
        self.history.keys().map(String::as_str)
    }

    pub fn revisions(&self, subject: &str) -> Option<&[Revision]> {
        self.history.get(subject).map(Vec::as_slice)
    }

    pub fn head(&self, subject: &str) -> Option<Head<'_>> {
        let revisions = self.history.get(subject)?;
        let superseded: BTreeSet<_> = revisions.iter()
            .filter_map(|revision| revision.previous.as_ref().map(|prior| prior.position))
            .collect();
        let heads: Vec<_> = revisions.iter().filter(|rev| !superseded.contains(&rev.position)).collect();
        Some(match heads.as_slice() {
            [revision] => match revision.value.as_ref() {
                Some(value) => Head::Current(revision, value),
                None => Head::Ineligible(revision),
            },
            _ => Head::Ambiguous(heads),
        })
    }

    /// The scope, knowledge prefix, and analysis window must travel with every
    /// derived read model.
    pub fn basis(&self) -> Outcome<Value> {
        let boundary = if self.window.inclusive_end { "effective_through" } else { "window_end" };
        Ok(object([
            ("scope", scope_value(&self.scope)?),
            ("through", Value::Integer(self.rows)),
            ("prefix_sha256", digest_value(self.digest)),
            ("window_start", text(self.window.start.as_str())),
            (boundary, text(self.window.end.as_str())),
        ]))
    }

    /// A deterministic, references-only rollup. Earlier carried revisions are
    /// distinguished from observations inside the selected window.
    pub fn rollup(&self) -> Outcome<Value> {
        let mut subjects = Vec::new();
        let mut in_window = 0i64;
        for (subject, revisions) in &self.history {
            let head = self.head(subject).expect("existing subject");
            let (status, heads) = head.named();
            let constituents = revisions.iter().map(|revision| {
                let in_period = self.window.contains(&revision.effective_at);
                in_window += i64::from(in_period);
                object([
                    ("revision", revision.provenance()),
                    ("in_window", Value::Bool(in_period)),
                ])
            }).collect();
            subjects.push(object([
                ("id", text(subject)),
                ("status", text(status)),
                ("heads", Value::Array(heads.iter().map(|head| Value::Integer(head.position)).collect())),
                ("constituents", Value::Array(constituents)),
            ]));
        }
        report_with_digest(object([
            ("schema", text("syneqis-history-rollup/v1")),
            ("basis", self.basis()?),
            ("window_observations", Value::Integer(in_window)),
            ("subjects", Value::Array(subjects)),
        ]))
    }
}

fn native_reference(bytes: &[u8], scope: &ProductScope) -> Outcome<BTreeMap<String, Value>> {
    NativeRef::try_from_wire(bytes, &Limits::hard())?;
    let value = read_object(bytes)?;
    let workspace = scope.workspace.as_ref().ok_or_else(|| fault(FaultCode::Scope))?;
    if as_text(&value, "source_system")? != scope.source_system.as_str()
        || as_text(&value, "tenant")? != scope.tenant.as_str()
        || !matches!(value.get("workspace"), Some(Value::Text(actual)) if actual == workspace.as_str())
    {
        return Err(fault(FaultCode::Scope));
    }
    Ok(value)
}

fn parse_revision(record: StoredRecord, scope: &ProductScope) -> Outcome<Revision> {
    let reference = native_reference(&record.reference, scope)?;
    let mut observation = read_object(&record.payload)?;
    if observation.len() != 5 || as_text(&observation, "schema")? != "syneqis-history-observation/v1" {
        return Err(fault(FaultCode::Shape));
    }
    let effective_at = Timestamp::try_from_text(as_text(&observation, "effective_at")?)?;
    let previous = match observation.get("supersedes") {
        Some(Value::Null) => None,
        Some(Value::Object(prior)) if prior.len() == 2 => {
            let Some(Value::Integer(position)) = prior.get("position") else {
                return Err(fault(FaultCode::Shape));
            };
            if !(1..record.position).contains(position) {
                return Err(fault(FaultCode::InvalidTransition));
            }
            Some(Previous {
                position: *position,
                payload: RawDigest::from_hex(as_text(prior, "payload_sha256")?)?,
            })
        }
        _ => return Err(fault(FaultCode::Shape)),
    };
    let value = match (observation.remove("eligible"), observation.remove("value")) {
        (Some(Value::Bool(true)), Some(value @ Value::Object(_))) => Some(value),
        (Some(Value::Bool(false)), Some(Value::Null)) => None,
        _ => return Err(fault(FaultCode::Shape)),
    };
    Ok(Revision {
        id: as_text(&reference, "native_id")?.to_owned(),
        version: as_text(&reference, "version")?.to_owned(),
        position: record.position,
        effective_at,
        reference: RawDigest::of(&record.reference),
        payload: RawDigest::of(&record.payload),
        previous,
        value,
    })
}

fn scope_value(scope: &ProductScope) -> Outcome<Value> {
    let workspace = scope.workspace.as_ref().ok_or_else(|| fault(FaultCode::Scope))?;
    Ok(object([
        ("source_system", text(scope.source_system.as_str())),
        ("tenant", text(scope.tenant.as_str())),
        ("workspace", text(workspace.as_str())),
    ]))
}

fn read_object(bytes: &[u8]) -> Outcome<BTreeMap<String, Value>> {
    match WireV1::parse_strict(bytes, &Limits::hard())? {
        Value::Object(fields) => Ok(fields),
        _ => Err(fault(FaultCode::Shape)),
    }
}

pub fn as_text<'a>(fields: &'a BTreeMap<String, Value>, key: &str) -> Outcome<&'a str> {
    match fields.get(key) {
        Some(Value::Text(value)) => Ok(value),
        _ => Err(fault(FaultCode::Shape)),
    }
}

pub fn object<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Object(fields.into_iter().map(|(key, value)| (key.to_owned(), value)).collect())
}

pub fn text(value: &str) -> Value { Value::Text(value.to_owned()) }

pub fn fault(code: FaultCode) -> Fault { Fault { code, locus: None } }

pub fn digest_value(value: RawDigest) -> Value {
    let mut hex = String::with_capacity(64);
    for byte in value.as_bytes() {
        write!(&mut hex, "{byte:02x}").expect("writing to a String");
    }
    Value::Text(hex)
}

pub fn canonical(value: &Value) -> Outcome<Vec<u8>> {
    WireV1::canonical_wire(value, &Limits::hard())
}

pub fn report_with_digest(body: Value) -> Outcome<Value> {
    Ok(object([
        ("report_sha256", digest_value(RawDigest::of(&canonical(&body)?))),
        ("report", body),
    ]))
}
