#![forbid(unsafe_code)]

#[path = "assurance_views/records.rs"]
mod records;
#[path = "assurance_views/views.rs"]
mod views;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::ExitCode;

use syneqis_evidence_governance::{Governance, SettledHistory, State};
use syneqis_identity::local::{LocalAuthority, SessionSecret};
use syneqis_kernel::{OperatorId, ProductScope, RawDigest, SourceSystemId, TenantId, WorkspaceId};
use syneqis_recipient::governed_review::{Audience, Disposition};
use syneqis_storage::records::{ImportRecord, RecordStore};
use syneqis_wire::{ApiC3938B54D1E7, Fault, FaultCode, Id, Limits, Outcome, Timestamp, ValidatedText, Value, WireV1, WireRead};

const REQUEST: &str = "syneqis-assurance-views-request/v1";
const RECEIPT: &str = "syneqis-assurance-views-receipt/v1";
const MAX_BYTES: u64 = 512 * 1024;
type Fields = BTreeMap<String, Value>;

fn main() -> ExitCode {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    match run(&args) {
        Ok(bytes) if io::stdout().write_all(&bytes).and_then(|_| io::stdout().write_all(b"\n")).is_ok() => ExitCode::SUCCESS,
        Ok(_) => ExitCode::from(20),
        Err(error) => {
            eprintln!("{}", fault_name(error.code));
            ExitCode::from(20)
        }
    }
}

fn run(args: &[std::ffi::OsString]) -> Outcome<Vec<u8>> {
    let (store, authority, history, inbox, input, input_pin, receipt_pin) = match args {
        [op, store, authority, history, inbox, input, pin] if op == "compute" =>
            (store, authority, history, inbox, input, pin, None),
        [op, store, authority, history, inbox, input, pin, receipt] if op == "verify" =>
            (store, authority, history, inbox, input, pin, Some(os_pin(receipt)?)),
        _ => return Err(fault(FaultCode::BadArguments)),
    };
    let bytes = bounded(File::open(Path::new(input)).map_err(|_| fault(FaultCode::Io))?, MAX_BYTES)?;
    let input_pin = os_pin(input_pin)?;
    if RawDigest::of(&bytes) != input_pin {
        return Err(fault(FaultCode::Identity));
    }
    let parsed = WireV1::parse_strict(&bytes, &Limits::hard())?;
    let fields = closed(&parsed, &["schema", "scope", "audience", "cutoff", "id", "revision", "prior",
        "records", "incident_receipts", "native_interfaces"])?;
    if string(fields, "schema")? != REQUEST {
        return Err(fault(FaultCode::Unsupported));
    }
    let scope = product_scope(get(fields, "scope")?)?;
    let audience = Audience::parse(string(fields, "audience")?)?;
    let cutoff = Timestamp::try_from_text(string(fields, "cutoff")?)?;
    let id = local_id(string(fields, "id")?)?;
    let revision = local_id(string(fields, "revision")?)?;
    let prior = get(fields, "prior")?;
    let incidents = records::Incidents::parse(get(fields, "incident_receipts")?, &scope, audience)?;
    let inputs = records::Catalogue::parse(get(fields, "records")?)?;
    let registry = native_registry(get(fields, "native_interfaces")?)?;
    let token = bounded(io::stdin(), 65)?;
    let token = std::str::from_utf8(&token).map_err(|_| fault(FaultCode::Encoding))?;
    let raw = RawDigest::from_hex(token.strip_suffix('\n').unwrap_or(token))?;
    let secret = SessionSecret::from_bytes(*raw.as_bytes());
    let authority = Path::new(authority);
    if !authority.is_file() || !Path::new(history).is_file() || !Path::new(inbox).is_file() {
        return Err(fault(FaultCode::InvalidPath));
    }
    let mut store_authority = LocalAuthority::open(authority)?;
    let read = store_authority.evaluate(&secret, &scope, "evidence.read")?;
    let permission = match audience {
        Audience::Full => "recipient.review.full",
        Audience::Limited => "recipient.review.limited",
    };
    let beyond = store_authority.evaluate(&secret, &scope, permission)?;
    if !read.may_request() || !beyond.may_request() || read.actor != beyond.actor
        || read.policy_digest != beyond.policy_digest || read.generation != beyond.generation
        || read.scope != scope || beyond.scope != scope
    {
        return Err(fault(FaultCode::Scope));
    }
    if cutoff.as_str() > read.evaluated_at.as_str() {
        return Err(fault(FaultCode::InconsistentCut));
    }
    let mut service = Governance::open(Path::new(history), authority, Path::new(inbox))?;
    // Preflight above keeps an unauthorized caller from initializing history.
    // Reauthorize after reserving that history and hold one cut for all citations.
    let projection = service.with_history_cut(&secret, &scope, audience, |history| {
        if cutoff.as_str() > history.evaluated_at().as_str() {
            return Err(fault(FaultCode::InconsistentCut));
        }
        let mut context = ViewContext { history, audience, cutoff: &cutoff,
            catalogue: &inputs, incidents: &incidents };
        views::project(&mut context)
    })?;
    let identity = scope.record_ref("EVIDENCE", &format!("i01-view:{id}:{}", audience.as_str()), revision, &Limits::hard())?;
    let mut store = match receipt_pin {
        Some(_) => RecordStore::open_existing(Path::new(store))?,
        None => RecordStore::open(Path::new(store))?,
    };
    if !matches!(prior, Value::Null) {
        let prior = closed(prior, &["revision", "sha256"])?;
        let older = local_id(string(prior, "revision")?)?;
        let expected = pin(prior, "sha256")?;
        if older == revision {
            return Err(fault(FaultCode::Conflict));
        }
        let older = scope.record_ref("EVIDENCE", &format!("i01-view:{id}:{}", audience.as_str()), older, &Limits::hard())?;
        let record = store.get(&older)?.ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
        if record.reference != older.canonical_wire_bytes() || RawDigest::of(&record.payload) != expected {
            return Err(fault(FaultCode::Identity));
        }
        let parsed = WireV1::parse_strict(&record.payload, &Limits::hard())?;
        let prior = fields_obj(&parsed)?;
        if string(prior, "schema")? != RECEIPT || date(prior, "cutoff")?.as_str() > cutoff.as_str() {
            return Err(fault(FaultCode::InconsistentCut));
        }
        let old_projection = fields_obj(get(prior, "projection")?)?;
        let old_records = array(get(old_projection, "records")?, 128)?;
        if old_records.len() > inputs.rows.len() {
            return Err(fault(FaultCode::InconsistentCut));
        }
        for (old, next) in old_records.iter().zip(&inputs.rows) {
            if canonical(get(fields_obj(old)?, "reference")?)? != canonical(&next.reference())? {
                return Err(fault(FaultCode::InconsistentCut));
            }
        }
    }
    let mut result = BTreeMap::new();
    result.insert("schema".to_owned(), text(RECEIPT));
    result.insert("identity".to_owned(), WireV1::parse_strict(identity.canonical_wire_bytes(), &Limits::hard())?);
    result.insert("audience".to_owned(), text(audience.as_str()));
    result.insert("cutoff".to_owned(), text(cutoff.as_str()));
    result.insert("request_sha256".to_owned(), text(&hex(input_pin)));
    result.insert("prior".to_owned(), WireV1::parse_strict(&canonical(prior)?, &Limits::hard())?);
    result.insert("projection".to_owned(), projection);
    result.insert("native_interfaces".to_owned(), registry);
    result.insert("native_assessment".to_owned(), text("NOT_ASSESSED"));
    let bytes = canonical(&Value::Object(result))?;
    match receipt_pin {
        Some(pin) => {
            if RawDigest::of(&bytes) != pin {
                return Err(fault(FaultCode::Identity));
            }
            let retained = store.get(&identity)?.ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
            if retained.reference != identity.canonical_wire_bytes() || retained.payload != bytes {
                return Err(fault(FaultCode::InconsistentCut));
            }
        }
        None => {
            store.import(&[ImportRecord { reference: identity.canonical_wire_bytes(), payload: &bytes }], &Limits::hard())?;
        }
    }
    Ok(bytes)
}

struct ViewContext<'a> {
    history: SettledHistory<'a>,
    audience: Audience,
    cutoff: &'a Timestamp,
    catalogue: &'a records::Catalogue,
    incidents: &'a records::Incidents,
}

struct Review {
    status: &'static str,
    provenance: Value,
    bundle: Option<RawDigest>,
}

impl ViewContext<'_> {
    fn review(&mut self, value: &Value, independent_of: &[&str]) -> Outcome<Review> {
        if matches!(value, Value::Null) {
            return Ok(Review { status: "MISSING", provenance: Value::Null, bundle: None });
        }
        let fields = closed(value, &["case_id", "position", "receipt_sha256", "subject_sha256", "binding_id"])?;
        let case = local_id(string(fields, "case_id")?)?;
        let position = integer(fields, "position")?;
        if position <= 0 {
            return Err(fault(FaultCode::Shape));
        }
        let receipt = pin(fields, "receipt_sha256")?;
        let subject = pin(fields, "subject_sha256")?;
        let binding = local_id(string(fields, "binding_id")?)?;
        let mut events = self.history.page(case, position - 1, 2)?.into_iter();
        let event = events.next().ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
        if event.position != position || event.evidence.receipt_digest != receipt
            || RawDigest::of(&event.evidence.subject) != subject || event.evidence.binding_id != binding
        {
            return Err(fault(FaultCode::Identity));
        }
        if event.evaluated_at.as_str() >= self.cutoff.as_str() {
            return Err(fault(FaultCode::InconsistentCut));
        }
        let receipt_value = WireV1::parse_strict(&event.evidence.exact_receipt, &Limits::hard())?;
        let bundle = closed(get(fields_obj(&receipt_value)?, "bundle_digest")?, &["algorithm", "profile", "hex"])?;
        if string(bundle, "algorithm")? != "sha256" || string(bundle, "profile")? != "syneqis-wire-v1" {
            return Err(fault(FaultCode::Identity));
        }
        let bundle = pin(bundle, "hex")?;
        let superseded = events.next().is_some_and(|next| next.evaluated_at.as_str() < self.cutoff.as_str());
        let status = if superseded {
            "SUPERSEDED"
        } else if event.expired_at(self.cutoff) {
            "STALE"
        } else if event.state != State::Reviewed {
            match event.state {
                State::PendingReview => "PENDING_REVIEW",
                State::Challenged => "CHALLENGED",
                State::Withdrawn => "WITHDRAWN",
                State::Reviewed => unreachable!(),
            }
        } else if independent_of.contains(&event.actor.as_str()) {
            "NON_INDEPENDENT"
        } else if event.disposition == Some(Disposition::SupportedScoped) {
            "REVIEWED_SCOPED"
        } else {
            "NOT_SUPPORTED"
        };
        Ok(Review {
            status,
            bundle: Some(bundle),
            provenance: object([
                ("status", text(status)),
                ("case_id", text(case)),
                ("position", Value::Integer(position)),
                ("receipt_sha256", text(&hex(receipt))),
                ("subject_sha256", text(&hex(subject))),
                ("bundle_sha256", text(&hex(bundle))),
                ("binding_id", text(binding)),
                ("actor", text(&event.actor)),
                ("authority_position", Value::Integer(event.authority_position)),
                ("recorded_at", text(&event.evaluated_at)),
            ]),
        })
    }
}

fn native_registry(value: &Value) -> Outcome<Value> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for raw in array(value, 37)? {
        let id = as_text(raw)?;
        let Some(number) = id.strip_prefix("IP-") else {
            return Err(fault(FaultCode::Unsupported));
        };
        if number.len() != 3 || !number.bytes().all(|b| b.is_ascii_digit())
            || !(1..=37).contains(&number.parse::<u8>().map_err(|_| fault(FaultCode::Unsupported))?) {
            return Err(fault(FaultCode::Unsupported));
        }
        if !seen.insert(id) {
            return Err(fault(FaultCode::Duplicate));
        }
        out.push(object([("interface", text(id)), ("status", text("PENDING_NATIVE_CONTRACT"))]));
    }
    Ok(Value::Array(out))
}

fn product_scope(value: &Value) -> Outcome<ProductScope> {
    let fields = closed(value, &["source_system", "tenant", "workspace"])?;
    Ok(ProductScope {
        source_system: SourceSystemId::parse(string(fields, "source_system")?)?,
        tenant: TenantId::parse(string(fields, "tenant")?)?,
        workspace: Some(WorkspaceId::parse(string(fields, "workspace")?)?),
    })
}

fn fields_obj(value: &Value) -> Outcome<&Fields> {
    match value {
        Value::Object(fields) => Ok(fields),
        _ => Err(fault(FaultCode::Shape)),
    }
}

fn closed<'a>(value: &'a Value, names: &[&str]) -> Outcome<&'a Fields> {
    let fields = fields_obj(value)?;
    if fields.len() != names.len() || names.iter().any(|name| !fields.contains_key(*name)) {
        return Err(fault(FaultCode::Shape));
    }
    Ok(fields)
}

fn get<'a>(fields: &'a Fields, name: &str) -> Outcome<&'a Value> {
    fields.get(name).ok_or_else(|| fault(FaultCode::Shape))
}

fn as_text(value: &Value) -> Outcome<&str> {
    match value {
        Value::Text(value) => Ok(value),
        _ => Err(fault(FaultCode::Shape)),
    }
}

fn string<'a>(fields: &'a Fields, name: &str) -> Outcome<&'a str> {
    as_text(get(fields, name)?)
}

fn enum_text<'a>(f: &'a Fields, key: &str, choices: &[&str]) -> Outcome<&'a str> {
    let value = string(f, key)?;
    choices.contains(&value).then_some(value).ok_or_else(|| fault(FaultCode::Unsupported))
}

fn integer(fields: &Fields, name: &str) -> Outcome<i64> {
    match get(fields, name)? {
        Value::Integer(value) => Ok(*value),
        _ => Err(fault(FaultCode::Shape)),
    }
}

fn boolean(f: &Fields, key: &str) -> Outcome<bool> {
    match get(f, key)? {
        Value::Bool(value) => Ok(*value),
        _ => Err(fault(FaultCode::Shape)),
    }
}

fn array(value: &Value, max: usize) -> Outcome<&[Value]> {
    match value {
        Value::Array(values) if values.len() <= max => Ok(values),
        Value::Array(_) => Err(fault(FaultCode::Limit)),
        _ => Err(fault(FaultCode::Shape)),
    }
}

fn local_id(value: &str) -> Outcome<&str> {
    Id::try_from_text(value)?;
    if value.len() > 96 {
        return Err(fault(FaultCode::Limit));
    }
    Ok(value)
}

fn actor(value: &str) -> Outcome<&str> {
    OperatorId::parse(value)?;
    Ok(value)
}

fn date(fields: &Fields, name: &str) -> Outcome<Timestamp> {
    Timestamp::try_from_text(string(fields, name)?)
}

fn optional_date(fields: &Fields, name: &str) -> Outcome<Option<Timestamp>> {
    match get(fields, name)? {
        Value::Null => Ok(None),
        value => Ok(Some(Timestamp::try_from_text(as_text(value)?)?)),
    }
}

fn date_value(value: &Option<Timestamp>) -> Value {
    value.as_ref().map(|time| text(time.as_str())).unwrap_or(Value::Null)
}

fn range(fields: &Fields) -> Outcome<(Timestamp, Timestamp)> {
    let from = date(fields, "effective_from")?;
    let until = date(fields, "effective_until")?;
    if from.as_str() >= until.as_str() {
        return Err(fault(FaultCode::InconsistentCut));
    }
    Ok((from, until))
}

fn active(cut: &Timestamp, from: &Timestamp, until: &Timestamp) -> bool {
    from.as_str() <= cut.as_str() && cut.as_str() < until.as_str()
}

fn pin(fields: &Fields, key: &str) -> Outcome<RawDigest> {
    RawDigest::from_hex(string(fields, key)?)
}

fn os_pin(value: &OsStr) -> Outcome<RawDigest> {
    RawDigest::from_hex(value.to_str().ok_or_else(|| fault(FaultCode::Encoding))?)
}

fn text(input: &str) -> Value {
    Value::Text(input.to_owned())
}

fn object<const N: usize>(entries: [(&str, Value); N]) -> Value {
    Value::Object(entries.into_iter().map(|(key, value)| (key.to_owned(), value)).collect())
}

fn canonical(value: &Value) -> Outcome<Vec<u8>> {
    WireV1::canonical_wire(value, &Limits::hard())
}

fn hex(pin: RawDigest) -> String {
    pin.as_bytes().iter().map(|byte| format!("{byte:02x}")).collect()
}

fn bounded(input: impl Read, limit: u64) -> Outcome<Vec<u8>> {
    let mut bytes = Vec::new();
    input.take(limit + 1).read_to_end(&mut bytes).map_err(|_| fault(FaultCode::Io))?;
    if bytes.len() as u64 > limit {
        return Err(fault(FaultCode::Limit));
    }
    Ok(bytes)
}

fn fault(code: FaultCode) -> Fault {
    Fault { code, locus: None }
}

fn fault_name(code: FaultCode) -> &'static str {
    match code {
        FaultCode::Encoding => "ENCODING",
        FaultCode::Duplicate => "DUPLICATE",
        FaultCode::OutOfRange => "OUT_OF_RANGE",
        FaultCode::Limit => "LIMIT",
        FaultCode::Unsupported => "UNSUPPORTED",
        FaultCode::Shape => "SHAPE",
        FaultCode::Scope => "SCOPE",
        FaultCode::Identity => "IDENTITY",
        FaultCode::Conflict => "CONFLICT",
        FaultCode::InvalidTransition => "INVALID_TRANSITION",
        FaultCode::Storage => "STORAGE",
        FaultCode::Io => "IO",
        FaultCode::Busy => "BUSY",
        FaultCode::MissingPrerequisite => "MISSING_PREREQUISITE",
        FaultCode::InvalidPath => "INVALID_PATH",
        FaultCode::InconsistentCut => "INCONSISTENT_CUT",
        FaultCode::BadArguments => "BAD_ARGUMENTS",
    }
}
