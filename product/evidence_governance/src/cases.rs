//! Owner-held local work history anchored to the I01 evidence service.

use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use syneqis_identity::local::SessionSecret;
use syneqis_kernel::{OperatorId, ProductScope, RawDigest};
use syneqis_recipient::governed_review::{Audience, Basis, Disposition};
use syneqis_storage::{SqlValue, SqliteSession};
use syneqis_wire::{
    ApiC3938B54D1E7, FaultCode, FromCheckedWire, Id, Limits, Outcome, Receipt, Timestamp,
    ValidatedText, Value, WireV1,
};

use super::{evaluate, fault, hex, scope_key, text, Governance, State};

mod recovery;
pub use recovery::{recover_cases, CaseRecoveryRequest};

const APPLICATION: i64 = 0x53594357; // SYCW
const MANAGE: &str = "evidence.case.manage";
const RESPOND: &str = "evidence.case.respond";
const REVIEW: &str = "evidence.case.review";

const SCHEMA: &[(&str, &str)] = &[
    ("case_work_binding", "CREATE TABLE case_work_binding (
        singleton INTEGER PRIMARY KEY CHECK(singleton=1), history_path TEXT NOT NULL,
        history_device TEXT NOT NULL, history_inode TEXT NOT NULL
    ) STRICT"),
    ("case_work_event", "CREATE TABLE case_work_event (
        position INTEGER PRIMARY KEY CHECK(position>0), scope BLOB NOT NULL,
        audience TEXT NOT NULL CHECK(audience IN ('review-full','review-limited')),
        case_id TEXT NOT NULL, predecessor INTEGER CHECK(predecessor<position),
        command_id TEXT NOT NULL, command_sha BLOB NOT NULL CHECK(length(command_sha)=32),
        actor TEXT NOT NULL, event BLOB NOT NULL, event_sha BLOB NOT NULL CHECK(length(event_sha)=32),
        run_id TEXT, occurrence_id TEXT,
        CHECK((run_id IS NULL)=(occurrence_id IS NULL)),
        UNIQUE(scope,audience,command_id), UNIQUE(scope,audience,case_id,position),
        UNIQUE(scope,audience,predecessor),
        UNIQUE(scope,audience,run_id,occurrence_id),
        FOREIGN KEY(scope,audience,case_id,predecessor) REFERENCES case_work_event(scope,audience,case_id,position)
    ) STRICT"),
    ("case_work_first", "CREATE UNIQUE INDEX case_work_first ON case_work_event(scope,audience,case_id) WHERE predecessor IS NULL"),
    ("case_work_event_no_update", "CREATE TRIGGER case_work_event_no_update BEFORE UPDATE ON case_work_event BEGIN SELECT RAISE(ABORT,'immutable case work event'); END"),
    ("case_work_event_no_delete", "CREATE TRIGGER case_work_event_no_delete BEFORE DELETE ON case_work_event BEGIN SELECT RAISE(ABORT,'immutable case work event'); END"),
    ("case_work_binding_no_update", "CREATE TRIGGER case_work_binding_no_update BEFORE UPDATE ON case_work_binding BEGIN SELECT RAISE(ABORT,'immutable case work binding'); END"),
    ("case_work_binding_no_delete", "CREATE TRIGGER case_work_binding_no_delete BEFORE DELETE ON case_work_binding BEGIN SELECT RAISE(ABORT,'immutable case work binding'); END"),
];

type Fields = BTreeMap<String, Value>;

fn object<const N: usize>(entries: [(&str, Value); N]) -> Value {
    Value::Object(entries.into_iter().map(|(key, value)| (key.to_owned(), value)).collect())
}

pub(super) fn fields(value: &Value) -> Outcome<&Fields> {
    match value {
        Value::Object(fields) => Ok(fields),
        _ => Err(fault(FaultCode::Shape)),
    }
}

fn exact<'a>(value: &'a Value, keys: &[&str]) -> Outcome<&'a Fields> {
    let offered = fields(value)?;
    if offered.len() != keys.len() || keys.iter().any(|key| !offered.contains_key(*key)) {
        return Err(fault(FaultCode::Shape));
    }
    Ok(offered)
}

pub(super) fn field<'a>(fields: &'a Fields, key: &str) -> Outcome<&'a Value> {
    fields.get(key).ok_or_else(|| fault(FaultCode::Shape))
}

pub(super) fn string<'a>(fields: &'a Fields, key: &str) -> Outcome<&'a str> {
    match field(fields, key)? {
        Value::Text(value) => Ok(value),
        _ => Err(fault(FaultCode::Shape)),
    }
}

fn id<'a>(fields: &'a Fields, key: &str) -> Outcome<&'a str> {
    let value = string(fields, key)?;
    Id::try_from_text(value)?;
    Ok(value)
}

fn bounded_text(value: &str, max: usize) -> Outcome<()> {
    if value.trim().is_empty() || value.len() > max {
        return Err(fault(FaultCode::BadArguments));
    }
    Ok(())
}

pub(super) fn integer(fields: &Fields, key: &str) -> Outcome<i64> {
    match field(fields, key)? {
        Value::Integer(value) => Ok(*value),
        _ => Err(fault(FaultCode::Shape)),
    }
}

fn positive(fields: &Fields, key: &str) -> Outcome<i64> {
    let value = integer(fields, key)?;
    if value <= 0 {
        return Err(fault(FaultCode::BadArguments));
    }
    Ok(value)
}

fn digest_value(pin: RawDigest) -> Value {
    text(&hex(pin.as_bytes()))
}

fn scope_value(scope: &ProductScope) -> Value {
    object([
        ("source_system", text(scope.source_system.as_str())),
        ("tenant", text(scope.tenant.as_str())),
        ("workspace", scope.workspace.as_ref().map(|v| text(v.as_str())).unwrap_or(Value::Null)),
    ])
}

struct EvidencePin<'a> {
    case_id: &'a str,
    position: i64,
    receipt: RawDigest,
}

impl<'a> EvidencePin<'a> {
    fn parse(value: &'a Value) -> Outcome<Self> {
        let v = exact(value, &["case_id", "position", "receipt_sha256"])?;
        Ok(Self {
            case_id: id(v, "case_id")?,
            position: positive(v, "position")?,
            receipt: RawDigest::from_hex(string(v, "receipt_sha256")?)?,
        })
    }

    fn value(&self) -> Value {
        object([
            ("case_id", text(self.case_id)),
            ("position", Value::Integer(self.position)),
            ("receipt_sha256", digest_value(self.receipt)),
        ])
    }
}

struct Predecessor {
    position: i64,
    pin: RawDigest,
}

impl Predecessor {
    fn parse(value: &Value) -> Outcome<Self> {
        let v = exact(value, &["position", "event_sha256"])?;
        Self::fields(v)
    }

    fn fields(v: &Fields) -> Outcome<Self> {
        Ok(Self {
            position: positive(v, "position")?,
            pin: RawDigest::from_hex(string(v, "event_sha256")?)?,
        })
    }

    fn value(&self) -> Value {
        object([
            ("position", Value::Integer(self.position)),
            ("event_sha256", digest_value(self.pin)),
        ])
    }

    fn matches(&self, event: &StoredEvent) -> bool {
        self.position == event.position && self.pin == event.pin
    }
}

struct Link<'a> {
    case_id: &'a str,
    event: Predecessor,
}

impl<'a> Link<'a> {
    fn parse(value: &'a Value) -> Outcome<Self> {
        let v = exact(value, &["case_id", "position", "event_sha256"])?;
        Ok(Self {
            case_id: id(v, "case_id")?,
            event: Predecessor::fields(v)?,
        })
    }
}

/// Initial records and owner/reviewer actions for a tightly scoped local ledger.
enum Action<'a> {
    RecordRun,
    OpenFinding { run: Link<'a>, occurrence: &'a str, earlier: Option<Link<'a>> },
    OpenIncident { finding: Link<'a> },
    AssignTask { subject: Link<'a>, assignee: &'a str },
    Acknowledge,
    Complete,
    Review(Disposition),
    Reopen,
    CorrectEvidence,
}

fn empty(value: &Value) -> Outcome<()> {
    if !matches!(value, Value::Null) {
        return Err(fault(FaultCode::Shape));
    }
    Ok(())
}

impl<'a> Action<'a> {
    fn parse(name: &str, details: &'a Value) -> Outcome<Self> {
        Ok(match name {
            "RECORD_RUN" => {
                id(exact(details, &["run_ref"])?, "run_ref")?;
                Self::RecordRun
            }
            "OPEN_FINDING" => {
                let v = exact(details, &["run", "occurrence", "control", "resource", "title", "earlier_finding"])?;
                id(v, "control")?;
                id(v, "resource")?;
                bounded_text(string(v, "title")?, 256)?;
                let earlier = field(v, "earlier_finding")?;
                Self::OpenFinding {
                    run: Link::parse(field(v, "run")?)?,
                    occurrence: id(v, "occurrence")?,
                    earlier: (!matches!(earlier, Value::Null)).then(|| Link::parse(earlier)).transpose()?,
                }
            }
            "OPEN_INCIDENT" => {
                let v = exact(details, &["finding", "incident_ref", "risk_ref"])?;
                if id(v, "incident_ref")? == id(v, "risk_ref")? {
                    return Err(fault(FaultCode::Conflict));
                }
                Self::OpenIncident { finding: Link::parse(field(v, "finding")?)? }
            }
            "ASSIGN_TASK" => {
                let v = exact(details, &["subject", "assignee", "recommendation_ref"])?;
                id(v, "recommendation_ref")?;
                let assignee = string(v, "assignee")?;
                OperatorId::parse(assignee)?;
                Self::AssignTask { subject: Link::parse(field(v, "subject")?)?, assignee }
            }
            "ACKNOWLEDGE" => {
                empty(details)?;
                Self::Acknowledge
            }
            "COMPLETE" => {
                id(exact(details, &["completion_ref"])?, "completion_ref")?;
                Self::Complete
            }
            "REVIEW" => {
                let v = exact(details, &["disposition"])?;
                Self::Review(Disposition::parse(string(v, "disposition")?)?)
            }
            "REOPEN" => {
                empty(details)?;
                Self::Reopen
            }
            "CORRECT_EVIDENCE" => {
                empty(details)?;
                Self::CorrectEvidence
            }
            _ => return Err(fault(FaultCode::Unsupported)),
        })
    }

    fn permission(&self) -> &'static str {
        match self {
            Self::Acknowledge | Self::Complete => RESPOND,
            Self::Review(_) => REVIEW,
            _ => MANAGE,
        }
    }
}

struct StoredEvent {
    position: i64,
    document: Value,
    pin: RawDigest,
}

impl StoredEvent {
    fn fields(&self) -> Outcome<&Fields> {
        fields(&self.document)
    }

    fn kind(&self) -> Outcome<&str> {
        string(self.fields()?, "kind")
    }

    fn envelope(self) -> Value {
        object([("event_sha256", digest_value(self.pin)), ("event", self.document)])
    }
}

type Change<'a> = (&'a str, &'a str, &'a str, Option<&'a str>);

struct WorkStore {
    db: SqliteSession,
    history_path: PathBuf,
    binding: Vec<SqlValue>,
    usable: bool,
}

fn sql_text(value: &str) -> SqlValue {
    SqlValue::Text(value.to_owned())
}

fn sql_blob(value: &[u8]) -> SqlValue {
    SqlValue::Blob(value.to_vec())
}

fn scalar(result: Vec<Vec<SqlValue>>) -> Outcome<i64> {
    match result.as_slice() {
        [row] => match row.as_slice() {
            [SqlValue::Integer(value)] => Ok(*value),
            _ => Err(fault(FaultCode::Storage)),
        },
        _ => Err(fault(FaultCode::Storage)),
    }
}

fn binding(path: &Path) -> Outcome<Vec<SqlValue>> {
    let path = super::history::owned_input(path)?;
    let metadata = fs::symlink_metadata(&path).map_err(|_| fault(FaultCode::Io))?;
    Ok(vec![
        sql_text(path.to_str().ok_or_else(|| fault(FaultCode::InvalidPath))?),
        sql_text(&metadata.dev().to_string()),
        sql_text(&metadata.ino().to_string()),
    ])
}

fn require_alias_free(work: &Path, inputs: &[&Path]) -> Outcome<()> {
    let work_name = work.file_name().ok_or_else(|| fault(FaultCode::InvalidPath))?;
    let parent = work.parent().filter(|v| !v.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let work = parent.canonicalize().map_err(|_| fault(FaultCode::InvalidPath))?.join(work_name);
    let metadata = match fs::symlink_metadata(&work) {
        Ok(meta) if meta.is_file() && meta.nlink() == 1 => Some(meta),
        Ok(_) => return Err(fault(FaultCode::InvalidPath)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return Err(fault(FaultCode::Io)),
    };
    for input in inputs {
        let input = super::history::owned_input(input)?;
        let input_meta = fs::symlink_metadata(&input).map_err(|_| fault(FaultCode::Io))?;
        if work == input || metadata.as_ref().is_some_and(|meta|
            (meta.dev(), meta.ino()) == (input_meta.dev(), input_meta.ino()))
        {
            return Err(fault(FaultCode::InvalidPath));
        }
    }
    Ok(())
}

impl WorkStore {
    fn open(work: &Path, history_path: PathBuf) -> Outcome<Self> {
        let binding = binding(&history_path)?;
        let mut db = SqliteSession::open(work)?;
        db.execute("PRAGMA recursive_triggers=ON", &[])?;
        Ok(Self { db, history_path, binding, usable: true })
    }

    fn verify_binding(&self) -> Outcome<()> {
        if !self.usable || binding(&self.history_path)? != self.binding {
            return Err(fault(FaultCode::InconsistentCut));
        }
        Ok(())
    }

    fn transaction<T>(&mut self, initialize: bool, action: impl FnOnce(&mut Self) -> Outcome<T>) -> Outcome<T> {
        self.verify_binding()?;
        self.db.execute("BEGIN IMMEDIATE", &[])?;
        let result = self.admit(initialize).and_then(|()| action(self)).and_then(|value| {
            self.verify_binding()?;
            self.db.execute("COMMIT", &[])?;
            Ok(value)
        });
        if result.is_err() && self.db.execute("ROLLBACK", &[]).is_err() {
            self.usable = false;
        }
        result
    }

    fn admit(&mut self, initialize: bool) -> Outcome<()> {
        let query = "SELECT name,sql FROM sqlite_schema WHERE substr(name,1,7)!='sqlite_' ORDER BY name";
        let owner = scalar(self.db.execute("PRAGMA application_id", &[])?)?;
        let version = scalar(self.db.execute("PRAGMA user_version", &[])?)?;
        let mut actual = self.db.execute(query, &[])?;
        if owner == 0 && version == 0 && actual.is_empty() {
            if !initialize {
                return Err(fault(FaultCode::MissingPrerequisite));
            }
            for (_, ddl) in SCHEMA {
                self.db.execute(ddl, &[])?;
            }
            self.db.execute("PRAGMA application_id=0x53594357", &[])?;
            self.db.execute("PRAGMA user_version=1", &[])?;
            self.db.execute("INSERT INTO case_work_binding VALUES(1,?,?,?)", &self.binding)?;
            actual = self.db.execute(query, &[])?;
        } else if owner != APPLICATION || !matches!(version, 1 | 2) {
            return Err(fault(FaultCode::Unsupported));
        }
        Self::validate_schema(actual, version.max(1))?;
        if self.db.execute("SELECT history_path,history_device,history_inode FROM case_work_binding WHERE singleton=1", &[])?
            != vec![self.binding.clone()]
        {
            return Err(fault(FaultCode::Identity));
        }
        if version == 2 && self.db.execute("SELECT sequence FROM case_work_custody ORDER BY sequence DESC LIMIT 1", &[])?.is_empty() {
            return Err(fault(FaultCode::InconsistentCut));
        }
        Ok(())
    }

    fn validate_schema(actual: Vec<Vec<SqlValue>>, version: i64) -> Outcome<()> {
        let mut expected = SCHEMA.to_vec();
        if version == 2 {
            expected.extend_from_slice(recovery::CUSTODY);
        }
        expected.sort_unstable_by_key(|(name, _)| *name);
        let expected = expected.into_iter().map(|(name, ddl)| vec![sql_text(name), sql_text(ddl)]).collect::<Vec<_>>();
        if actual != expected {
            return Err(fault(FaultCode::Unsupported));
        }
        Ok(())
    }

    fn decode(row: &[SqlValue]) -> Outcome<StoredEvent> {
        let [SqlValue::Integer(position), SqlValue::Blob(bytes), SqlValue::Blob(pin)] = row else {
            return Err(fault(FaultCode::Storage));
        };
        let observed = RawDigest::of(bytes);
        if *position <= 0 || observed.as_bytes().as_slice() != pin.as_slice() {
            return Err(fault(FaultCode::Identity));
        }
        let document = WireV1::parse_strict(bytes, &Limits::hard())?;
        let event = fields(&document)?;
        if string(event, "schema")? != "syneqis-i01-case-event/v1" || integer(event, "position")? != *position {
            return Err(fault(FaultCode::Storage));
        }
        Ok(StoredEvent { position: *position, document, pin: observed })
    }

    fn head(&mut self, scope: &[u8], audience: Audience, case: &str) -> Outcome<Option<StoredEvent>> {
        let rows = self.db.execute(
            "SELECT position,event,event_sha FROM case_work_event WHERE scope=? AND audience=? AND case_id=? ORDER BY position DESC LIMIT 1",
            &[sql_blob(scope), sql_text(audience.as_str()), sql_text(case)],
        )?;
        rows.first().map(|row| Self::decode(row)).transpose()
    }

    fn link(&mut self, scope: &[u8], audience: Audience, link: &Link<'_>, kinds: &[&str]) -> Outcome<StoredEvent> {
        let event = self.head(scope, audience, link.case_id)?.ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
        if !link.event.matches(&event) || !kinds.contains(&event.kind()?) {
            return Err(fault(FaultCode::Conflict));
        }
        Ok(event)
    }

    fn replay(
        &mut self, scope: &[u8], audience: Audience, id: &str, actor: &str, pin: RawDigest,
    ) -> Outcome<Option<StoredEvent>> {
        let rows = self.db.execute(
            "SELECT position,event,event_sha,actor,command_sha FROM case_work_event WHERE scope=? AND audience=? AND command_id=?",
            &[sql_blob(scope), sql_text(audience.as_str()), sql_text(id)],
        )?;
        match rows.as_slice() {
            [] => Ok(None),
            [row] if row[3] == sql_text(actor) && row[4] == sql_blob(pin.as_bytes()) => Self::decode(&row[..3]).map(Some),
            _ => Err(fault(FaultCode::Conflict)),
        }
    }
}

pub struct CaseWork {
    governance: Governance,
    store: WorkStore,
}

impl CaseWork {
    pub fn open(work: &Path, history: &Path, authority: &Path, inbox: &Path) -> Outcome<Self> {
        require_alias_free(work, &[history, authority, inbox])?;
        let history_path = super::history::owned_input(history)?;
        let governance = Governance::open(&history_path, authority, inbox)?;
        Ok(Self { governance, store: WorkStore::open(work, history_path)? })
    }

    pub fn execute(
        &mut self, secret: &SessionSecret, scope: &ProductScope, audience: Audience,
        operation: &str, request: &Fields,
    ) -> Outcome<Value> {
        let scope_key = scope_key(scope)?;
        let case_id = id(request, "case_id")?;
        match operation {
            "APPLY" if request.len() == 12 => self.apply(secret, scope, &scope_key, audience, case_id, request),
            "INSPECT" if request.len() == 6 => self.inspect(secret, scope, &scope_key, audience, case_id),
            "HISTORY" if request.len() == 8 => {
                let after = integer(request, "after")?;
                let limit = integer(request, "limit")?;
                if after < 0 || !(1..=64).contains(&limit) {
                    return Err(fault(FaultCode::BadArguments));
                }
                evaluate(&mut self.governance.authority, secret, scope, audience, "evidence.read")?;
                self.store.transaction(false, |store| {
                    let rows = store.db.execute(
                        "SELECT position,event,event_sha FROM case_work_event WHERE scope=? AND audience=? AND case_id=? AND position>? ORDER BY position LIMIT ?",
                        &[sql_blob(&scope_key), sql_text(audience.as_str()), sql_text(case_id), SqlValue::Integer(after), SqlValue::Integer(limit)],
                    )?;
                    let events = rows.iter().map(|row| WorkStore::decode(row).map(StoredEvent::envelope)).collect::<Outcome<Vec<_>>>()?;
                    Ok(object([("events", Value::Array(events))]))
                })
            }
            _ => Err(fault(FaultCode::Shape)),
        }
    }

    fn inspect(&mut self, secret: &SessionSecret, scope: &ProductScope, key: &[u8], audience: Audience, id: &str) -> Outcome<Value> {
        let authority = &mut self.governance.authority;
        let store = &mut self.store;
        self.governance.history.write(|history| {
            let cut = evaluate(authority, secret, scope, audience, "evidence.read")?;
            store.transaction(false, |store| {
                let head = store.head(key, audience, id)?;
                let current = if let Some(head) = &head {
                    let pin = EvidencePin::parse(field(head.fields()?, "evidence")?)?;
                    let at = Timestamp::try_from_text(&cut.action().evaluated_at)?;
                    history.head(key, audience, pin.case_id)?.is_some_and(|event|
                        event.position == pin.position && event.evidence.receipt_digest == pin.receipt
                            && event.state != State::Withdrawn && event.state != State::Challenged && !event.expired_at(&at))
                } else {
                    false
                };
                Ok(object([
                    ("head", head.map(StoredEvent::envelope).unwrap_or(Value::Null)),
                    ("current_evidence", Value::Bool(current)),
                ]))
            })
        })
    }

    fn apply(
        &mut self, secret: &SessionSecret, scope: &ProductScope, key: &[u8], audience: Audience,
        case_id: &str, request: &Fields,
    ) -> Outcome<Value> {
        let command = id(request, "command_id")?;
        let reason = string(request, "reason")?;
        bounded_text(reason, 1024)?;
        let action_name = string(request, "action")?;
        let details = field(request, "details")?;
        let action = Action::parse(action_name, details)?;
        let previous = field(request, "predecessor")?;
        let previous = (!matches!(previous, Value::Null)).then(|| Predecessor::parse(previous)).transpose()?;
        let evidence = EvidencePin::parse(field(request, "evidence")?)?;
        let command_pin = command_pin(case_id, command, reason, action_name, previous.as_ref(), &evidence, details)?;

        let store = &mut self.store;
        let authority = &mut self.governance.authority;
        let inbox = &self.governance.inbox;
        self.governance.history.write(|history| {
            let cut = evaluate(authority, secret, scope, audience, action.permission())?;
            let auth = cut.action();
            let actor = auth.actor.as_deref().ok_or_else(|| fault(FaultCode::Scope))?;
            let at = Timestamp::try_from_text(&auth.evaluated_at)?;
            store.transaction(true, |store| {
                if let Some(event) = store.replay(key, audience, command, actor, command_pin)? {
                    return Ok(object([("replay", Value::Bool(true)), ("head", event.envelope())]));
                }
                let prior = store.head(key, audience, case_id)?;
                match (&previous, &prior) {
                    (None, None) => (),
                    (Some(expected), Some(prior)) if expected.matches(prior) => (),
                    _ => return Err(fault(FaultCode::Conflict)),
                }
                let observed = history.head(key, audience, evidence.case_id)?.ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
                if observed.position != evidence.position || observed.evidence.receipt_digest != evidence.receipt {
                    return Err(fault(FaultCode::Conflict));
                }
                if observed.state == State::Withdrawn || observed.expired_at(&at) {
                    return Err(fault(FaultCode::MissingPrerequisite));
                }
                let native_receipt = Receipt::try_from_wire(&observed.evidence.exact_receipt, &Limits::hard())?;
                let basis = Basis::load_for(inbox, audience, observed.evidence.revision, &native_receipt)?;
                if matches!(action, Action::Review(Disposition::SupportedScoped)) {
                    if observed.evidence.submitter == actor {
                        return Err(fault(FaultCode::Scope));
                    }
                    if observed.state != State::Reviewed || observed.disposition != Some(Disposition::SupportedScoped)
                        || basis.evidence_status() != "VALID" || basis.intake_state() != "RECEIVED"
                    {
                        return Err(fault(FaultCode::MissingPrerequisite));
                    }
                }
                if observed.state == State::Challenged
                    && !matches!(action, Action::Review(Disposition::Gap | Disposition::ReviewRequired))
                {
                    return Err(fault(FaultCode::MissingPrerequisite));
                }
                let (kind, state, owner, assignee) = change(store, key, audience, case_id, &action, &evidence, prior.as_ref(), actor)?;
                let mut occurrence = (SqlValue::Null, SqlValue::Null);
                if let Action::OpenFinding { run, occurrence: id, .. } = &action {
                    if !store.db.execute(
                        "SELECT position FROM case_work_event WHERE scope=? AND audience=? AND run_id=? AND occurrence_id=?",
                        &[sql_blob(key), sql_text(audience.as_str()), sql_text(run.case_id), sql_text(id)],
                    )?.is_empty() {
                        return Err(fault(FaultCode::Duplicate));
                    }
                    occurrence = (sql_text(run.case_id), sql_text(id));
                }
                let position = scalar(store.db.execute("SELECT coalesce(max(position),0) FROM case_work_event", &[])?)?
                    .checked_add(1).ok_or_else(|| fault(FaultCode::Limit))?;
                let document = object([
                    ("schema", text("syneqis-i01-case-event/v1")),
                    ("scope", scope_value(scope)), ("audience", text(audience.as_str())),
                    ("case_id", text(case_id)), ("position", Value::Integer(position)),
                    ("predecessor", previous.as_ref().map(Predecessor::value).unwrap_or(Value::Null)),
                    ("kind", text(kind)), ("state", text(state)), ("action", text(action_name)),
                    ("command_id", text(command)), ("command_sha256", digest_value(command_pin)), ("reason", text(reason)),
                    ("owner", text(owner)), ("assignee", assignee.map(text).unwrap_or(Value::Null)),
                    ("actor", text(actor)), ("evaluated_at", text(&auth.evaluated_at)),
                    ("authority_position", Value::Integer(auth.position)),
                    ("audience_authority_position", Value::Integer(cut.audience.position)),
                    ("policy_generation", Value::Integer(auth.generation)),
                    ("policy_sha256", digest_value(auth.policy_digest)),
                    ("evidence", evidence.value()), ("details", copy_value(details)?),
                ]);
                let bytes = WireV1::canonical_wire(&document, &Limits::hard())?;
                let pin = RawDigest::of(&bytes);
                store.db.execute(
                    "INSERT INTO case_work_event VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                    &[SqlValue::Integer(position), sql_blob(key), sql_text(audience.as_str()), sql_text(case_id),
                        previous.as_ref().map(|p| SqlValue::Integer(p.position)).unwrap_or(SqlValue::Null),
                        sql_text(command), sql_blob(command_pin.as_bytes()), sql_text(actor), sql_blob(&bytes),
                        sql_blob(pin.as_bytes()), occurrence.0, occurrence.1],
                )?;
                Ok(object([("replay", Value::Bool(false)), ("head", StoredEvent { position, document, pin }.envelope())]))
            })
        })
    }
}

fn copy_value(value: &Value) -> Outcome<Value> {
    WireV1::parse_strict(&WireV1::canonical_wire(value, &Limits::hard())?, &Limits::hard())
}

fn command_pin(
    case_id: &str, command: &str, reason: &str, action: &str, previous: Option<&Predecessor>,
    evidence: &EvidencePin<'_>, details: &Value,
) -> Outcome<RawDigest> {
    let bytes = WireV1::canonical_wire(&object([
        ("case_id", text(case_id)), ("command_id", text(command)), ("reason", text(reason)),
        ("action", text(action)), ("predecessor", previous.map(Predecessor::value).unwrap_or(Value::Null)),
        ("evidence", evidence.value()), ("details", copy_value(details)?),
    ]), &Limits::hard())?;
    Ok(RawDigest::of(&bytes))
}

fn change<'a>(
    store: &mut WorkStore, key: &[u8], audience: Audience, case: &str, action: &'a Action<'a>,
    evidence: &EvidencePin<'_>, prior: Option<&'a StoredEvent>, actor: &'a str,
) -> Outcome<Change<'a>> {
    let transition = || fault(FaultCode::InvalidTransition);
    let denied = || fault(FaultCode::Scope);
    match action {
        Action::RecordRun | Action::OpenFinding { .. } | Action::OpenIncident { .. } | Action::AssignTask { .. } => {
            if prior.is_some() {
                return Err(transition());
            }
            return match action {
                Action::RecordRun => Ok(("RUN", "RECORDED", actor, None)),
                Action::OpenFinding { run, earlier, .. } => {
                    store.link(key, audience, run, &["RUN"])?;
                    if let Some(earlier) = earlier {
                        store.link(key, audience, earlier, &["FINDING"])?;
                    }
                    Ok(("FINDING", "OPEN", actor, None))
                }
                Action::OpenIncident { finding } => {
                    store.link(key, audience, finding, &["FINDING"])?;
                    Ok(("INCIDENT", "OPEN", actor, None))
                }
                Action::AssignTask { subject, assignee } => {
                    store.link(key, audience, subject, &["FINDING", "INCIDENT"])?;
                    Ok(("TASK", "ASSIGNED", actor, Some(*assignee)))
                }
                _ => Err(transition()),
            };
        }
        _ => (),
    }

    let prior = prior.ok_or_else(transition)?;
    let event = prior.fields()?;
    let kind = prior.kind()?;
    let old = string(event, "state")?;
    let owner = string(event, "owner")?;
    let assignee = match field(event, "assignee")? {
        Value::Text(value) => Some(value.as_str()),
        Value::Null => None,
        _ => return Err(fault(FaultCode::Storage)),
    };
    let source = EvidencePin::parse(field(event, "evidence")?)?;
    if source.case_id != evidence.case_id || evidence.position < source.position || case != string(event, "case_id")? {
        return Err(fault(FaultCode::Conflict));
    }
    let fresh = if kind == "TASK" { "ASSIGNED" } else { "OPEN" };
    let state = match action {
        Action::Acknowledge | Action::Complete => {
            if assignee != Some(actor) {
                return Err(denied());
            }
            match (action, old) {
                (Action::Acknowledge, "ASSIGNED") => "ACKNOWLEDGED",
                (Action::Complete, "ACKNOWLEDGED") => "COMPLETED_UNVERIFIED",
                _ => return Err(transition()),
            }
        }
        Action::Review(review) => {
            if actor == owner || assignee == Some(actor) {
                return Err(denied());
            }
            if !matches!((kind, old), ("FINDING" | "INCIDENT", "OPEN") | ("TASK", "COMPLETED_UNVERIFIED")) {
                return Err(transition());
            }
            match review {
                Disposition::SupportedScoped => "VERIFIED_OUTCOME",
                Disposition::Gap => "OUTCOME_GAP",
                Disposition::ReviewRequired => "REVIEW_REQUIRED",
            }
        }
        Action::Reopen if kind != "RUN" && matches!(old, "VERIFIED_OUTCOME" | "OUTCOME_GAP" | "REVIEW_REQUIRED") => {
            if actor != owner {
                return Err(denied());
            }
            fresh
        }
        Action::CorrectEvidence if kind != "RUN" && evidence.position > source.position => {
            if actor != owner {
                return Err(denied());
            }
            fresh
        }
        _ => return Err(transition()),
    };
    Ok((kind, state, owner, assignee))
}
