use crate::audience::{N10Admission, Namespace};
use crate::{Api6E83CB2A0868, IntakeState, Intent, Prerequisites, RecipientStore, RecipientTx, RecipientV1};
use std::path::{Path, PathBuf};
use syneqis_storage::{prepare_database_path, SqlValue, SqliteSession};
use syneqis_wire::*;

const MIGRATION: &str = include_str!("../migrations/001_intake.sql");
const N10_INITIALIZER: &str = include_str!("../migrations/002_n10_intake.sql");
const SCHEMA: &str = "SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name";
const FIND_INTENT: &str = "SELECT intent_id,key_json,envelope_digest,bundle_digest,expected_digest,policy_digest,trust_digest,verifier_release,observed_at,receipt_digest,state FROM intake_intents WHERE key_json=?";
const FIND_ACK: &str = "SELECT ack_id,ack_json FROM acknowledgements WHERE intent_id=?";
const FIND_REVIEW: &str = "SELECT intent_id,review_id,predecessor,review_json FROM review_records WHERE review_id=?";
const FIND_BOUND: &str = "SELECT intent_id,review_id,predecessor,review_json FROM review_records WHERE intent_id=? AND review_id=?";
const FIND_SUCCESSOR: &str = "SELECT intent_id,review_id,predecessor,review_json FROM review_records WHERE intent_id=? AND predecessor=?";
const FIND_WITHDRAWAL: &str = "SELECT e.sequence,e.identity_json,e.basis_json,e.status FROM reliance_events e JOIN review_records r ON e.review_id=r.review_id WHERE r.intent_id=? AND r.review_id=?";
const FIND_EVENT: &str = "SELECT event_kind,envelope_digest,receipt_digest FROM intake_events WHERE intent_id=? AND event_kind='CONFLICT' AND envelope_digest=? AND receipt_digest=?";

fn fault(code: FaultCode) -> Fault { Fault { code, locus: None } }
fn storage() -> Fault { fault(FaultCode::Storage) }
fn identity() -> Fault { fault(FaultCode::Identity) }
fn missing() -> Fault { fault(FaultCode::MissingPrerequisite) }
fn invalid_transition() -> Fault { fault(FaultCode::InvalidTransition) }
fn conflict() -> Fault { fault(FaultCode::Conflict) }
fn text(value: &str) -> SqlValue { SqlValue::Text(value.to_owned()) }
fn blob(value: &[u8]) -> SqlValue { SqlValue::Blob(value.to_vec()) }

fn limits() -> Limits {
    Limits {
        bundle_bytes: 67_108_864, object_bytes: 1_048_576, members: 4096, depth: 32,
        string_bytes: 16_384, path_bytes: 240, array_items: 4096, object_keys: 256,
        component_bytes: 64,
    }
}

fn hex(value: &[u8]) -> String {
    const DIGITS: &[u8] = b"0123456789abcdef";
    let mut result = String::with_capacity(value.len() * 2);
    for &byte in value {
        result.push(char::from(DIGITS[usize::from(byte >> 4)]));
        result.push(char::from(DIGITS[usize::from(byte & 15)]));
    }
    result
}

fn unhex(bytes: &[u8]) -> Outcome<Vec<u8>> {
    fn nibble(v: u8) -> Outcome<u8> {
        match v {
            b'0'..=b'9' => Ok(v - b'0'),
            b'a'..=b'f' => Ok(v - b'a' + 10),
            _ => Err(storage()),
        }
    }
    if bytes.len() % 2 != 0 { return Err(storage()); }
    bytes.chunks_exact(2).map(|p| Ok((nibble(p[0])? << 4) | nibble(p[1])?)).collect()
}

fn empty(rows: Vec<Vec<SqlValue>>) -> Outcome<()> {
    if rows.is_empty() { Ok(()) } else { Err(storage()) }
}

fn single(rows: Vec<Vec<SqlValue>>) -> Outcome<Option<Vec<SqlValue>>> {
    let mut rows = rows.into_iter();
    let first = rows.next();
    if rows.next().is_some() { return Err(storage()); }
    Ok(first)
}

fn expect_rows(session: &mut SqliteSession, sql: &str, rows: &[Vec<SqlValue>]) -> Outcome<()> {
    if session.execute(sql, &[])? == rows { Ok(()) } else { Err(storage()) }
}

#[derive(PartialEq, Eq)]
enum SchemaState { Fresh, Compatible }

fn classify_in_transaction(session: &mut SqliteSession, expected: &[Vec<SqlValue>], version_number: i64) -> Outcome<SchemaState> {
        let application = session.execute("PRAGMA application_id", &[])?;
        let version = session.execute("PRAGMA user_version", &[])?;
        let schema = session.execute(SCHEMA, &[])?;
        if schema.is_empty() && application == [vec![SqlValue::Integer(0)]]
            && version == [vec![SqlValue::Integer(0)]]
        {
            return Ok(SchemaState::Fresh);
        }
        if application != [vec![SqlValue::Integer(1_398_361_682)]]
            || version != [vec![SqlValue::Integer(version_number)]] || schema != expected
        {
            return Err(storage());
        }
        expect_rows(session, "PRAGMA integrity_check", &[vec![text("ok")]])?;
        empty(session.execute("PRAGMA foreign_key_check", &[])?)?;
        Ok(SchemaState::Compatible)
}

fn classify(session: &mut SqliteSession, expected: &[Vec<SqlValue>], version_number: i64) -> Outcome<SchemaState> {
    empty(session.execute("BEGIN", &[])?)?;
    let result = classify_in_transaction(session,expected,version_number);
    let rollback = session.execute("ROLLBACK", &[]).and_then(empty);
    result.and_then(|state| { rollback?; Ok(state) })
}

/// A short-lived, read-only view over an existing N10 recipient inbox.
/// Use one snapshot per authority operation. The host still owns the
/// selected database, installation, and independently retained pins.
pub struct InboxSnapshot {
    session: SqliteSession,
    // At most four audience/version keys. Never share between transactions.
    acknowledgements: std::collections::BTreeMap<Vec<u8>, (Intent, Option<Ack>)>,
}

pub fn with_n10_snapshot<T>(path: &Path,
    operation: impl FnOnce(&mut InboxSnapshot) -> Outcome<T>) -> Outcome<T>
{
    let mut reference = SqliteSession::in_memory()?;
    reference.migrate(N10_INITIALIZER)?;
    let expected = reference.execute(SCHEMA, &[])?;
    drop(reference);
    let mut snapshot = InboxSnapshot {
        session: SqliteSession::open_read_only(path)?,
        acknowledgements: Default::default(),
    };
    empty(snapshot.session.execute("BEGIN", &[])?)?;
    let result = match classify_in_transaction(&mut snapshot.session, &expected, 2) {
        Ok(SchemaState::Compatible) => operation(&mut snapshot),
        Ok(SchemaState::Fresh) => Err(storage()),
        Err(error) => Err(error),
    };
    empty(snapshot.session.execute("ROLLBACK", &[])?)?;
    result
}

impl InboxSnapshot {
    pub(crate) fn intent(&mut self, namespace: Namespace, subject: &NativeRef)
        -> Outcome<Option<Intent>>
    {
        let version = namespace.version()?;
        let key = namespace.key(subject)?;
        let Some(row) = single(self.session.execute(FIND_INTENT, &[blob(&key)])?)? else {
            return Ok(None);
        };
        let intent = stored_intent(&row, namespace)?;
        let (manifest, expected, policy, full) = namespace.pins()?;
        if hex(&intent.inputs.bundle.sha256) != manifest
            || hex(&intent.inputs.expected.sha256) != expected
            || hex(&intent.inputs.policy.sha256) != policy
            || intent.inputs.at.as_str() != version.clock()
            || intent.inputs.verifier.as_str() != crate::audience::VERIFIER
            || (matches!(intent.state, IntakeState::Received) && (!full || intent.inputs.trust.is_none()))
        {
            return Err(storage());
        }
        Ok(Some(intent))
    }

    fn stored_ack(&mut self, namespace: Namespace, intent: &Intent) -> Outcome<Option<Ack>> {
        let rows = self.session.execute(FIND_ACK, &[text(intent.id.as_str())])?;
        let Some(row) = single(rows)? else {return Ok(None);};
        let [SqlValue::Text(id), SqlValue::Blob(bytes)] = row.as_slice() else { return Err(storage()); };
        let ack = checked::<Ack>(bytes)?;
        if !matches!(intent.state, IntakeState::Received)
            || ack_id(&ack, intent, namespace).map_err(|_| storage())? != *id {
            return Err(storage());
        }
        Ok(Some(ack))
    }

    pub(crate) fn acknowledgement(&mut self, namespace: Namespace, intent: &Intent)
        -> Outcome<Option<&Ack>>
    {
        let key = namespace.key(&intent.key)?;
        if !self.acknowledgements.contains_key(&key) {
            let stored = self.intent(namespace, &intent.key)?.ok_or_else(missing)?;
            let ack = self.stored_ack(namespace, &stored)?;
            self.acknowledgements.insert(key.clone(), (stored, ack));
        }
        let (stored, ack) = self.acknowledgements.get(&key).ok_or_else(storage)?;
        if !crate::inbox::same_intent(stored, intent) { return Err(identity()); }
        Ok(ack.as_ref())
    }
}

/// A conflict is a separately recorded submission against the original
/// intake key. It is never a replacement receipt or a new source version.
pub struct HandoffStatus {
    pub intent: Intent,
    pub acknowledgement: Option<Ack>,
    pub conflict_count: i64,
    pub conflicts: Vec<(Digest, Digest)>,
}

impl RecipientV1 {
    pub fn n10_handoff_status(path: &Path, audience: &str, version: crate::ReleaseVersion)
        -> Outcome<HandoffStatus>
    {
        let namespace = crate::audience::n10_for(audience, version)?;
        let subject = NativeRef::try_from_wire(version.subject_bytes(), &limits())?;
        with_n10_snapshot(path, |snapshot| {
            let intent = snapshot.intent(namespace, &subject)?.ok_or_else(missing)?;
            let acknowledgement = snapshot.stored_ack(namespace, &intent)?;
            let params = [text(intent.id.as_str())];
            let count = single(snapshot.session.execute(
                "SELECT count(*) FROM intake_events WHERE intent_id=? AND event_kind='CONFLICT'", &params
            )?)?.ok_or_else(storage)?;
            let [SqlValue::Integer(conflict_count)] = count.as_slice() else { return Err(storage()); };
            let rows = snapshot.session.execute(
                "SELECT envelope_digest,receipt_digest FROM intake_events WHERE intent_id=? AND event_kind='CONFLICT' ORDER BY envelope_digest,receipt_digest LIMIT 64", &params
            )?;
            let mut conflicts = Vec::new();
            for row in rows {
                let [SqlValue::Text(envelope), SqlValue::Text(receipt)] = row.as_slice() else {
                    return Err(storage());
                };
                conflicts.push((digest_from_text(envelope)?, digest_from_text(receipt)?));
            }
            Ok(HandoffStatus { intent, acknowledgement, conflict_count: *conflict_count, conflicts })
        })
    }
}

struct Store {
    path: PathBuf,
    namespace: Namespace,
    admission: Option<N10Admission>,
    prepared_intake: Option<Vec<SqlValue>>,
}

impl Store {
    fn open(path: &Path, namespace: Namespace, admission: Option<N10Admission>) -> Outcome<Self> {
        let path = prepare_database_path(path)?;
        // The v2 profile stores the canonical audience/release/subject
        // composite in key_json. Its version is distinct even though the
        // append-only tables and transaction protocol remain identical.
        // Never reinterpret or migrate an existing v1 database implicitly.
        let migration = match namespace {
            Namespace::Legacy => MIGRATION,
            Namespace::N10(..) => N10_INITIALIZER,
        };
        let version = namespace.schema_version();
        let mut expected = SqliteSession::in_memory()?;
        expected.migrate(migration)?;
        let expected = expected.execute(SCHEMA, &[])?;
        let mut session = SqliteSession::open(&path)?;
        if classify(&mut session, &expected, version)? == SchemaState::Fresh {
            let migrate = session.migrate(migration);
            // Re-open even on a failed delivery; another process may have initialized it.
            drop(session);
            session = SqliteSession::open(&path)?;
            if !matches!(classify(&mut session, &expected, version), Ok(SchemaState::Compatible)) {
                migrate?;
                return Err(storage());
            }
        }
        expect_rows(&mut session, "PRAGMA journal_mode=WAL", &[vec![text("wal")]])?;
        expect_rows(&mut session, "PRAGMA synchronous", &[vec![SqlValue::Integer(2)]])?;
        expect_rows(&mut session, "PRAGMA foreign_keys", &[vec![SqlValue::Integer(1)]])?;
        expect_rows(&mut session, "PRAGMA busy_timeout", &[vec![SqlValue::Integer(10_000)]])?;
        Ok(Self { path, namespace, admission, prepared_intake: None })
    }
}

struct Readback {
    sql: &'static str,
    parameters: Vec<SqlValue>,
    row: Vec<SqlValue>,
}

struct Transaction {
    path: PathBuf,
    namespace: Namespace,
    prepared_intake: Option<Vec<SqlValue>>,
    session: Option<SqliteSession>,
    writes: Vec<Readback>,
}

impl RecipientStore for Store {
    fn intake_identity(&self, subject: &NativeRef, package: &FrozenPackage) -> Outcome<Id> {
        self.namespace.intake_identity(subject, package)
    }

    fn prepare_intake(&mut self, intent: &Intent, package: &FrozenPackage,
        receipt: &Receipt, prerequisites: &Prerequisites) -> Outcome<()>
    {
        self.prepared_intake = None;
        if matches!(self.namespace, Namespace::N10(..)) {
            let admission = self.admission.as_ref().ok_or_else(missing)?;
            admission.validate(self.namespace, intent, package, receipt, prerequisites)?;
            self.prepared_intake = Some(intent_row(intent,self.namespace)?);
        }
        Ok(())
    }

    fn require_review_profile(&self) -> Outcome<()> { self.namespace.require_review_profile() }

    fn begin(&mut self) -> Outcome<Box<dyn RecipientTx + '_>> {
        let prepared_intake = self.prepared_intake.take();
        let mut session = SqliteSession::open(&self.path)?;
        empty(session.execute("BEGIN IMMEDIATE", &[])?)?;
        Ok(Box::new(Transaction { path: self.path.clone(), namespace: self.namespace,
            prepared_intake, session: Some(session), writes: Vec::new() }))
    }
}

impl Transaction {
    fn query(&mut self, sql: &str, params: &[SqlValue]) -> Outcome<Vec<Vec<SqlValue>>> {
        self.session.as_mut().ok_or_else(storage)?.execute(sql, params)
    }

    fn append(&mut self, sql: &str, params: &[SqlValue], readback: Readback) -> Outcome<()> {
        empty(self.query(sql, params)?)?;
        if !matches!(single(self.query(readback.sql, &readback.parameters)?)?, Some(row) if row == readback.row) {
            return Err(storage());
        }
        self.writes.push(readback);
        Ok(())
    }

    fn require_intent(&mut self, offered: &Intent) -> Outcome<Intent> {
        let durable = self.find_intent(&offered.key)?.ok_or_else(missing)?;
        if intent_row(&durable, self.namespace)? != intent_row(offered, self.namespace)? { return Err(identity()); }
        Ok(durable)
    }

    fn stored_ack(&mut self, intent: &Intent) -> Outcome<Option<Ack>> {
        single(self.query(FIND_ACK, &[text(intent.id.as_str())])?)?.map(|row| {
            let [SqlValue::Text(id), SqlValue::Blob(encoded)] = row.as_slice() else { return Err(storage()); };
            let ack = checked::<Ack>(encoded)?;
            if ack_id(&ack, intent, self.namespace).map_err(|_| storage())? != *id { return Err(storage()); }
            Ok(ack)
        }).transpose()
    }

    fn scoped_review(&mut self, intent: &Intent, sql: &str, id: &Id) -> Outcome<Option<Review>> {
        single(self.query(sql, &[text(intent.id.as_str()), text(id.as_str())])?)?
            .map(|row| stored_review(&row, intent)).transpose()
    }
}

fn checked<T: FromCheckedWire + WireRead>(bytes: &[u8]) -> Outcome<T> {
    let decoded = T::try_from_wire(bytes, &limits()).map_err(|_| storage())?;
    if decoded.canonical_wire_bytes() != bytes { return Err(storage()); }
    Ok(decoded)
}

fn digest_as_text(value: &Digest) -> Outcome<SqlValue> {
    if !matches!(value.profile, DigestProfile::Wire) { return Err(identity()); }
    Ok(SqlValue::Text(hex(&value.sha256)))
}

fn digest_from_text(value: &str) -> Outcome<Digest> {
    let sha256 = unhex(value.as_bytes())?.try_into().map_err(|_| storage())?;
    Ok(Digest { profile: DigestProfile::Wire, sha256 })
}

fn intent_row(intent: &Intent, namespace: Namespace) -> Outcome<Vec<SqlValue>> {
    if intent.id.as_str() != namespace.id(&intent.key)? { return Err(identity()); }
    let state = match intent.state {
        IntakeState::Received => "RECEIVED",
        IntakeState::Pending => "PENDING",
        _ => return Err(invalid_transition()),
    };
    Ok(vec![
        text(intent.id.as_str()), blob(&namespace.key(&intent.key)?),
        digest_as_text(&intent.envelope_digest)?, digest_as_text(&intent.inputs.bundle)?,
        digest_as_text(&intent.inputs.expected)?, digest_as_text(&intent.inputs.policy)?,
        intent.inputs.trust.as_ref().map(digest_as_text).transpose()?.unwrap_or(SqlValue::Null),
        text(intent.inputs.verifier.as_str()), text(intent.inputs.at.as_str()),
        digest_as_text(&intent.receipt_digest)?, text(state),
    ])
}

fn stored_intent(row: &[SqlValue], namespace: Namespace) -> Outcome<Intent> {
    use SqlValue::{Blob, Text};
    let [Text(id), Blob(subject), Text(envelope), Text(bundle), Text(expected), Text(policy), trust,
         Text(verifier), Text(at), Text(receipt), Text(state)] = row else { return Err(storage()); };
    let key = namespace.decode_key(subject).map_err(|_| storage())?;
    if *id != namespace.id(&key).map_err(|_| storage())? { return Err(storage()); }
    let trust = match trust {
        SqlValue::Null => None,
        Text(trust) => Some(digest_from_text(trust)?),
        _ => return Err(storage()),
    };
    Ok(Intent {
        id: Id::try_from_text(id).map_err(|_| storage())?,
        key,
        envelope_digest: digest_from_text(envelope)?,
        inputs: ReceiptInputs {
            bundle: digest_from_text(bundle)?, expected: digest_from_text(expected)?,
            policy: digest_from_text(policy)?, trust,
            verifier: Id::try_from_text(verifier).map_err(|_| storage())?,
            at: Timestamp::try_from_text(at).map_err(|_| storage())?,
        },
        receipt_digest: digest_from_text(receipt)?,
        state: match state.as_str() {
            "RECEIVED" => IntakeState::Received,
            "PENDING" => IntakeState::Pending,
            _ => return Err(storage()),
        },
    })
}

fn field<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
    if let Value::Object(object) = value { object.get(name) } else { None }
}

fn field_text<'a>(value: &'a Value, name: &str) -> Option<&'a str> {
    if let Some(Value::Text(text)) = field(value, name) { Some(text) } else { None }
}

fn binding_digest_matches(value: Option<&Value>, digest: &Digest) -> bool {
    let Some(value) = value else { return false; };
    matches!(digest.profile, DigestProfile::Wire)
        && field_text(value, "algorithm") == Some("sha256")
        && field_text(value, "profile") == Some("syneqis-wire-v1")
        && field_text(value, "hex") == Some(&hex(&digest.sha256))
}

fn ack_id(ack: &Ack, intent: &Intent, namespace: Namespace) -> Outcome<String> {
    let value = WireV1::parse_strict(ack.canonical_wire_bytes(), &limits())?;
    if field_text(&value, "state") != Some("ACKNOWLEDGED")
        || field_text(&value, "intake_key") != Some(intent.id.as_str())
        || !binding_digest_matches(field(&value, "bundle_digest"), &intent.inputs.bundle)
        || !binding_digest_matches(field(&value, "receipt_digest"), &intent.receipt_digest)
        || field_text(&value, "native_record_id").is_none_or(str::is_empty)
        || field_text(&value, "observed_time").is_none_or(|at| at < intent.inputs.at.as_str())
    {
        return Err(identity());
    }
    namespace.validate_local_ack(intent,&value)?;
    field_text(&value, "ack_id").map(str::to_owned).ok_or_else(identity)
}

fn review_fields(review: &Review, intent: &Intent) -> Outcome<(String, Option<String>)> {
    let value = WireV1::parse_strict(review.canonical_wire_bytes(), &limits())?;
    if !binding_digest_matches(field(&value, "receipt_digest"), &intent.receipt_digest) {
        return Err(identity());
    }
    let review_id = field_text(&value, "review_id").ok_or_else(identity)?.to_owned();
    let predecessor = match field(&value, "predecessor") {
        Some(Value::Null) => None,
        Some(Value::Text(text)) => Some(text.clone()),
        _ => return Err(identity()),
    };
    Ok((review_id, predecessor))
}

fn stored_review(row: &[SqlValue], intent: &Intent) -> Outcome<Review> {
    let [SqlValue::Text(intent_id), SqlValue::Text(review_id), predecessor, SqlValue::Blob(bytes)] = row else {
        return Err(storage());
    };
    if intent_id != intent.id.as_str() { return Err(storage()); }
    let review = checked::<Review>(bytes)?;
    let (observed_id, observed_predecessor) = review_fields(&review, intent).map_err(|_| storage())?;
    if observed_id != *review_id || observed_predecessor.as_deref().map_or(SqlValue::Null, text) != *predecessor {
        return Err(storage());
    }
    Ok(review)
}

fn stored_withdrawal(row: &[SqlValue], subject: &NativeRef) -> Outcome<VersionEvent> {
    let [SqlValue::Integer(seq), SqlValue::Blob(identity_json), SqlValue::Blob(basis_json), SqlValue::Text(status)] = row else {
        return Err(storage());
    };
    let identity = checked::<NativeRef>(identity_json)?;
    let basis = checked::<NativeRef>(basis_json)?;
    if *seq != 1 || status != "WITHDRAWN" || !identity.same_identity(subject) || !basis.same_identity(subject) {
        return Err(storage());
    }
    Ok(VersionEvent { identity, basis, sequence: 1, status: Reliance::Withdrawn })
}

fn same_event(left: &VersionEvent, right: &VersionEvent) -> bool {
    left.sequence == right.sequence && matches!((&left.status, &right.status), (Reliance::Withdrawn, Reliance::Withdrawn))
        && left.identity.same_identity(&right.identity) && left.basis.same_identity(&right.basis)
}

impl RecipientTx for Transaction {
    fn find_intent(&mut self, subject: &NativeRef) -> Outcome<Option<Intent>> {
        let key = self.namespace.key(subject)?;
        single(self.query(FIND_INTENT, &[blob(&key)])?)?
            .map(|row| stored_intent(&row, self.namespace)).transpose()
    }

    fn find_ack(&mut self, intent: &Intent) -> Outcome<Option<Ack>> {
        let durable = self.require_intent(intent)?;
        self.stored_ack(&durable)
    }

    fn append_intent(&mut self, intent: &Intent) -> Outcome<SameKey<Intent>> {
        let desired = intent_row(intent, self.namespace)?;
        if matches!(self.namespace, Namespace::N10(..))
            && self.prepared_intake.take().as_ref() != Some(&desired)
        {
            return Err(missing());
        }
        if let Some(existing) = self.find_intent(&intent.key)? {
            if intent_row(&existing, self.namespace)?[..10] == desired[..10] { return Ok(SameKey::Existing(existing)); }
            let parameters = vec![desired[0].clone(), desired[2].clone(), desired[9].clone()];
            if single(self.query(FIND_EVENT, &parameters)?)?.is_none() {
                self.append(
                    "INSERT INTO intake_events(intent_id,event_kind,envelope_digest,receipt_digest) VALUES(?,'CONFLICT',?,?)",
                    &parameters,
                    Readback {
                        sql: FIND_EVENT, parameters: parameters.clone(),
                        row: vec![text("CONFLICT"), desired[2].clone(), desired[9].clone()],
                    },
                )?;
            }
            return Ok(SameKey::Conflict);
        }
        if !self.query("SELECT intent_id FROM intake_intents WHERE intent_id=?", &desired[..1])?.is_empty() {
            return Err(conflict());
        }
        self.append(
            "INSERT INTO intake_intents(intent_id,key_json,envelope_digest,bundle_digest,expected_digest,policy_digest,trust_digest,verifier_release,observed_at,receipt_digest,state) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            &desired,
            Readback { sql: FIND_INTENT, parameters: vec![desired[1].clone()], row: desired.clone() },
        )?;
        Ok(SameKey::Created(stored_intent(&desired, self.namespace)?))
    }

    fn append_ack(&mut self, intent: &Intent, ack: &Ack) -> Outcome<Ack> {
        let durable = self.require_intent(intent)?;
        let id = ack_id(ack, &durable, self.namespace)?;
        if let Some(original) = self.stored_ack(&durable)? {
            if original.canonical_wire_bytes() != ack.canonical_wire_bytes() { return Err(conflict()); }
            return Ok(original);
        }
        if !matches!(durable.state, IntakeState::Received) { return Err(missing()); }
        if !self.query("SELECT ack_id FROM acknowledgements WHERE ack_id=?", &[text(&id)])?.is_empty() {
            return Err(conflict());
        }
        let key = text(durable.id.as_str());
        let encoded = blob(ack.canonical_wire_bytes());
        self.append(
            "INSERT INTO acknowledgements(intent_id,ack_id,ack_json) VALUES(?,?,?)",
            &[key.clone(), text(&id), encoded.clone()],
            Readback { sql: FIND_ACK, parameters: vec![key], row: vec![text(&id), encoded] },
        )?;
        self.stored_ack(&durable)?.ok_or_else(storage)
    }

    fn append_disposition(&mut self, review: &Review) -> Outcome<()> {
        self.namespace.require_review_profile()?;
        let body = WireV1::parse_strict(review.canonical_wire_bytes(), &limits())?;
        let digest = field(&body, "receipt_digest").ok_or_else(identity)?;
        let value = field_text(digest, "hex").ok_or_else(identity)?;
        let rows = self.query("SELECT key_json FROM intake_intents WHERE receipt_digest=? LIMIT 2", &[text(value)])?;
        let key = match rows.as_slice() {
            [] => return Err(missing()),
            [row] => match row.as_slice() {
                [SqlValue::Blob(key)] => self.namespace.decode_key(key).map_err(|_| storage())?,
                _ => return Err(storage()),
            },
            _ => return Err(identity()),
        };
        self.append_bound_disposition(&key, review)
    }

    fn append_bound_disposition(&mut self, subject: &NativeRef, review: &Review) -> Outcome<()> {
        self.namespace.require_review_profile()?;
        let intent = self.find_intent(subject)?.ok_or_else(missing)?;
        let (review_id, predecessor) = review_fields(review, &intent)?;
        let query = vec![text(&review_id)];
        let desired = vec![text(intent.id.as_str()), text(&review_id), predecessor.as_deref().map_or(SqlValue::Null, text), blob(review.canonical_wire_bytes())];
        if let Some(row) = single(self.query(FIND_REVIEW, &query)?)? {
            if row == desired { return Ok(()); }
            return Err(conflict());
        }
        if let Some(predecessor) = predecessor {
            let prior = Id::try_from_text(&predecessor)?;
            if self.scoped_review(&intent, FIND_BOUND, &prior)?.is_none() { return Err(missing()); }
            if self.scoped_review(&intent, FIND_SUCCESSOR, &prior)?.is_some() { return Err(conflict()); }
            if self.find_withdrawal(subject, &prior)?.is_some() { return Err(invalid_transition()); }
        }
        self.append(
            "INSERT INTO review_records(intent_id,review_id,predecessor,review_json) VALUES(?,?,?,?)",
            &desired,
            Readback { sql: FIND_REVIEW, parameters: query, row: desired.clone() },
        )
    }

    fn find_bound_review(&mut self, subject: &NativeRef, review_id: &Id) -> Outcome<Option<Review>> {
        let Some(intent) = self.find_intent(subject)? else { return Ok(None); };
        self.scoped_review(&intent, FIND_BOUND, review_id)
    }

    fn find_successor(&mut self, subject: &NativeRef, review_id: &Id) -> Outcome<Option<Review>> {
        let Some(intent) = self.find_intent(subject)? else { return Ok(None); };
        self.scoped_review(&intent, FIND_SUCCESSOR, review_id)
    }

    fn find_withdrawal(&mut self, subject: &NativeRef, review_id: &Id) -> Outcome<Option<VersionEvent>> {
        let Some(intent) = self.find_intent(subject)? else { return Ok(None); };
        single(self.query(FIND_WITHDRAWAL, &[text(intent.id.as_str()), text(review_id.as_str())])?)?
            .map(|row| stored_withdrawal(&row, subject)).transpose()
    }

    fn append_withdrawal(&mut self, subject: &NativeRef, review_id: &Id, event: &VersionEvent) -> Outcome<SameKey<()>> {
        self.namespace.require_review_profile()?;
        let intent = self.find_intent(subject)?.ok_or_else(missing)?;
        if self.scoped_review(&intent, FIND_BOUND, review_id)?.is_none() { return Err(missing()); }
        if let Some(original) = self.find_withdrawal(subject, review_id)? {
            return Ok(if same_event(&original, event) { SameKey::Existing(()) } else { SameKey::Conflict });
        }
        if self.scoped_review(&intent, FIND_SUCCESSOR, review_id)?.is_some() { return Err(invalid_transition()); }
        if event.sequence != 1 || !matches!(event.status, Reliance::Withdrawn) { return Err(invalid_transition()); }
        if !event.identity.same_identity(subject) || !event.basis.same_identity(subject) { return Err(identity()); }
        let row = vec![SqlValue::Integer(1), blob(event.identity.canonical_wire_bytes()), blob(event.basis.canonical_wire_bytes()), text("WITHDRAWN")];
        let key = text(review_id.as_str());
        let mut parameters = vec![key.clone()];
        parameters.extend(row.iter().cloned());
        self.append(
            "INSERT INTO reliance_events(review_id,sequence,identity_json,basis_json,status) VALUES(?,?,?,?,?)",
            &parameters,
            Readback { sql: FIND_WITHDRAWAL, parameters: vec![text(intent.id.as_str()), key], row },
        )?;
        Ok(SameKey::Created(()))
    }

    fn commit(mut self: Box<Self>) -> Outcome<()> {
        let error = match self.query("COMMIT", &[]).and_then(empty) {
            Ok(()) => return Ok(()),
            Err(err) => err,
        };
        // Seal the old handle before resolving a failed delivery. Closing it
        // abandons a still-open transaction, so the fresh read sees durable data.
        drop(self.session.take());
        if let Ok(mut session) = SqliteSession::open(&self.path) {
            let confirmed = !self.writes.is_empty() && self.writes.iter().all(|change| {
                matches!(session.execute(change.sql, &change.parameters).and_then(single), Ok(Some(row)) if row == change.row)
            });
            if confirmed { return Ok(()); }
        }
        Err(error)
    }

    fn rollback(mut self: Box<Self>) -> Outcome<()> { empty(self.query("ROLLBACK", &[])?) }
}

impl Api6E83CB2A0868 for RecipientV1 {
    fn open(path: &Path) -> Outcome<Box<dyn RecipientStore>> { Ok(Box::new(Store::open(path, Namespace::Legacy, None)?)) }
    fn begin(store: &mut dyn RecipientStore) -> Outcome<Box<dyn RecipientTx + '_>> { store.begin() }
    fn commit(tx: Box<dyn RecipientTx + '_>) -> Outcome<()> { tx.commit() }
    fn rollback(tx: Box<dyn RecipientTx + '_>) -> Outcome<()> { tx.rollback() }
    fn append_intent(tx: &mut dyn RecipientTx, intent: &Intent) -> Outcome<SameKey<Intent>> { tx.append_intent(intent) }
    fn append_ack(tx: &mut dyn RecipientTx, intent: &Intent, ack: &Ack) -> Outcome<Ack> { tx.append_ack(intent, ack) }
    fn append_disposition(tx: &mut dyn RecipientTx, review: &Review) -> Outcome<()> { tx.append_disposition(review) }
}

pub(crate) fn open_n10(path: &Path, namespace: Namespace, admission: Option<N10Admission>) -> Outcome<Box<dyn RecipientStore>> {
    Ok(Box::new(Store::open(path, namespace, admission)?))
}

#[cfg(test)]
mod initializer_tests {
    use super::*;

    fn ok<T>(result: Outcome<T>) -> T {
        result.unwrap_or_else(|_| panic!("recipient initializer regression"))
    }

    #[test]
    fn exact_release_initializers_are_admitted_but_modified_scripts_are_not() {
        for (script, version) in [(MIGRATION, 1_i64), (N10_INITIALIZER, 2_i64)] {
            let mut session = ok(SqliteSession::in_memory());
            let modified = format!("{script}\n");
            assert!(matches!(session.migrate(&modified), Err(Fault { code: FaultCode::Storage, .. })));
            assert_eq!(ok(session.execute("PRAGMA user_version", &[])),
                vec![vec![SqlValue::Integer(0)]]);
            assert!(ok(session.execute(SCHEMA, &[])).is_empty());
            ok(session.migrate(script));
            assert_eq!(ok(session.execute("PRAGMA application_id", &[])),
                vec![vec![SqlValue::Integer(1_398_361_682)]]);
            assert_eq!(ok(session.execute("PRAGMA user_version", &[])),
                vec![vec![SqlValue::Integer(version)]]);
            assert_eq!(ok(session.execute("PRAGMA integrity_check", &[])),
                vec![vec![text("ok")]]);
            assert!(ok(session.execute("PRAGMA foreign_key_check", &[])).is_empty());
            assert!(!ok(session.execute(SCHEMA, &[])).is_empty());
        }
    }
}
