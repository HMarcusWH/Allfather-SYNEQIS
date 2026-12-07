use crate::{Api6E83CB2A0868, IntakeState, Intent, RecipientStore, RecipientTx, RecipientV1};
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use syneqis_wire::*;

const MIGRATION: &str = include_str!("../migrations/001_intake.sql");
const SESSION_PROGRAM: &str = r#""""Frozen local D0 SQLite session. Input comes from the owning Rust adapter on its private pipe."""
import hashlib
import sqlite3
import sys

# MIGRATE accepts only the two release-owned scripts.
MIGRATIONS = {
    "d520bff570593b0f89aa3ea061826c02583653db61affdec4c0127743e0b879e",
    "889281ca037ca707b4c8ed82959c6156cdc2282042a2ea487f07d2b5069ac20d",
}


def unpack(field):
    tag, body = field[:1], field[1:]
    if tag == "N" and not body:
        return None
    if tag == "I":
        return int(body)
    if tag in {"T","B"}:
        raw = bytes.fromhex(body)
        return raw.decode("utf-8") if tag == "T" else raw
    raise ValueError("bad value")


def pack(value):
    if value is None:
        return "N"
    if type(value) is int:
        return "I"+str(value)
    if type(value) is str:
        return "T"+value.encode("utf-8").hex()
    if type(value) is bytes:
        return "B"+value.hex()
    raise ValueError("unsupported column type")


def serve(path):
    db = sqlite3.connect(path, isolation_level=None, timeout=10)
    try:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("PRAGMA trusted_schema=OFF")
        for line in sys.stdin:
            try:
                op, *values = line.rstrip("\n").split("\t")
                args = [unpack(v) for v in values]
                if not args or type(args[0]) is not str:
                    raise ValueError("missing SQL")
                sql,*params = args
                if op == "MIGRATE" and not params and not db.in_transaction and hashlib.sha256(sql.encode()).hexdigest() in MIGRATIONS:
                    db.executescript(sql)
                    rows = ()
                elif op == "SQL":
                    rows = db.execute(sql, params)
                else:
                    raise ValueError("invalid request")
                for row in rows:
                    print("ROW"+"".join("\t"+pack(v) for v in row))
                print("END", flush=True)
            except (OverflowError,ValueError,sqlite3.Error) as exc:
                code = getattr(exc,"sqlite_errorcode",0) or 0
                print("BUSY" if (code & 0xff) in (sqlite3.SQLITE_BUSY,sqlite3.SQLITE_LOCKED) else "ERR", flush=True)
    finally:
        db.close()


if __name__ == "__main__":
    serve(sys.argv[1])
"#;

const MAX_FRAME: usize = 2 * 67_108_864 + 4096;
const SCHEMA: &str = "SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name";
const FIND_INTENT: &str = "SELECT intent_id,key_json,envelope_digest,bundle_digest,expected_digest,policy_digest,trust_digest,verifier_release,observed_at,receipt_digest,state FROM intake_intents WHERE key_json=?";
const FIND_ACK: &str = "SELECT ack_id,ack_json FROM acknowledgements WHERE intent_id=?";
const FIND_REVIEW: &str = "SELECT intent_id,review_id,predecessor,review_json FROM review_records WHERE review_id=?";
const FIND_BOUND: &str = "SELECT intent_id,review_id,predecessor,review_json FROM review_records WHERE intent_id=? AND review_id=?";
const FIND_SUCCESSOR: &str = "SELECT intent_id,review_id,predecessor,review_json FROM review_records WHERE intent_id=? AND predecessor=?";
const FIND_WITHDRAWAL: &str = "SELECT e.sequence,e.identity_json,e.basis_json,e.status FROM reliance_events e JOIN review_records r ON e.review_id=r.review_id WHERE r.intent_id=? AND r.review_id=?";
const FIND_EVENT: &str = "SELECT event_kind,envelope_digest,receipt_digest FROM intake_events WHERE intent_id=? AND event_kind='CONFLICT' AND envelope_digest=? AND receipt_digest=?";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SqlValue {
    Null,
    Integer(i64),
    Text(String),
    Blob(Vec<u8>),
}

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

fn pack(param: &SqlValue, frame: &mut String) -> Outcome<()> {
    let size = match param {
        SqlValue::Null => 1,
        SqlValue::Integer(_) => 22,
        SqlValue::Text(s) => s.len().checked_mul(2).and_then(|n| n.checked_add(1)).ok_or_else(storage)?,
        SqlValue::Blob(b) => b.len().checked_mul(2).and_then(|n| n.checked_add(1)).ok_or_else(storage)?,
    };
    if frame.len().checked_add(size).and_then(|n| n.checked_add(2)).is_none_or(|n| n > MAX_FRAME) {
        return Err(storage());
    }
    frame.push('\t');
    match param {
        SqlValue::Null => frame.push('N'),
        SqlValue::Integer(i) => { frame.push('I'); frame.push_str(&i.to_string()); }
        SqlValue::Text(s) => { frame.push('T'); frame.push_str(&hex(s.as_bytes())); }
        SqlValue::Blob(b) => { frame.push('B'); frame.push_str(&hex(b)); }
    }
    Ok(())
}

fn unpack(field: &[u8]) -> Outcome<SqlValue> {
    let (tag, body) = field.split_first().ok_or_else(storage)?;
    match *tag {
        b'N' if body.is_empty() => Ok(SqlValue::Null),
        b'I' => {
            let digits = std::str::from_utf8(body).map_err(|_| storage())?;
            let value = digits.parse::<i64>().map_err(|_| storage())?;
            if value.to_string() != digits { return Err(storage()); }
            Ok(SqlValue::Integer(value))
        }
        b'T' => Ok(SqlValue::Text(String::from_utf8(unhex(body)?).map_err(|_| storage())?)),
        b'B' => Ok(SqlValue::Blob(unhex(body)?)),
        _ => Err(storage()),
    }
}

fn prepare_path(path: &Path) -> Outcome<PathBuf> {
    let path = path.file_name().and_then(|_| path.to_str()).ok_or_else(|| fault(FaultCode::InvalidPath))?;
    let path = Path::new(path);
    match fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.file_type().is_file() => return Err(fault(FaultCode::InvalidPath)),
        Ok(_) => (),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            match OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(path) {
                Ok(_) => (),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => (),
                Err(_) => return Err(fault(FaultCode::Io)),
            }
        }
        Err(_) => return Err(fault(FaultCode::Io)),
    }
    let metadata = fs::symlink_metadata(path).map_err(|_| fault(FaultCode::Io))?;
    if !metadata.file_type().is_file() { return Err(fault(FaultCode::InvalidPath)); }
    path.canonicalize().map_err(|_| fault(FaultCode::Io))
}

/// One private pipe and one SQLite connection for the lifetime of a transaction.
/// SQL supplied to this adapter is an application constant. Values travel separately.
pub struct SqliteSession {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
}

impl SqliteSession {
    pub fn open(path: &Path) -> Outcome<Self> {
        let canonical = prepare_path(path)?;
        Self::spawn(canonical.as_os_str())
    }

    fn spawn(db_path: &OsStr) -> Outcome<Self> {
        let mut child = Command::new("/usr/bin/python3")
            .args(["-I", "-S", "-u", "-B", "-c", SESSION_PROGRAM])
            .arg(db_path)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| fault(FaultCode::Io))?;
        let Some(input) = child.stdin.take() else {
            let _ = child.kill(); let _ = child.wait(); return Err(fault(FaultCode::Io));
        };
        let Some(output) = child.stdout.take() else {
            let _ = child.kill(); let _ = child.wait(); return Err(fault(FaultCode::Io));
        };
        Ok(Self { child, input: Some(input), output: BufReader::new(output) })
    }

    pub fn execute(&mut self, sql: &str, params: &[SqlValue]) -> Outcome<Vec<Vec<SqlValue>>> {
        self.request("SQL", sql, params)
    }

    pub fn migrate(&mut self, script: &str) -> Outcome<()> {
        empty(self.request("MIGRATE", script, &[])?)
    }

    fn request(&mut self, command: &str, sql: &str, params: &[SqlValue]) -> Outcome<Vec<Vec<SqlValue>>> {
        let mut frame = command.to_owned();
        pack(&text(sql), &mut frame)?;
        for param in params { pack(param, &mut frame)?; }
        frame.push('\n');
        let Some(stdin) = self.input.as_mut() else { return Err(storage()); };
        if stdin.write_all(frame.as_bytes()).and_then(|_| stdin.flush()).is_err() {
            self.stop();
            return Err(storage());
        }
        self.reply()
    }

    fn reply(&mut self) -> Outcome<Vec<Vec<SqlValue>>> {
        let mut budget = MAX_FRAME;
        let mut line = Vec::new();
        let mut rows = Vec::new();
        loop {
            line.clear();
            let count = (&mut self.output).take(budget as u64)
                .read_until(b'\n', &mut line).unwrap_or_default();
            if count == 0 || !line.ends_with(b"\n") {
                self.stop();
                return Err(storage());
            }
            budget -= count;
            let bytes = &line[..count - 1];
            match bytes {
                b"END" => return Ok(rows),
                b"BUSY" => return Err(fault(FaultCode::Busy)),
                b"ERR" => return Err(storage()),
                _ => {
                    let Some(payload) = bytes.strip_prefix(b"ROW\t") else {
                        self.stop(); return Err(storage());
                    };
                    let parsed = payload.split(|b| *b == b'\t').map(unpack).collect::<Outcome<Vec<_>>>();
                    match parsed {
                        Ok(row) => rows.push(row),
                        Err(err) => { self.stop(); return Err(err); }
                    }
                }
            }
        }
    }

    fn stop(&mut self) {
        self.input.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for SqliteSession {
    fn drop(&mut self) {
        if self.input.take().is_some() {
            // End of input lets the fixed worker close its connection and roll back.
            let _ = self.child.wait();
        }
    }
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

fn classify(session: &mut SqliteSession, expected: &[Vec<SqlValue>]) -> Outcome<SchemaState> {
    empty(session.execute("BEGIN", &[])?)?;
    let result = (|| {
        let application = session.execute("PRAGMA application_id", &[])?;
        let version = session.execute("PRAGMA user_version", &[])?;
        let schema = session.execute(SCHEMA, &[])?;
        if schema.is_empty() && application == [vec![SqlValue::Integer(0)]]
            && version == [vec![SqlValue::Integer(0)]]
        {
            return Ok(SchemaState::Fresh);
        }
        if application != [vec![SqlValue::Integer(1_398_361_682)]]
            || version != [vec![SqlValue::Integer(1)]] || schema != expected
        {
            return Err(storage());
        }
        expect_rows(session, "PRAGMA integrity_check", &[vec![text("ok")]])?;
        empty(session.execute("PRAGMA foreign_key_check", &[])?)?;
        Ok(SchemaState::Compatible)
    })();
    let rollback = session.execute("ROLLBACK", &[]).and_then(empty);
    result.and_then(|state| { rollback?; Ok(state) })
}

struct Store { path: PathBuf }

impl Store {
    fn open(path: &Path) -> Outcome<Self> {
        let path = prepare_path(path)?;
        let mut expected = SqliteSession::spawn(OsStr::new(":memory:"))?;
        expected.migrate(MIGRATION)?;
        let expected = expected.execute(SCHEMA, &[])?;
        let mut session = SqliteSession::open(&path)?;
        if classify(&mut session, &expected)? == SchemaState::Fresh {
            let migrate = session.migrate(MIGRATION);
            // Re-open even on a failed delivery; another process may have initialized it.
            drop(session);
            session = SqliteSession::open(&path)?;
            if !matches!(classify(&mut session, &expected), Ok(SchemaState::Compatible)) {
                migrate?;
                return Err(storage());
            }
        }
        expect_rows(&mut session, "PRAGMA journal_mode=WAL", &[vec![text("wal")]])?;
        expect_rows(&mut session, "PRAGMA synchronous", &[vec![SqlValue::Integer(2)]])?;
        expect_rows(&mut session, "PRAGMA foreign_keys", &[vec![SqlValue::Integer(1)]])?;
        expect_rows(&mut session, "PRAGMA busy_timeout", &[vec![SqlValue::Integer(10_000)]])?;
        Ok(Self { path })
    }
}

struct Readback {
    sql: &'static str,
    parameters: Vec<SqlValue>,
    row: Vec<SqlValue>,
}

struct Transaction {
    path: PathBuf,
    session: Option<SqliteSession>,
    writes: Vec<Readback>,
}

impl RecipientStore for Store {
    fn begin(&mut self) -> Outcome<Box<dyn RecipientTx + '_>> {
        let mut session = SqliteSession::open(&self.path)?;
        empty(session.execute("BEGIN IMMEDIATE", &[])?)?;
        Ok(Box::new(Transaction { path: self.path.clone(), session: Some(session), writes: Vec::new() }))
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
        if intent_row(&durable)? != intent_row(offered)? { return Err(identity()); }
        Ok(durable)
    }

    fn stored_ack(&mut self, intent: &Intent) -> Outcome<Option<Ack>> {
        single(self.query(FIND_ACK, &[text(intent.id.as_str())])?)?.map(|row| {
            let [SqlValue::Text(id), SqlValue::Blob(encoded)] = row.as_slice() else { return Err(storage()); };
            let ack = checked::<Ack>(encoded)?;
            if ack_id(&ack, intent).map_err(|_| storage())? != *id { return Err(storage()); }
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

fn intent_id(subject: &NativeRef) -> String {
    format!("intent-{}", hex(&WireV1::digest_checked_wire(subject).sha256))
}

fn digest_as_text(value: &Digest) -> Outcome<SqlValue> {
    if !matches!(value.profile, DigestProfile::Wire) { return Err(identity()); }
    Ok(SqlValue::Text(hex(&value.sha256)))
}

fn digest_from_text(value: &str) -> Outcome<Digest> {
    let sha256 = unhex(value.as_bytes())?.try_into().map_err(|_| storage())?;
    Ok(Digest { profile: DigestProfile::Wire, sha256 })
}

fn intent_row(intent: &Intent) -> Outcome<Vec<SqlValue>> {
    if intent.id.as_str() != intent_id(&intent.key) { return Err(identity()); }
    let state = match intent.state {
        IntakeState::Received => "RECEIVED",
        IntakeState::Pending => "PENDING",
        _ => return Err(invalid_transition()),
    };
    Ok(vec![
        text(intent.id.as_str()), blob(intent.key.canonical_wire_bytes()),
        digest_as_text(&intent.envelope_digest)?, digest_as_text(&intent.inputs.bundle)?,
        digest_as_text(&intent.inputs.expected)?, digest_as_text(&intent.inputs.policy)?,
        intent.inputs.trust.as_ref().map(digest_as_text).transpose()?.unwrap_or(SqlValue::Null),
        text(intent.inputs.verifier.as_str()), text(intent.inputs.at.as_str()),
        digest_as_text(&intent.receipt_digest)?, text(state),
    ])
}

fn stored_intent(row: &[SqlValue]) -> Outcome<Intent> {
    use SqlValue::{Blob, Text};
    let [Text(id), Blob(subject), Text(envelope), Text(bundle), Text(expected), Text(policy), trust,
         Text(verifier), Text(at), Text(receipt), Text(state)] = row else { return Err(storage()); };
    let key = checked::<NativeRef>(subject)?;
    if *id != intent_id(&key) { return Err(storage()); }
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

fn ack_id(ack: &Ack, intent: &Intent) -> Outcome<String> {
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
        single(self.query(FIND_INTENT, &[blob(subject.canonical_wire_bytes())])?)?
            .map(|row| stored_intent(&row)).transpose()
    }

    fn find_ack(&mut self, intent: &Intent) -> Outcome<Option<Ack>> {
        let durable = self.require_intent(intent)?;
        self.stored_ack(&durable)
    }

    fn append_intent(&mut self, intent: &Intent) -> Outcome<SameKey<Intent>> {
        let desired = intent_row(intent)?;
        if let Some(existing) = self.find_intent(&intent.key)? {
            if intent_row(&existing)?[..10] == desired[..10] { return Ok(SameKey::Existing(existing)); }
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
        Ok(SameKey::Created(stored_intent(&desired)?))
    }

    fn append_ack(&mut self, intent: &Intent, ack: &Ack) -> Outcome<Ack> {
        let durable = self.require_intent(intent)?;
        let id = ack_id(ack, &durable)?;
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
        let body = WireV1::parse_strict(review.canonical_wire_bytes(), &limits())?;
        let digest = field(&body, "receipt_digest").ok_or_else(identity)?;
        let value = field_text(digest, "hex").ok_or_else(identity)?;
        let rows = self.query("SELECT key_json FROM intake_intents WHERE receipt_digest=? LIMIT 2", &[text(value)])?;
        let key = match rows.as_slice() {
            [] => return Err(missing()),
            [row] => match row.as_slice() {
                [SqlValue::Blob(key)] => checked::<NativeRef>(key)?,
                _ => return Err(storage()),
            },
            _ => return Err(identity()),
        };
        self.append_bound_disposition(&key, review)
    }

    fn append_bound_disposition(&mut self, subject: &NativeRef, review: &Review) -> Outcome<()> {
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
    fn open(path: &Path) -> Outcome<Box<dyn RecipientStore>> { Ok(Box::new(Store::open(path)?)) }
    fn begin(store: &mut dyn RecipientStore) -> Outcome<Box<dyn RecipientTx + '_>> { store.begin() }
    fn commit(tx: Box<dyn RecipientTx + '_>) -> Outcome<()> { tx.commit() }
    fn rollback(tx: Box<dyn RecipientTx + '_>) -> Outcome<()> { tx.rollback() }
    fn append_intent(tx: &mut dyn RecipientTx, intent: &Intent) -> Outcome<SameKey<Intent>> { tx.append_intent(intent) }
    fn append_ack(tx: &mut dyn RecipientTx, intent: &Intent, ack: &Ack) -> Outcome<Ack> { tx.append_ack(intent, ack) }
    fn append_disposition(tx: &mut dyn RecipientTx, review: &Review) -> Outcome<()> { tx.append_disposition(review) }
}
