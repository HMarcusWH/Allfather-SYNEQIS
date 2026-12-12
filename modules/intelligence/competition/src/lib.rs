//! Owner-custodied competition observations and evidence-bound briefing input.
#![forbid(unsafe_code)]

mod model;

use std::path::Path;

pub use model::{hex, observation_bytes, Briefing, CaptureInput};
use model::{briefing, fault, scope_bytes, Observation, MAX_BYTES};
use syneqis_kernel::{ProductScope, RawDigest, Timestamp, ValidatedText, WireRead};
use syneqis_storage::{SqlValue, SqliteSession};
use syneqis_wire::{FaultCode, Outcome};

const APP_ID: i64 = 0x53594e43;
const SCHEMA: &[(&str, &str)] = &[
    ("competition_observations", "CREATE TABLE competition_observations (
        position INTEGER PRIMARY KEY,
        stream BLOB NOT NULL CHECK(length(stream)=32),
        source_ref BLOB NOT NULL UNIQUE CHECK(length(source_ref) BETWEEN 1 AND 16384),
        capture BLOB NOT NULL UNIQUE CHECK(length(capture)=32),
        capture_receipt BLOB NOT NULL CHECK(length(capture_receipt) BETWEEN 1 AND 16384),
        payload BLOB NOT NULL CHECK(length(payload) BETWEEN 1 AND 16384),
        predecessor BLOB UNIQUE REFERENCES competition_observations(capture),
        signal BLOB UNIQUE CHECK(length(signal)=32),
        content BLOB CHECK(length(content) BETWEEN 1 AND 16384),
        CHECK((signal IS NULL)=(content IS NULL)),
        CHECK(signal IS NULL OR predecessor IS NOT NULL)) STRICT"),
    ("competition_observations_no_delete", "CREATE TRIGGER competition_observations_no_delete
        BEFORE DELETE ON competition_observations BEGIN SELECT RAISE(ABORT,'immutable observation'); END"),
    ("competition_observations_no_update", "CREATE TRIGGER competition_observations_no_update
        BEFORE UPDATE ON competition_observations BEGIN SELECT RAISE(ABORT,'immutable observation'); END"),
    ("competition_scope", "CREATE TABLE competition_scope (
        id INTEGER PRIMARY KEY CHECK(id=1), body BLOB NOT NULL CHECK(length(body) BETWEEN 1 AND 16384)) STRICT"),
    ("competition_scope_no_delete", "CREATE TRIGGER competition_scope_no_delete
        BEFORE DELETE ON competition_scope BEGIN SELECT RAISE(ABORT,'immutable scope'); END"),
    ("competition_scope_no_update", "CREATE TRIGGER competition_scope_no_update
        BEFORE UPDATE ON competition_scope BEGIN SELECT RAISE(ABORT,'immutable scope'); END"),
    ("competition_stream_head", "CREATE INDEX competition_stream_head
        ON competition_observations(stream,position DESC)"),
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObservationReceipt {
    pub capture: RawDigest,
    pub predecessor: Option<RawDigest>,
    pub signal: Option<RawDigest>,
}

#[derive(Debug, Eq, PartialEq)]
#[must_use]
pub enum ObservationResult {
    Recorded(ObservationReceipt),
    Replayed(ObservationReceipt),
    RepeatedSource(ObservationReceipt),
}

struct Row {
    observation: Observation,
    payload: Vec<u8>,
    receipt: Vec<u8>,
    predecessor: Option<RawDigest>,
    signal: Option<RawDigest>,
    content: Option<Vec<u8>>,
}

impl Row {
    fn receipt(&self) -> ObservationReceipt {
        ObservationReceipt {
            capture: self.observation.capture,
            predecessor: self.predecessor,
            signal: self.signal,
        }
    }
}

/// One local store for an already provisioned product workspace.
pub struct CompetitionStore {
    db: SqliteSession,
    scope: ProductScope,
}

fn storage() -> syneqis_wire::Fault {
    fault(FaultCode::Storage)
}

fn conflict() -> syneqis_wire::Fault {
    fault(FaultCode::Conflict)
}

fn blob(bytes: &[u8]) -> SqlValue {
    SqlValue::Blob(bytes.to_vec())
}

fn hash(value: &RawDigest) -> SqlValue {
    blob(value.as_bytes())
}

fn digest(bytes: &[u8]) -> Outcome<RawDigest> {
    let bytes = <[u8; 32]>::try_from(bytes).map_err(|_| storage())?;
    let value = bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    RawDigest::from_hex(&value)
}

fn transaction<T>(
    db: &mut SqliteSession,
    begin: &str,
    action: impl FnOnce(&mut SqliteSession) -> Outcome<T>,
) -> Outcome<T> {
    db.execute(begin, &[])?;
    let result = action(db).and_then(|value| {
        db.execute("COMMIT", &[])?;
        Ok(value)
    });
    if result.is_err() {
        db.execute("ROLLBACK", &[])?;
    }
    result
}

fn one_integer(db: &mut SqliteSession, query: &str) -> Outcome<i64> {
    let rows = db.execute(query, &[])?;
    match rows.as_slice() {
        [row] => match row.as_slice() {
            [SqlValue::Integer(value)] => Ok(*value),
            _ => Err(storage()),
        },
        _ => Err(storage()),
    }
}

fn admit(db: &mut SqliteSession, scope: &[u8], initialize: bool) -> Outcome<()> {
    let app = one_integer(db, "PRAGMA application_id")?;
    let version = one_integer(db, "PRAGMA user_version")?;
    let schema = db.execute(
        "SELECT name,substr(sql,1,4096) FROM sqlite_schema WHERE substr(name,1,7) != 'sqlite_'
         ORDER BY name LIMIT ?",
        &[SqlValue::Integer(SCHEMA.len() as i64 + 1)],
    )?;
    if initialize && app == 0 && version == 0 && schema.is_empty() {
        for (_, sql) in SCHEMA {
            db.execute(sql, &[])?;
        }
        db.execute("INSERT INTO competition_scope(id,body) VALUES(1,?)", &[blob(scope)])?;
        db.execute("PRAGMA application_id=0x53594e43", &[])?;
        db.execute("PRAGMA user_version=1", &[])?;
        return Ok(());
    }
    if (app, version) != (APP_ID, 1) {
        return Err(fault(FaultCode::Unsupported));
    }
    let expected = SCHEMA.iter().map(|(name, sql)| {
        vec![SqlValue::Text((*name).into()), SqlValue::Text((*sql).into())]
    }).collect::<Vec<_>>();
    if schema != expected {
        return Err(storage());
    }
    let binding = db.execute("SELECT id,body FROM competition_scope", &[])?;
    if binding != [vec![SqlValue::Integer(1), blob(scope)]] {
        return Err(fault(FaultCode::Scope));
    }
    Ok(())
}

enum Lookup<'a> {
    Capture(&'a RawDigest),
    Reference(&'a [u8]),
    Head(&'a RawDigest),
    Signal(&'a RawDigest),
}

fn read(db: &mut SqliteSession, scope: &ProductScope, lookup: Lookup<'_>) -> Outcome<Option<Row>> {
    let (condition, param) = match lookup {
        Lookup::Capture(pin) => ("WHERE capture=?1", hash(pin)),
        Lookup::Reference(key) => ("WHERE source_ref=?1", blob(key)),
        Lookup::Head(stream) => ("WHERE stream=?1 ORDER BY position DESC LIMIT 1", hash(stream)),
        Lookup::Signal(pin) => ("WHERE signal=?1", hash(pin)),
    };
    let sql = format!(
        "SELECT stream,source_ref,capture,capture_receipt,payload,predecessor,signal,content
         FROM competition_observations {condition}"
    );
    let rows = db.execute(&sql, &[param])?;
    if rows.is_empty() {
        return Ok(None);
    }
    let [row] = rows.as_slice() else { return Err(storage()); };
    let [SqlValue::Blob(stream), SqlValue::Blob(reference), SqlValue::Blob(capture),
        SqlValue::Blob(receipt), SqlValue::Blob(payload), predecessor, signal, content] = row.as_slice()
    else {
        return Err(storage());
    };
    let capture = digest(capture)?;
    let observation = Observation::checked(scope, CaptureInput {
        receipt, expected_capture: &capture, payload,
    }).map_err(|_| storage())?;
    if observation.stream()?.as_bytes() != stream.as_slice()
        || observation.reference.canonical_wire_bytes() != reference
    {
        return Err(storage());
    }
    let predecessor = match predecessor {
        SqlValue::Null => None,
        SqlValue::Blob(pin) => Some(digest(pin)?),
        _ => return Err(storage()),
    };
    let (signal, content) = match (signal, content) {
        (SqlValue::Null, SqlValue::Null) => (None, None),
        (SqlValue::Blob(pin), SqlValue::Blob(content)) if content.len() <= MAX_BYTES => {
            let signal = digest(pin)?;
            if RawDigest::of(content) != signal || predecessor.is_none() {
                return Err(storage());
            }
            (Some(signal), Some(content.clone()))
        }
        _ => return Err(storage()),
    };
    Ok(Some(Row {
        observation,
        payload: payload.clone(),
        receipt: receipt.clone(),
        predecessor,
        signal,
        content,
    }))
}

impl CompetitionStore {
    pub fn open(path: &Path, scope: ProductScope) -> Outcome<Self> {
        let scope_wire = scope_bytes(&scope)?;
        let mut db = SqliteSession::open(path)?;
        transaction(&mut db, "BEGIN IMMEDIATE", |db| admit(db, &scope_wire, true))?;
        Ok(Self { db, scope })
    }

    /// Validate an existing bound store without creating or changing it.
    pub fn open_read_only(path: &Path, scope: ProductScope) -> Outcome<Self> {
        let scope_wire = scope_bytes(&scope)?;
        let mut db = SqliteSession::open_read_only(path)?;
        transaction(&mut db, "BEGIN", |db| admit(db, &scope_wire, false))?;
        Ok(Self { db, scope })
    }

    /// Accept a capture against the recorded stream head. An exact historical
    /// retry names the predecessor from its original submission.
    pub fn observe(
        &mut self,
        input: CaptureInput<'_>,
        expected_previous: Option<&RawDigest>,
    ) -> Outcome<ObservationResult> {
        let observation = Observation::checked(&self.scope, input)?;
        transaction(&mut self.db, "BEGIN IMMEDIATE", |db| {
            observe(db, &self.scope, input, expected_previous, observation)
        })
    }

    /// Recover and independently recompute the evidence-bound N04 briefing input.
    pub fn briefing(&mut self, signal: &RawDigest) -> Outcome<Option<Briefing>> {
        self.read_briefing(signal, None).map(|result| result.map(|(report, _)| report))
    }

    /// Recompute the immutable historical signal and observe its stream head
    /// in the same read transaction. Use an authenticated evaluation time.
    pub fn briefing_at(
        &mut self, signal: &RawDigest, at: &str,
    ) -> Outcome<Option<(Briefing, Option<&'static str>)>> {
        Timestamp::try_from_text(at)?;
        self.read_briefing(signal, Some(at))
    }

    fn read_briefing(
        &mut self, signal: &RawDigest, at: Option<&str>,
    ) -> Outcome<Option<(Briefing, Option<&'static str>)>> {
        transaction(&mut self.db, "BEGIN", |db| {
            let Some(current) = read(db, &self.scope, Lookup::Signal(signal))? else {
                return Ok(None);
            };
            let predecessor = current.predecessor.ok_or_else(storage)?;
            let before = read(db, &self.scope, Lookup::Capture(&predecessor))?
                .ok_or_else(storage)?;
            if current.observation.stream()? != before.observation.stream()?
                || !current.observation.follows(&before.observation)
            {
                return Err(storage());
            }
            if at.is_some_and(|time| current.observation.observed_at.as_str() > time) {
                return Err(fault(FaultCode::InconsistentCut));
            }
            let capture = current.observation.capture;
            let stream = current.observation.stream()?;
            let report = briefing(&self.scope, before.observation, current.observation)?
                .ok_or_else(storage)?;
            if report.digest() != *signal || Some(report.content()) != current.content.as_deref() {
                return Err(storage());
            }
            let status = if let (Some(at), Some(expires)) = (at, report.expires.as_deref()) {
                let latest = read(db, &self.scope, Lookup::Head(&stream))?.ok_or_else(storage)?;
                Some(if at >= expires {
                    "HISTORICAL_ONLY_EXPIRED"
                } else if latest.observation.capture != capture {
                    "SUPERSEDED_REVIEW_REQUIRED"
                } else {
                    "CURRENT_LOCAL_REVIEW_ONLY"
                })
            } else {
                None
            };
            Ok(Some((report, status)))
        })
    }
}

fn observe(
    db: &mut SqliteSession,
    scope: &ProductScope,
    input: CaptureInput<'_>,
    expected_previous: Option<&RawDigest>,
    observation: Observation,
) -> Outcome<ObservationResult> {
    if let Some(existing) = read(db, scope, Lookup::Capture(input.expected_capture))? {
        if existing.receipt != input.receipt || existing.payload != input.payload
            || existing.predecessor.as_ref() != expected_previous
        {
            return Err(conflict());
        }
        return Ok(ObservationResult::Replayed(existing.receipt()));
    }
    let reference = observation.reference.canonical_wire_bytes().to_vec();
    if let Some(source) = read(db, scope, Lookup::Reference(&reference))? {
        if source.payload != input.payload || source.observation.source_position != observation.source_position
            || observation.predecessor_request.is_some()
        {
            return Err(conflict());
        }
        return Ok(ObservationResult::RepeatedSource(source.receipt()));
    }
    let stream = observation.stream()?;
    let capture = observation.capture;
    let previous = read(db, scope, Lookup::Head(&stream))?;
    if previous.as_ref().map(|row| &row.observation.capture) != expected_previous {
        return Err(conflict());
    }
    let report = match previous {
        None if observation.predecessor_request.is_none() => None,
        Some(row) if observation.follows(&row.observation) => {
            briefing(scope, row.observation, observation)?
        }
        _ => return Err(fault(FaultCode::InvalidTransition)),
    };
    let signal = report.as_ref().map(Briefing::digest);
    db.execute(
        "INSERT INTO competition_observations
         (stream,source_ref,capture,capture_receipt,payload,predecessor,signal,content)
         VALUES(?,?,?,?,?,?,?,?)",
        &[hash(&stream),blob(&reference),hash(&capture),blob(input.receipt),blob(input.payload),
          expected_previous.map_or(SqlValue::Null, hash),
          signal.as_ref().map_or(SqlValue::Null, hash),
          report.as_ref().map_or(SqlValue::Null, |value| blob(value.content()))],
    )?;
    Ok(ObservationResult::Recorded(ObservationReceipt {
        capture, predecessor: expected_previous.copied(), signal,
    }))
}
