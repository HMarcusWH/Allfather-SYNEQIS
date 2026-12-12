//! Ordered import of immutable versioned native references and opaque payloads.
//! A replay is an exact match only when both original byte sequences agree.
//! A second spelling of the same six-field identity conflicts even if its
//! canonical wire bytes are identical, so the original evidence stays observable.

mod checkpoint;

pub use checkpoint::RecordCheckpoint;

use std::path::Path;

use crate::{fault, storage, SqlValue, SqliteSession};
use syneqis_kernel::{FromCheckedWire, NativeRef, RawDigest, WireRead};
use syneqis_wire::{ApiD8370A14211C, FaultCode, Limits, Outcome, WireV1};

// SYNR identifies this dedicated SQLite store. The D0 producer, recipient,
// and unrelated databases retain their own ownership and schema versions.
const APP_ID: i64 = 0x53594e52;
const SCHEMA: &str = "CREATE TABLE native_revisions (
    position INTEGER PRIMARY KEY CHECK(position > 0),
    identity BLOB NOT NULL UNIQUE,
    original_reference BLOB NOT NULL,
    reference_sha256 BLOB NOT NULL CHECK(length(reference_sha256) = 32),
    payload BLOB NOT NULL,
    payload_sha256 BLOB NOT NULL CHECK(length(payload_sha256) = 32)
) STRICT";
const IMMUTABLE_UPDATE: &str = "CREATE TRIGGER native_revisions_no_update BEFORE UPDATE ON native_revisions BEGIN SELECT RAISE(ABORT, 'immutable revision'); END";
const IMMUTABLE_DELETE: &str = "CREATE TRIGGER native_revisions_no_delete BEFORE DELETE ON native_revisions BEGIN SELECT RAISE(ABORT, 'immutable revision'); END";

pub struct ImportRecord<'a> {
    pub reference: &'a [u8],
    pub payload: &'a [u8],
}

#[derive(Debug, Default, Eq, PartialEq)]
pub struct ImportCounts {
    pub inserted: usize,
    pub existing: usize,
}

#[derive(Debug, Eq, PartialEq)]
pub struct StoredRecord {
    pub position: i64,
    pub reference: Vec<u8>,
    pub payload: Vec<u8>,
}

pub struct RecordStore {
    db: SqliteSession,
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
        // A disconnected worker closes its SQLite handle and rolls back. For
        // a live worker, require a clean rollback before reusing its session.
        if db.execute("ROLLBACK", &[]).is_err() {
            db.stop();
        }
    }
    result
}

fn integer(db: &mut SqliteSession, sql: &str) -> Outcome<i64> {
    let rows = db.execute(sql, &[])?;
    match rows.first().map(Vec::as_slice) {
        Some([SqlValue::Integer(n)]) if rows.len() == 1 => Ok(*n),
        _ => Err(storage()),
    }
}

fn admit(db: &mut SqliteSession, allow_create: bool) -> Outcome<()> {
    let owner = integer(db, "PRAGMA application_id")?;
    let version = integer(db, "PRAGMA user_version")?;
    let objects = db.execute(
        "SELECT substr(sql,1,4096) FROM sqlite_schema WHERE substr(name,1,7) != 'sqlite_' ORDER BY name LIMIT 4",
        &[],
    )?;
    if owner == 0 && version == 0 && objects.is_empty() {
        if !allow_create {
            return Err(fault(FaultCode::MissingPrerequisite));
        }
        db.execute(SCHEMA, &[])?;
        db.execute(IMMUTABLE_UPDATE, &[])?;
        db.execute(IMMUTABLE_DELETE, &[])?;
        db.execute("PRAGMA application_id=0x53594e52", &[])?;
        db.execute("PRAGMA user_version=1", &[])?;
        return Ok(());
    }
    if owner != APP_ID || version != 1 {
        return Err(fault(FaultCode::Unsupported));
    }
    let expected = [SCHEMA, IMMUTABLE_DELETE, IMMUTABLE_UPDATE]
        .map(|sql| vec![SqlValue::Text(sql.to_owned())]);
    if objects != expected {
        return Err(storage());
    }
    Ok(())
}

impl RecordStore {
    /// Initialize a dedicated database or reopen the exact versioned schema.
    pub fn open(path: &Path) -> Outcome<Self> {
        let mut db = SqliteSession::open(path)?;
        transaction(&mut db, "BEGIN IMMEDIATE", |db| admit(db, true))?;
        Ok(Self { db })
    }

    /// Inspect a pre-existing record store using a read-only SQLite connection.
    pub fn open_existing(path: &Path) -> Outcome<Self> {
        let mut db = SqliteSession::open_read_only(path)?;
        transaction(&mut db, "BEGIN", |db| admit(db, false))?;
        Ok(Self { db })
    }

    /// Import in the caller's historical order. Any invalid input or conflicting
    /// replay rolls back every insertion in this batch. Positions are local
    /// import positions; a native version remains opaque and is never re-sorted.
    pub fn import(
        &mut self,
        records: &[ImportRecord<'_>],
        limits: &Limits,
    ) -> Outcome<ImportCounts> {
        WireV1::validate_limits(limits, &Limits::hard())?;
        if records.len() > limits.members as usize {
            return Err(fault(FaultCode::Limit));
        }
        let mut remaining = limits.bundle_bytes;
        for record in records {
            for bytes in [record.reference, record.payload] {
                let len = bytes.len() as u64;
                if len > limits.object_bytes || len > remaining {
                    return Err(fault(FaultCode::Limit));
                }
                remaining -= len;
            }
        }
        transaction(&mut self.db, "BEGIN IMMEDIATE", |db| {
            let mut counts = ImportCounts::default();
            let mut available = None;
            for record in records {
                let key = NativeRef::try_from_wire(record.reference, limits)?;
                if let Some(existing) = get(db, &key)? {
                    if existing.reference != record.reference || existing.payload != record.payload
                    {
                        return Err(fault(FaultCode::Conflict));
                    }
                    counts.existing += 1;
                } else {
                    // Charge only new revisions under the writer lock. An
                    // exact retry remains possible even at full capacity.
                    if available.is_none() {
                        available = Some(checkpoint::available(db)?);
                    }
                    available.as_mut().ok_or_else(storage)?.take(record)?;
                    insert(db, &key, record.reference, record.payload)?;
                    counts.inserted += 1;
                }
            }
            Ok(counts)
        })
    }

    pub fn get(&mut self, identity: &NativeRef) -> Outcome<Option<StoredRecord>> {
        get(&mut self.db, identity)
    }

    /// Read one revision at a time in local commit/insertion order. Start at zero.
    pub fn next_after(&mut self, position: i64) -> Outcome<Option<StoredRecord>> {
        next_after(&mut self.db, position)
    }
}

fn insert(
    db: &mut SqliteSession,
    key: &NativeRef,
    reference: &[u8],
    payload: &[u8],
) -> Outcome<()> {
    db.execute(
        "INSERT INTO native_revisions (identity, original_reference, reference_sha256, payload, payload_sha256) VALUES (?, ?, ?, ?, ?)",
        &[
            SqlValue::Blob(key.canonical_wire_bytes().to_vec()),
            SqlValue::Blob(reference.to_vec()),
            SqlValue::Blob(RawDigest::of(reference).as_bytes().to_vec()),
            SqlValue::Blob(payload.to_vec()),
            SqlValue::Blob(RawDigest::of(payload).as_bytes().to_vec()),
        ],
    )?;
    Ok(())
}

fn next_after(db: &mut SqliteSession, position: i64) -> Outcome<Option<StoredRecord>> {
    if position < 0 {
        return Err(fault(FaultCode::BadArguments));
    }
    read(
        db,
        "WHERE position > ?1 ORDER BY position LIMIT 1",
        SqlValue::Integer(position),
    )
}

fn get(db: &mut SqliteSession, key: &NativeRef) -> Outcome<Option<StoredRecord>> {
    read(
        db,
        "WHERE identity = ?1",
        SqlValue::Blob(key.canonical_wire_bytes().to_vec()),
    )
}

fn read(db: &mut SqliteSession, predicate: &str, key: SqlValue) -> Outcome<Option<StoredRecord>> {
    let mut records = read_page(db, predicate, key)?;
    if records.len() > 1 {
        return Err(storage());
    }
    Ok(records.pop())
}

// Each row holds at most three one-MiB fields plus hashes. Eight rows
// including hex framing fit the session limit even for maximal payloads.
fn page_after(db: &mut SqliteSession, position: i64) -> Outcome<Vec<StoredRecord>> {
    read_page(
        db,
        "WHERE position > ?1 ORDER BY position LIMIT 8",
        SqlValue::Integer(position),
    )
}

fn read_page(db: &mut SqliteSession, predicate: &str, key: SqlValue) -> Outcome<Vec<StoredRecord>> {
    // Bound every data column in SQLite before it enters the subprocess pipe.
    // SQLite returns NULL for an oversized value, which fails row decoding.
    let hard = Limits::hard();
    let sql = format!(
        "SELECT position,
        CASE WHEN length(identity) <= ?2 THEN identity END,
        CASE WHEN length(original_reference) <= ?2 THEN original_reference END,
        CASE WHEN length(reference_sha256) = 32 THEN reference_sha256 END,
        CASE WHEN length(payload) <= ?2 THEN payload END,
        CASE WHEN length(payload_sha256) = 32 THEN payload_sha256 END
        FROM native_revisions {predicate}"
    );
    let rows = db.execute(&sql, &[key, SqlValue::Integer(hard.object_bytes as i64)])?;
    rows.into_iter().map(decode_row).collect()
}

fn decode_row(row: Vec<SqlValue>) -> Outcome<StoredRecord> {
    let hard = Limits::hard();
    let Ok(
        [SqlValue::Integer(position), SqlValue::Blob(identity), SqlValue::Blob(reference), SqlValue::Blob(reference_hash), SqlValue::Blob(payload), SqlValue::Blob(payload_hash)],
    ) = <[SqlValue; 6]>::try_from(row)
    else {
        return Err(storage());
    };
    let checked = NativeRef::try_from_wire(&reference, &hard).map_err(|_| storage())?;
    if checked.canonical_wire_bytes() != identity
        || position <= 0
        || RawDigest::of(&reference).as_bytes()[..] != reference_hash[..]
        || RawDigest::of(&payload).as_bytes()[..] != payload_hash[..]
    {
        return Err(storage());
    }
    Ok(StoredRecord {
        position,
        reference,
        payload,
    })
}
