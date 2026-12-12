use std::collections::BTreeMap;
use std::path::Path;

use syneqis_kernel::RawDigest;
use syneqis_storage::records::{ImportRecord, RecordStore, StoredRecord};
use syneqis_wire::{
    Api43BE90E95A9E, ApiC3938B54D1E7, CliReply, Digest, DigestProfile, FaultCode,
    FromCheckedWire, NativeRef, Outcome, Value, WireRead, WireV1,
};

use super::{
    database_sidecars, digest_value, distinct_paths, fault, flag_values, limits, read_input,
    success,
};

pub(super) fn import(args: &[String]) -> Outcome<CliReply> {
    let flags = flag_values(args, &["--db", "--identity", "--payload"])?;
    let db = Path::new(flags["--db"]);
    let identity_path = Path::new(flags["--identity"]);
    let payload_path = Path::new(flags["--payload"]);
    let [wal, shm, journal] = database_sidecars(db);
    distinct_paths(&[db, &wal, &shm, &journal, identity_path, payload_path])?;
    let bounds = limits();
    let reference = read_input(identity_path, bounds.object_bytes)?;
    NativeRef::try_from_wire(&reference, &bounds)?;
    let payload = read_input(payload_path, bounds.object_bytes)?;
    let counts = RecordStore::open(db)?.import(
        &[ImportRecord {
            reference: &reference,
            payload: &payload,
        }],
        &bounds,
    )?;
    success(Value::Object(BTreeMap::from([
        ("inserted".into(), Value::Integer(counts.inserted as i64)),
        ("existing".into(), Value::Integer(counts.existing as i64)),
    ])))
}

pub(super) fn inspect(args: &[String]) -> Outcome<CliReply> {
    let flags = flag_values(args, &["--db", "--identity"])?;
    let db = Path::new(flags["--db"]);
    let identity_path = Path::new(flags["--identity"]);
    let [wal, shm, journal] = database_sidecars(db);
    distinct_paths(&[db, &wal, &shm, &journal, identity_path])?;
    let bounds = limits();
    let selector =
        NativeRef::try_from_wire(&read_input(identity_path, bounds.object_bytes)?, &bounds)?;
    let stored = RecordStore::open_existing(db)?
        .get(&selector)?
        .ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
    success(metadata(&stored)?)
}

fn metadata(stored: &StoredRecord) -> Outcome<Value> {
    let bounds = limits();
    Ok(Value::Object(BTreeMap::from([
        ("position".into(), Value::Integer(stored.position)),
        (
            "source_ref".into(),
            WireV1::parse_strict(&stored.reference, &bounds)?,
        ),
        (
            "reference_digest".into(),
            digest_value(&WireV1::digest_bytes(&stored.reference)),
        ),
        (
            "payload_digest".into(),
            digest_value(&WireV1::digest_bytes(&stored.payload)),
        ),
        (
            "payload_bytes".into(),
            Value::Integer(stored.payload.len() as i64),
        ),
    ])))
}

pub(super) fn checkpoint(args: &[String]) -> Outcome<CliReply> {
    let flags = flag_values(args, &["--db"])?;
    let database = Path::new(flags["--db"]);
    let [wal, shm, journal] = database_sidecars(database);
    distinct_paths(&[database, &wal, &shm, &journal])?;
    let checkpoint = RecordStore::open_existing(database)?.checkpoint_all()?;
    success(Value::Object(BTreeMap::from([
        ("rows".into(), Value::Integer(checkpoint.len() as i64)),
        (
            "checkpoint_digest".into(),
            digest_value(&Digest {
                profile: DigestProfile::Raw,
                sha256: *checkpoint.digest().as_bytes(),
            }),
        ),
    ])))
}

pub(super) fn restore(args: &[String]) -> Outcome<CliReply> {
    let flags = flag_values(args, &["--db", "--source", "--checkpoint-sha256"])?;
    let destination = Path::new(flags["--db"]);
    let source = Path::new(flags["--source"]);
    let [destination_wal, destination_shm, destination_journal] = database_sidecars(destination);
    let [source_wal, source_shm, source_journal] = database_sidecars(source);
    distinct_paths(&[
        destination,
        &destination_wal,
        &destination_shm,
        &destination_journal,
        source,
        &source_wal,
        &source_shm,
        &source_journal,
    ])?;
    let expected = RawDigest::from_hex(flags["--checkpoint-sha256"])?;
    let checkpoint = RecordStore::open_existing(source)?.checkpoint_all()?;
    if checkpoint.digest() != expected {
        return Err(fault(FaultCode::Identity));
    }
    let counts = RecordStore::open(destination)?.restore_checkpoint(&checkpoint, &expected)?;
    success(Value::Object(BTreeMap::from([
        ("inserted".into(), Value::Integer(counts.inserted as i64)),
        ("existing".into(), Value::Integer(counts.existing as i64)),
    ])))
}

/// Read canonical selectors in request order from one independently pinned cut.
/// The complete cut is validated even if the request selects only one record.
pub(super) fn inspect_batch(args: &[String]) -> Outcome<CliReply> {
    let flags = flag_values(args, &["--db", "--identities", "--checkpoint-sha256"])?;
    let db = Path::new(flags["--db"]);
    let selectors = Path::new(flags["--identities"]);
    let [wal, shm, journal] = database_sidecars(db);
    distinct_paths(&[db, &wal, &shm, &journal, selectors])?;
    let expected = RawDigest::from_hex(flags["--checkpoint-sha256"])?;
    let bounds = limits();
    let raw = read_input(selectors, bounds.object_bytes)?;
    let Value::Array(requested) = WireV1::parse_strict(&raw, &bounds)? else {
        return Err(fault(FaultCode::Shape));
    };
    if !(1..=128).contains(&requested.len()) {
        return Err(fault(FaultCode::Limit));
    }
    let mut index = BTreeMap::new();
    for (offset, selector) in requested.iter().enumerate() {
        let key = WireV1::canonical_wire(selector, &bounds)?;
        NativeRef::try_from_wire(&key, &bounds)?;
        if index.insert(key, offset).is_some() {
            return Err(fault(FaultCode::Conflict));
        }
    }
    let cut = RecordStore::open_existing(db)?.checkpoint_all()?;
    if cut.digest() != expected {
        return Err(fault(FaultCode::Identity));
    }
    let mut result = Vec::with_capacity(requested.len());
    result.resize_with(requested.len(), || Value::Null);
    for record in cut.records() {
        // Match the same six-field key as RecordStore::get. Metadata must
        // still commit to the original bytes retained by the importer.
        let identity = NativeRef::try_from_wire(&record.reference, &bounds)?;
        if let Some(offset) = index.remove(identity.canonical_wire_bytes()) {
            result[offset] = metadata(record)?;
        }
    }
    if !index.is_empty() {
        return Err(fault(FaultCode::MissingPrerequisite));
    }
    success(Value::Object(BTreeMap::from([
        ("records".into(), Value::Array(result)),
        (
            "checkpoint_digest".into(),
            digest_value(&Digest {
                profile: DigestProfile::Raw,
                sha256: *expected.as_bytes(),
            }),
        ),
    ])))
}
