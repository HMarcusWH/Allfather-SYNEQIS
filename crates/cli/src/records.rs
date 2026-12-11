use std::collections::BTreeMap;
use std::path::Path;

use syneqis_kernel::RawDigest;
use syneqis_storage::records::{ImportRecord, RecordStore};
use syneqis_wire::{
    Api43BE90E95A9E, ApiC3938B54D1E7, CliReply, Digest, DigestProfile, FaultCode,
    FromCheckedWire, NativeRef, Outcome, Value, WireV1,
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
    success(Value::Object(BTreeMap::from([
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
    let checkpoint = RecordStore::open_existing(database)?.checkpoint(&limits())?;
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
    let checkpoint = RecordStore::open_existing(source)?.checkpoint(&limits())?;
    if checkpoint.digest() != expected {
        return Err(fault(FaultCode::Identity));
    }
    let counts = RecordStore::open(destination)?.restore_checkpoint(&checkpoint, &expected)?;
    success(Value::Object(BTreeMap::from([
        ("inserted".into(), Value::Integer(counts.inserted as i64)),
        ("existing".into(), Value::Integer(counts.existing as i64)),
    ])))
}
