//! The local synthetic record sink. The caller owns the open SQLite writer transaction.
//! An effect materializes only from an authenticated consumption entry staged by decision records.
#![forbid(unsafe_code)]
use syneqis_kernel::RawDigest;
use syneqis_storage::{SqlValue, SqliteSession};
use syneqis_wire::{Fault, FaultCode, Outcome};

fn storage() -> Fault {
    Fault {
        code: FaultCode::Storage,
        locus: None,
    }
}

fn pin(digest: &RawDigest) -> SqlValue {
    SqlValue::Blob(digest.as_bytes().to_vec())
}

/// Verify both the persisted payload and its digest against the approved bytes and pin.
pub fn verify_payload(
    payload: &[u8],
    stored_digest: &[u8],
    action: &[u8],
    action_digest: &RawDigest,
) -> Outcome<()> {
    if payload != action
        || stored_digest != action_digest.as_bytes()
        || RawDigest::of(payload) != *action_digest
    {
        return Err(storage());
    }
    Ok(())
}

/// An existing row must still match its original approved action before reporting an idempotent retry.
pub fn has_exact_effect(
    db: &mut SqliteSession,
    request: &RawDigest,
    action: &[u8],
    action_digest: &RawDigest,
) -> Outcome<bool> {
    let rows = db.execute(
        "SELECT payload_digest, CASE WHEN length(payload)=?2 THEN payload END
        FROM record_effects WHERE request_digest=?1",
        &[pin(request), SqlValue::Integer(action.len() as i64)],
    )?;
    match rows.as_slice() {
        [] => Ok(false),
        [row] => match row.as_slice() {
            [SqlValue::Blob(digest), SqlValue::Blob(payload)] => {
                verify_payload(payload, digest, action, action_digest)?;
                Ok(true)
            }
            _ => Err(storage()),
        },
        _ => Err(storage()),
    }
}

/// Materialize the exact request referenced by the staged consumption entry.
/// The records owner appends that entry after current approval checks and records
/// the completed attempt after this call. All three writes commit or roll back together.
pub fn append_from_receipt(
    db: &mut SqliteSession,
    sequence: i64,
    entry_digest: &RawDigest,
    position: i64,
    request: &RawDigest,
    action_digest: &RawDigest,
) -> Outcome<()> {
    let rows = db.execute(
        "INSERT INTO record_effects(request_digest,position,payload,payload_digest)
         SELECT r.request_digest,l.position,r.action,r.action_digest
           FROM record_ledger l JOIN record_requests r ON r.request_digest=l.request_digest
           JOIN record_decisions d ON d.request_digest=r.request_digest
           JOIN authority_evaluations a ON a.position=l.position
          WHERE l.seq=?1 AND l.digest=?2 AND l.position=?3 AND r.request_digest=?4
            AND r.action_digest=?5 AND l.event='LOCAL_RECORD_WRITTEN'
            AND d.decision='APPROVED' AND a.permission='approval.consume_local_record'
            AND a.reason='GRANTED' AND a.actor=r.actor
            AND NOT EXISTS(SELECT 1 FROM record_attempts WHERE position=l.position)
         RETURNING position",
        &[
            SqlValue::Integer(sequence),
            pin(entry_digest),
            SqlValue::Integer(position),
            pin(request),
            pin(action_digest),
        ],
    )?;
    if !matches!(rows.as_slice(), [row] if matches!(row.as_slice(), [SqlValue::Integer(p)] if *p==position))
    {
        return Err(storage());
    }
    Ok(())
}

/// The local authority installs its immutable history triggers for this table.
pub const EFFECT_TABLE: (&str, &str) = ("record_effects","CREATE TABLE record_effects (
        request_digest BLOB PRIMARY KEY NOT NULL REFERENCES record_decisions(request_digest), position INTEGER NOT NULL UNIQUE REFERENCES authority_evaluations(position),
        payload BLOB NOT NULL, payload_digest BLOB NOT NULL CHECK(length(payload_digest)=32)) STRICT");
