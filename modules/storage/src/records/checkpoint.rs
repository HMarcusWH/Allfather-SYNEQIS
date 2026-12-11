use syneqis_kernel::{FromCheckedWire, NativeRef, RawDigest};
use syneqis_wire::{ApiD8370A14211C, FaultCode, Limits, Outcome, WireV1};

use super::{admit, insert, next_after, transaction, ImportCounts, RecordStore, StoredRecord};
use crate::{fault, storage};

const DOMAIN: &[u8] = b"syneqis-native-record-checkpoint/v1\0";

/// An immutable, bounded cut of a native record store's ordered history.
/// The byte fingerprint identifies the cut. Reviewer custody of its expected
/// value is separate from whichever store supplied the records.
pub struct RecordCheckpoint {
    records: Vec<StoredRecord>,
    digest: RawDigest,
}

impl RecordCheckpoint {
    /// SHA-256 of the version domain and the big-endian u64 row count, followed
    /// by each big-endian i64 position and the raw SHA-256 hashes of that row's
    /// original reference and original payload, in that order.
    pub fn digest(&self) -> RawDigest {
        self.digest
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

impl RecordStore {
    /// Capture all admitted revisions in one SQLite read transaction. The cut
    /// preserves reference spelling, payload bytes and local order, including
    /// any opaque legacy tombstone records. Every stored row is checked.
    pub fn checkpoint(&mut self, limits: &Limits) -> Outcome<RecordCheckpoint> {
        WireV1::validate_limits(limits, &Limits::hard())?;
        transaction(&mut self.db, "BEGIN", |db| {
            admit(db, false)?;
            let mut records = Vec::new();
            let mut remaining = limits.bundle_bytes;
            let mut position = 0;

            while let Some(record) = next_after(db, position)? {
                if records.len() >= limits.members as usize {
                    return Err(fault(FaultCode::Limit));
                }
                for bytes in [&record.reference, &record.payload] {
                    let length = bytes.len() as u64;
                    if length > limits.object_bytes || length > remaining {
                        return Err(fault(FaultCode::Limit));
                    }
                    remaining -= length;
                }
                NativeRef::try_from_wire(&record.reference, limits)?;
                if record.position != position + 1 {
                    return Err(storage());
                }
                position = record.position;
                records.push(record);
            }

            let digest = checkpoint_digest(&records);
            Ok(RecordCheckpoint { records, digest })
        })
    }

    /// Restore a detached-commitment cut onto an empty store or its exact
    /// prefix. A divergent, reordered or longer destination is a conflict.
    /// The complete reconciliation and all insertions share one transaction.
    pub fn restore_checkpoint(
        &mut self,
        checkpoint: &RecordCheckpoint,
        expected: &RawDigest,
    ) -> Outcome<ImportCounts> {
        if checkpoint.digest != *expected {
            return Err(fault(FaultCode::Conflict));
        }

        transaction(&mut self.db, "BEGIN IMMEDIATE", |db| {
            admit(db, false)?;
            let mut counts = ImportCounts::default();
            let mut position = 0;

            for record in &checkpoint.records {
                match next_after(db, position)? {
                    Some(existing) if &existing == record => counts.existing += 1,
                    Some(_) => return Err(fault(FaultCode::Conflict)),
                    None => {
                        let identity = NativeRef::try_from_wire(&record.reference, &Limits::hard())?;
                        insert(db, &identity, &record.reference, &record.payload)?;
                        counts.inserted += 1;
                    }
                }
                position = record.position;
            }

            if next_after(db, position)?.is_some() {
                return Err(fault(FaultCode::Conflict));
            }
            Ok(counts)
        })
    }
}

fn checkpoint_digest(records: &[StoredRecord]) -> RawDigest {
    let mut preimage = Vec::new();
    preimage.extend_from_slice(DOMAIN);
    preimage.extend_from_slice(&(records.len() as u64).to_be_bytes());
    for record in records {
        preimage.extend_from_slice(&record.position.to_be_bytes());
        preimage.extend_from_slice(RawDigest::of(&record.reference).as_bytes());
        preimage.extend_from_slice(RawDigest::of(&record.payload).as_bytes());
    }
    RawDigest::of(&preimage)
}
