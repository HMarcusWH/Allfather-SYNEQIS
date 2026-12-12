use syneqis_kernel::{FromCheckedWire, NativeRef, RawDigest};
use syneqis_wire::{ApiD8370A14211C, FaultCode, Limits, Outcome, WireV1};

use super::{
    admit, insert, page_after, transaction, ImportCounts, ImportRecord, RecordStore, StoredRecord,
};
use crate::{fault, storage, SqlValue, SqliteSession};

const DOMAIN: &[u8] = b"syneqis-native-record-checkpoint/v1\0";

const ROOT_DOMAIN: &[u8] = b"syneqis-native-record-checkpoint/v2\0";
const MAX_ROWS: usize = 16_384;
const MAX_BYTES: u64 = 128 << 20;

pub(super) struct Capacity {
    rows: usize,
    bytes: u64,
}

impl Capacity {
    pub(super) fn take(&mut self, record: &ImportRecord<'_>) -> Outcome<()> {
        let size = (record.reference.len() + record.payload.len()) as u64;
        if self.rows == 0 || self.bytes < size {
            return Err(fault(FaultCode::Limit));
        }
        self.rows -= 1;
        self.bytes -= size;
        Ok(())
    }
}

pub(super) fn available(db: &mut SqliteSession) -> Outcome<Capacity> {
    let usage = db.execute(
        "SELECT count(*),coalesce(max(position),0),coalesce(sum(length(original_reference)+length(payload)),0)
         FROM (SELECT position,original_reference,payload FROM native_revisions LIMIT ?)",
        &[SqlValue::Integer(MAX_ROWS as i64 + 1)],
    )?;
    let [SqlValue::Integer(rows), SqlValue::Integer(last), SqlValue::Integer(bytes)] =
        usage.first().ok_or_else(storage)?.as_slice()
    else {
        return Err(storage());
    };
    if *rows > MAX_ROWS as i64 || *bytes > MAX_BYTES as i64 {
        return Err(fault(FaultCode::Limit));
    }
    if rows != last || *bytes < 0 {
        return Err(storage());
    }
    Ok(Capacity {
        rows: MAX_ROWS - *rows as usize,
        bytes: MAX_BYTES - *bytes as u64,
    })
}

/// An immutable, bounded cut of a native record store's ordered history.
/// The byte fingerprint identifies the cut. Reviewer custody of its expected
/// value is separate from whichever store supplied the records.
pub struct RecordCheckpoint {
    records: Vec<StoredRecord>,
    digest: RawDigest,
}

impl RecordCheckpoint {
    /// The original v1 digest for a single part, or the v2 ordered root.
    /// Both commit to the exact original bytes and positions.
    pub fn digest(&self) -> RawDigest {
        self.digest
    }

    /// Read all selected revisions from the same validated snapshot.
    pub fn records(&self) -> &[StoredRecord] {
        &self.records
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
        self.capture(limits, limits.members as usize, limits.bundle_bytes)
    }

    /// Capture the entire store in one transaction. Each part respects the
    /// v1 wire limits. Call checkpoint instead to enforce a caller-supplied
    /// smaller limit on the entire cut.
    pub fn checkpoint_all(&mut self) -> Outcome<RecordCheckpoint> {
        self.capture(&Limits::hard(), MAX_ROWS, MAX_BYTES)
    }

    fn capture(
        &mut self,
        limits: &Limits,
        max_rows: usize,
        max_bytes: u64,
    ) -> Outcome<RecordCheckpoint> {
        let records = transaction(&mut self.db, "BEGIN", |db| {
            admit(db, false)?;
            let mut records = Vec::new();
            let mut remaining = max_bytes;
            let mut position = 0;
            loop {
                let page = page_after(db, position)?;
                if page.is_empty() {
                    return Ok(records);
                }
                for record in page {
                    if records.len() >= max_rows {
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
            }
        })?;
        let digest = ordered_root(
            &records,
            Limits::hard().members as usize,
            Limits::hard().bundle_bytes,
        );
        Ok(RecordCheckpoint { records, digest })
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
            loop {
                let page = page_after(db, counts.existing as i64)?;
                if page.is_empty() {
                    break;
                }
                for existing in page {
                    if checkpoint.records.get(counts.existing) != Some(&existing) {
                        return Err(fault(FaultCode::Conflict));
                    }
                    counts.existing += 1;
                }
            }
            // The checked prefix is exact. No other writer can extend it
            // during this transaction. SQLite assigns the next positions.
            for record in &checkpoint.records[counts.existing..] {
                let identity = NativeRef::try_from_wire(&record.reference, &Limits::hard())?;
                insert(db, &identity, &record.reference, &record.payload)?;
                counts.inserted += 1;
            }
            Ok(counts)
        })
    }
}

// Fill each part greedily in exact position order. A complete row always
// fits a hard part (at most two one-MiB objects). For two or more parts,
// bind the total row count, number of parts and ordered v1 digests. The v1
// preimages include the original global positions and part lengths.
fn ordered_root(records: &[StoredRecord], rows: usize, bytes: u64) -> RawDigest {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut used = 0;
    for (i, record) in records.iter().enumerate() {
        let size = (record.reference.len() + record.payload.len()) as u64;
        if i - start == rows || used + size > bytes {
            parts.push(checkpoint_digest(&records[start..i]));
            start = i;
            used = 0;
        }
        used += size;
    }
    let last = checkpoint_digest(&records[start..]);
    if parts.is_empty() {
        return last;
    }
    parts.push(last);
    let mut root = ROOT_DOMAIN.to_vec();
    root.extend_from_slice(&(records.len() as u64).to_be_bytes());
    root.extend_from_slice(&(parts.len() as u64).to_be_bytes());
    for part in parts {
        root.extend_from_slice(part.as_bytes());
    }
    RawDigest::of(&root)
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

#[cfg(test)]
mod tests {
    use super::*;
    use syneqis_wire::Fault;

    fn ok<T>(value: Outcome<T>) -> T {
        value.unwrap_or_else(|_| panic!("unexpected failure on synthetic operation"))
    }

    fn store() -> RecordStore {
        let mut db = ok(SqliteSession::in_memory());
        ok(admit(&mut db, true));
        RecordStore { db }
    }

    #[test]
    fn multipart_cut_preserves_v1_prefix_and_rolls_back_late_failure() {
        let mut source = store();
        let refs: Vec<_> = (1..=4097)
            .map(|id| format!(r#"{{"source_system":"local","tenant":"example","workspace":"demo","kind":"REQUEST","native_id":"row-{id}","version":"01"}}"#))
            .collect();
        let rows: Vec<_> = refs
            .iter()
            .map(|reference| ImportRecord {
                reference: reference.as_bytes(),
                payload: b"original",
            })
            .collect();
        let hard = Limits::hard();
        ok(source.import(&rows[..4095], &hard));
        let initial = ok(source.checkpoint_all());
        assert_eq!(initial.len(), 4095);
        assert_eq!(initial.digest(), checkpoint_digest(initial.records()));
        ok(source.import(&rows[4095..4096], &hard));
        let prefix = ok(source.checkpoint(&hard));
        assert_eq!(prefix.len(), 4096);
        assert_eq!(prefix.digest(), ok(source.checkpoint_all()).digest());
        ok(source.import(&rows[4096..], &hard));
        // A caller asking for the v1 aggregate limit still gets it.
        assert!(matches!(
            source.checkpoint(&hard),
            Err(Fault {
                code: FaultCode::Limit,
                ..
            })
        ));
        let full = ok(source.checkpoint_all());
        assert_eq!(full.len(), 4097);
        let mut expected = b"syneqis-native-record-checkpoint/v2\0".to_vec();
        expected.extend(4097u64.to_be_bytes());
        expected.extend(2u64.to_be_bytes());
        expected.extend(prefix.digest().as_bytes());
        expected.extend(checkpoint_digest(&full.records()[4096..]).as_bytes());
        let root = RawDigest::of(&expected);
        assert_eq!(full.digest(), root);

        let mut dest = store();
        ok(dest.import(&rows[..4095], &hard));
        ok(dest.db.execute(
            "CREATE TEMP TRIGGER stop_at_tail AFTER INSERT ON native_revisions
            WHEN NEW.position=4097 BEGIN SELECT RAISE(ABORT,'interruption'); END",
            &[],
        ));
        assert!(dest.restore_checkpoint(&full, &root).is_err());
        assert_eq!(ok(dest.checkpoint_all()).digest(), initial.digest());
        ok(dest.db.execute("DROP TRIGGER temp.stop_at_tail", &[]));
        assert_eq!(ok(dest.restore_checkpoint(&full, &root)).inserted, 2);
        assert_eq!(ok(dest.restore_checkpoint(&full, &root)).existing, 4097);
        assert_eq!(ok(dest.checkpoint_all()).records(), full.records());
        let mut divergent = store();
        ok(divergent.restore_checkpoint(&prefix, &prefix.digest()));
        ok(divergent.import(
            &[ImportRecord {
                reference: rows[4096].reference,
                payload: b"other",
            }],
            &hard,
        ));
        assert!(matches!(
            divergent.restore_checkpoint(&full, &root),
            Err(Fault {
                code: FaultCode::Conflict,
                ..
            })
        ));
        assert_eq!(ok(divergent.next_after(4096)).unwrap().payload, b"other");
    }

    #[test]
    fn exact_byte_boundary_and_capacity_accounting() {
        let records = [1, 2, 3].map(|position| StoredRecord {
            position,
            reference: vec![position as u8; 2],
            payload: vec![0; 3],
        });
        assert_eq!(ordered_root(&records, 3, 15), checkpoint_digest(&records));
        assert_ne!(ordered_root(&records, 3, 14), checkpoint_digest(&records));
        assert_eq!(ordered_root(&records, 3, 10), ordered_root(&records, 2, 15));
        let item = ImportRecord {
            reference: b"ref",
            payload: b"data",
        };
        let mut capacity = Capacity { rows: 2, bytes: 7 };
        ok(capacity.take(&item));
        assert_eq!((capacity.rows, capacity.bytes), (1, 0));
        assert!(capacity.take(&item).is_err());
        let mut capacity = Capacity { rows: 1, bytes: 8 };
        ok(capacity.take(&item));
        assert_eq!((capacity.rows, capacity.bytes), (0, 1));
        assert!(capacity.take(&item).is_err());
    }
}
