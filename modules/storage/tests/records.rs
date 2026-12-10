use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Barrier};
use std::thread;

use syneqis_kernel::{FromCheckedWire, MissionId, NativeRef, RawDigest};
use syneqis_storage::records::{ImportCounts, ImportRecord, RecordStore};
use syneqis_storage::SqliteSession;
use syneqis_wire::{Fault, FaultCode, Limits, Outcome};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "syneqis-records-{}",
            MissionId::new_v4().unwrap().as_str()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn db(&self) -> PathBuf {
        self.0.join("local #1?.sqlite3")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn accepted<T>(result: Outcome<T>) -> T {
    result.unwrap_or_else(|_| panic!("valid operation rejected"))
}

fn limits() -> Limits {
    Limits {
        bundle_bytes: 65536,
        object_bytes: 8192,
        members: 32,
        depth: 16,
        string_bytes: 2048,
        path_bytes: 200,
        array_items: 32,
        object_keys: 32,
        component_bytes: 64,
    }
}

const OLD: &[u8] = br#"{ "version":"02", "workspace":null, "native_id":"R/1", "kind":"REQUEST", "tenant":"tenant", "source_system":"old source" }"#;
const LATER: &[u8] = br#"{"version":"010","workspace":null,"native_id":"R/1","kind":"REQUEST","tenant":"tenant","source_system":"old source"}"#;
const THIRD: &[u8] = br#"{"version":"3","workspace":null,"native_id":"R/1","kind":"REQUEST","tenant":"tenant","source_system":"old source"}"#;

#[test]
fn legacy_reference_payload_and_revision_order_survive_reopen_and_retry() {
    let area = Scratch::new();
    let records = [
        ImportRecord {
            reference: OLD,
            payload: b"\x00\xffopaque\r\n",
        },
        ImportRecord {
            reference: LATER,
            payload: b"tombstone",
        },
    ];
    {
        let mut db = accepted(RecordStore::open(&area.db()));
        assert_eq!(
            accepted(db.import(&records, &limits())),
            ImportCounts {
                inserted: 2,
                existing: 0
            }
        );
    }
    let mut reader = accepted(RecordStore::open_existing(&area.db()));
    let first = accepted(reader.next_after(0)).unwrap();
    let second = accepted(reader.next_after(first.position)).unwrap();
    assert_eq!(
        (first.position, &first.reference[..], &first.payload[..]),
        (1, OLD, records[0].payload)
    );
    assert_eq!((second.position, &second.reference[..]), (2, LATER));
    assert!(accepted(reader.next_after(second.position)).is_none());
    let key = accepted(NativeRef::try_from_wire(OLD, &limits()));
    assert_eq!(accepted(reader.get(&key)), Some(first));
    assert!(reader
        .import(
            &[ImportRecord {
                reference: THIRD,
                payload: b"no write"
            }],
            &limits()
        )
        .is_err());
    let mut writer = accepted(RecordStore::open(&area.db()));
    assert_eq!(
        accepted(writer.import(&records, &limits())),
        ImportCounts {
            inserted: 0,
            existing: 2
        }
    );
    assert!(accepted(writer.next_after(second.position)).is_none());
}

#[test]
fn conflicting_or_malformed_later_rows_roll_back_the_whole_batch() {
    let area = Scratch::new();
    let one = |p| ImportRecord {
        reference: OLD,
        payload: p,
    };
    let mut store = accepted(RecordStore::open(&area.db()));
    accepted(store.import(&[one(b"immutable")], &limits()));
    let two = || ImportRecord {
        reference: LATER,
        payload: b"new",
    };
    assert!(matches!(
        store.import(&[two(), one(b"altered")], &limits()),
        Err(Fault {
            code: FaultCode::Conflict,
            ..
        })
    ));
    assert!(store
        .import(
            &[
                two(),
                ImportRecord {
                    reference: b"{}",
                    payload: b"invalid"
                }
            ],
            &limits()
        )
        .is_err());
    assert!(accepted(store.next_after(1)).is_none());
    let spelling = [b" ".as_slice(), OLD].concat();
    assert!(matches!(
        store.import(
            &[ImportRecord {
                reference: &spelling,
                payload: b"immutable"
            }],
            &limits()
        ),
        Err(Fault {
            code: FaultCode::Conflict,
            ..
        })
    ));
    assert_eq!(
        accepted(store.import(&[two(), two()], &limits())),
        ImportCounts {
            inserted: 1,
            existing: 1
        }
    );
    assert_eq!(accepted(store.next_after(1)).unwrap().position, 2);
}

#[test]
fn concurrent_writers_create_one_revision_and_one_conflict() {
    let area = Scratch::new();
    let barrier = Arc::new(Barrier::new(2));
    let writers: Vec<_> = [b'X', b'Y']
        .into_iter()
        .map(|value| {
            let path = area.db();
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                let mut db = accepted(RecordStore::open(&path));
                barrier.wait();
                match db.import(
                    &[ImportRecord {
                        reference: OLD,
                        payload: &[value],
                    }],
                    &limits(),
                ) {
                    Ok(counts) if counts.inserted == 1 => Some(value),
                    Err(Fault {
                        code: FaultCode::Conflict,
                        ..
                    }) => None,
                    _ => panic!("unexpected concurrent result"),
                }
            })
        })
        .collect();
    let winners: Vec<_> = writers
        .into_iter()
        .filter_map(|job| job.join().unwrap())
        .collect();
    assert_eq!(winners.len(), 1);
    let mut db = accepted(RecordStore::open_existing(&area.db()));
    let first = accepted(db.next_after(0)).unwrap();
    assert_eq!(first.payload, winners);
    assert!(accepted(db.next_after(first.position)).is_none());
}

#[test]
fn inspection_never_initializes_missing_empty_or_foreign_stores() {
    let area = Scratch::new();
    let path = area.db();
    assert!(RecordStore::open_existing(&path).is_err());
    assert!(!path.exists());
    fs::write(&path, b"").unwrap();
    assert!(RecordStore::open_existing(&path).is_err());
    assert_eq!(fs::metadata(&path).unwrap().len(), 0);
    let mut db = accepted(SqliteSession::open(&path));
    accepted(db.execute("CREATE TABLE other_product (id INTEGER PRIMARY KEY)", &[]));
    drop(db);
    let before = fs::read(&path).unwrap();
    assert!(matches!(
        RecordStore::open_existing(&path),
        Err(Fault {
            code: FaultCode::Unsupported,
            ..
        })
    ));
    assert!(matches!(
        RecordStore::open(&path),
        Err(Fault {
            code: FaultCode::Unsupported,
            ..
        })
    ));
    assert_eq!(before, fs::read(&path).unwrap());
}

#[test]
fn uncommitted_writer_exit_preserves_the_previous_history_and_position() {
    let area = Scratch::new();
    let path = area.db();
    let mut store = accepted(RecordStore::open(&path));
    accepted(store.import(
        &[ImportRecord {
            reference: OLD,
            payload: b"durable",
        }],
        &limits(),
    ));
    drop(store);
    // A separate SQLite process exits with its transaction still open.
    let mut interrupted = accepted(SqliteSession::open(&path));
    accepted(interrupted.execute("BEGIN IMMEDIATE", &[]));
    accepted(interrupted.execute("INSERT INTO native_revisions (identity, original_reference, reference_sha256, payload, payload_sha256) SELECT X'11', original_reference, reference_sha256, payload, payload_sha256 FROM native_revisions WHERE position=1", &[]));
    drop(interrupted);
    let mut reopened = accepted(RecordStore::open(&path));
    assert!(accepted(reopened.next_after(1)).is_none());
    accepted(reopened.import(
        &[ImportRecord {
            reference: LATER,
            payload: b"retry",
        }],
        &limits(),
    ));
    assert_eq!(accepted(reopened.next_after(1)).unwrap().position, 2);
}

#[test]
fn mismatched_stored_identity_is_never_returned_or_accepted_as_a_replay() {
    use syneqis_kernel::WireRead;
    use syneqis_storage::SqlValue;
    let area = Scratch::new();
    let mut store = accepted(RecordStore::open(&area.db()));
    accepted(store.import(
        &[ImportRecord {
            reference: OLD,
            payload: b"opaque",
        }],
        &limits(),
    ));
    let key = accepted(NativeRef::try_from_wire(LATER, &limits()));
    // Build a corrupt row with an intact SHA pair and a substituted index key.
    let mut direct = accepted(SqliteSession::open(&area.db()));
    accepted(direct.execute("INSERT INTO native_revisions (identity, original_reference, reference_sha256, payload, payload_sha256) SELECT ?, original_reference, reference_sha256, payload, payload_sha256 FROM native_revisions WHERE position=1", &[SqlValue::Blob(key.canonical_wire_bytes().to_vec())]));
    assert!(matches!(
        store.get(&key),
        Err(Fault {
            code: FaultCode::Storage,
            ..
        })
    ));
    assert!(matches!(
        store.next_after(1),
        Err(Fault {
            code: FaultCode::Storage,
            ..
        })
    ));
    assert!(matches!(
        store.import(
            &[ImportRecord {
                reference: LATER,
                payload: b"opaque"
            }],
            &limits()
        ),
        Err(Fault {
            code: FaultCode::Storage,
            ..
        })
    ));
}

#[test]
fn oversized_limits_and_oversized_batches_are_refused_before_insertion() {
    let area = Scratch::new();
    let mut store = accepted(RecordStore::open(&area.db()));
    let mut too_large = Limits::hard();
    too_large.object_bytes += 1;
    assert!(matches!(
        store.import(&[], &too_large),
        Err(Fault {
            code: FaultCode::Limit,
            ..
        })
    ));
    let mut tiny = limits();
    tiny.bundle_bytes = 300;
    tiny.object_bytes = 300;
    let data = [0u8; 200];
    assert!(matches!(
        store.import(
            &[ImportRecord {
                reference: OLD,
                payload: &data
            }],
            &tiny
        ),
        Err(Fault {
            code: FaultCode::Limit,
            ..
        })
    ));
    assert!(accepted(store.next_after(0)).is_none());
}

#[test]
fn checkpoint_restores_the_original_bytes_and_resumes_an_exact_prefix() {
    let area = Scratch::new();
    let source_path = area.db();
    let restore_path = area.0.join("restored.db");
    let rows = [
        ImportRecord {
            reference: OLD,
            payload: b"\x00\xffopaque\r\n",
        },
        ImportRecord {
            reference: LATER,
            payload: b"tombstone",
        },
    ];
    let mut source = accepted(RecordStore::open(&source_path));
    accepted(source.import(&rows, &limits()));
    let original_db = fs::read(&source_path).unwrap();
    let mut source_reader = accepted(RecordStore::open_existing(&source_path));
    let checkpoint = accepted(source_reader.checkpoint(&limits()));
    assert_eq!(fs::read(&source_path).unwrap(), original_db);
    assert_eq!(checkpoint.len(), 2);
    // Independent SHA-256 calculation over the reference and opaque payload bytes.
    let expected = accepted(RawDigest::from_hex(
        "459a639ce3927847ffdb75f84b14306a0be0893eb0aeb96622cf2ad416bdedd6",
    ));
    assert_eq!(checkpoint.digest(), expected);

    accepted(source.import(
        &[ImportRecord {
            reference: THIRD,
            payload: b"later source revision",
        }],
        &limits(),
    ));
    let later_checkpoint = accepted(source_reader.checkpoint(&limits()));
    assert_ne!(later_checkpoint.digest(), expected);

    let mut destination = accepted(RecordStore::open(&restore_path));
    accepted(destination.import(&rows[..1], &limits()));
    assert_eq!(
        accepted(destination.restore_checkpoint(&checkpoint, &expected)),
        ImportCounts {
            inserted: 1,
            existing: 1,
        }
    );
    drop(destination);

    let mut destination = accepted(RecordStore::open(&restore_path));
    assert_eq!(accepted(destination.checkpoint(&limits())).digest(), expected);
    let first = accepted(destination.next_after(0)).unwrap();
    let second = accepted(destination.next_after(first.position)).unwrap();
    assert_eq!(
        (first.position, first.reference.as_slice(), first.payload.as_slice()),
        (1, OLD, rows[0].payload)
    );
    assert_eq!(
        (second.position, second.reference.as_slice(), second.payload.as_slice()),
        (2, LATER, rows[1].payload)
    );
    assert!(accepted(destination.next_after(2)).is_none());
    assert_eq!(
        accepted(destination.restore_checkpoint(&checkpoint, &expected)),
        ImportCounts {
            inserted: 0,
            existing: 2,
        }
    );
    assert_eq!(
        accepted(destination.restore_checkpoint(&later_checkpoint, &later_checkpoint.digest())),
        ImportCounts {
            inserted: 1,
            existing: 2,
        }
    );
    assert_eq!(
        accepted(destination.checkpoint(&limits())).digest(),
        later_checkpoint.digest()
    );
    assert!(matches!(
        destination.restore_checkpoint(&checkpoint, &expected),
        Err(Fault {
            code: FaultCode::Conflict,
            ..
        })
    ));
}

#[test]
fn checkpoint_restore_refuses_unrelated_pins_and_divergent_order() {
    let area = Scratch::new();
    let mut source = accepted(RecordStore::open(&area.db()));
    let rows = [
        ImportRecord {
            reference: OLD,
            payload: b"early",
        },
        ImportRecord {
            reference: LATER,
            payload: b"late",
        },
    ];
    accepted(source.import(&rows, &limits()));
    let checkpoint = accepted(source.checkpoint(&limits()));
    let restore_path = area.0.join("restored.db");
    let mut destination = accepted(RecordStore::open(&restore_path));
    assert!(matches!(
        destination.restore_checkpoint(&checkpoint, &RawDigest::of(b"other cut")),
        Err(Fault {
            code: FaultCode::Conflict,
            ..
        })
    ));
    assert!(accepted(destination.checkpoint(&limits())).is_empty());

    accepted(destination.import(&rows[1..], &limits()));
    let observed = accepted(destination.checkpoint(&limits())).digest();
    assert!(matches!(
        destination.restore_checkpoint(&checkpoint, &checkpoint.digest()),
        Err(Fault {
            code: FaultCode::Conflict,
            ..
        })
    ));
    assert_eq!(
        accepted(destination.checkpoint(&limits())).digest(),
        observed
    );
    let first = accepted(destination.next_after(0)).unwrap();
    assert_eq!(first.reference, LATER);
    assert!(accepted(destination.next_after(first.position)).is_none());
}

#[test]
fn concurrent_restore_has_one_import_and_one_exact_reconciliation() {
    let area = Scratch::new();
    let mut source = accepted(RecordStore::open(&area.db()));
    accepted(source.import(
        &[
            ImportRecord {
                reference: OLD,
                payload: b"early",
            },
            ImportRecord {
                reference: LATER,
                payload: b"late",
            },
        ],
        &limits(),
    ));
    let checkpoint = Arc::new(accepted(source.checkpoint(&limits())));
    let path = area.0.join("restored.db");
    let barrier = Arc::new(Barrier::new(2));
    let writers: Vec<_> = (0..2)
        .map(|_| {
            let checkpoint = Arc::clone(&checkpoint);
            let barrier = Arc::clone(&barrier);
            let path = path.clone();
            thread::spawn(move || {
                let mut destination = accepted(RecordStore::open(&path));
                barrier.wait();
                accepted(destination.restore_checkpoint(&checkpoint, &checkpoint.digest()))
            })
        })
        .collect();
    let mut counts: Vec<_> = writers.into_iter().map(|job| job.join().unwrap()).collect();
    counts.sort_by_key(|count| count.inserted);
    assert_eq!(
        counts[0],
        ImportCounts {
            inserted: 0,
            existing: 2,
        }
    );
    assert_eq!(
        counts[1],
        ImportCounts {
            inserted: 2,
            existing: 0,
        }
    );
    let mut readback = accepted(RecordStore::open_existing(&path));
    assert_eq!(
        accepted(readback.checkpoint(&limits())).digest(),
        checkpoint.digest()
    );
}

#[test]
fn checkpoint_respects_the_configured_history_boundary() {
    let area = Scratch::new();
    let mut source = accepted(RecordStore::open(&area.db()));
    accepted(source.import(
        &[
            ImportRecord {
                reference: OLD,
                payload: b"early",
            },
            ImportRecord {
                reference: LATER,
                payload: b"late",
            },
        ],
        &limits(),
    ));
    let mut small = limits();
    small.members = 1;
    assert!(matches!(
        source.checkpoint(&small),
        Err(Fault {
            code: FaultCode::Limit,
            ..
        })
    ));
    let mut small = limits();
    small.object_bytes = OLD.len().max(LATER.len()) as u64;
    small.bundle_bytes = small.object_bytes + 1;
    assert!(matches!(
        source.checkpoint(&small),
        Err(Fault {
            code: FaultCode::Limit,
            ..
        })
    ));
    assert_eq!(accepted(source.checkpoint(&limits())).len(), 2);
}
