//! The authority owner installs append-only guards for every table.
pub const TABLES: &[(&str, &str)] = &[
    ("monitor_schedules", "CREATE TABLE monitor_schedules (
        request_digest BLOB PRIMARY KEY NOT NULL REFERENCES record_effects(request_digest),
        registered_at INTEGER NOT NULL UNIQUE REFERENCES authority_evaluations(position),
        owner TEXT NOT NULL, source_system TEXT NOT NULL, tenant TEXT NOT NULL, workspace TEXT NOT NULL,
        action_digest BLOB NOT NULL CHECK(length(action_digest)=32),
        source_reference BLOB NOT NULL REFERENCES decision_evidence(reference),
        source_digest BLOB NOT NULL CHECK(length(source_digest)=32),
        due_at TEXT NOT NULL, expires_at TEXT NOT NULL CHECK(due_at<expires_at),
        supersedes BLOB REFERENCES monitor_captures(request_digest)) STRICT"),
    ("monitor_captures", "CREATE TABLE monitor_captures (
        request_digest BLOB PRIMARY KEY NOT NULL REFERENCES monitor_schedules(request_digest),
        position INTEGER NOT NULL UNIQUE REFERENCES authority_evaluations(position),
        source_position INTEGER NOT NULL REFERENCES authority_evaluations(position),
        payload BLOB NOT NULL CHECK(length(payload)<=1048576),
        payload_digest BLOB NOT NULL CHECK(length(payload_digest)=32),
        envelope BLOB NOT NULL, digest BLOB NOT NULL UNIQUE CHECK(length(digest)=32),
        supersedes BLOB UNIQUE REFERENCES monitor_captures(request_digest)) STRICT"),
    ("monitor_expirations", "CREATE TABLE monitor_expirations (
        request_digest BLOB PRIMARY KEY NOT NULL REFERENCES monitor_schedules(request_digest),
        position INTEGER NOT NULL UNIQUE REFERENCES authority_evaluations(position)) STRICT"),
    ("monitor_attempts", "CREATE TABLE monitor_attempts (
        position INTEGER PRIMARY KEY REFERENCES authority_evaluations(position),
        command TEXT NOT NULL CHECK(command IN ('REGISTER','TICK')), request_digest BLOB NOT NULL CHECK(length(request_digest)=32),
        action_digest BLOB CHECK(length(action_digest)=32), reason TEXT NOT NULL CHECK(length(reason) BETWEEN 1 AND 80),
        capture_digest BLOB REFERENCES monitor_captures(digest)) STRICT"),
];

/// Additive schema for recurring intake. The one-shot tables remain byte-identical.
pub const RECURRING_TABLES: &[(&str, &str)] = &[
    ("monitor_occurrences", "CREATE TABLE monitor_occurrences (
        request_digest BLOB NOT NULL REFERENCES monitor_schedules(request_digest),
        occurrence INTEGER NOT NULL CHECK(occurrence BETWEEN 1 AND 32),
        position INTEGER NOT NULL UNIQUE REFERENCES authority_evaluations(position),
        status TEXT NOT NULL CHECK(status IN ('CAPTURED','EXPIRED')),
        source_position INTEGER REFERENCES authority_evaluations(position),
        payload BLOB CHECK(length(payload)<=1048576),
        payload_digest BLOB CHECK(length(payload_digest)=32),
        envelope BLOB CHECK(length(envelope)<=16384),
        digest BLOB UNIQUE CHECK(length(digest)=32),
        PRIMARY KEY(request_digest,occurrence),
        CHECK((status='CAPTURED' AND source_position IS NOT NULL AND payload IS NOT NULL
            AND payload_digest IS NOT NULL AND envelope IS NOT NULL AND digest IS NOT NULL)
            OR (status='EXPIRED' AND source_position IS NULL AND payload IS NULL
            AND payload_digest IS NULL AND envelope IS NULL AND digest IS NULL))) STRICT"),
    ("monitor_occurrence_attempts", "CREATE TABLE monitor_occurrence_attempts (
        position INTEGER PRIMARY KEY REFERENCES authority_evaluations(position),
        request_digest BLOB NOT NULL CHECK(length(request_digest)=32),
        occurrence INTEGER NOT NULL CHECK(occurrence BETWEEN 0 AND 4294967295),
        reason TEXT NOT NULL CHECK(length(reason) BETWEEN 1 AND 80),
        capture_digest BLOB REFERENCES monitor_occurrences(digest)) STRICT"),
];
