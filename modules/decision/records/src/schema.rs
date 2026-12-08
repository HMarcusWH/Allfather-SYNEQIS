//! The owner creates append-only UPDATE and DELETE guards for every table.
pub const TABLES: &[(&str,&str)] = &[
    ("record_requests","CREATE TABLE record_requests (
        proposal_id TEXT PRIMARY KEY NOT NULL REFERENCES decision_proposals(proposal_id), request_digest BLOB NOT NULL UNIQUE CHECK(length(request_digest)=32),
        proposal_digest BLOB NOT NULL CHECK(length(proposal_digest)=32), verdict_digest BLOB NOT NULL CHECK(length(verdict_digest)=32),
        action_digest BLOB NOT NULL CHECK(length(action_digest)=32), action BLOB NOT NULL, actor TEXT NOT NULL,
        position INTEGER NOT NULL UNIQUE REFERENCES authority_evaluations(position), expires_at TEXT NOT NULL,
        ttl INTEGER NOT NULL CHECK(ttl BETWEEN 1 AND 3600), envelope BLOB NOT NULL) STRICT"),
    ("record_decisions","CREATE TABLE record_decisions (
        request_digest BLOB PRIMARY KEY NOT NULL REFERENCES record_requests(request_digest), actor TEXT NOT NULL,
        position INTEGER NOT NULL UNIQUE REFERENCES authority_evaluations(position), decision TEXT NOT NULL CHECK(decision IN ('APPROVED','DENIED'))) STRICT"),
    ("record_revocations","CREATE TABLE record_revocations (
        request_digest BLOB PRIMARY KEY NOT NULL REFERENCES record_decisions(request_digest), position INTEGER NOT NULL UNIQUE REFERENCES authority_evaluations(position)) STRICT"),
    syneqis_execution::EFFECT_TABLE,
    ("record_ledger","CREATE TABLE record_ledger (
        seq INTEGER PRIMARY KEY CHECK(seq>0), position INTEGER NOT NULL UNIQUE REFERENCES authority_evaluations(position), request_digest BLOB NOT NULL REFERENCES record_requests(request_digest),
        event TEXT NOT NULL, predecessor BLOB NOT NULL CHECK(length(predecessor)=32), envelope BLOB NOT NULL, digest BLOB NOT NULL UNIQUE CHECK(length(digest)=32),
        UNIQUE(request_digest,event)) STRICT"),
    ("record_attempts","CREATE TABLE record_attempts (
        position INTEGER PRIMARY KEY REFERENCES authority_evaluations(position),command TEXT NOT NULL,proposal_id TEXT NOT NULL,
        proposal_digest BLOB NOT NULL,verdict_digest BLOB NOT NULL,action_digest BLOB NOT NULL,presented_digest BLOB NOT NULL,request_digest BLOB,
        ttl INTEGER,reason TEXT NOT NULL,entry_seq INTEGER REFERENCES record_ledger(seq)) STRICT"),
    ("record_reads","CREATE TABLE record_reads (
        position INTEGER PRIMARY KEY REFERENCES authority_evaluations(position), expected_seq INTEGER NOT NULL, expected_tip BLOB NOT NULL, reason TEXT NOT NULL) STRICT"),
];
