//! The authority host applies these tables and its append-only history triggers together.
pub const TABLES: &[(&str, &str)] = &[
    ("adjudication_sessions", "CREATE TABLE adjudication_sessions (
        proposal_id TEXT PRIMARY KEY NOT NULL REFERENCES decision_proposals(proposal_id),
        position INTEGER NOT NULL UNIQUE REFERENCES authority_evaluations(position),
        actor TEXT NOT NULL, envelope BLOB NOT NULL, digest BLOB NOT NULL CHECK(length(digest)=32)) STRICT"),
    ("adjudication_assessments", "CREATE TABLE adjudication_assessments (
        proposal_id TEXT NOT NULL REFERENCES adjudication_sessions(proposal_id),
        position INTEGER NOT NULL UNIQUE REFERENCES authority_evaluations(position),
        actor TEXT NOT NULL, reviewer_agent TEXT NOT NULL, recommendation TEXT NOT NULL,
        rationale TEXT NOT NULL, evidence_reference BLOB NOT NULL REFERENCES decision_evidence(reference),
        evidence_digest BLOB NOT NULL CHECK(length(evidence_digest)=32),
        envelope BLOB NOT NULL, digest BLOB NOT NULL CHECK(length(digest)=32),
        PRIMARY KEY(proposal_id,actor), UNIQUE(proposal_id,reviewer_agent)) STRICT"),
    ("adjudication_results", "CREATE TABLE adjudication_results (
        proposal_id TEXT PRIMARY KEY NOT NULL REFERENCES adjudication_sessions(proposal_id),
        position INTEGER NOT NULL UNIQUE REFERENCES authority_evaluations(position),
        actor TEXT NOT NULL, recommendation TEXT NOT NULL,
        envelope BLOB NOT NULL, digest BLOB NOT NULL CHECK(length(digest)=32)) STRICT"),
    ("adjudication_verdicts", "CREATE TABLE adjudication_verdicts (
        proposal_id TEXT NOT NULL REFERENCES decision_proposals(proposal_id),
        position INTEGER NOT NULL UNIQUE REFERENCES authority_evaluations(position),
        actor TEXT NOT NULL, verdict TEXT NOT NULL, next_stage TEXT NOT NULL, basis TEXT NOT NULL,
        council_digest BLOB CHECK(length(council_digest)=32), basis_digest BLOB NOT NULL CHECK(length(basis_digest)=32),
        envelope BLOB NOT NULL, digest BLOB NOT NULL CHECK(length(digest)=32),
        PRIMARY KEY(proposal_id,basis_digest), UNIQUE(proposal_id,digest)) STRICT"),
    ("adjudication_attempts", "CREATE TABLE adjudication_attempts (
        authority_position INTEGER PRIMARY KEY REFERENCES authority_evaluations(position),
        proposal_id TEXT NOT NULL, command TEXT NOT NULL, reason TEXT NOT NULL,
        request BLOB NOT NULL, request_digest BLOB NOT NULL CHECK(length(request_digest)=32),
        record_digest BLOB CHECK(length(record_digest)=32)) STRICT"),
    ("adjudication_policy_proposals", "CREATE TABLE adjudication_policy_proposals (
        digest BLOB PRIMARY KEY NOT NULL CHECK(length(digest)=32),
        position INTEGER NOT NULL UNIQUE REFERENCES authority_evaluations(position), document BLOB NOT NULL) STRICT"),
    ("adjudication_policy_attempts", "CREATE TABLE adjudication_policy_attempts (
        authority_position INTEGER PRIMARY KEY REFERENCES authority_evaluations(position),
        expected_digest BLOB NOT NULL CHECK(length(expected_digest)=32), content_digest BLOB NOT NULL CHECK(length(content_digest)=32),
        reason TEXT NOT NULL) STRICT"),
    ("adjudication_policy_history", "CREATE TABLE adjudication_policy_history (
        source_system TEXT NOT NULL, tenant TEXT NOT NULL, workspace TEXT NOT NULL, revision INTEGER NOT NULL CHECK(revision>0),
        digest BLOB NOT NULL UNIQUE REFERENCES adjudication_policy_proposals(digest), predecessor_digest BLOB NOT NULL CHECK(length(predecessor_digest)=32),
        PRIMARY KEY(source_system,tenant,workspace,revision)) STRICT"),
    ("adjudication_reads", "CREATE TABLE adjudication_reads (authority_position INTEGER PRIMARY KEY REFERENCES authority_evaluations(position),kind TEXT NOT NULL,proposal_id TEXT NOT NULL,proposal_digest BLOB NOT NULL CHECK(length(proposal_digest)=32),record_digest BLOB NOT NULL CHECK(length(record_digest)=32),outcome TEXT NOT NULL) STRICT"),
];
pub const INDEXES: &[(&str, &str)] = &[
    ("adjudication_attempts_proposal", "CREATE INDEX adjudication_attempts_proposal ON adjudication_attempts(proposal_id,authority_position)"),
];
