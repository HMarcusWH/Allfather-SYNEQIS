//! The authority owner installs these tables, their immutability triggers and
//! indexes as one schema migration. Every durable decision cites its M02 row.
pub const TABLES: &[(&str, &str)] = &[
    ("decision_missions", "CREATE TABLE decision_missions (
        mission_id TEXT PRIMARY KEY NOT NULL, created_at INTEGER NOT NULL UNIQUE REFERENCES authority_evaluations(position),
        creator TEXT NOT NULL, source_system TEXT NOT NULL, tenant TEXT NOT NULL, workspace TEXT NOT NULL,
        objective TEXT NOT NULL, agent_id TEXT NOT NULL, contract_id TEXT NOT NULL, contract_version INTEGER NOT NULL CHECK(contract_version>0),
        intent BLOB NOT NULL, intent_digest BLOB NOT NULL CHECK(length(intent_digest)=32)) STRICT"),
    ("decision_activations", "CREATE TABLE decision_activations (
        mission_id TEXT PRIMARY KEY NOT NULL REFERENCES decision_missions(mission_id),
        activated_at INTEGER NOT NULL UNIQUE REFERENCES authority_evaluations(position), actor TEXT NOT NULL,
        intent BLOB NOT NULL, intent_digest BLOB NOT NULL CHECK(length(intent_digest)=32)) STRICT"),
    ("decision_evidence", "CREATE TABLE decision_evidence (
        reference BLOB PRIMARY KEY NOT NULL, mission_id TEXT NOT NULL REFERENCES decision_activations(mission_id),
        attached_at INTEGER NOT NULL UNIQUE REFERENCES authority_evaluations(position), actor TEXT NOT NULL,
        payload BLOB NOT NULL, payload_digest BLOB NOT NULL CHECK(length(payload_digest)=32),
        intent BLOB NOT NULL, intent_digest BLOB NOT NULL CHECK(length(intent_digest)=32),
        UNIQUE(reference,mission_id,payload_digest)) STRICT"),
    ("decision_restrictions", "CREATE TABLE decision_restrictions (
        reference BLOB PRIMARY KEY NOT NULL, mission_id TEXT NOT NULL, payload_digest BLOB NOT NULL,
        restriction TEXT NOT NULL CHECK(restriction IN ('WITHHELD','QUARANTINED')),
        restricted_at INTEGER NOT NULL UNIQUE REFERENCES authority_evaluations(position), actor TEXT NOT NULL,
        intent BLOB NOT NULL, intent_digest BLOB NOT NULL CHECK(length(intent_digest)=32),
        FOREIGN KEY(reference,mission_id,payload_digest) REFERENCES decision_evidence(reference,mission_id,payload_digest)) STRICT"),
    ("decision_proposals", "CREATE TABLE decision_proposals (
        proposal_id TEXT PRIMARY KEY NOT NULL, mission_id TEXT NOT NULL REFERENCES decision_activations(mission_id),
        submitted_at INTEGER NOT NULL UNIQUE REFERENCES authority_evaluations(position), actor TEXT NOT NULL,
        content BLOB NOT NULL, envelope BLOB NOT NULL, submission_digest BLOB NOT NULL CHECK(length(submission_digest)=32),
        UNIQUE(proposal_id,mission_id)) STRICT"),
    ("decision_citations", "CREATE TABLE decision_citations (
        proposal_id TEXT NOT NULL, mission_id TEXT NOT NULL, ordinal INTEGER NOT NULL CHECK(ordinal>=0),
        reference BLOB NOT NULL, payload_digest BLOB NOT NULL, PRIMARY KEY(proposal_id,ordinal), UNIQUE(proposal_id,reference),
        FOREIGN KEY(proposal_id,mission_id) REFERENCES decision_proposals(proposal_id,mission_id),
        FOREIGN KEY(reference,mission_id,payload_digest) REFERENCES decision_evidence(reference,mission_id,payload_digest)) STRICT"),
    ("decision_reads", "CREATE TABLE decision_reads (authority_position INTEGER PRIMARY KEY REFERENCES authority_evaluations(position), kind TEXT NOT NULL, target BLOB NOT NULL, expected_digest BLOB NOT NULL CHECK(length(expected_digest)=32), outcome TEXT NOT NULL) STRICT"),
    ("decision_attempts", "CREATE TABLE decision_attempts (
        authority_position INTEGER PRIMARY KEY REFERENCES authority_evaluations(position), command TEXT NOT NULL,
        mission_id TEXT NOT NULL, proposal_id TEXT, actor TEXT, request BLOB NOT NULL,
        request_digest BLOB NOT NULL CHECK(length(request_digest)=32), reason TEXT NOT NULL,
        record_digest BLOB CHECK(length(record_digest)=32), blocking_reference BLOB) STRICT"),
];
pub const INDEXES: &[(&str, &str)] = &[
    ("decision_attempts_mission", "CREATE INDEX decision_attempts_mission ON decision_attempts(mission_id,authority_position)"),
    ("decision_attempts_proposal", "CREATE INDEX decision_attempts_proposal ON decision_attempts(proposal_id,authority_position) WHERE proposal_id IS NOT NULL"),
];
