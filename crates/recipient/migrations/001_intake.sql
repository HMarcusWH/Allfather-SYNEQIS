BEGIN IMMEDIATE;
CREATE TABLE intake_intents (
    intent_id TEXT PRIMARY KEY NOT NULL,
    key_json BLOB NOT NULL UNIQUE,
    envelope_digest TEXT NOT NULL,
    bundle_digest TEXT NOT NULL,
    expected_digest TEXT NOT NULL,
    policy_digest TEXT NOT NULL,
    trust_digest TEXT,
    verifier_release TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    receipt_digest TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('RECEIVED','PENDING'))
) STRICT;
CREATE TABLE intake_events (
    intent_id TEXT NOT NULL REFERENCES intake_intents(intent_id),
    event_kind TEXT NOT NULL CHECK (event_kind = 'CONFLICT'),
    envelope_digest TEXT NOT NULL,
    receipt_digest TEXT NOT NULL,
    PRIMARY KEY (intent_id, event_kind, envelope_digest, receipt_digest)
) STRICT;
CREATE TABLE acknowledgements (
    intent_id TEXT PRIMARY KEY NOT NULL REFERENCES intake_intents(intent_id),
    ack_id TEXT NOT NULL UNIQUE,
    ack_json BLOB NOT NULL
) STRICT;
CREATE TABLE review_records (
    review_id TEXT PRIMARY KEY NOT NULL,
    intent_id TEXT NOT NULL REFERENCES intake_intents(intent_id),
    predecessor TEXT UNIQUE REFERENCES review_records(review_id),
    review_json BLOB NOT NULL
) STRICT;
CREATE TABLE reliance_events (
    review_id TEXT PRIMARY KEY NOT NULL REFERENCES review_records(review_id),
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    identity_json BLOB NOT NULL,
    basis_json BLOB NOT NULL,
    status TEXT NOT NULL CHECK (status = 'WITHDRAWN')
) STRICT;
CREATE TRIGGER immutable_intake_intents_update BEFORE UPDATE ON intake_intents
BEGIN SELECT RAISE(ABORT,'append-only'); END;
CREATE TRIGGER immutable_intake_intents_delete BEFORE DELETE ON intake_intents
BEGIN SELECT RAISE(ABORT,'append-only'); END;
CREATE TRIGGER immutable_intake_events_update BEFORE UPDATE ON intake_events
BEGIN SELECT RAISE(ABORT,'append-only'); END;
CREATE TRIGGER immutable_intake_events_delete BEFORE DELETE ON intake_events
BEGIN SELECT RAISE(ABORT,'append-only'); END;
CREATE TRIGGER immutable_acknowledgements_update BEFORE UPDATE ON acknowledgements
BEGIN SELECT RAISE(ABORT,'append-only'); END;
CREATE TRIGGER immutable_acknowledgements_delete BEFORE DELETE ON acknowledgements
BEGIN SELECT RAISE(ABORT,'append-only'); END;
CREATE TRIGGER immutable_review_records_update BEFORE UPDATE ON review_records
BEGIN SELECT RAISE(ABORT,'append-only'); END;
CREATE TRIGGER immutable_review_records_delete BEFORE DELETE ON review_records
BEGIN SELECT RAISE(ABORT,'append-only'); END;
CREATE TRIGGER immutable_reliance_events_update BEFORE UPDATE ON reliance_events
BEGIN SELECT RAISE(ABORT,'append-only'); END;
CREATE TRIGGER immutable_reliance_events_delete BEFORE DELETE ON reliance_events
BEGIN SELECT RAISE(ABORT,'append-only'); END;
PRAGMA application_id=1398361682;
PRAGMA user_version=1;
COMMIT;
