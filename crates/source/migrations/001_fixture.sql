BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS fixture_grants (
    source_system TEXT NOT NULL, tenant TEXT NOT NULL, workspace TEXT NOT NULL,
    grant_id TEXT NOT NULL, principal TEXT NOT NULL, grant_state TEXT NOT NULL,
    valid_from TEXT NOT NULL, valid_until TEXT NOT NULL, attempt_cap INTEGER NOT NULL CHECK(attempt_cap>=0),
    bound_digest TEXT NOT NULL CHECK(length(bound_digest)=64),
    PRIMARY KEY(source_system,tenant,workspace,grant_id)
) STRICT;
CREATE TABLE IF NOT EXISTS fixture_rows (
    position INTEGER PRIMARY KEY,
    source_system TEXT NOT NULL,
    tenant TEXT NOT NULL,
    workspace TEXT NOT NULL,
    record_kind TEXT NOT NULL,
    native_id TEXT NOT NULL,
    version TEXT NOT NULL,
    parent TEXT,
    dispatch TEXT,
    request_digest TEXT NOT NULL CHECK(length(request_digest)=64),
    units INTEGER NOT NULL DEFAULT 0 CHECK(units>=0),
    stage TEXT NOT NULL,
    outcome TEXT,
    reason TEXT,
    envelope BLOB NOT NULL,
    UNIQUE(source_system,tenant,workspace,record_kind,native_id,version)
) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS fixture_dispatch_once
ON fixture_rows(source_system,tenant,workspace,record_kind,dispatch)
WHERE dispatch IS NOT NULL AND record_kind IN ('DISPATCH_CLAIM','ATTEMPT_RESERVATION','MOCK_OBSERVATION');
CREATE TRIGGER IF NOT EXISTS fixture_no_update BEFORE UPDATE ON fixture_rows
BEGIN SELECT RAISE(ABORT,'immutable fixture row'); END;
CREATE TRIGGER IF NOT EXISTS fixture_no_delete BEFORE DELETE ON fixture_rows
BEGIN SELECT RAISE(ABORT,'immutable fixture row'); END;
PRAGMA user_version=1;
COMMIT;
