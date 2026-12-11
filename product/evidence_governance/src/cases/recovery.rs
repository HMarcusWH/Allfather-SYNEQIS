//! Restore exact case events after independent native I01 custody recovery.

use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use syneqis_identity::local::LocalAuthority;

use super::*;
use crate::{
    history::{
        owned_input, recovery::{absent, check_evaluation, closed, pinned, Scratch},
        schema_version, History, EVENT,
    },
    review_permission, RecoveryResult,
};

const RECOVER: &str = "evidence.recover";
const MAX_EVENTS: i64 = 20_000;
const MAX_TRANSFERS: i64 = 256;

pub(super) const CUSTODY: &[(&str, &str)] = &[
    ("case_work_custody", "CREATE TABLE case_work_custody (
        sequence INTEGER PRIMARY KEY CHECK(sequence>0), scope BLOB NOT NULL,
        work_archive_sha BLOB NOT NULL UNIQUE CHECK(length(work_archive_sha)=32),
        evidence_archive_sha BLOB NOT NULL CHECK(length(evidence_archive_sha)=32),
        recovered_history_sha BLOB NOT NULL CHECK(length(recovered_history_sha)=32),
        authority_sha BLOB NOT NULL CHECK(length(authority_sha)=32),
        inbox_sha BLOB NOT NULL CHECK(length(inbox_sha)=32),
        prior_history_path TEXT NOT NULL, prior_history_device TEXT NOT NULL, prior_history_inode TEXT NOT NULL,
        evidence_transfer INTEGER NOT NULL CHECK(evidence_transfer>0),
        event_count INTEGER NOT NULL CHECK(event_count>=0),
        actor TEXT NOT NULL, evaluated_at TEXT NOT NULL,
        authority_position INTEGER NOT NULL UNIQUE CHECK(authority_position>0),
        policy_generation INTEGER NOT NULL CHECK(policy_generation>0),
        policy_digest BLOB NOT NULL CHECK(length(policy_digest)=32)
    ) STRICT"),
    ("case_work_custody_no_update", "CREATE TRIGGER case_work_custody_no_update BEFORE UPDATE ON case_work_custody BEGIN SELECT RAISE(ABORT,'immutable case work custody'); END"),
    ("case_work_custody_no_delete", "CREATE TRIGGER case_work_custody_no_delete BEFORE DELETE ON case_work_custody BEGIN SELECT RAISE(ABORT,'immutable case work custody'); END"),
];

const ADD_CUSTODY: &str = "INSERT INTO case_work_custody VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)";

pub struct CaseRecoveryRequest<'a> {
    pub secret: &'a SessionSecret,
    pub scope: &'a ProductScope,
    pub archive_sha256: RawDigest,
    pub evidence_archive_sha256: RawDigest,
    pub history_sha256: RawDigest,
    pub authority_sha256: RawDigest,
    pub inbox_sha256: RawDigest,
}

fn number(value: i64) -> SqlValue {
    SqlValue::Integer(value)
}

fn copy_archive(path: &Path, pin: RawDigest, copy: PathBuf) -> Outcome<SqliteSession> {
    let bytes = pinned(path, pin)?;
    OpenOptions::new().mode(0o600).write(true).create_new(true).open(&copy)
        .and_then(|mut file| file.write_all(&bytes)).map_err(|_| fault(FaultCode::Io))?;
    let mut source = SqliteSession::open_read_only(&copy)?;
    if source.execute("PRAGMA quick_check(1)", &[])? != vec![vec![sql_text("ok")]]
        || !source.execute("SELECT 1 FROM pragma_foreign_key_check LIMIT 1", &[])?.is_empty()
    {
        return Err(fault(FaultCode::InconsistentCut));
    }
    Ok(source)
}

fn source_work(db: &mut SqliteSession) -> Outcome<(i64, Vec<SqlValue>)> {
    let owner = scalar(db.execute("PRAGMA application_id", &[])?)?;
    let version = scalar(db.execute("PRAGMA user_version", &[])?)?;
    if owner != APPLICATION || !matches!(version, 1 | 2) {
        return Err(fault(FaultCode::Unsupported));
    }
    WorkStore::validate_schema(db.execute(
        "SELECT name,sql FROM sqlite_schema WHERE substr(name,1,7)!='sqlite_' ORDER BY name", &[],
    )?, version)?;
    let rows = db.execute(
        "SELECT history_path,history_device,history_inode FROM case_work_binding WHERE singleton=1", &[],
    )?;
    match rows.as_slice() {
        [bindings] if matches!(bindings.as_slice(), [SqlValue::Text(_), SqlValue::Text(_), SqlValue::Text(_)]) =>
            Ok((version, bindings.clone())),
        _ => Err(fault(FaultCode::InconsistentCut)),
    }
}

fn evidence_transfer(
    evidence: &mut SqliteSession, restored: &mut SqliteSession, authority: &mut SqliteSession,
    product_scope: &ProductScope, key: &[u8], archive: RawDigest, authority_position: i64,
) -> Outcome<i64> {
    if schema_version(evidence)? == 0 || schema_version(restored)? != 2 {
        return Err(fault(FaultCode::Unsupported));
    }
    let rows = restored.execute(
        "SELECT sequence,scope,archive_digest,event_count,authority_position,actor,evaluated_at,policy_generation,policy_digest
         FROM governance_custody ORDER BY sequence DESC LIMIT 1", &[],
    )?;
    let [row] = rows.as_slice() else { return Err(fault(FaultCode::InconsistentCut)); };
    let [SqlValue::Integer(sequence), SqlValue::Blob(scope), SqlValue::Blob(digest),
        SqlValue::Integer(recorded_count), SqlValue::Integer(position), SqlValue::Text(actor),
        SqlValue::Text(at), SqlValue::Integer(generation), SqlValue::Blob(policy)] = row.as_slice()
    else { return Err(fault(FaultCode::InconsistentCut)); };
    let count = scalar(evidence.execute("SELECT count(*) FROM governance_events", &[])?)?;
    if count > MAX_EVENTS {
        return Err(fault(FaultCode::Limit));
    }
    if scope != key || digest.as_slice() != archive.as_bytes() || *recorded_count != count || *position >= authority_position {
        return Err(fault(FaultCode::InconsistentCut));
    }
    check_evaluation(authority, product_scope, *position, RECOVER, actor, *generation, policy, at, true)?;
    let scan = format!("SELECT scope,audience,case_id,command_digest,{EVENT} FROM governance_events WHERE position>? ORDER BY position LIMIT 1");
    let lookup = format!("SELECT scope,audience,case_id,command_digest,{EVENT} FROM governance_events WHERE position=?");
    let mut position = 0;
    for _ in 0..count {
        let archived = evidence.execute(&scan, &[number(position)])?;
        let [row] = archived.as_slice() else { return Err(fault(FaultCode::InconsistentCut)); };
        let [SqlValue::Blob(scope), _, _, _, SqlValue::Integer(next), ..] = row.as_slice()
        else { return Err(fault(FaultCode::Storage)); };
        if scope != key || *next <= position || restored.execute(&lookup, &[number(*next)])? != archived {
            return Err(fault(FaultCode::InconsistentCut));
        }
        position = *next;
    }
    Ok(*sequence)
}

fn historical_evidence(
    db: &mut SqliteSession, key: &[u8], audience: Audience, pin: &EvidencePin<'_>, at: &str,
    before: i64, actor: &str, action: &Action<'_>,
) -> Outcome<()> {
    let rows = db.execute(
        "SELECT position,receipt_digest,state,disposition,evidence_status,intake_state,expires_at,submitter
         FROM governance_events WHERE scope=? AND audience=? AND case_id=? AND authority_position<?
         ORDER BY position DESC LIMIT 1",
        &[sql_blob(key), sql_text(audience.as_str()), sql_text(pin.case_id), number(before)],
    )?;
    let [row] = rows.as_slice() else { return Err(fault(FaultCode::InconsistentCut)); };
    let [SqlValue::Integer(position), SqlValue::Blob(receipt), SqlValue::Text(state), disposition,
         SqlValue::Text(status), SqlValue::Text(intake), SqlValue::Text(expires), SqlValue::Text(submitter)] = row.as_slice()
    else { return Err(fault(FaultCode::Storage)); };
    if *position != pin.position || receipt.as_slice() != pin.receipt.as_bytes()
        || expires.as_str() <= at || state == "WITHDRAWN"
        || (state == "CHALLENGED" && !matches!(action, Action::Review(Disposition::Gap | Disposition::ReviewRequired)))
    {
        return Err(fault(FaultCode::InconsistentCut));
    }
    if matches!(action, Action::Review(Disposition::SupportedScoped))
        && (state != "REVIEWED" || *disposition != sql_text("SUPPORTED_SCOPED") || status != "VALID"
            || intake != "RECEIVED" || submitter == actor)
    {
        return Err(fault(FaultCode::InconsistentCut));
    }
    Ok(())
}

fn events(
    archive: &mut SqliteSession, evidence: &mut SqliteSession, authority: &mut SqliteSession,
    target: &mut WorkStore, scope: &ProductScope, key: &[u8], transfer_position: i64,
) -> Outcome<i64> {
    let count = scalar(archive.execute("SELECT count(*) FROM case_work_event", &[])?)?;
    if count > MAX_EVENTS {
        return Err(fault(FaultCode::Limit));
    }
    let mut last_position = 0;
    let mut last_authority = 0;
    for expected in 1..=count {
        let rows = archive.execute("SELECT * FROM case_work_event WHERE position>? ORDER BY position LIMIT 1", &[number(last_position)])?;
        let [row] = rows.as_slice() else { return Err(fault(FaultCode::InconsistentCut)); };
        let [position, scope_key, SqlValue::Text(audience), SqlValue::Text(case_id), predecessor,
            SqlValue::Text(command), digest, SqlValue::Text(actor), raw, pin, run, occurrence] = row.as_slice()
        else { return Err(fault(FaultCode::Storage)); };
        if *position != number(expected) || *scope_key != sql_blob(key) {
            return Err(fault(FaultCode::InconsistentCut));
        }
        let audience = Audience::parse(audience)?;
        let stored = WorkStore::decode(&[position.clone(), raw.clone(), pin.clone()])?;
        let event = stored.fields()?;
        if event.len() != 22 || string(event, "case_id")? != case_id || string(event, "audience")? != audience.as_str()
            || string(event, "command_id")? != command || string(event, "actor")? != actor
            || WireV1::canonical_wire(field(event, "scope")?, &Limits::hard())?
                != WireV1::canonical_wire(&scope_value(scope), &Limits::hard())?
        {
            return Err(fault(FaultCode::InconsistentCut));
        }
        Id::try_from_text(case_id)?;
        Id::try_from_text(command)?;
        let reason = string(event, "reason")?;
        bounded_text(reason, 1024)?;
        let previous = field(event, "predecessor")?;
        let previous = (!matches!(previous, Value::Null)).then(|| Predecessor::parse(previous)).transpose()?;
        let evidence_pin = EvidencePin::parse(field(event, "evidence")?)?;
        let action_name = string(event, "action")?;
        let details = field(event, "details")?;
        let action = Action::parse(action_name, details)?;
        let observed_pin = command_pin(case_id, command, reason, action_name, previous.as_ref(), &evidence_pin, details)?;
        if *digest != sql_blob(observed_pin.as_bytes()) || string(event, "command_sha256")? != hex(observed_pin.as_bytes())
            || *predecessor != previous.as_ref().map(|value| number(value.position)).unwrap_or(SqlValue::Null)
        {
            return Err(fault(FaultCode::InconsistentCut));
        }
        let expected_origin = match &action {
            Action::OpenFinding { run, occurrence, .. } => (sql_text(run.case_id), sql_text(occurrence)),
            _ => (SqlValue::Null, SqlValue::Null),
        };
        if *run != expected_origin.0 || *occurrence != expected_origin.1 {
            return Err(fault(FaultCode::InconsistentCut));
        }
        let previous_event = target.head(key, audience, case_id)?;
        match (&previous, &previous_event) {
            (None, None) => (),
            (Some(reference), Some(prior)) if reference.matches(prior) => (),
            _ => return Err(fault(FaultCode::InconsistentCut)),
        }
        let (kind, state, owner, assignee) = change(target, key, audience, case_id, &action, &evidence_pin, previous_event.as_ref(), actor)?;
        let assignee_matches = match (field(event, "assignee")?, assignee) {
            (Value::Null, None) => true,
            (Value::Text(stored), Some(expected)) => stored == expected,
            _ => false,
        };
        if string(event, "kind")? != kind || string(event, "state")? != state || string(event, "owner")? != owner
            || !assignee_matches
        {
            return Err(fault(FaultCode::InconsistentCut));
        }
        let action_position = positive(event, "authority_position")?;
        let audience_position = positive(event, "audience_authority_position")?;
        if !(last_authority < audience_position && audience_position < action_position && action_position < transfer_position) {
            return Err(fault(FaultCode::InconsistentCut));
        }
        let at = string(event, "evaluated_at")?;
        Timestamp::try_from_text(at)?;
        let generation = positive(event, "policy_generation")?;
        let policy = RawDigest::from_hex(string(event, "policy_sha256")?)?;
        check_evaluation(authority, scope, action_position, action.permission(), actor, generation, policy.as_bytes(), at, true)?;
        check_evaluation(authority, scope, audience_position, review_permission(audience), actor, generation, policy.as_bytes(), at, false)?;
        historical_evidence(evidence, key, audience, &evidence_pin, at, audience_position, actor, &action)?;
        target.db.execute("INSERT INTO case_work_event VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", row)?;
        last_position = expected;
        last_authority = action_position;
    }
    Ok(count)
}

fn previous_transfers(
    archive: &mut SqliteSession, target: &mut WorkStore, authority: &mut SqliteSession,
    restored_evidence: &mut SqliteSession, scope: &ProductScope, key: &[u8], next_position: i64, event_count: i64,
) -> Outcome<i64> {
    let rows = archive.execute("SELECT * FROM case_work_custody ORDER BY sequence LIMIT ?", &[number(MAX_TRANSFERS)])?;
    let mut sequence = 0;
    let mut prior = 0;
    let mut prior_count = 0;
    for row in rows {
        let [SqlValue::Integer(next), SqlValue::Blob(scope_key), .., SqlValue::Integer(count),
            SqlValue::Text(actor), SqlValue::Text(at), SqlValue::Integer(position),
            SqlValue::Integer(generation), SqlValue::Blob(policy)] = row.as_slice()
        else { return Err(fault(FaultCode::InconsistentCut)); };
        if *next != sequence + 1 || scope_key != key || !(prior < *position && *position < next_position)
            || !(prior_count..=event_count).contains(count)
        {
            return Err(fault(FaultCode::InconsistentCut));
        }
        if scalar(restored_evidence.execute(
            "SELECT count(*) FROM governance_custody WHERE scope=? AND archive_digest=? AND sequence=? AND authority_position<?",
            &[sql_blob(key), row[3].clone(), row[10].clone(), number(*position)],
        )?)? != 1 {
            return Err(fault(FaultCode::InconsistentCut));
        }
        check_evaluation(authority, scope, *position, RECOVER, actor, *generation, policy, at, true)?;
        target.db.execute(ADD_CUSTODY, &row)?;
        sequence = *next;
        prior = *position;
        prior_count = *count;
    }
    if !(1..MAX_TRANSFERS).contains(&sequence) {
        return Err(fault(FaultCode::Limit));
    }
    Ok(sequence)
}

/// Recover a closed case-work archive using a separately completed I01 custody
/// transfer and a fresh, exact-scope owner recovery evaluation.
pub fn recover_cases(
    destination: &Path, history: &Path, authority: &Path, inbox: &Path, archive: &Path,
    evidence_archive: &Path, request: &CaseRecoveryRequest<'_>,
) -> Outcome<RecoveryResult> {
    let history = owned_input(history)?;
    let authority = owned_input(authority)?;
    let inbox = owned_input(inbox)?;
    let archive = owned_input(archive)?;
    let evidence_archive = owned_input(evidence_archive)?;
    let inputs = [&history, &authority, &inbox, &archive, &evidence_archive];
    for (index, path) in inputs.iter().enumerate() {
        if inputs[..index].contains(path) {
            return Err(fault(FaultCode::InvalidPath));
        }
    }
    require_alias_free(destination, &[&history, &authority, &inbox, &archive, &evidence_archive])?;
    let parent = destination.parent().filter(|value| !value.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let parent = parent.canonicalize().map_err(|_| fault(FaultCode::Io))?;
    let destination = parent.join(destination.file_name().ok_or_else(|| fault(FaultCode::InvalidPath))?);
    absent(&destination)?;
    closed(&destination)?;

    let scratch = Scratch::new(&parent)?;
    let mut archive = copy_archive(&archive, request.archive_sha256, scratch.0.join("work-archive.sqlite"))?;
    let mut evidence = copy_archive(&evidence_archive, request.evidence_archive_sha256, scratch.0.join("evidence-archive.sqlite"))?;
    let (version, prior_binding) = source_work(&mut archive)?;
    if prior_binding == binding(&history)? {
        return Err(fault(FaultCode::Conflict));
    }
    pinned(&history, request.history_sha256)?;
    pinned(&authority, request.authority_sha256)?;
    pinned(&inbox, request.inbox_sha256)?;
    let key = scope_key(request.scope)?;
    let mut history_guard = History::open(&history, &authority, &inbox)?;
    let mut authorizer = LocalAuthority::open(&authority)?;
    let staged = scratch.0.join("case-work.sqlite");

    let result = history_guard.write(|_| {
        pinned(&history, request.history_sha256)?;
        let authorization = authorizer.authorize_evidence_recovery(request.secret, request.scope, || {
            pinned(&authority, request.authority_sha256).map(|_| ())
        })?;
        if !authorization.may_request() || authorization.permission != RECOVER || authorization.scope != *request.scope {
            return Err(fault(FaultCode::Scope));
        }
        let actor = authorization.actor.as_deref().ok_or_else(|| fault(FaultCode::Scope))?;
        let mut history_snapshot = SqliteSession::open_read_only(&history)?;
        let mut authority_snapshot = SqliteSession::open_read_only(&authority)?;
        authority_snapshot.execute("BEGIN", &[])?;
        let evidence_sequence = evidence_transfer(
            &mut evidence, &mut history_snapshot, &mut authority_snapshot, request.scope, &key,
            request.evidence_archive_sha256, authorization.position,
        )?;
        let mut candidate = WorkStore::open(&staged, history.clone())?;
        let result = candidate.transaction(true, |store| {
            let count = events(&mut archive, &mut evidence, &mut authority_snapshot, store,
                               request.scope, &key, authorization.position)?;
            for (_, ddl) in CUSTODY {
                store.db.execute(ddl, &[])?;
            }
            let prior = if version == 2 {
                previous_transfers(&mut archive, store, &mut authority_snapshot, &mut history_snapshot,
                                   request.scope, &key, authorization.position, count)?
            } else {
                0
            };
            let transfer = prior + 1;
            let mut row = vec![number(transfer), sql_blob(&key), sql_blob(request.archive_sha256.as_bytes()),
                sql_blob(request.evidence_archive_sha256.as_bytes()), sql_blob(request.history_sha256.as_bytes()),
                sql_blob(request.authority_sha256.as_bytes()), sql_blob(request.inbox_sha256.as_bytes())];
            row.extend(prior_binding);
            row.extend([number(evidence_sequence), number(count), sql_text(actor), sql_text(&authorization.evaluated_at),
                number(authorization.position), number(authorization.generation), sql_blob(authorization.policy_digest.as_bytes())]);
            store.db.execute(ADD_CUSTODY, &row)?;
            store.db.execute("PRAGMA user_version=2", &[])?;
            store.admit(false)?;
            Ok(RecoveryResult { restored_events: count, transfer, authority_position: authorization.position })
        })?;
        drop(candidate);
        pinned(&inbox, request.inbox_sha256)?;
        pinned(&history, request.history_sha256)?;
        closed(&staged)?;
        closed(&destination)?;
        File::open(&staged).and_then(|file| file.sync_all()).map_err(|_| fault(FaultCode::Io))?;
        Ok(result)
    })?;
    fs::hard_link(&staged, &destination).map_err(|error| fault(match error.kind() {
        std::io::ErrorKind::AlreadyExists => FaultCode::Conflict,
        _ => FaultCode::Io,
    }))?;
    drop(scratch);
    File::open(&parent).and_then(|dir| dir.sync_all()).map_err(|_| fault(FaultCode::Io))?;
    Ok(result)
}
