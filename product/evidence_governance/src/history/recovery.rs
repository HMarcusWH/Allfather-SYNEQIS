//! A bounded owner-local transfer of exact evidence events to fresh custody.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use syneqis_identity::local::{LocalAuthority, SessionSecret};
use syneqis_kernel::{OperatorId, ProductScope, RawDigest};
use syneqis_wire::{FromCheckedWire, Receipt, Timestamp, ValidatedText};

use super::{blob, decode, digest, fault, file_id, number, owned_input, scalar, schema_version,
    text, Audience, FaultCode, History, Limits, Outcome, SqlValue, SqliteSession, EVENT, INPUT_QUERY};
use crate::{review_permission, scope_key, transition, Action, Command, Intake};

const MAX_SNAPSHOT: u64 = 64 * 1024 * 1024;
const MAX_EVENTS: i64 = 20_000;
const MAX_TRANSFERS: i64 = 256;
const PERMISSION: &str = "evidence.recover";
const SIDECARS: &[&str] = &["-wal", "-shm", "-journal"];

pub(super) const SCHEMA: &[(&str, &str)] = &[
    ("governance_custody", "CREATE TABLE governance_custody (
    sequence INTEGER PRIMARY KEY CHECK(sequence > 0), scope BLOB NOT NULL,
    archive_digest BLOB NOT NULL UNIQUE CHECK(length(archive_digest) = 32),
    authority_digest BLOB NOT NULL CHECK(length(authority_digest) = 32),
    inbox_digest BLOB NOT NULL CHECK(length(inbox_digest) = 32),
    archived_authority_path TEXT NOT NULL, archived_authority_device TEXT NOT NULL,
    archived_authority_inode TEXT NOT NULL, archived_inbox_path TEXT NOT NULL,
    archived_inbox_device TEXT NOT NULL, archived_inbox_inode TEXT NOT NULL,
    event_count INTEGER NOT NULL CHECK(event_count >= 0), actor TEXT NOT NULL,
    evaluated_at TEXT NOT NULL, authority_position INTEGER NOT NULL UNIQUE CHECK(authority_position > 0),
    policy_generation INTEGER NOT NULL CHECK(policy_generation > 0),
    policy_digest BLOB NOT NULL CHECK(length(policy_digest) = 32)
) STRICT"),
    ("governance_custody_no_update", "CREATE TRIGGER governance_custody_no_update BEFORE UPDATE ON governance_custody BEGIN SELECT RAISE(ABORT, 'immutable custody history'); END"),
    ("governance_custody_no_delete", "CREATE TRIGGER governance_custody_no_delete BEFORE DELETE ON governance_custody BEGIN SELECT RAISE(ABORT, 'immutable custody history'); END"),
];

const CUSTODY_INSERT: &str = "INSERT INTO governance_custody VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)";

pub struct RecoveryRequest<'a> {
    pub secret: &'a SessionSecret,
    pub scope: &'a ProductScope,
    pub archive_sha256: RawDigest,
    pub authority_sha256: RawDigest,
    pub inbox_sha256: RawDigest,
}

pub struct RecoveryResult {
    pub restored_events: i64,
    pub transfer: i64,
    pub authority_position: i64,
}

pub(crate) fn absent(path: &Path) -> Outcome<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(fault(FaultCode::Io)),
        Ok(_) => Err(fault(FaultCode::Conflict)),
    }
}

pub(crate) fn closed(path: &Path) -> Outcome<()> {
    for suffix in SIDECARS {
        let mut sidecar = path.as_os_str().to_owned();
        sidecar.push(suffix);
        absent(Path::new(&sidecar))?;
    }
    Ok(())
}

pub(crate) fn pinned(path: &Path, expected: RawDigest) -> Outcome<Vec<u8>> {
    closed(path)?;
    let before = file_id(path)?;
    // O_NOFOLLOW | O_NONBLOCK prevents following a replacement symlink or
    // blocking on a replacement pipe before the inode comparison on Linux.
    let file = OpenOptions::new().read(true).custom_flags(0o400000 | 0o4000).open(path)
        .map_err(|_| fault(FaultCode::Io))?;
    let metadata = file.metadata().map_err(|_| fault(FaultCode::Io))?;
    if (metadata.dev(), metadata.ino()) != before {
        return Err(fault(FaultCode::InconsistentCut));
    }
    if metadata.len() > MAX_SNAPSHOT {
        return Err(fault(FaultCode::Limit));
    }
    let mut buffer = Vec::new();
    file.take(MAX_SNAPSHOT + 1).read_to_end(&mut buffer).map_err(|_| fault(FaultCode::Io))?;
    if u64::try_from(buffer.len()).unwrap_or(u64::MAX) > MAX_SNAPSHOT {
        return Err(fault(FaultCode::Limit));
    }
    if RawDigest::of(&buffer) != expected || file_id(path)? != before {
        return Err(fault(FaultCode::Identity));
    }
    // Both SQLite header format bytes must denote a rollback-mode image.
    // A WAL-mode main file alone is not the coordinated backup cut.
    if buffer.get(..16) != Some(b"SQLite format 3\0") || buffer.get(18..20) != Some(&[1, 1]) {
        return Err(fault(FaultCode::InconsistentCut));
    }
    closed(path)?;
    Ok(buffer)
}

pub(crate) struct Scratch(pub(crate) PathBuf);

impl Scratch {
    pub(crate) fn new(parent: &Path) -> Outcome<Self> {
        let id = OperatorId::new_v4().map_err(|_| fault(FaultCode::Io))?;
        let path = parent.join(format!(".syneqis-custody-{}", id.as_str()));
        fs::DirBuilder::new().mode(0o700).create(&path).map_err(|_| fault(FaultCode::Io))?;
        Ok(Self(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn check_evaluation(
    db: &mut SqliteSession, scope: &ProductScope, position: i64, permission: &str, actor: &str,
    generation: i64, policy: &[u8], time: &str, exact_time: bool,
) -> Outcome<()> {
    let workspace = scope.workspace.as_ref().map(|workspace| text(workspace.as_str())).unwrap_or(SqlValue::Null);
    let count = scalar(db.execute(
        "SELECT count(*) FROM authority_evaluations WHERE position=?1 AND permission=?2
         AND reason='GRANTED' AND actor=?3 AND generation=?4 AND policy_digest=?5
         AND source_system=?6 AND tenant=?7 AND workspace IS ?8
         AND (evaluated_at=?9 OR (?10=0 AND evaluated_at<=?9))",
        &[number(position), text(permission), text(actor), number(generation), blob(policy),
         text(scope.source_system.as_str()), text(scope.tenant.as_str()), workspace, text(time),
         number(i64::from(exact_time))],
    )?)?;
    if count != 1 {
        return Err(fault(FaultCode::InconsistentCut));
    }
    Ok(())
}

fn transfer_events(
    source: &mut SqliteSession, target: &mut History, authority: &mut SqliteSession,
    scope: &ProductScope, key: &[u8], auth_position: i64,
) -> Outcome<i64> {
    let count = scalar(source.execute("SELECT count(*) FROM governance_events", &[])?)?;
    if count > MAX_EVENTS {
        return Err(fault(FaultCode::Limit));
    }
    let query = format!("SELECT scope,audience,case_id,command_digest,{EVENT} FROM governance_events WHERE position>? ORDER BY position LIMIT 1");
    let insert = format!("INSERT INTO governance_events(scope,audience,case_id,command_digest,{EVENT}) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)");
    let mut position = 0;
    for _ in 0..count {
        let mut rows = source.execute(&query, &[number(position)])?;
        let mut row = rows.pop().ok_or_else(|| fault(FaultCode::InconsistentCut))?;
        let [SqlValue::Blob(event_scope), SqlValue::Text(audience), SqlValue::Text(case_id), SqlValue::Blob(pin), ..] = row.as_slice() else {
            return Err(fault(FaultCode::Storage));
        };
        if event_scope != key {
            return Err(fault(FaultCode::Scope));
        }
        let (audience, case_id, pin) = (Audience::parse(audience)?, case_id.to_owned(), digest(pin)?);
        let fields = row.split_off(4);
        let event = decode(fields.clone())?;
        let evidence = &event.evidence;
        let receipt = Receipt::try_from_wire(&evidence.exact_receipt, &Limits::hard())?;
        let expiry = Timestamp::try_from_text(&evidence.expires_at)?;
        let intake = Intake {
            revision: evidence.revision, receipt: &receipt, expected_receipt: evidence.receipt_digest, expires_at: &expiry,
        };
        let action = match event.action.as_str() {
            "REGISTER" => Action::Register(intake),
            "SUPERSEDE" => Action::Supersede(intake),
            "CHALLENGE" => Action::Challenge,
            "REVIEW" => Action::Review(event.disposition.ok_or_else(|| fault(FaultCode::InconsistentCut))?),
            "REOPEN" => Action::Reopen,
            "WITHDRAW" => Action::Withdraw,
            _ => return Err(fault(FaultCode::Unsupported)),
        };
        let command = Command { case_id: &case_id, command_id: &event.command_id,
            predecessor: event.predecessor, reason: &event.reason, action };
        let prior = target.head(key, audience, &case_id)?;
        if command.pin()? != pin || prior.as_ref().map(|event| event.position) != event.predecessor
            || event.authority_position >= auth_position
        {
            return Err(fault(FaultCode::InconsistentCut));
        }
        let (expected, state, disposition) = transition(&target.inbox, scope, audience, &command, prior,
            &event.actor, &event.evaluated_at)?;
        if expected != *evidence || state != event.state || disposition != event.disposition {
            return Err(fault(FaultCode::InconsistentCut));
        }
        let policy = event.policy_digest.as_bytes();
        check_evaluation(authority, scope, event.authority_position, command.action.permission(audience),
            &event.actor, event.policy_generation, policy, &event.evaluated_at, true)?;
        if event.audience_authority_position != event.authority_position {
            check_evaluation(authority, scope, event.audience_authority_position, review_permission(audience),
                &event.actor, event.policy_generation, policy, &event.evaluated_at, false)?;
        } else if command.action.permission(audience) != review_permission(audience) {
            return Err(fault(FaultCode::InconsistentCut));
        }
        position = event.position;
        row.extend(fields);
        target.db.execute(&insert, &row)?;
    }
    Ok(count)
}

fn previous_transfers(
    source: &mut SqliteSession, target: &mut History, authority: &mut SqliteSession,
    scope: &ProductScope, key: &[u8], next_position: i64,
) -> Outcome<i64> {
    let rows = source.execute("SELECT * FROM governance_custody ORDER BY sequence LIMIT ?", &[number(MAX_TRANSFERS)])?;
    let mut sequence = 0;
    let mut previous_position = 0;
    for row in rows {
        let [SqlValue::Integer(seq), SqlValue::Blob(scope_key), .., SqlValue::Text(actor),
             SqlValue::Text(at), SqlValue::Integer(position), SqlValue::Integer(generation), SqlValue::Blob(policy)] = row.as_slice() else {
            return Err(fault(FaultCode::InconsistentCut));
        };
        if *seq != sequence + 1 || scope_key != key || !(previous_position < *position && *position < next_position) {
            return Err(fault(FaultCode::InconsistentCut));
        }
        check_evaluation(authority, scope, *position, PERMISSION, actor, *generation, policy, at, true)?;
        target.db.execute(CUSTODY_INSERT, &row)?;
        sequence = *seq;
        previous_position = *position;
    }
    if sequence >= MAX_TRANSFERS {
        return Err(fault(FaultCode::Limit));
    }
    Ok(sequence)
}

/// Bind unchanged historical events to an independently pinned, owner-controlled
/// companion pair. Only a wholly validated new history is published.
pub fn recover(
    destination: &Path, authority: &Path, inbox: &Path, archive: &Path, request: &RecoveryRequest<'_>,
) -> Outcome<RecoveryResult> {
    let authority = owned_input(authority)?;
    let inbox = owned_input(inbox)?;
    let archive = owned_input(archive)?;
    if authority == inbox || archive == inbox || archive == authority {
        return Err(fault(FaultCode::InvalidPath));
    }
    let parent = destination.parent().filter(|path| !path.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let parent = parent.canonicalize().map_err(|_| fault(FaultCode::Io))?;
    let destination = parent.join(destination.file_name().ok_or_else(|| fault(FaultCode::InvalidPath))?);
    absent(&destination)?;
    closed(&destination)?;
    let key = scope_key(request.scope)?;
    let scratch = Scratch::new(&parent)?;
    let source_path = scratch.0.join("source.sqlite3");
    let archive_bytes = pinned(&archive, request.archive_sha256)?;
    OpenOptions::new().mode(0o600).write(true).create_new(true).open(&source_path)
        .and_then(|mut file| file.write_all(&archive_bytes))
        .map_err(|_| fault(FaultCode::Io))?;
    drop(archive_bytes);
    let mut source = SqliteSession::open_read_only(&source_path)?;
    let schema = schema_version(&mut source)?;
    if schema == 0 {
        return Err(fault(FaultCode::Unsupported));
    }
    if source.execute("PRAGMA quick_check(1)", &[])? != vec![vec![text("ok")]]
        || !source.execute("SELECT 1 FROM pragma_foreign_key_check LIMIT 1", &[])?.is_empty()
    {
        return Err(fault(FaultCode::Storage));
    }
    let mut bindings = source.execute(INPUT_QUERY, &[])?;
    let Some(binding) = bindings.pop().filter(|entry| entry.len() == 6) else { return Err(fault(FaultCode::InconsistentCut)); };
    pinned(&authority, request.authority_sha256)?;
    pinned(&inbox, request.inbox_sha256)?;
    syneqis_recipient::governed_review::check_inbox(&inbox)?;
    let mut authority_session = LocalAuthority::open(&authority)?;
    let allowance = authority_session.authorize_evidence_recovery(request.secret, request.scope, || {
        pinned(&authority, request.authority_sha256).map(|_| ())
    })?;
    if !allowance.may_request() || allowance.scope != *request.scope || allowance.permission != PERMISSION {
        return Err(fault(FaultCode::Scope));
    }
    let actor = allowance.actor.as_deref().ok_or_else(|| fault(FaultCode::Identity))?;
    let mut readback = SqliteSession::open_read_only(&authority)?;
    readback.execute("BEGIN", &[])?;
    let candidate_path = scratch.0.join("governance.sqlite3");
    let mut candidate = History::open(&candidate_path, &authority, &inbox)?;
    let result = candidate.write(|target| {
        for (_, sql) in SCHEMA {
            target.db.execute(sql, &[])?;
        }
        let restored_events = transfer_events(&mut source, target, &mut readback, request.scope, &key, allowance.position)?;
        let retained = if schema == 2 {
            previous_transfers(&mut source, target, &mut readback, request.scope, &key, allowance.position)?
        } else { 0 };
        let transfer = retained + 1;
        let mut row = vec![number(transfer), blob(&key), blob(request.archive_sha256.as_bytes()),
            blob(request.authority_sha256.as_bytes()), blob(request.inbox_sha256.as_bytes())];
        row.extend(binding);
        row.extend([number(restored_events), text(actor), text(&allowance.evaluated_at), number(allowance.position),
            number(allowance.generation), blob(allowance.policy_digest.as_bytes())]);
        target.db.execute(CUSTODY_INSERT, &row)?;
        target.db.execute("PRAGMA user_version=2", &[])?;
        target.admit()?;
        Ok(RecoveryResult { restored_events, transfer, authority_position: allowance.position })
    })?;
    drop(candidate);
    pinned(&inbox, request.inbox_sha256)?;
    closed(&candidate_path)?;
    closed(&destination)?;
    File::open(&candidate_path).and_then(|file| file.sync_all()).map_err(|_| fault(FaultCode::Io))?;
    fs::hard_link(&candidate_path, &destination).map_err(|error| fault(match error.kind() {
        std::io::ErrorKind::AlreadyExists => FaultCode::Conflict,
        _ => FaultCode::Io,
    }))?;
    // Drop the temporary name before announcing a single-link owned file.
    drop(scratch);
    File::open(&parent).and_then(|dir| dir.sync_all()).map_err(|_| fault(FaultCode::Io))?;
    Ok(result)
}
