use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use syneqis_identity::local::Evaluation;
use syneqis_kernel::RawDigest;
use syneqis_recipient::{
    governed_review::{Audience, Disposition},
    ReleaseVersion,
};
use syneqis_storage::{SqlValue, SqliteSession};
use syneqis_wire::{FaultCode, FromCheckedWire, Limits, Outcome, Receipt, Timestamp, ValidatedText, WireRead};

use super::{fault, hex, Command, Event, Evidence, State};

pub mod recovery;

const APPLICATION: i64 = 0x53594756;
const SCHEMA: &[(&str, &str)] = &[
    (
        "governance_inputs",
        "CREATE TABLE governance_inputs (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    authority_path TEXT NOT NULL, authority_device TEXT NOT NULL, authority_inode TEXT NOT NULL,
    inbox_path TEXT NOT NULL, inbox_device TEXT NOT NULL, inbox_inode TEXT NOT NULL
) STRICT",
    ),
    (
        "governance_events",
        "CREATE TABLE governance_events (
    position INTEGER PRIMARY KEY CHECK(position > 0),
    scope BLOB NOT NULL,
    audience TEXT NOT NULL CHECK(audience IN ('review-full','review-limited')),
    case_id TEXT NOT NULL,
    command_id TEXT NOT NULL,
    command_digest BLOB NOT NULL CHECK(length(command_digest) = 32),
    predecessor INTEGER UNIQUE CHECK(predecessor < position),
    action TEXT NOT NULL CHECK(action IN ('REGISTER','SUPERSEDE','CHALLENGE','REVIEW','REOPEN','WITHDRAW')),
    reason TEXT NOT NULL CHECK(length(reason) > 0),
    actor TEXT NOT NULL,
    evaluated_at TEXT NOT NULL,
    authority_position INTEGER NOT NULL CHECK(authority_position > 0),
    audience_authority_position INTEGER NOT NULL CHECK(audience_authority_position > 0 AND audience_authority_position <= authority_position),
    policy_generation INTEGER NOT NULL CHECK(policy_generation > 0),
    policy_digest BLOB NOT NULL CHECK(length(policy_digest) = 32),
    revision TEXT NOT NULL CHECK(revision IN ('1','2')),
    subject BLOB NOT NULL,
    intent_id TEXT NOT NULL,
    binding_id TEXT NOT NULL,
    exact_receipt BLOB NOT NULL,
    receipt_digest BLOB NOT NULL CHECK(length(receipt_digest) = 32),
    evidence_status TEXT NOT NULL,
    intake_state TEXT NOT NULL CHECK(intake_state IN ('RECEIVED','PENDING')),
    expires_at TEXT NOT NULL,
    submitter TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('PENDING_REVIEW','CHALLENGED','REVIEWED','WITHDRAWN')),
    disposition TEXT CHECK(disposition IN ('SUPPORTED_SCOPED','GAP','REVIEW_REQUIRED')),
    CHECK((state = 'REVIEWED') = (disposition IS NOT NULL)),
    CHECK((action = 'REGISTER') = (predecessor IS NULL)),
    UNIQUE(scope,audience,command_id),
    UNIQUE(scope,audience,case_id,position),
    FOREIGN KEY(scope,audience,case_id,predecessor) REFERENCES governance_events(scope,audience,case_id,position)
) STRICT",
    ),
    (
        "governance_start",
        "CREATE UNIQUE INDEX governance_start ON governance_events(scope,audience,case_id) WHERE predecessor IS NULL",
    ),
    (
        "governance_submission",
        "CREATE UNIQUE INDEX governance_submission ON governance_events(scope,audience,intent_id) WHERE action IN ('REGISTER','SUPERSEDE')",
    ),
    (
        "governance_events_no_update",
        "CREATE TRIGGER governance_events_no_update BEFORE UPDATE ON governance_events BEGIN SELECT RAISE(ABORT, 'immutable evidence history'); END",
    ),
    (
        "governance_events_no_delete",
        "CREATE TRIGGER governance_events_no_delete BEFORE DELETE ON governance_events BEGIN SELECT RAISE(ABORT, 'immutable evidence history'); END",
    ),
    (
        "governance_inputs_no_update",
        "CREATE TRIGGER governance_inputs_no_update BEFORE UPDATE ON governance_inputs BEGIN SELECT RAISE(ABORT, 'immutable evidence inputs'); END",
    ),
    (
        "governance_inputs_no_delete",
        "CREATE TRIGGER governance_inputs_no_delete BEFORE DELETE ON governance_inputs BEGIN SELECT RAISE(ABORT, 'immutable evidence inputs'); END",
    ),
];

pub(crate) const EVENT: &str = "position,predecessor,command_id,action,reason,actor,evaluated_at,
    authority_position,audience_authority_position,policy_generation,policy_digest,revision,
    subject,intent_id,binding_id,exact_receipt,receipt_digest,evidence_status,intake_state,
    expires_at,submitter,state,disposition";
const INPUT_QUERY: &str = "SELECT authority_path,authority_device,authority_inode,inbox_path,inbox_device,inbox_inode FROM governance_inputs WHERE singleton=1";
const HISTORY: &str = "FROM governance_events WHERE scope=? AND audience=? AND case_id=?";

pub(super) struct History {
    db: SqliteSession,
    authority: PathBuf,
    inbox: PathBuf,
    inputs: Vec<SqlValue>,
    usable: bool,
}

pub(super) struct Row<'a, 'b> {
    pub scope_key: &'a [u8],
    pub audience: Audience,
    pub command: &'a Command<'b>,
    pub pin: RawDigest,
    pub actor: &'a str,
    pub auth: &'a Evaluation,
    pub audience_authority_position: i64,
    pub evidence: Evidence,
    pub state: State,
    pub disposition: Option<Disposition>,
}

pub(super) fn owned_input(path: &Path) -> Outcome<PathBuf> {
    let offered = file_id(path)?;
    let canonical = path.canonicalize().map_err(|_| fault(FaultCode::Io))?;
    if offered != file_id(&canonical)? || canonical.to_str().is_none() {
        return Err(fault(FaultCode::InvalidPath));
    }
    Ok(canonical)
}

fn file_id(path: &Path) -> Outcome<(u64, u64)> {
    let metadata = fs::symlink_metadata(path).map_err(|_| fault(FaultCode::Io))?;
    if !metadata.is_file() || metadata.nlink() != 1 {
        return Err(fault(FaultCode::InvalidPath));
    }
    Ok((metadata.dev(), metadata.ino()))
}

fn owned_inputs(authority: &Path, inbox: &Path) -> Outcome<Vec<SqlValue>> {
    let mut result = Vec::new();
    for path in [authority, inbox] {
        let (device, inode) = file_id(path)?;
        result.extend([
            text(path.to_str().ok_or_else(|| fault(FaultCode::InvalidPath))?),
            text(&device.to_string()),
            text(&inode.to_string()),
        ]);
    }
    Ok(result)
}

impl History {
    pub fn open(path: &Path, authority: &Path, inbox: &Path) -> Outcome<Self> {
        if let Ok(existing) = path.canonicalize() {
            if existing == authority || existing == inbox {
                return Err(fault(FaultCode::InvalidPath));
            }
            owned_input(path)?;
        }
        let db = SqliteSession::open(path)?;
        let mut history = Self {
            db,
            authority: authority.to_owned(),
            inbox: inbox.to_owned(),
            inputs: owned_inputs(authority, inbox)?,
            usable: true,
        };
        history.db.execute("PRAGMA recursive_triggers=ON", &[])?;
        history.write(Self::admit)?;
        Ok(history)
    }

    fn admit(&mut self) -> Outcome<()> {
        match schema_version(&mut self.db)? {
            0 => {
                for (_, statement) in SCHEMA {
                    self.db.execute(statement, &[])?;
                }
                self.db.execute("PRAGMA application_id=0x53594756", &[])?;
                self.db.execute("PRAGMA user_version=1", &[])?;
                self.db.execute(
                    "INSERT INTO governance_inputs VALUES(1,?,?,?,?,?,?)",
                    &self.inputs,
                )?;
            }
            1 | 2 => (),
            _ => return Err(fault(FaultCode::Unsupported)),
        }
        if self.db.execute(INPUT_QUERY, &[])? != vec![self.inputs.clone()] {
            return Err(fault(FaultCode::Identity));
        }
        if !self.db.execute("PRAGMA foreign_key_check", &[])?.is_empty() {
            return Err(fault(FaultCode::Storage));
        }
        Ok(())
    }

    fn verify_inputs(&self) -> Outcome<()> {
        if !self.usable {
            return Err(fault(FaultCode::Storage));
        }
        if owned_inputs(&self.authority, &self.inbox)? != self.inputs {
            return Err(fault(FaultCode::InconsistentCut));
        }
        Ok(())
    }

    pub fn write<T>(&mut self, action: impl FnOnce(&mut Self) -> Outcome<T>) -> Outcome<T> {
        self.verify_inputs()?;
        self.db.execute("BEGIN IMMEDIATE", &[])?;
        let result = action(self).and_then(|value| {
            self.verify_inputs()?;
            self.db.execute("COMMIT", &[])?;
            Ok(value)
        });
        if result.is_err() && self.db.execute("ROLLBACK", &[]).is_err() {
            self.usable = false;
        }
        result
    }

    pub fn command(
        &mut self,
        scope_key: &[u8],
        audience: Audience,
        command: &str,
    ) -> Outcome<Option<(i64, String, RawDigest)>> {
        let result = self.db.execute(
            "SELECT position,actor,command_digest FROM governance_events WHERE scope=? AND audience=? AND command_id=?",
            &[blob(scope_key), text(audience.as_str()), text(command)],
        )?;
        match result.as_slice() {
            [] => Ok(None),
            [fields] => match fields.as_slice() {
                [SqlValue::Integer(position), SqlValue::Text(actor), SqlValue::Blob(pin)] => {
                    Ok(Some((*position, actor.to_owned(), digest(pin)?)))
                }
                _ => Err(fault(FaultCode::Storage)),
            },
            _ => Err(fault(FaultCode::Storage)),
        }
    }

    pub fn head(&mut self, scope_key: &[u8], audience: Audience, case: &str) -> Outcome<Option<Event>> {
        self.verify_inputs()?;
        let statement = format!("SELECT {EVENT} {HISTORY} ORDER BY position DESC LIMIT 1");
        let mut rows = self.db.execute(&statement, &[blob(scope_key), text(audience.as_str()), text(case)])?;
        self.verify_inputs()?;
        rows.pop().map(decode).transpose()
    }

    pub fn page(
        &mut self,
        scope_key: &[u8],
        audience: Audience,
        case: &str,
        after: i64,
        limit: u32,
    ) -> Outcome<Vec<Event>> {
        self.verify_inputs()?;
        let statement = format!("SELECT {EVENT} {HISTORY} AND position>? ORDER BY position LIMIT ?");
        let rows = self.db.execute(
            &statement,
            &[blob(scope_key), text(audience.as_str()), text(case), number(after), number(i64::from(limit))],
        )?;
        self.verify_inputs()?;
        rows.into_iter().map(decode).collect()
    }

    pub fn heads(&mut self, scope: &[u8], audience: Audience, after: &str, limit: u32) -> Outcome<Vec<(String, Event)>> {
        self.verify_inputs()?;
        let query = format!("SELECT case_id,{EVENT} FROM governance_events e WHERE e.scope=?1 AND e.audience=?2
            AND e.case_id>?3 AND NOT EXISTS (SELECT 1 FROM governance_events next WHERE next.predecessor=e.position)
            ORDER BY e.case_id LIMIT ?4");
        let rows = self.db.execute(&query, &[blob(scope), text(audience.as_str()), text(after), number(i64::from(limit))])?;
        self.verify_inputs()?;
        rows.into_iter().map(|row| {
            let mut cells = row.into_iter();
            let Some(SqlValue::Text(case)) = cells.next() else { return Err(fault(FaultCode::Storage)); };
            syneqis_wire::Id::try_from_text(&case)?;
            Ok((case, decode(cells.collect())?))
        }).collect()
    }

    pub fn append(&mut self, row: Row<'_, '_>) -> Outcome<i64> {
        if matches!(row.command.action, super::Action::Register(_) | super::Action::Supersede(_))
            && !self.db.execute(
                "SELECT position FROM governance_events WHERE scope=? AND audience=? AND intent_id=? AND action IN ('REGISTER','SUPERSEDE') LIMIT 1",
                &[blob(row.scope_key), text(row.audience.as_str()), text(&row.evidence.intent_id)],
            )?.is_empty()
        {
            return Err(fault(FaultCode::Conflict));
        }
        let values = [
            blob(row.scope_key),
            text(row.audience.as_str()),
            text(row.command.case_id),
            text(row.command.command_id),
            blob(row.pin.as_bytes()),
            row.command.predecessor.map(number).unwrap_or(SqlValue::Null),
            text(row.command.action.name()),
            text(row.command.reason),
            text(row.actor),
            text(&row.auth.evaluated_at),
            number(row.auth.position),
            number(row.audience_authority_position),
            number(row.auth.generation),
            blob(row.auth.policy_digest.as_bytes()),
            text(row.evidence.revision.as_str()),
            SqlValue::Blob(row.evidence.subject),
            SqlValue::Text(row.evidence.intent_id),
            SqlValue::Text(row.evidence.binding_id),
            SqlValue::Blob(row.evidence.exact_receipt),
            blob(row.evidence.receipt_digest.as_bytes()),
            SqlValue::Text(row.evidence.evidence_status),
            SqlValue::Text(row.evidence.intake_state),
            SqlValue::Text(row.evidence.expires_at),
            SqlValue::Text(row.evidence.submitter),
            text(row.state.code()),
            row.disposition.map(|value| text(value.as_str())).unwrap_or(SqlValue::Null),
        ];
        scalar(self.db.execute(
            "INSERT INTO governance_events(
                scope,audience,case_id,command_id,command_digest,predecessor,action,reason,actor,
                evaluated_at,authority_position,audience_authority_position,policy_generation,
                policy_digest,revision,subject,intent_id,binding_id,exact_receipt,receipt_digest,
                evidence_status,intake_state,expires_at,submitter,state,disposition
             ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) RETURNING position",
            &values,
        )?)
    }
}

pub(crate) fn schema_version(db: &mut SqliteSession) -> Outcome<i64> {
    let owner = pragma(db, "PRAGMA application_id")?;
    let version = pragma(db, "PRAGMA user_version")?;
    let objects = db.execute(
        "SELECT name,sql FROM sqlite_schema WHERE substr(name,1,7) != 'sqlite_' ORDER BY name",
        &[],
    )?;
    if owner == 0 && version == 0 && objects.is_empty() {
        return Ok(0);
    }
    if owner != APPLICATION || !matches!(version, 1 | 2) {
        return Err(fault(FaultCode::Unsupported));
    }
    let mut schema = SCHEMA.to_vec();
    if version == 2 {
        schema.extend_from_slice(recovery::SCHEMA);
    }
    schema.sort_unstable_by_key(|(name, _)| *name);
    let expected = schema.into_iter().map(|(name, sql)| vec![text(name), text(sql)]).collect::<Vec<_>>();
    if objects != expected {
        return Err(fault(FaultCode::Unsupported));
    }
    if version == 2 && db.execute("SELECT sequence FROM governance_custody ORDER BY sequence DESC LIMIT 1", &[])?.is_empty() {
        return Err(fault(FaultCode::InconsistentCut));
    }
    Ok(version)
}

fn text(value: &str) -> SqlValue {
    SqlValue::Text(value.to_owned())
}

fn blob(value: &[u8]) -> SqlValue {
    SqlValue::Blob(value.to_vec())
}

fn number(value: i64) -> SqlValue {
    SqlValue::Integer(value)
}

fn digest(bytes: &[u8]) -> Outcome<RawDigest> {
    let bytes = <[u8; 32]>::try_from(bytes).map_err(|_| fault(FaultCode::Storage))?;
    RawDigest::from_hex(&hex(&bytes))
}

fn pragma(db: &mut SqliteSession, statement: &str) -> Outcome<i64> {
    scalar(db.execute(statement, &[])?)
}

fn scalar(result: Vec<Vec<SqlValue>>) -> Outcome<i64> {
    if let [row] = result.as_slice() {
        if let [SqlValue::Integer(value)] = row.as_slice() {
            return Ok(*value);
        }
    }
    Err(fault(FaultCode::Storage))
}

fn decode(fields: Vec<SqlValue>) -> Outcome<Event> {
    use SqlValue::{Blob, Integer, Text};
    let fields = <[SqlValue; 23]>::try_from(fields).map_err(|_| fault(FaultCode::Storage))?;
    let [
        Integer(position), predecessor, Text(command_id), Text(action), Text(reason), Text(actor),
        Text(evaluated_at), Integer(authority_position), Integer(audience_authority_position),
        Integer(policy_generation), Blob(policy_digest), Text(revision), Blob(subject), Text(intent_id),
        Text(binding_id), Blob(exact_receipt), Blob(receipt_digest), Text(evidence_status),
        Text(intake_state), Text(expires_at), Text(submitter), Text(state), disposition,
    ] = fields else {
        return Err(fault(FaultCode::Storage));
    };
    let predecessor = match predecessor {
        SqlValue::Null => None,
        Integer(value) => Some(value),
        _ => return Err(fault(FaultCode::Storage)),
    };
    let revision = match revision.as_str() {
        "1" => ReleaseVersion::V1,
        "2" => ReleaseVersion::V2,
        _ => return Err(fault(FaultCode::Storage)),
    };
    let disposition = match disposition {
        SqlValue::Null => None,
        Text(value) => Some(Disposition::parse(&value)?),
        _ => return Err(fault(FaultCode::Storage)),
    };
    let receipt_digest = digest(&receipt_digest)?;
    let receipt = Receipt::try_from_wire(&exact_receipt, &Limits::hard())?;
    if RawDigest::of(receipt.canonical_wire_bytes()) != receipt_digest
        || receipt.canonical_wire_bytes() != exact_receipt
        || revision.subject_bytes() != subject
        || syneqis_recipient::governed_review::binding_id(revision) != binding_id
    {
        return Err(fault(FaultCode::InconsistentCut));
    }
    Timestamp::try_from_text(&evaluated_at)?;
    Timestamp::try_from_text(&expires_at)?;
    Ok(Event {
        position,
        predecessor,
        command_id,
        action,
        reason,
        actor,
        evaluated_at,
        authority_position,
        audience_authority_position,
        policy_generation,
        policy_digest: digest(&policy_digest)?,
        evidence: Evidence {
            revision,
            subject,
            intent_id,
            binding_id,
            exact_receipt,
            receipt_digest,
            evidence_status,
            intake_state,
            expires_at,
            submitter,
        },
        state: State::parse(&state)?,
        disposition,
    })
}
