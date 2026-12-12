//! Owner-custodied local current permission service; no executable grants.
pub mod admission;
pub mod adaptation;
pub mod arbiter_policy;
pub mod adjudication;
pub mod approval;
#[cfg(test)]
mod approval_tests;
#[cfg(test)]
mod adjudication_tests;
pub mod eligibility;
pub mod inspection;
pub mod monitoring;
pub mod release;
pub mod recipient_review;
#[cfg(test)]
mod release_tests;
#[cfg(test)]
mod monitoring_tests;
pub mod registry;
pub use eligibility::{CapabilityFinding, CapabilityRequest, Compatibility};

use super::{fault, field, nullable_text, object, rows, shape, text, AccessFinding, Projection};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use syneqis_kernel::{
    OperatorId, ProductScope, RawDigest, SourceSystemId, TenantId, Timestamp, ValidatedText,
    WorkspaceId,
};
use syneqis_storage::{SqlValue, SqliteSession};
use syneqis_wire::{ApiC3938B54D1E7, FaultCode, Limits, Outcome, Value, WireV1};

const APP_ID: i64 = 0x53594e41; // SYNA, distinct from SYNR and D0.
const FORMAT: &str = "syneqis-m02-local-policy/v1";
const TABLES: [(&str, &str); 4] = [
    ("authority_policies", "CREATE TABLE authority_policies (generation INTEGER PRIMARY KEY CHECK(generation > 0), payload BLOB NOT NULL, digest BLOB NOT NULL CHECK(length(digest)=32), installed_at TEXT NOT NULL) STRICT"),
    ("authority_sessions", "CREATE TABLE authority_sessions (session_id TEXT PRIMARY KEY NOT NULL, secret_digest BLOB NOT NULL UNIQUE CHECK(length(secret_digest)=32), actor TEXT NOT NULL, generation INTEGER NOT NULL REFERENCES authority_policies(generation), issued_at TEXT NOT NULL, expires_at TEXT NOT NULL CHECK(expires_at > issued_at)) STRICT"),
    ("authority_revocations", "CREATE TABLE authority_revocations (session_id TEXT PRIMARY KEY NOT NULL REFERENCES authority_sessions(session_id), revoked_at TEXT NOT NULL) STRICT"),
    ("authority_evaluations", "CREATE TABLE authority_evaluations (position INTEGER PRIMARY KEY CHECK(position > 0), evaluated_at TEXT NOT NULL, session_id TEXT REFERENCES authority_sessions(session_id), actor TEXT, generation INTEGER NOT NULL REFERENCES authority_policies(generation), policy_digest BLOB NOT NULL CHECK(length(policy_digest)=32), source_system TEXT NOT NULL, tenant TEXT NOT NULL, workspace TEXT, permission TEXT NOT NULL, reason TEXT NOT NULL, matched_roles BLOB NOT NULL) STRICT"),
];
const CLOCK_INDEXES: [(&str, &str); 4] = [
    ("authority_policies", "installed_at"),
    ("authority_sessions", "issued_at"),
    ("authority_revocations", "revoked_at"),
    ("authority_evaluations", "evaluated_at"),
];
const CLOCK_FENCE_SQL: &str = "SELECT max(at) FROM (SELECT max(installed_at) AS at FROM authority_policies UNION ALL SELECT max(issued_at) FROM authority_sessions UNION ALL SELECT max(revoked_at) FROM authority_revocations UNION ALL SELECT max(evaluated_at) FROM authority_evaluations)";
const SUPPORTED: &[&str] = &[
    "valkyrie.read", "valkyrie.register", "valkyrie.administer_contract",
    "evidence.read", "evidence.submit", "evidence.annotate", "mission.read", "mission.create", "mission.activate",
    "evidence.recover",
    "evidence.case.manage", "evidence.case.respond", "evidence.case.review",
    "proposal.read", "proposal.submit", "hmwh.read", "hmwh.initiate_review", "hmwh.assess",
    "arbiter.read", "arbiter.evaluate", "policy_change.propose", "approval.request_local_record", "approval.consume_local_record", "approval.revoke_local_record", "approval.read", "approval.decide_exact_artifact",
    "decision.read", "decision.verify_integrity", "replay.read", "intake.register_local_schedule", "release.publish_local",
    "recipient.review.full", "recipient.review.limited",
    "recipient.correct.full", "recipient.correct.limited",
    "recipient.supersede.full", "recipient.supersede.limited",
    "adaptation.stage", "adaptation.assess", "adaptation.apply", "adaptation.read",
    "outreach.prepare_local",
    "recipient.reliance.activate.full", "recipient.reliance.withdraw.full", "recipient.reliance.inspect.full",
];
const EXCLUDED: &[&str] = &[
    "crm.send", "campaign.modify", "external_message.approve_or_send",
    "trade.propose_or_execute", "company_twin.promote_or_modify",
    "sensitive_inference.access_or_act", "maso.access", "public_publish",
    "unrestricted_tool.execute", "policy.activate_automatically", "ledger.modify_history",
    "integrity.override", "entity_twin.direct_mutate_released_snapshot",
    "entity_twin.external_dispatch", "entity_twin.live_crm_write", "entity_twin.public_publish",
    "stakeholder_profile.psychological_inference", "stakeholder_profile.emotional_inference",
    "employee_profile.productivity_score", "employee_profile.loyalty_score",
];

fn t(v: &str) -> SqlValue { SqlValue::Text(v.to_owned()) }
fn n(v: i64) -> SqlValue { SqlValue::Integer(v) }
fn b(v: &[u8]) -> SqlValue { SqlValue::Blob(v.to_vec()) }
fn opt(v: Option<&str>) -> SqlValue { v.map(t).unwrap_or(SqlValue::Null) }
fn storage() -> syneqis_wire::Fault { fault(FaultCode::Storage) }
fn one(mut result: Vec<Vec<SqlValue>>) -> Outcome<Vec<SqlValue>> {
    if result.len() != 1 { return Err(storage()); }
    result.pop().ok_or_else(storage)
}
fn number(db: &mut SqliteSession, sql: &str) -> Outcome<i64> {
    match one(db.execute(sql, &[])?)?.as_slice() {
        [SqlValue::Integer(x)] => Ok(*x),
        _ => Err(storage()),
    }
}

// A database is bound to one exact scope by its first immutable M02 policy.
const CAPABILITY_TABLES: &[(&str, &str)] = &[
    ("capability_agents", "CREATE TABLE capability_agents (agent_id TEXT PRIMARY KEY NOT NULL, role TEXT NOT NULL CHECK(role IN ('RESEARCHER','REVIEWER')), registered_at INTEGER NOT NULL UNIQUE REFERENCES authority_evaluations(position)) STRICT"),
    ("capability_contracts", "CREATE TABLE capability_contracts (contract_id TEXT PRIMARY KEY NOT NULL, agent_id TEXT NOT NULL REFERENCES capability_agents(agent_id), version INTEGER NOT NULL CHECK(version > 0), profile TEXT NOT NULL CHECK(profile IN ('RESEARCH_NOTE','REPLAY_ASSESSMENT')), valid_from TEXT NOT NULL, valid_until TEXT CHECK(valid_until > valid_from), drafted_at INTEGER NOT NULL UNIQUE REFERENCES authority_evaluations(position), UNIQUE(agent_id,version), UNIQUE(contract_id,agent_id)) STRICT"),
    ("capability_transitions", "CREATE TABLE capability_transitions (position INTEGER PRIMARY KEY, contract_id TEXT NOT NULL, agent_id TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('DRAFT','ACTIVE','SUSPENDED','REVOKED','SUPERSEDED')), authority_position INTEGER NOT NULL REFERENCES authority_evaluations(position), UNIQUE(contract_id,authority_position), FOREIGN KEY(contract_id,agent_id) REFERENCES capability_contracts(contract_id,agent_id)) STRICT"),
    ("capability_agent_states", "CREATE TABLE capability_agent_states (position INTEGER PRIMARY KEY, agent_id TEXT NOT NULL REFERENCES capability_agents(agent_id), state TEXT NOT NULL CHECK(state IN ('DRAFT','ACTIVE','SUSPENDED','REVOKED')), authority_position INTEGER NOT NULL UNIQUE REFERENCES authority_evaluations(position)) STRICT"),
    ("capability_commands", "CREATE TABLE capability_commands (authority_position INTEGER PRIMARY KEY REFERENCES authority_evaluations(position), command TEXT NOT NULL, agent_id TEXT NOT NULL, contract_id TEXT, details BLOB NOT NULL, result TEXT NOT NULL) STRICT"),
    ("capability_checks", "CREATE TABLE capability_checks (authority_position INTEGER PRIMARY KEY REFERENCES authority_evaluations(position), agent_id TEXT NOT NULL, expected_contract TEXT NOT NULL, expected_version INTEGER NOT NULL CHECK(expected_version > 0), tool TEXT NOT NULL, operation TEXT NOT NULL, action_class TEXT NOT NULL, output TEXT NOT NULL, data_scope TEXT NOT NULL, reason TEXT NOT NULL) STRICT"),
];
const CAPABILITY_INDEXES: &[(&str, &str)] = &[
    ("capability_contract_head", "CREATE INDEX capability_contract_head ON capability_transitions(contract_id,position DESC)"),
    ("capability_last_activation", "CREATE INDEX capability_last_activation ON capability_transitions(agent_id,position DESC) WHERE state='ACTIVE'"),
    ("capability_agent_head", "CREATE INDEX capability_agent_head ON capability_agent_states(agent_id,position DESC)"),
];

type Schema = Vec<(String, String)>;

fn history_schema(tables: &[(&str, &str)]) -> Schema {
    let mut result = Vec::new();
    for &(name, sql) in tables {
        result.push((name.to_owned(), sql.to_owned()));
        for event in ["UPDATE", "DELETE"] {
            let trigger = format!("{name}_no_{}", event.to_ascii_lowercase());
            let sql = format!("CREATE TRIGGER {trigger} BEFORE {event} ON {name} BEGIN SELECT RAISE(ABORT, 'immutable authority history'); END");
            result.push((trigger, sql));
        }
    }
    result
}

fn identity_schema() -> Schema {
    let mut result = history_schema(&TABLES);
    for (table, column) in CLOCK_INDEXES {
        let name = format!("{table}_clock");
        let sql = format!("CREATE INDEX {name} ON {table}({column})");
        result.push((name, sql));
    }
    result
}

fn capability_schema() -> Schema {
    let mut result = history_schema(CAPABILITY_TABLES);
    result.extend(CAPABILITY_INDEXES.iter().map(|&(name, sql)| (name.to_owned(), sql.to_owned())));
    result
}

fn verify_schema(db: &mut SqliteSession, mut schema: Schema) -> Outcome<()> {
    // Fetch one extra row to detect unexpected objects while bounding the result.
    let existing = db.execute(
        "SELECT name, substr(sql,1,4096) FROM sqlite_schema WHERE substr(name,1,7) != 'sqlite_' ORDER BY name LIMIT ?1",
        &[n(schema.len() as i64 + 1)],
    )?;
    schema.sort_by(|a,b| a.0.cmp(&b.0));
    let expected: Vec<_> = schema.into_iter().map(|(name, sql)| vec![t(&name), t(&sql)]).collect();
    if existing != expected { return Err(storage()); }
    Ok(())
}

fn create_schema(db: &mut SqliteSession, schema: Schema) -> Outcome<()> {
    for (_, sql) in schema { db.execute(&sql, &[])?; }
    Ok(())
}

fn v2_schema() -> Schema {
    let mut schema = identity_schema();
    schema.extend(capability_schema());
    schema
}

fn v3_schema() -> Schema {
    let mut schema = v2_schema();
    schema.extend(admission::schema());
    schema
}

fn v4_schema() -> Schema {
    let mut schema = v3_schema();
    schema.extend(adjudication::schema());
    schema
}

fn v5_schema() -> Schema {
    let mut schema = v4_schema();
    schema.extend(approval::schema());
    schema
}

fn v6_schema() -> Schema {
    let mut schema = v5_schema();
    schema.extend(monitoring::schema());
    schema
}

fn v7_schema() -> Schema {
    let mut schema = v6_schema();
    schema.extend(release::schema());
    schema
}

fn v8_schema() -> Schema {
    let mut schema = v7_schema();
    schema.extend(monitoring::recurring_schema());
    schema
}

fn v9_schema() -> Schema {
    let mut schema = v8_schema();
    schema.extend(adaptation::schema());
    schema
}

fn v10_schema() -> Schema {
    let mut schema = v9_schema();
    schema.extend(release::briefing::schema());
    schema
}

fn admit(db: &mut SqliteSession) -> Outcome<()> {
    let version = number(db, "PRAGMA user_version")?;
    match (number(db, "PRAGMA application_id")?, version) {
        (0, 0) => {
            verify_schema(db, vec![])?;
            create_schema(db, v2_schema())?;
            db.execute("PRAGMA application_id=0x53594e41", &[])?;
        }
        (APP_ID, 1) => {
            verify_schema(db, identity_schema())?;
            create_schema(db, capability_schema())?;
        }
        (APP_ID, 2) => verify_schema(db, v2_schema())?,
        (APP_ID, 3) => verify_schema(db, v3_schema())?,
        (APP_ID, 4) => verify_schema(db, v4_schema())?,
        (APP_ID, 5) => verify_schema(db, v5_schema())?,
        (APP_ID, 6) => verify_schema(db, v6_schema())?,
        (APP_ID, 7) => verify_schema(db, v7_schema())?,
        (APP_ID, 8) => verify_schema(db, v8_schema())?,
        (APP_ID, 9) => return verify_schema(db, v9_schema()),
        (APP_ID, 10) => return verify_schema(db, v10_schema()),
        _ => return Err(fault(FaultCode::Unsupported)),
    }
    if version < 3 {
        create_schema(db, admission::schema())?;
    }
    if version < 4 {
        create_schema(db, adjudication::schema())?;
    }
    if version < 5 {
        create_schema(db, approval::schema())?;
    }
    if version < 6 {
        create_schema(db, monitoring::schema())?;
    }
    if version < 7 {
        create_schema(db, release::schema())?;
    }
    if version < 8 {
        create_schema(db, monitoring::recurring_schema())?;
    }
    create_schema(db, adaptation::schema())?;
    db.execute("PRAGMA user_version=9", &[])?;
    verify_schema(db, v9_schema())
}

fn policy_value(bytes: &[u8]) -> Outcome<(ProductScope, Value)> {
    let value = WireV1::parse_strict(bytes, &Limits::hard())?;
    let root = object(&value)?;
    if text(root, "schema")? != FORMAT || root.len() != 8 {
        return Err(fault(FaultCode::Unsupported));
    }
    let h = object(field(root, "scope")?)?;
    if h.len() != 3 { return Err(shape()); }
    let workspace = nullable_text(h, "workspace")?.ok_or_else(|| fault(FaultCode::Scope))?;
    let scope = ProductScope {
        source_system: SourceSystemId::parse(text(h, "source_system")?)?,
        tenant: TenantId::parse(text(h, "tenant")?)?,
        workspace: Some(WorkspaceId::parse(workspace)?),
    };
    let p = Projection::read(root)?;
    let tenant = scope.tenant.as_str();
    if p.tenants.len() != 1 || !p.tenants.contains_key(tenant) ||
        p.workspaces.len() != 1 || p.workspaces.get(workspace).is_none_or(|w| w.tenant != tenant) ||
        p.operators.values().any(|o| o.tenant != tenant) {
        return Err(fault(FaultCode::Scope));
    }
    for operator in p.operators.keys() { OperatorId::parse(operator)?; }
    for m in p.memberships.values() {
        if !m.is_operator || m.tenant != tenant || m.workspace != workspace ||
            !p.operators.contains_key(m.principal) || !p.roles.contains_key(m.role) {
            return Err(fault(FaultCode::Scope));
        }
        if m.until.as_ref().is_some_and(|end| end.as_str() <= m.from.as_str()) {
            return Err(shape());
        }
    }
    for (role, permission) in &p.permissions {
        if !p.roles.contains_key(role) || !SUPPORTED.contains(permission) {
            return Err(fault(FaultCode::Unsupported));
        }
    }
    // A live policy is this closed projection, not an archived observed_at capture.
    for (table, keys) in [
        ("tenants", &["tenant_id","status"][..]),
        ("operators", &["operator_id","tenant_id","status"][..]),
        ("workspaces", &["workspace_id","tenant_id","status"][..]),
        ("workspace_memberships", &["membership_id","tenant_id","workspace_id","principal_type","principal_id","role_id","status","valid_from","valid_until"][..]),
        ("roles", &["role_id","status"][..]),
        ("role_permissions", &["role_id","permission_key"][..]),
    ] {
        for row in rows(root, table)? {
            let map = object(row)?;
            if map.len() != keys.len() || keys.iter().any(|key| !map.contains_key(*key)) {
                return Err(shape());
            }
        }
    }
    Ok((scope, value))
}

struct Policy {
    generation: i64,
    digest: RawDigest,
    scope: ProductScope,
    value: Value,
}
fn current(db: &mut SqliteSession) -> Outcome<Option<Policy>> {
    let rows = db.execute(
        "SELECT generation, CASE WHEN length(payload)<=?1 THEN payload END, digest FROM authority_policies ORDER BY generation DESC LIMIT 1",
        &[n(Limits::hard().object_bytes as i64)],
    )?;
    if rows.is_empty() { return Ok(None); }
    let [SqlValue::Integer(generation), SqlValue::Blob(bytes), SqlValue::Blob(digest)] =
        <[SqlValue;3]>::try_from(one(rows)?).map_err(|_| storage())? else { return Err(storage()); };
    let computed = RawDigest::of(&bytes);
    if &computed.as_bytes()[..] != digest.as_slice() || generation <= 0 {
        return Err(storage());
    }
    let (scope,value) = policy_value(&bytes)?;
    Ok(Some(Policy { generation, digest: computed, scope, value }))
}
fn required_policy(db: &mut SqliteSession) -> Outcome<Policy> {
    current(db)?.ok_or_else(|| fault(FaultCode::MissingPrerequisite))
}

/// The owning SQLite connection supplies UTC. The highest recorded instant is
/// a rollback fence for the owner-custodied database.
fn clock(db: &mut SqliteSession, ttl: u32) -> Outcome<(Timestamp, Timestamp)> {
    let modifier = format!("+{ttl} seconds");
    let [SqlValue::Text(now), SqlValue::Text(end)] = <[SqlValue;2]>::try_from(one(db.execute(
        "SELECT strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now',?1)",
        &[t(&modifier)],
    )?)?).map_err(|_| storage())? else { return Err(storage()); };
    let now = Timestamp::try_from_text(&now)?;
    let end = Timestamp::try_from_text(&end)?;
    // Each inner MAX can seek its covering timestamp index. Only the four
    // resulting rows enter the outer aggregate, even with a long history.
    let last = one(db.execute(CLOCK_FENCE_SQL, &[])?)?;
    match last.as_slice() {
        [SqlValue::Null] => (),
        [SqlValue::Text(last)] => {
            if Timestamp::try_from_text(last)?.as_str() > now.as_str() {
                return Err(fault(FaultCode::InconsistentCut));
            }
        }
        _ => return Err(storage()),
    }
    Ok((now,end))
}

/// A random 256-bit bearer secret. No Debug, Display or automatic serialization.
pub struct SessionSecret([u8;32]);
impl SessionSecret {
    pub fn from_bytes(bytes: [u8;32]) -> Self { Self(bytes) }
    pub fn as_bytes(&self) -> &[u8;32] { &self.0 }
    fn generate() -> Outcome<Self> {
        let mut bytes = [0;32];
        File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut bytes))
            .map_err(|_| fault(FaultCode::Io))?;
        Ok(Self(bytes))
    }
    fn digest(&self) -> RawDigest { RawDigest::of(&self.0) }
}
pub struct IssuedSession {
    pub session_id: String,
    pub expires_at: String,
    pub secret: SessionSecret,
}

/// Data-only, retained finding. It cannot itself authorize a later action.
#[derive(Debug, Eq, PartialEq)]
pub struct Evaluation {
    pub position: i64,
    pub generation: i64,
    pub policy_digest: RawDigest,
    pub evaluated_at: String,
    pub actor: Option<String>,
    pub scope: ProductScope,
    pub permission: String,
    pub reason: String,
    pub matched_role_ids: Vec<String>,
}
impl Evaluation {
    pub fn may_request(&self) -> bool { self.reason == "GRANTED" }
}

/// An M02 refusal, or the result of the operation evaluated under that same transaction.
#[must_use = "inspect the operator decision and the domain result"]
#[derive(Debug)]
pub enum Governed<T> {
    Denied(Evaluation),
    Completed(T),
}

struct Command<'a> {
    name: &'static str,
    agent: &'a str,
    contract: Option<&'a str>,
    details: Value,
}

impl Command<'_> {
    fn record(&self, db: &mut SqliteSession, position: i64, result: &str) -> Outcome<()> {
        let details = WireV1::canonical_wire(&self.details, &Limits::hard())?;
        db.execute(
            "INSERT INTO capability_commands(authority_position,command,agent_id,contract_id,details,result) VALUES(?,?,?,?,?,?)",
            &[n(position), t(self.name), t(self.agent), opt(self.contract), b(&details), t(result)],
        )?;
        Ok(())
    }
}

// Use the current transaction's logical database size, including any
// outstanding WAL pages. SYNA publication, effect and feedback readers
// accept closed snapshots up to 128 MiB. Dedicated recipient stores have
// their own application identity and are outside this bound.
const MAX_SNAPSHOT_BYTES: i64 = 128 << 20;
fn check_snapshot_budget(db: &mut SqliteSession, reserve: i64) -> Outcome<()> {
    let rows = db.execute(
        "SELECT page_count * page_size FROM pragma_page_count(), pragma_page_size()
         WHERE (SELECT application_id FROM pragma_application_id())=?",
        &[n(APP_ID)],
    )?;
    match rows.first().map(Vec::as_slice) {
        None => Ok(()),
        Some([SqlValue::Integer(bytes)]) if *bytes <= MAX_SNAPSHOT_BYTES - reserve => Ok(()),
        Some([SqlValue::Integer(_)]) => Err(fault(FaultCode::Limit)),
        _ => Err(storage()),
    }
}

/// Trusted local host only. A path is not a credential. Do not expose this
/// administrative handle or its database to untrusted callers.
pub struct LocalAuthority {
    db: SqliteSession,
    poisoned: bool,
}
impl LocalAuthority {
    /// Validate the current authority schema and exact selection/decision cuts
    /// over one read transaction on an owner-held recovery database.
    pub fn verify_recovery_copy(
        path: &Path, scope: &ProductScope, slot: &str, head: RawDigest, sequence: i64, tip: &RawDigest,
    ) -> Outcome<Vec<(adaptation::Selection, String)>> {
        let mut db = SqliteSession::open_read_only(path)?;
        db.execute("BEGIN", &[])?;
        if number(&mut db, "PRAGMA application_id")? != APP_ID {
            return Err(fault(FaultCode::Unsupported));
        }
        let schema = match number(&mut db, "PRAGMA user_version")? {
            9 => v9_schema(),
            10 => v10_schema(),
            _ => return Err(fault(FaultCode::Unsupported)),
        };
        verify_schema(&mut db, schema)?;
        if &required_policy(&mut db)?.scope != scope { return Err(fault(FaultCode::Scope)); }
        syneqis_decision_records::verify_recovery_tip(&mut db, scope, sequence, tip)?;
        let selections = syneqis_adaptation::verify_recovery_history(&mut db, scope, slot, head)?;
        db.execute("COMMIT", &[])?;
        Ok(selections)
    }

    pub fn open(path: &Path) -> Outcome<Self> {
        let mut store = Self { db: SqliteSession::open(path)?, poisoned: false };
        // Make conflict-replacement writes obey the same immutable-history
        // delete triggers as ordinary writes on the owner's connection.
        store.db.execute("PRAGMA recursive_triggers=ON", &[])?;
        store.tx(admit)?;
        Ok(store)
    }

    fn tx<T>(&mut self, f: impl FnOnce(&mut SqliteSession) -> Outcome<T>) -> Outcome<T> {
        if self.poisoned { return Err(storage()); }
        self.db.execute("BEGIN IMMEDIATE", &[])?;
        let result = f(&mut self.db).and_then(|value| {
            check_snapshot_budget(&mut self.db, 0)?;
            self.db.execute("COMMIT", &[])?;
            Ok(value)
        });
        if result.is_err() && self.db.execute("ROLLBACK", &[]).is_err() {
            self.poisoned = true;
        }
        result
    }

    // Recheck the session under the same writer lock used by the operation.
    fn with_evaluation<T>(
        &mut self, secret: &SessionSecret, scope: &ProductScope, permission: &'static str,
        consume: impl FnOnce(&mut SqliteSession, Evaluation) -> Outcome<T>,
    ) -> Outcome<T> {
        self.tx(|db| {
            let policy = required_policy(db)?;
            let (now, _) = clock(db, 0)?;
            let finding = evaluate_at(db, &policy, secret, scope, permission, &now)?;
            if permission == "release.publish_local" && finding.may_request() {
                // Publication also materializes a directory. Reserve space
                // for its bounded receipt and audit before any file effect.
                check_snapshot_budget(db, 4 << 20)?;
            }
            consume(db, finding)
        })
    }

    fn govern_registry(
        &mut self, secret: &SessionSecret, scope: &ProductScope, permission: &'static str,
        command: Command<'_>, action: impl FnOnce(&mut SqliteSession, &Evaluation) -> Outcome<()>,
    ) -> Outcome<Governed<()>> {
        self.with_evaluation(secret, scope, permission, |db, finding| {
            if !finding.may_request() {
                command.record(db, finding.position, &finding.reason)?;
                return Ok(Ok(Governed::Denied(finding)));
            }
            // A command refusal must preserve its audit entry without committing
            // any partial state change. Infrastructure faults abort the outer tx.
            db.execute("SAVEPOINT capability_command", &[])?;
            let (status, outcome) = match action(db, &finding) {
                Ok(()) => ("APPLIED", Ok(Governed::Completed(()))),
                Err(error) => {
                    let reason = match error.code {
                        FaultCode::BadArguments => "BAD_ARGUMENTS",
                        FaultCode::Duplicate => "DUPLICATE",
                        FaultCode::Scope => "SCOPE",
                        FaultCode::Identity => "IDENTITY",
                        FaultCode::Conflict => "CONFLICT",
                        FaultCode::Unsupported => "UNSUPPORTED",
                        FaultCode::InvalidTransition => "INVALID_TRANSITION",
                        FaultCode::OutOfRange => "OUT_OF_RANGE",
                        FaultCode::MissingPrerequisite => "MISSING_PREREQUISITE",
                        _ => return Err(error),
                    };
                    db.execute("ROLLBACK TO capability_command", &[])?;
                    (reason, Err(error))
                }
            };
            db.execute("RELEASE capability_command", &[])?;
            command.record(db, finding.position, status)?;
            Ok(outcome)
        })?
    }

    /// Trusted owner installs the exact approved projection. The expected
    /// generation prevents stale replacement; every earlier session is invalidated.
    pub fn install_policy(&mut self, expected_generation: Option<i64>, bytes: &[u8], pin: &RawDigest) -> Outcome<i64> {
        if RawDigest::of(bytes) != *pin { return Err(fault(FaultCode::Conflict)); }
        let (scope, _) = policy_value(bytes)?;
        self.tx(|db| {
            let old = current(db)?;
            if old.as_ref().map(|p| p.generation) != expected_generation {
                return Err(fault(FaultCode::Conflict));
            }
            if old.as_ref().is_some_and(|p| p.scope != scope) {
                return Err(fault(FaultCode::Scope));
            }
            let generation = expected_generation.unwrap_or(0).checked_add(1)
                .ok_or_else(|| fault(FaultCode::OutOfRange))?;
            let (now,_) = clock(db, 0)?;
            db.execute("INSERT INTO authority_policies(generation,payload,digest,installed_at) VALUES(?,?,?,?)",
                &[n(generation), b(bytes), b(pin.as_bytes()), t(now.as_str())])?;
            Ok(generation)
        })
    }

    /// The owner identifies the operator outside this service before issuance.
    pub fn issue_session(&mut self, operator: &OperatorId, ttl_seconds: u32) -> Outcome<IssuedSession> {
        if !(1..=3600).contains(&ttl_seconds) {
            return Err(fault(FaultCode::BadArguments));
        }
        self.tx(|db| {
            let p = required_policy(db)?;
            let projection = Projection::read(object(&p.value)?)?;
            let tenant = p.scope.tenant.as_str();
            let workspace = p.scope.workspace.as_ref().ok_or_else(|| fault(FaultCode::Scope))?;
            if projection.tenants.get(tenant) != Some(&true) ||
                projection.operators.get(operator.as_str()).is_none_or(|o| !o.active || o.tenant != tenant) ||
                projection.workspaces.get(workspace.as_str()).is_none_or(|w| !w.active || w.tenant != tenant) {
                return Err(fault(FaultCode::Identity));
            }
            let (now,end) = clock(db, ttl_seconds)?;
            let session_id = OperatorId::new_v4().map_err(|_| fault(FaultCode::Io))?.as_str().to_owned();
            let secret = SessionSecret::generate()?;
            db.execute("INSERT INTO authority_sessions(session_id,secret_digest,actor,generation,issued_at,expires_at) VALUES(?,?,?,?,?,?)",
                &[t(&session_id), b(secret.digest().as_bytes()), t(operator.as_str()), n(p.generation), t(now.as_str()), t(end.as_str())])?;
            Ok(IssuedSession { session_id, expires_at: end.as_str().to_owned(), secret })
        })
    }

    /// Terminal session revocation. Retrying preserves the first recorded instant.
    pub fn revoke_session(&mut self, session_id: &str) -> Outcome<()> {
        OperatorId::from_loopia_uuid(session_id)?;
        self.tx(|db| {
            if db.execute("SELECT session_id FROM authority_sessions WHERE session_id=?1", &[t(session_id)])?.is_empty() {
                return Err(fault(FaultCode::MissingPrerequisite));
            }
            let (now,_) = clock(db, 0)?;
            db.execute("INSERT INTO authority_revocations(session_id,revoked_at) VALUES(?,?) ON CONFLICT(session_id) DO NOTHING",
                &[t(session_id), t(now.as_str())])?;
            Ok(())
        })
    }

    /// Derive the actor from the secret, not a requester assertion. Retain
    /// well-formed allowances and refusals atomically. Never cache a finding
    /// as authority for a later operation.
    pub fn evaluate(&mut self, secret: &SessionSecret, scope: &ProductScope, permission: &str) -> Outcome<Evaluation> {
        if permission.is_empty() || permission.len() > 191 ||
            !permission.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c,b'.'|b'_')) {
            return Err(fault(FaultCode::BadArguments));
        }
        self.tx(|db| {
            let p = required_policy(db)?;
            let (now,_) = clock(db, 0)?;
            evaluate_at(db, &p, secret, scope, permission, &now)
        })
    }

    /// Validate the detached pre-evaluation cut while holding this store's
    /// writer reservation, then record the scoped custody authorization.
    pub fn authorize_evidence_recovery(
        &mut self, secret: &SessionSecret, scope: &ProductScope, verify_cut: impl FnOnce() -> Outcome<()>,
    ) -> Outcome<Evaluation> {
        self.tx(|db| {
            verify_cut()?;
            let policy = required_policy(db)?;
            let (now, _) = clock(db, 0)?;
            evaluate_at(db, &policy, secret, scope, "evidence.recover", &now)
        })
    }
}

fn evaluate_at(db: &mut SqliteSession, p: &Policy, secret: &SessionSecret, scope: &ProductScope,
               permission: &str, now: &Timestamp) -> Outcome<Evaluation> {
    let sessions = db.execute("SELECT s.session_id,s.actor,s.generation,s.issued_at,s.expires_at,r.revoked_at FROM authority_sessions s LEFT JOIN authority_revocations r ON r.session_id=s.session_id WHERE s.secret_digest=?1",
        &[b(secret.digest().as_bytes())])?;
    let mut actor = None;
    let mut session = None;
    let mut roles = Vec::new();
    let reason = if sessions.is_empty() {
        "AUTHENTICATION_FAILED"
    } else {
        let [SqlValue::Text(id), SqlValue::Text(subject), SqlValue::Integer(generation), SqlValue::Text(start), SqlValue::Text(end), revoked] =
            <[SqlValue;6]>::try_from(one(sessions)?).map_err(|_| storage())? else { return Err(storage()); };
        session = Some(id);
        actor = Some(subject.clone());
        let start = Timestamp::try_from_text(&start)?;
        let end = Timestamp::try_from_text(&end)?;
        let revoked = match revoked {
            SqlValue::Null => false,
            SqlValue::Text(ref at) => { Timestamp::try_from_text(at)?; true },
            _ => return Err(storage()),
        };
        if revoked { "SESSION_REVOKED" }
        else if generation != p.generation { "SESSION_POLICY_SUPERSEDED" }
        else if now.as_str() < start.as_str() { "SESSION_NOT_YET_VALID" }
        else if now.as_str() >= end.as_str() { "SESSION_EXPIRED" }
        else if EXCLUDED.contains(&permission) { "EXCLUDED_PERMISSION_REQUESTED" }
        else if !SUPPORTED.contains(&permission) { "UNSUPPORTED_PERMISSION" }
        else if scope != &p.scope { "SCOPE_MISMATCH" }
        else {
            let operator = OperatorId::parse(&subject)?;
            let projection = Projection::read(object(&p.value)?)?;
            match projection.evaluate(scope, &operator, now, permission)? {
                AccessFinding::Matched { role_ids } => { roles = role_ids; "GRANTED" }
                AccessFinding::Denied(denial) => denial.reason_code(),
            }
        }
    };
    let roles_wire = WireV1::canonical_wire(&Value::Array(roles.iter().cloned().map(Value::Text).collect()), &Limits::hard())?;
    db.execute("INSERT INTO authority_evaluations(evaluated_at,session_id,actor,generation,policy_digest,source_system,tenant,workspace,permission,reason,matched_roles) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        &[t(now.as_str()),opt(session.as_deref()),opt(actor.as_deref()),n(p.generation),b(p.digest.as_bytes()),t(scope.source_system.as_str()),t(scope.tenant.as_str()),opt(scope.workspace.as_ref().map(|w| w.as_str())),t(permission),t(reason),b(&roles_wire)])?;
    let position = number(db, "SELECT last_insert_rowid()")?;
    if position <= 0 { return Err(storage()); }
    Ok(Evaluation { position, generation: p.generation, policy_digest: p.digest, evaluated_at: now.as_str().to_owned(), actor, scope: scope.clone(), permission: permission.to_owned(), reason: reason.to_owned(), matched_role_ids: roles })
}


#[cfg(test)]
mod tests {
    use super::*;
    pub(super) fn ok<T>(value: Outcome<T>) -> T {
        value.unwrap_or_else(|_| panic!("authority clock test failed"))
    }

    #[test]
    fn budget_includes_uncommitted_pages_and_rolls_back() {
        let mut authority = LocalAuthority { db: previous_database(), poisoned: false };
        let used = ok(number(&mut authority.db, "SELECT page_count * page_size FROM pragma_page_count(),pragma_page_size()"));
        let reserve = MAX_SNAPSHOT_BYTES - used;
        ok(check_snapshot_budget(&mut authority.db, reserve));
        let result = authority.tx(|db| {
            db.execute("CREATE TABLE extra_pages(x BLOB)", &[])?;
            check_snapshot_budget(db, reserve)
        });
        assert!(matches!(result, Err(syneqis_wire::Fault { code: FaultCode::Limit, .. })));
        assert_eq!(ok(number(&mut authority.db, "SELECT count(*) FROM sqlite_schema WHERE name='extra_pages'")), 0);
        ok(check_snapshot_budget(&mut authority.db, reserve));
    }

    pub(super) fn assert_schema_pin(db: &mut SqliteSession, expected: &str) {
        let rows = ok(db.execute(
            "SELECT name,sql FROM sqlite_schema WHERE substr(name,1,7) != 'sqlite_' ORDER BY name", &[],
        ));
        let mut description = String::new();
        for row in rows {
            let [SqlValue::Text(name), SqlValue::Text(sql)] = row.as_slice() else { panic!("unexpected schema") };
            description.push_str(&format!("{name}\n{sql}\n"));
        }
        assert_eq!(RawDigest::of(description.as_bytes()), ok(RawDigest::from_hex(expected)));
    }

    pub(super) fn policy_for(permission: &str) -> String {
        include_str!("../tests/fixtures/evidence_read.json")
            .replace("syneqis-m02-evidence-read/v1","syneqis-m02-local-policy/v1")
            .replace("  \"observed_at\": \"2030-01-01T12:00:00.000Z\",\n", "")
            .replace("2030-01-01T12:00:00.000Z", "2000-01-01T00:00:00.000Z")
            .replace("2030-01-01T13:00:00.000Z", "9999-12-31T23:59:59.999Z")
            .replace("evidence.read", permission)
    }

    fn previous_database() -> SqliteSession {
        let mut db = ok(SqliteSession::in_memory());
        ok(create_schema(&mut db, identity_schema()));
        ok(db.execute("PRAGMA application_id=0x53594e41", &[]));
        ok(db.execute("PRAGMA user_version=1", &[]));

        // Pin all 16 original objects as observed at merge 52c57d212410.
        assert_schema_pin(&mut db, "270471c41e0333983f842220f50bb23223d88c3c18ffabaa6b82fa5faf1c56dd");
        db
    }

    #[test]
    fn exact_v1_upgrade_preserves_policy_session_and_history() {
        let mut authority = LocalAuthority { db: previous_database(), poisoned: false };
        let json = policy_for("evidence.read");
        let pin = RawDigest::of(json.as_bytes());
        let (scope, _) = ok(policy_value(json.as_bytes()));
        ok(authority.install_policy(None, json.as_bytes(), &pin));
        let session = ok(authority.issue_session(&ok(OperatorId::parse("auditor")),3600));
        let before = ok(authority.evaluate(&session.secret, &scope, "evidence.read"));
        ok(authority.tx(admit));
        ok(authority.tx(admit));
        assert_eq!(ok(number(&mut authority.db, "PRAGMA user_version")),9);
        let after = ok(authority.evaluate(&session.secret, &scope, "evidence.read"));
        assert!(before.may_request() && after.may_request());
        assert_eq!((after.position, after.generation, after.policy_digest),(before.position+1,before.generation,pin));
        assert_eq!(ok(number(&mut authority.db, "SELECT count(*) FROM capability_contracts")),0);
        ok(authority.revoke_session(&session.session_id));
        assert_eq!(ok(authority.evaluate(&session.secret,&scope,"evidence.read")).reason,"SESSION_REVOKED");
    }

    #[test]
    fn altered_v1_database_is_refused_before_upgrade() {
        let mut authority = LocalAuthority { db: previous_database(), poisoned: false };
        ok(authority.db.execute("DROP INDEX authority_evaluations_clock", &[]));
        assert!(authority.tx(admit).is_err());
        assert_eq!(ok(number(&mut authority.db, "PRAGMA user_version")),1);
        assert_eq!(ok(number(&mut authority.db, "SELECT count(*) FROM sqlite_schema WHERE name LIKE 'capability_%'")),0);
    }

    pub(super) fn previous_capability_store() -> LocalAuthority {
        let mut db = previous_database();
        ok(create_schema(&mut db, capability_schema()));
        ok(db.execute("PRAGMA user_version=2", &[]));
        // All 37 objects from the installed M03 candidate at 981a3ff3a3d1.
        assert_schema_pin(
            &mut db,
            "af7e24e2e116694be2630781e83b1a6109da91f9977f32de79189d0acc6cdb3d",
        );
        LocalAuthority {
            db,
            poisoned: false,
        }
    }

    #[test]
    fn exact_v2_upgrade_preserves_registry_sessions_and_revocations() {
        use registry::AgentRole;
        use syneqis_kernel::ValkyrieId;

        let mut authority = previous_capability_store();
        let policy = policy_for("valkyrie.register");
        let pin = RawDigest::of(policy.as_bytes());
        let (scope, _) = ok(policy_value(policy.as_bytes()));
        ok(authority.install_policy(None, policy.as_bytes(), &pin));
        let actor = ok(OperatorId::parse("auditor"));
        let session = ok(authority.issue_session(&actor, 3600));
        let revoked = ok(authority.issue_session(&actor, 3600));
        ok(authority.revoke_session(&revoked.session_id));

        let agent = ok(ValkyrieId::parse("researcher"));
        assert!(matches!(
            ok(authority.register_agent(&session.secret, &scope, &agent, AgentRole::Researcher)),
            Governed::Completed(())
        ));
        let existing = ok(authority.db.execute(
            "SELECT * FROM capability_commands ORDER BY authority_position",
            &[],
        ));
        assert_eq!(existing.len(), 1);

        ok(authority.tx(admit));
        ok(authority.tx(admit));
        assert_eq!(ok(number(&mut authority.db, "PRAGMA user_version")), 9);
        assert_eq!(
            existing,
            ok(authority.db.execute(
                "SELECT * FROM capability_commands ORDER BY authority_position",
                &[]
            ))
        );
        let refused = ok(authority.evaluate(&revoked.secret, &scope, "valkyrie.register"));
        assert_eq!(refused.reason, "SESSION_REVOKED");
        assert_eq!(refused.policy_digest, pin);
        let other = ok(ValkyrieId::parse("second-agent"));
        assert!(matches!(
            ok(authority.register_agent(&session.secret, &scope, &other, AgentRole::Researcher)),
            Governed::Completed(())
        ));
        assert_eq!(
            ok(number(
                &mut authority.db,
                "SELECT count(*) FROM capability_agents"
            )),
            2
        );
    }

    #[test]
    fn altered_v2_is_refused_without_initializing_decision_tables() {
        let mut authority = previous_capability_store();
        ok(authority
            .db
            .execute("DROP INDEX capability_last_activation", &[]));
        assert!(authority.tx(admit).is_err());
        assert_eq!(ok(number(&mut authority.db, "PRAGMA user_version")), 2);
        assert_eq!(
            ok(number(
                &mut authority.db,
                "SELECT count(*) FROM sqlite_schema WHERE name LIKE 'decision_%'"
            )),
            0
        );
    }

    #[test]
    fn late_admission_audit_fault_rolls_back_authority_and_mission_together() {
        use admission::MissionSpec;
        use syneqis_kernel::{CapabilityContractId, MissionId, ValkyrieId};
        let mut authority = LocalAuthority {
            db: ok(SqliteSession::in_memory()),
            poisoned: false,
        };
        ok(authority.tx(admit));
        let policy = policy_for("mission.create");
        let pin = RawDigest::of(policy.as_bytes());
        let (scope, _) = ok(policy_value(policy.as_bytes()));
        ok(authority.install_policy(None, policy.as_bytes(), &pin));
        let session = ok(authority.issue_session(&ok(OperatorId::parse("auditor")), 3600));
        let spec = MissionSpec {
            id: &ok(MissionId::parse("mission-test")),
            objective: "Summarize synthetic fixtures",
            agent: &ok(ValkyrieId::parse("agent-test")),
            contract: &ok(CapabilityContractId::parse("contract-test")),
            version: 1,
        };
        ok(authority.db.execute(
            "CREATE TEMP TRIGGER reject_attempt BEFORE INSERT ON decision_attempts BEGIN SELECT RAISE(ABORT, 'injected late failure'); END",
            &[],
        ));
        assert!(authority
            .create_mission(&session.secret, &scope, &spec)
            .is_err());
        for table in [
            "authority_evaluations",
            "decision_missions",
            "decision_attempts",
        ] {
            assert_eq!(
                ok(number(
                    &mut authority.db,
                    &format!("SELECT count(*) FROM {table}")
                )),
                0
            );
        }
        ok(authority
            .db
            .execute("DROP TRIGGER temp.reject_attempt", &[]));
        let retry = ok(authority.create_mission(&session.secret, &scope, &spec));
        assert_eq!(
            (retry.reason.as_str(), retry.authority_position),
            ("MISSION_CREATED", 1)
        );
        for table in [
            "authority_evaluations",
            "decision_missions",
            "decision_attempts",
        ] {
            assert_eq!(
                ok(number(
                    &mut authority.db,
                    &format!("SELECT count(*) FROM {table}")
                )),
                1
            );
        }
    }

    #[test]
    fn clock_fence_uses_four_covering_indexes_not_history_table_scans() {
        let mut db = ok(SqliteSession::in_memory());
        ok(db.execute("BEGIN IMMEDIATE", &[]));
        ok(admit(&mut db));
        ok(db.execute("COMMIT", &[]));
        let plan = ok(db.execute(&format!("EXPLAIN QUERY PLAN {CLOCK_FENCE_SQL}"), &[]));
        let details: Vec<_> = plan.iter().filter_map(|row| match row.last() {
            Some(SqlValue::Text(detail)) => Some(detail.as_str()),
            _ => None,
        }).collect();
        for (table, _) in CLOCK_INDEXES {
            let name = format!("{table}_clock");
            assert!(details.iter().any(|d| d.contains("SEARCH") && d.contains("COVERING INDEX") && d.contains(&name)), "{details:?}");
            assert!(!details.iter().any(|d| d.starts_with(&format!("SCAN {table}"))), "{details:?}");
        }
        let (now,_) = ok(clock(&mut db, 0));
        ok(db.execute("INSERT INTO authority_policies(generation,payload,digest,installed_at) VALUES(1,?,?,?)",
            &[b(b"synthetic clock test"),b(&[0;32]),t(now.as_str())]));
        ok(clock(&mut db, 0));
        ok(db.execute("INSERT INTO authority_policies(generation,payload,digest,installed_at) VALUES(2,?,?,?)",
            &[b(b"synthetic future timestamp"),b(&[0;32]),t("9999-12-31T23:59:59.999Z")]));
        assert!(matches!(clock(&mut db, 0), Err(syneqis_wire::Fault{code:FaultCode::InconsistentCut,..})));
    }
}
