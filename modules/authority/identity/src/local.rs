//! Owner-custodied local current permission service; no executable grants.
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
    "evidence.read", "evidence.submit", "mission.read", "mission.create",
    "proposal.read", "proposal.submit", "hmwh.read", "hmwh.initiate_review",
    "arbiter.read", "approval.read", "approval.decide_exact_artifact",
    "decision.read", "decision.verify_integrity", "replay.read",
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

fn schema() -> Vec<(String, String)> {
    let mut result = Vec::new();
    for (name, sql) in TABLES {
        result.push((name.to_owned(), sql.to_owned()));
        for event in ["UPDATE", "DELETE"] {
            let trigger = format!("{name}_no_{}", event.to_ascii_lowercase());
            let sql = format!("CREATE TRIGGER {trigger} BEFORE {event} ON {name} BEGIN SELECT RAISE(ABORT, 'immutable authority history'); END");
            result.push((trigger, sql));
        }
    }
    for (table, column) in CLOCK_INDEXES {
        let name = format!("{table}_clock");
        let sql = format!("CREATE INDEX {name} ON {table}({column})");
        result.push((name, sql));
    }
    result.sort_by(|a, b| a.0.cmp(&b.0));
    result
}

fn admit(db: &mut SqliteSession) -> Outcome<()> {
    let app = number(db, "PRAGMA application_id")?;
    let version = number(db, "PRAGMA user_version")?;
    let existing = db.execute(
        "SELECT name, substr(sql,1,4096) FROM sqlite_schema WHERE substr(name,1,7) != 'sqlite_' ORDER BY name LIMIT 17", &[],
    )?;
    let expected = schema();
    if app == 0 && version == 0 && existing.is_empty() {
        for (_, sql) in TABLES { db.execute(sql, &[])?; }
        for (_, sql) in &expected {
            if sql.starts_with("CREATE TRIGGER ") || sql.starts_with("CREATE INDEX ") { db.execute(sql, &[])?; }
        }
        db.execute("PRAGMA application_id=0x53594e41", &[])?;
        db.execute("PRAGMA user_version=1", &[])?;
    } else {
        if app != APP_ID || version != 1 { return Err(fault(FaultCode::Unsupported)); }
        let expected: Vec<_> = expected.into_iter().map(|(name, sql)| vec![t(&name), t(&sql)]).collect();
        if existing != expected { return Err(storage()); }
    }
    Ok(())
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

/// Trusted local host only. A path is not a credential. Do not expose this
/// administrative handle or its database to untrusted callers.
pub struct LocalAuthority {
    db: SqliteSession,
    poisoned: bool,
}
impl LocalAuthority {
    pub fn open(path: &Path) -> Outcome<Self> {
        let mut store = Self { db: SqliteSession::open(path)?, poisoned: false };
        store.tx(admit)?;
        Ok(store)
    }

    fn tx<T>(&mut self, f: impl FnOnce(&mut SqliteSession) -> Outcome<T>) -> Outcome<T> {
        if self.poisoned { return Err(storage()); }
        self.db.execute("BEGIN IMMEDIATE", &[])?;
        let result = f(&mut self.db).and_then(|value| {
            self.db.execute("COMMIT", &[])?;
            Ok(value)
        });
        if result.is_err() && self.db.execute("ROLLBACK", &[]).is_err() {
            self.poisoned = true;
        }
        result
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
    fn ok<T>(value: Outcome<T>) -> T {
        value.unwrap_or_else(|_| panic!("authority clock test failed"))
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
