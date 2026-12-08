use std::{fs, path::PathBuf};
use syneqis_identity::local::{LocalAuthority, SessionSecret};
use syneqis_kernel::{MissionId, OperatorId, ProductScope, RawDigest, SourceSystemId, TenantId, WorkspaceId};
use syneqis_storage::{SqliteSession, SqlValue};
use syneqis_wire::{Fault, FaultCode, Outcome};

fn ok<T>(value: Outcome<T>) -> T { value.unwrap_or_else(|_| panic!("unexpected local authority fault")) }
struct TestDir(PathBuf);
impl TestDir {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!("syneqis-local-auth-{}", MissionId::new_v4().unwrap().as_str()));
        fs::create_dir(&p).unwrap(); Self(p)
    }
    fn path(&self) -> PathBuf { self.0.join("authority.sqlite3") }
}
impl Drop for TestDir { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }

fn policy() -> String {
    include_str!("fixtures/evidence_read.json")
        .replace("syneqis-m02-evidence-read/v1","syneqis-m02-local-policy/v1")
        .replace("  \"observed_at\": \"2030-01-01T12:00:00.000Z\",\n","")
        .replace("2030-01-01T12:00:00.000Z","2000-01-01T00:00:00.000Z")
        .replace("2030-01-01T13:00:00.000Z","9999-12-31T23:59:59.999Z")
}
fn scope() -> ProductScope {
    ProductScope { source_system:ok(SourceSystemId::parse("demo")), tenant:ok(TenantId::parse("north")), workspace:Some(ok(WorkspaceId::parse("lab"))) }
}
fn setup(dir:&TestDir) -> LocalAuthority {
    let mut a=ok(LocalAuthority::open(&dir.path()));
    let policy=policy();
    assert_eq!(ok(a.install_policy(None,policy.as_bytes(),&RawDigest::of(policy.as_bytes()))),1);
    a
}
fn operator() -> OperatorId { ok(OperatorId::parse("auditor")) }

#[test]
fn authenticates_secret_not_claimed_actor_and_retains_allow_and_denial() {
    let dir=TestDir::new();
    let mut a=setup(&dir);
    let s=ok(a.issue_session(&operator(),3600));
    let yes=ok(a.evaluate(&s.secret,&scope(),"evidence.read"));
    assert!(yes.may_request());
    assert_eq!(yes.actor.as_deref(),Some("auditor"));
    assert_eq!(yes.matched_role_ids,vec!["reviewer".to_string()]);
    assert_eq!(yes.generation,1);
    let absent=ok(a.evaluate(&SessionSecret::from_bytes([0;32]),&scope(),"evidence.read"));
    assert_eq!(absent.reason,"AUTHENTICATION_FAILED");
    assert!(absent.actor.is_none());
    let refused=ok(a.evaluate(&s.secret,&scope(),"mission.create"));
    assert_eq!(refused.reason,"PERMISSION_NOT_GRANTED");
    assert!(!refused.may_request());
    let excluded=ok(a.evaluate(&s.secret,&scope(),"crm.send"));
    assert_eq!(excluded.reason,"EXCLUDED_PERMISSION_REQUESTED");
    let unsupported=ok(a.evaluate(&s.secret,&scope(),"tool.invoke"));
    assert_eq!(unsupported.reason,"UNSUPPORTED_PERMISSION");
    assert_eq!(unsupported.position,yes.position+4);
    let db=dir.path();
    drop(a);
    let mut read=ok(SqliteSession::open_read_only(&db));
    assert_eq!(ok(read.execute("SELECT count(*) FROM authority_evaluations",&[])),vec![vec![SqlValue::Integer(5)]]);
    let saved=ok(read.execute("SELECT secret_digest FROM authority_sessions",&[]));
    assert_eq!(saved,vec![vec![SqlValue::Blob(RawDigest::of(s.secret.as_bytes()).as_bytes().to_vec())]]);
}

#[test]
fn every_scope_component_is_bound_and_missing_workspace_is_not_a_wildcard() {
    let dir=TestDir::new(); let mut a=setup(&dir);
    let s=ok(a.issue_session(&operator(),3600));
    let mut foreign=scope();
    foreign.source_system=ok(SourceSystemId::parse("other"));
    assert_eq!(ok(a.evaluate(&s.secret,&foreign,"evidence.read")).reason,"SCOPE_MISMATCH");
    foreign=scope(); foreign.tenant=ok(TenantId::parse("south"));
    assert_eq!(ok(a.evaluate(&s.secret,&foreign,"evidence.read")).reason,"SCOPE_MISMATCH");
    foreign=scope(); foreign.workspace=Some(ok(WorkspaceId::parse("other")));
    assert_eq!(ok(a.evaluate(&s.secret,&foreign,"evidence.read")).reason,"SCOPE_MISMATCH");
    foreign.workspace=None;
    assert_eq!(ok(a.evaluate(&s.secret,&foreign,"evidence.read")).reason,"SCOPE_MISMATCH");
}

#[test]
fn revoke_is_terminal_and_retry_preserves_original_event_after_reopen() {
    let dir=TestDir::new(); let mut a=setup(&dir);
    let s=ok(a.issue_session(&operator(),3600));
    assert!(ok(a.evaluate(&s.secret,&scope(),"evidence.read")).may_request());
    ok(a.revoke_session(&s.session_id)); drop(a);
    let mut a=ok(LocalAuthority::open(&dir.path()));
    ok(a.revoke_session(&s.session_id));
    let deny=ok(a.evaluate(&s.secret,&scope(),"evidence.read"));
    assert_eq!(deny.reason,"SESSION_REVOKED"); assert!(deny.matched_role_ids.is_empty());
    let fresh=ok(a.issue_session(&operator(),3600));
    assert!(ok(a.evaluate(&fresh.secret,&scope(),"evidence.read")).may_request());
    assert_eq!(ok(a.evaluate(&s.secret,&scope(),"evidence.read")).reason,"SESSION_REVOKED");
    drop(a);
    let mut read=ok(SqliteSession::open_read_only(&dir.path()));
    assert_eq!(ok(read.execute("SELECT count(*) FROM authority_revocations",&[])),vec![vec![SqlValue::Integer(1)]]);
}

#[test]
fn policy_update_is_cas_and_invalidates_sessions_across_connections() {
    let dir=TestDir::new(); let mut a=setup(&dir);
    let s=ok(a.issue_session(&operator(),3600));
    let mut admin=ok(LocalAuthority::open(&dir.path()));
    let changed=policy().replace("\"permission_key\":\"evidence.read\"","\"permission_key\":\"mission.read\"");
    let pin=RawDigest::of(changed.as_bytes());
    assert!(matches!(admin.install_policy(None,changed.as_bytes(),&pin),Err(Fault{code:FaultCode::Conflict,..})));
    assert_eq!(ok(admin.install_policy(Some(1),changed.as_bytes(),&pin)),2);
    assert_eq!(ok(a.evaluate(&s.secret,&scope(),"evidence.read")).reason,"SESSION_POLICY_SUPERSEDED");
    let new=ok(a.issue_session(&operator(),3600));
    assert_eq!(ok(a.evaluate(&new.secret,&scope(),"evidence.read")).reason,"PERMISSION_NOT_GRANTED");
    let receipt=ok(a.evaluate(&new.secret,&scope(),"mission.read"));
    assert!(receipt.may_request()); assert_eq!(receipt.policy_digest,pin);
    assert_eq!(receipt.generation,2);
}

#[test]
fn malformed_policy_cannot_replace_current_policy_or_promote_historical_snapshot() {
    let dir=TestDir::new(); let mut a=setup(&dir);
    let current=policy();
    assert!(a.install_policy(Some(1),current.as_bytes(),&RawDigest::of(b"wrong")).is_err());
    let historical=include_str!("fixtures/evidence_read.json");
    assert!(a.install_policy(Some(1),historical.as_bytes(),&RawDigest::of(historical.as_bytes())).is_err());
    for candidate in [
        current.replace("\"permission_key\":\"evidence.read\"","\"permission_key\":\"crm.send\""),
        current.replace("\"principal_id\":\"auditor\"","\"principal_id\":\"absent\""),
        current.replace("\"workspace_id\":\"lab\",\"principal_type\"","\"workspace_id\":\"other\",\"principal_type\""),
        current.replace("9999-12-31T23:59:59.999Z","1999-01-01T00:00:00.000Z"),
        current.replace("\"role_id\":\"reviewer\",\"permission_key\"","\"role_id\":\"unregistered\",\"permission_key\""),
        current.replace("\"source_system\":\"demo\"","\"source_system\":\"other\""),
    ] {
        assert_ne!(candidate,current);
        assert!(a.install_policy(Some(1),candidate.as_bytes(),&RawDigest::of(candidate.as_bytes())).is_err());
    }
    let s=ok(a.issue_session(&operator(),3600));
    assert_eq!(ok(a.evaluate(&s.secret,&scope(),"evidence.read")).generation,1);
    assert!(a.issue_session(&ok(OperatorId::parse("unknown")),60).is_err());
    assert!(a.issue_session(&operator(),0).is_err());
    assert!(a.issue_session(&operator(),3601).is_err());
}

#[test]
fn expired_session_cannot_request_again() {
    let dir=TestDir::new(); let mut a=setup(&dir);
    let s=ok(a.issue_session(&operator(),1));
    std::thread::sleep(std::time::Duration::from_millis(1200));
    assert_eq!(ok(a.evaluate(&s.secret,&scope(),"evidence.read")).reason,"SESSION_EXPIRED");
}

#[test]
fn history_is_append_only_and_foreign_databases_are_not_adopted() {
    let dir=TestDir::new(); let mut a=setup(&dir);
    let s=ok(a.issue_session(&operator(),3600)); ok(a.evaluate(&s.secret,&scope(),"evidence.read"));
    ok(a.revoke_session(&s.session_id)); drop(a);
    let mut db=ok(SqliteSession::open(&dir.path()));
    for table in ["authority_policies","authority_sessions","authority_revocations","authority_evaluations"] {
        assert!(db.execute(&format!("DELETE FROM {table}"),&[]).is_err());
    }
    assert!(db.execute("UPDATE authority_policies SET generation=generation",&[]).is_err());
    drop(db);
    let foreign=dir.0.join("foreign.sqlite3");
    let mut db=ok(SqliteSession::open(&foreign));
    ok(db.execute("CREATE TABLE unrelated(id INTEGER PRIMARY KEY)",&[])); drop(db);
    let before=fs::read(&foreign).unwrap();
    assert!(LocalAuthority::open(&foreign).is_err());
    assert_eq!(before,fs::read(&foreign).unwrap());
}
