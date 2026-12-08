use super::*;
use std::path::PathBuf;
use syneqis_identity::local::admission::{EvidenceRestriction,RestrictionInput};
use syneqis_kernel::MissionId;
use syneqis_storage::{SqlValue,SqliteSession};

fn ok<T>(r:Outcome<T>)->T { r.unwrap_or_else(|_|panic!("release fixture failed")) }
struct Directory(PathBuf);
impl Directory {
    fn new()->Self {
        let path=std::env::temp_dir().join(format!("syneqis-release-test-{}",ok(MissionId::new_v4()).as_str()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Directory { fn drop(&mut self) { let _=fs::remove_dir_all(&self.0); } }

struct Fixture {
    _directory:Directory,
    path:PathBuf,
    destination:PathBuf,
    authority:LocalAuthority,
    users:Operators,
    human:IssuedSession,
    mission:Mission,
    plan:syneqis_release::Plan,
    approved:OutcomeRecord,
}
impl Fixture {
    fn new()->Self {
        let directory=Directory::new();
        let out=directory.0.join("owner");
        let (mut authority,path)=ok(open_store(&out));
        let scope=ok(scope());
        let users=ok(Operators::issue(&mut authority));
        let human=ok(authority.issue_session(&ok(OperatorId::parse("human")),300));
        let (data,plan)=ok(fixture_plan(&out,&scope));
        let mission=ok(prepare_named(&mut authority,&users,&data,RawDigest::of(&data),scope,
            ("release-test-mission","source-cut","Review local release test")));
        let approved=ok(approve_case(&mut authority,&users,&human,&mission,"release-test",
            plan.action_bytes(),false,&path));
        Self{_directory:directory,path,destination:out.join("release"),authority,users,human,mission,plan,approved}
    }
    fn call(&mut self,cmd:Release)->ReleaseFinding {
        let input=self.approved.release_input(self.plan.action_bytes(),&self.mission.reference,&self.destination);
        ok(self.authority.release(&self.users.producer.secret,&self.mission.scope,cmd,&input))
    }
    fn count(&self,table:&str)->i64 {
        // Test-owned database, table labels are fixed by callers.
        let mut db=ok(SqliteSession::open_read_only(&self.path));
        let rows=ok(db.execute(&format!("SELECT count(*) FROM {table}"),&[]));
        match rows[0].as_slice(){[SqlValue::Integer(v)]=>*v,_=>panic!("count")}
    }
}
#[test]
fn valid_cut_foreign_scope_has_specific_refusal() {
    let dir=Directory::new();
    let scope=ok(scope());
    let (data,_)=ok(fixture_plan(&dir.0,&scope));
    for wrong in [
        ProductScope{source_system:ok(SourceSystemId::parse("other")),..scope.clone()},
        ProductScope{tenant:ok(TenantId::parse("other")),..scope.clone()},
        ProductScope{workspace:Some(ok(WorkspaceId::parse("lab-a"))),..scope.clone()},
        ProductScope{workspace:None,..scope.clone()},
    ] {
        assert!(matches!(syneqis_release::prepare_fixture(&wrong,&data),Err(Fault{code:FaultCode::Scope,..})));
    }
    assert!(matches!(syneqis_release::prepare_fixture(&scope,b"invalid cut"),Err(Fault{code:FaultCode::Conflict,..})));
}

#[test]
fn concurrent_publish_after_committed_reservation_has_one_receipt() {
    let mut f=Fixture::new();
    assert_eq!(f.call(Release::Reserve).reason,"RELEASE_RESERVED");
    let input=f.approved.release_input(f.plan.action_bytes(),&f.mission.reference,&f.destination);
    let gate=std::sync::Barrier::new(2);
    let path=&f.path;
    let secret=&f.users.producer.secret;
    let scope=&f.mission.scope;
    let (a,b)=std::thread::scope(|s|{
        let run=|| {
            let mut store=ok(LocalAuthority::open(path));
            gate.wait();
            ok(store.release(secret,scope,Release::Publish,&input))
        };
        let a=s.spawn(&run);
        let b=s.spawn(&run);
        (a.join().unwrap(),b.join().unwrap())
    });
    let mut reasons=[a.reason.as_str(),b.reason.as_str()];
    reasons.sort();
    assert_eq!(reasons,["ALREADY_PUBLISHED","RELEASE_PUBLISHED"]);
    assert!(a.receipt.is_some());
    assert_eq!(a.receipt,b.receipt);
    assert_eq!(f.count("release_reservations"),1);
    assert_eq!(f.count("release_publications"),1);
    assert!(ok(f.plan.confirm_local(&f.destination)));
}

#[test]
fn failed_confirmation_after_rename_recovers_without_replacement() {
    let mut f=Fixture::new();
    assert_eq!(f.call(Release::Reserve).reason,"RELEASE_RESERVED");
    let mut admin=ok(SqliteSession::open(&f.path));
    ok(admin.execute("CREATE TRIGGER test_fail_publication BEFORE INSERT ON release_publications BEGIN SELECT RAISE(ABORT,'test fault after rename'); END",&[]));
    let input=f.approved.release_input(f.plan.action_bytes(),&f.mission.reference,&f.destination);
    assert!(f.authority.release(&f.users.producer.secret,&f.mission.scope,Release::Publish,&input).is_err());
    assert!(ok(f.plan.confirm_local(&f.destination)));
    assert_eq!(f.count("release_publications"),0);
    assert_eq!(f.count("release_reservations"),1);
    ok(admin.execute("DROP TRIGGER test_fail_publication",&[]));
    drop(admin);
    f.authority=ok(LocalAuthority::open(&f.path));
    let recovered=f.call(Release::Publish);
    assert_eq!(recovered.reason,"RELEASE_RECOVERED");
    let same=f.call(Release::Publish);
    assert_eq!(same.reason,"ALREADY_PUBLISHED");
    assert_eq!(same.receipt,recovered.receipt);
    assert_eq!(f.count("release_publications"),1);
    // A changed audience root cannot be silently repaired or treated as an
    // intact release. Even an unexpected file outside bundle/ must fail.
    fs::write(f.destination.join("review-limited/unexpected.txt"),b"extra").unwrap();
    assert_eq!(f.call(Release::Publish).reason,"PUBLICATION_UNRESOLVED");
    assert_eq!(f.count("release_publications"),1);
    fs::remove_dir_all(&f.destination).unwrap();
    assert_eq!(f.call(Release::Publish).reason,"PUBLICATION_MISSING");
    assert!(!f.destination.exists());
}

#[test]
fn revoked_origin_or_signer_prevents_new_publication() {
    for signer in [false,true] {
        let mut f=Fixture::new();
        assert_eq!(f.call(Release::Reserve).reason,"RELEASE_RESERVED");
        let id=if signer {&f.human.session_id}else{&f.users.producer.session_id};
        ok(f.authority.revoke_session(id));
        if signer {
            assert_eq!(f.call(Release::Publish).reason,"SIGNER_AUTHORITY_INACTIVE");
        } else {
            assert_eq!(f.call(Release::Publish).reason,"SESSION_REVOKED");
            let fresh=ok(f.authority.issue_session(&ok(OperatorId::parse("producer")),300));
            let input=f.approved.release_input(f.plan.action_bytes(),&f.mission.reference,&f.destination);
            assert_eq!(ok(f.authority.release(&fresh.secret,&f.mission.scope,Release::Publish,&input)).reason,"ORIGIN_SESSION_INACTIVE");
        }
        assert!(!f.destination.exists());
        assert_eq!(f.count("release_publications"),0);
    }
}

#[test]
fn withheld_evidence_blocks_a_reserved_release() {
    let mut f=Fixture::new();
    assert_eq!(f.call(Release::Reserve).reason,"RELEASE_RESERVED");
    let restriction=RestrictionInput{mission:&f.mission.id,reference:&f.mission.reference,
        digest:&f.mission.evidence_pin,restriction:EvidenceRestriction::Withheld};
    assert!(ok(f.authority.restrict_evidence(&f.users.producer.secret,&f.mission.scope,&restriction)).digest.is_some());
    let denied=f.call(Release::Publish);
    assert!(denied.receipt.is_none());
    assert!(!f.destination.exists());
    assert_eq!(f.count("release_publications"),0);
}
