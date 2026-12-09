use super::*;
use std::path::PathBuf;
use syneqis_identity::local::admission::{EvidenceRestriction,RestrictionInput};
use syneqis_kernel::MissionId;
use syneqis_storage::{SqlValue,SqliteSession};

fn ok<T>(r:Outcome<T>)->T { r.unwrap_or_else(|_|panic!("release fixture failed")) }
struct Directory(PathBuf);
impl Directory {
    fn new()->Self {
        let path=std::env::temp_dir().join(format!("syneqis-release-test-{}",MissionId::new_v4().unwrap().as_str()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Directory { fn drop(&mut self) { let _=fs::remove_dir_all(&self.0); } }

struct Fixture {
    path:PathBuf,
    destination:PathBuf,
    authority:LocalAuthority,
    users:Operators,
    human:IssuedSession,
    mission:Mission,
    plan:syneqis_release::Plan,
    approved:OutcomeRecord,
    _directory:Directory,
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
    let run=|| {
        let mut store=ok(LocalAuthority::open(path));
        gate.wait();
        ok(store.release(secret,scope,Release::Publish,&input))
    };
    let (a,b)=std::thread::scope(|s|{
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

#[test]
fn corrected_source_cut_preserves_original_rows_and_replays() {
    let dir=Directory::new();
    let scope=ok(scope());
    let (original,_)=ok(fixture_plan(&dir.0,&scope));
    let path=dir.0.join("source.sqlite3");
    let rows=|sql:&str|{
        let mut db=ok(SqliteSession::open_read_only(&path));
        ok(db.execute(sql,&[]))
    };
    let before=rows("SELECT * FROM fixture_rows ORDER BY position");
    let grants=rows("SELECT * FROM fixture_grants ORDER BY grant_id");
    let first=ok(versioned::correct(&dir.0,&dir.0.join("corrected.json")));
    assert_eq!(RawDigest::of(&first),ok(RawDigest::from_hex(syneqis_release::CORRECTED_CUT_PIN)));
    let all=rows("SELECT * FROM fixture_rows ORDER BY position");
    assert_eq!(all.len(),6);
    assert_eq!(&all[..3],before.as_slice());
    assert_eq!(rows("SELECT * FROM fixture_grants ORDER BY grant_id"),grants);
    assert_eq!(rows("SELECT count(*) FROM fixture_rows WHERE dispatch IS NOT NULL OR units!=0"),vec![vec![SqlValue::Integer(0)]]);
    assert_eq!(ok(versioned::correct(&dir.0,&dir.0.join("retry.json"))),first);
    assert_eq!(rows("SELECT * FROM fixture_rows ORDER BY position"),all);
    let arg=|p:&std::path::Path|p.to_str().unwrap().to_owned();
    let replay=dir.0.join("original-retry.json");
    ok(super::super::fixture::command(&[
        "--case".into(),"T04-foreign-workspace".into(),"--db".into(),arg(&path),
        "--snapshot".into(),arg(&replay),"--trace".into(),arg(&dir.0.join("source-trace")),
        "--release".into(),"n10-fixture".into(),
    ]));
    assert_eq!(fs::read(replay).unwrap(),original);
    assert!(matches!(syneqis_release::prepare_fixture(&scope,&first),Err(Fault{code:FaultCode::Conflict,..})));
}

#[test]
fn corrected_source_requires_the_exact_predecessor() {
    let dir=Directory::new();
    let scope=ok(scope());
    let (original,_)=ok(fixture_plan(&dir.0,&scope));
    let path=dir.0.join("source.sqlite3");
    let before={
        let mut db=ok(SqliteSession::open_read_only(&path));
        ok(db.execute("SELECT * FROM fixture_rows ORDER BY position",&[]))
    };
    let arg=|p:&std::path::Path|p.to_str().unwrap().to_owned();
    let target=dir.0.join("wrong-pin.json");
    let command=[
        "--db".into(),arg(&path),"--predecessor".into(),arg(&dir.0.join("source-cut.json")),
        "--predecessor-sha256".into(),"0".repeat(64),"--snapshot".into(),arg(&target),
    ];
    assert!(matches!(super::super::fixture::correct_t04(&command),Err(Fault{code:FaultCode::Identity,..})));
    assert!(!target.exists());
    let mut db=ok(SqliteSession::open_read_only(&path));
    assert_eq!(ok(db.execute("SELECT * FROM fixture_rows ORDER BY position",&[])),before);
    assert_eq!(fs::read(dir.0.join("source-cut.json")).unwrap(),original);
}

#[test]
fn different_valid_predecessor_publications_compete_for_one_corrected_slot(){
    use syneqis_identity::local::admission::EvidenceInput;
    use syneqis_release::ReleasePredecessor;
    let mut f=Fixture::new();
    assert_eq!(f.call(Release::Reserve).reason,"RELEASE_RESERVED");
    let first=ok(f.call(Release::Publish).receipt.ok_or_else(missing));
    let prior1=ReleasePredecessor{request:f.approved.request,action:f.approved.action,publication:first};

    // Make a second genuinely approved and published original action in
    // the same historical scope. Do not forge a predecessor row or pin.
    let out=f.destination.parent().unwrap().to_path_buf();
    let another=out.join("another-original");
    fs::create_dir(&another).unwrap();
    let original2=ok(approve_case(&mut f.authority,&f.users,&f.human,&f.mission,
        "release-test-other-original",f.plan.action_bytes(),false,&f.path));
    let target2=another.join("release");
    let input=original2.release_input(f.plan.action_bytes(),&f.mission.reference,&target2);
    let producer=&f.users.producer.secret;
    assert_eq!(ok(f.authority.release(producer,&f.mission.scope,Release::Reserve,&input)).reason,"RELEASE_RESERVED");
    let second=ok(ok(f.authority.release(producer,&f.mission.scope,Release::Publish,&input)).receipt.ok_or_else(missing));
    let prior2=ReleasePredecessor{request:original2.request,action:original2.action,publication:second};
    assert_ne!(prior1.request,prior2.request);
    assert_ne!(prior1.publication,prior2.publication);
    assert_eq!(f.count("release_publications"),2);

    let corrected=ok(versioned::correct(&out,&out.join("corrected-slot.json")));
    f.mission.reference=ok(f.mission.scope.record_ref("EVIDENCE","source-cut","02",&super::super::limits()));
    f.mission.evidence_pin=RawDigest::of(&corrected);
    let evidence=EvidenceInput{mission:&f.mission.id,reference:&f.mission.reference,payload:&corrected,digest:&f.mission.evidence_pin};
    assert!(ok(f.authority.attach_evidence(producer,&f.mission.scope,&evidence)).digest.is_some());
    let p1=ok(syneqis_release::prepare_corrected_fixture(&f.mission.scope,&corrected,&prior1));
    let p2=ok(syneqis_release::prepare_corrected_fixture(&f.mission.scope,&corrected,&prior2));
    assert_ne!(p1.action_bytes(),p2.action_bytes());
    let a1=ok(approve_case(&mut f.authority,&f.users,&f.human,&f.mission,
        "release-test-corrected-first",p1.action_bytes(),false,&f.path));
    let a2=ok(approve_case(&mut f.authority,&f.users,&f.human,&f.mission,
        "release-test-corrected-other",p2.action_bytes(),false,&f.path));
    let dir1=out.join("successor-one");
    let dir2=out.join("successor-two");
    fs::create_dir(&dir1).unwrap();fs::create_dir(&dir2).unwrap();
    let dest1=dir1.join("release");let dest2=dir2.join("release");
    let i1=a1.release_input(p1.action_bytes(),&f.mission.reference,&dest1);
    let i2=a2.release_input(p2.action_bytes(),&f.mission.reference,&dest2);
    let barrier=std::sync::Barrier::new(2);
    let path=&f.path;let scope=&f.mission.scope;
    let run=|input:&ReleaseInput<'_>|{
        let mut authority=ok(LocalAuthority::open(path));
        barrier.wait();
        ok(authority.release(producer,scope,Release::Reserve,input)).reason
    };
    let (a,b)=std::thread::scope(|s|{
        let a=s.spawn(||run(&i1));let b=s.spawn(||run(&i2));
        (a.join().unwrap(),b.join().unwrap())
    });
    let mut reasons=[a.as_str(),b.as_str()];reasons.sort();
    assert_eq!(reasons,["RELEASE_RESERVED","SUCCESSOR_ALREADY_RESERVED"]);
    assert_eq!(f.count("release_reservations"),3);
    assert_eq!(f.count("release_publications"),2);
    let (winner,loser,winning_path,losing_path)=if a=="RELEASE_RESERVED" {(&i1,&i2,&dest1,&dest2)}else{(&i2,&i1,&dest2,&dest1)};
    assert_eq!(ok(f.authority.release(producer,scope,Release::Publish,loser)).reason,"SUCCESSOR_ALREADY_RESERVED");
    let published=ok(f.authority.release(producer,scope,Release::Publish,winner));
    assert_eq!(published.reason,"RELEASE_PUBLISHED");
    let retry=ok(f.authority.release(producer,scope,Release::Publish,winner));
    assert_eq!(retry.reason,"ALREADY_PUBLISHED");
    assert_eq!(retry.receipt,published.receipt);
    assert!(winning_path.is_dir());assert!(!losing_path.exists());
    assert_eq!(f.count("release_publications"),3);
    assert!(ok(f.plan.confirm_local(&f.destination)));
    assert!(ok(f.plan.confirm_local(&target2)));
}
