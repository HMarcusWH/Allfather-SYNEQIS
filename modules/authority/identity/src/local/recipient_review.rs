//! N10 initial review under current recipient-owned N03 authority.
//! The existing P05 inbox is an immutable evidence source, not a second
//! writable review ledger. No cached evaluation or public grant is accepted.
use super::{b,create_schema,history_schema,identity_schema,n,number,object,policy_value,
    one,storage,t,verify_schema,Evaluation,IssuedSession,LocalAuthority,SessionSecret};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path,PathBuf};
use syneqis_kernel::{OperatorId,ProductScope,RawDigest,SourceSystemId,TenantId,WorkspaceId};
use syneqis_recipient::governed_review::{self,Basis};
pub use syneqis_recipient::ReleaseVersion;
pub use syneqis_recipient::governed_review::{Audience,Disposition};
use syneqis_storage::{SqlValue,SqliteSession};
use syneqis_wire::{Api43BE90E95A9E,ApiC3938B54D1E7,Digest,DigestProfile,Fault,FaultCode,
    FromCheckedWire,Id,Limits,Outcome,Receipt,Review,ValidatedText,Value,WireRead,WireV1};

const APP_ID:i64=0x53595256; // SYRV: recipient-owned review authority, not producer SYNA.
const VERSION:i64=4;
mod correction;
mod supersession;
mod reliance;
pub use reliance::{RelianceCommand,RelianceRequest,RelianceFinding,RelianceInspection,ACTIVATE_PERMISSION,WITHDRAW_PERMISSION,INSPECT_PERMISSION};
pub use supersession::{SupersessionRequest,VersionHead,SupersessionFinding,FULL_SUPERSESSION_PERMISSION,LIMITED_SUPERSESSION_PERMISSION};
pub use correction::{CorrectionRequest,FULL_CORRECTION_PERMISSION,LIMITED_CORRECTION_PERMISSION};
pub const FULL_PERMISSION:&str="recipient.review.full";
pub const LIMITED_PERMISSION:&str="recipient.review.limited";
const TABLES:&[(&str,&str)]=&[
    ("recipient_review_config","CREATE TABLE recipient_review_config (singleton INTEGER PRIMARY KEY CHECK(singleton=1), inbox_path TEXT NOT NULL, inbox_device TEXT NOT NULL, inbox_inode TEXT NOT NULL) STRICT"),
    ("recipient_initial_reviews","CREATE TABLE recipient_initial_reviews (review_id TEXT PRIMARY KEY NOT NULL, intent_id TEXT NOT NULL UNIQUE, audience TEXT NOT NULL CHECK(audience IN ('review-full','review-limited')), key_json BLOB NOT NULL, envelope_digest BLOB NOT NULL CHECK(length(envelope_digest)=32), receipt_digest BLOB NOT NULL CHECK(length(receipt_digest)=32), receipt_json BLOB NOT NULL, binding_json BLOB NOT NULL, evidence_status TEXT NOT NULL CHECK(evidence_status IN ('VALID','INCOMPLETE','UNVERIFIED')), intake_state TEXT NOT NULL CHECK(intake_state IN ('RECEIVED','PENDING')), review_json BLOB NOT NULL, review_digest BLOB NOT NULL CHECK(length(review_digest)=32), request_digest BLOB NOT NULL CHECK(length(request_digest)=32), authority_position INTEGER NOT NULL UNIQUE REFERENCES authority_evaluations(position)) STRICT"),
    ("recipient_review_attempts","CREATE TABLE recipient_review_attempts (authority_position INTEGER PRIMARY KEY REFERENCES authority_evaluations(position), audience TEXT NOT NULL CHECK(audience IN ('review-full','review-limited')), offered_intent TEXT NOT NULL, receipt_pin BLOB NOT NULL CHECK(length(receipt_pin)=32), request_digest BLOB NOT NULL CHECK(length(request_digest)=32), result TEXT NOT NULL, review_id TEXT REFERENCES recipient_initial_reviews(review_id), CHECK((result IN ('CREATED','EXISTING'))=(review_id IS NOT NULL))) STRICT"),
];
const INSERT_GUARD:&str="CREATE TRIGGER recipient_initial_review_authority BEFORE INSERT ON recipient_initial_reviews WHEN NOT EXISTS (SELECT 1 FROM authority_evaluations e JOIN authority_sessions s ON e.session_id=s.session_id AND e.actor=s.actor WHERE e.position=NEW.authority_position AND e.reason='GRANTED' AND e.generation=s.generation AND e.generation=(SELECT max(generation) FROM authority_policies) AND s.issued_at<=e.evaluated_at AND e.evaluated_at<s.expires_at AND NOT EXISTS (SELECT 1 FROM authority_revocations v WHERE v.session_id=s.session_id) AND NOT EXISTS (SELECT 1 FROM recipient_review_attempts a WHERE a.authority_position=e.position) AND e.source_system='fixture-source' AND e.tenant='tenant-a' AND e.workspace='lab-b' AND e.permission=CASE NEW.audience WHEN 'review-full' THEN 'recipient.review.full' WHEN 'review-limited' THEN 'recipient.review.limited' END) BEGIN SELECT RAISE(ABORT, 'missing exact recipient review authority'); END";
const FIND:&str="SELECT review_id,intent_id,audience,key_json,envelope_digest,receipt_digest,receipt_json,binding_json,evidence_status,intake_state,review_json,review_digest,request_digest,authority_position FROM recipient_initial_reviews WHERE intent_id=?";

fn fault(code:FaultCode)->Fault { Fault{code,locus:None} }
fn permission(audience:Audience)->&'static str {
    match audience { Audience::Full=>FULL_PERMISSION,Audience::Limited=>LIMITED_PERMISSION }
}

pub fn fixture_scope()->Outcome<ProductScope> {
    Ok(ProductScope{source_system:SourceSystemId::parse("fixture-source")?,
        tenant:TenantId::parse("tenant-a")?,workspace:Some(WorkspaceId::parse("lab-b")?)})
}

#[derive(PartialEq,Eq)]
struct InboxIdentity { path:PathBuf,device:u64,inode:u64 }
impl InboxIdentity {
    fn capture(path:&Path)->Outcome<Self> {
        let before=fs::symlink_metadata(path).map_err(|_|fault(FaultCode::Io))?;
        if !before.is_file() || before.nlink()!=1 {return Err(fault(FaultCode::InvalidPath));}
        let canonical=path.canonicalize().map_err(|_|fault(FaultCode::Io))?;
        let after=fs::symlink_metadata(&canonical).map_err(|_|fault(FaultCode::Io))?;
        if !after.is_file() || after.nlink()!=1 || (before.dev(),before.ino())!=(after.dev(),after.ino())
            || canonical.to_str().is_none()
        {return Err(fault(FaultCode::InvalidPath));}
        Ok(Self{path:canonical,device:after.dev(),inode:after.ino()})
    }
    fn check(&self)->Outcome<()> {
        if Self::capture(&self.path)?!=*self {return Err(fault(FaultCode::InconsistentCut));}
        Ok(())
    }
    fn row(&self)->Outcome<Vec<SqlValue>> {
        Ok(vec![t(self.path.to_str().ok_or_else(||fault(FaultCode::InvalidPath))?),
            t(&self.device.to_string()),t(&self.inode.to_string())])
    }
    fn review_path(&self)->PathBuf {
        let mut path=self.path.as_os_str().to_os_string();
        path.push(".n10-review.sqlite3");
        PathBuf::from(path)
    }
}

fn v1_schema()->super::Schema {
    let mut schema=identity_schema();
    schema.extend(history_schema(TABLES));
    schema.push(("recipient_initial_review_authority".to_owned(),INSERT_GUARD.to_owned()));
    schema
}
fn v2_schema()->super::Schema {
    let mut schema=v1_schema();
    schema.extend(correction::schema());
    schema
}
fn v3_schema()->super::Schema {
    let mut schema=v2_schema();
    schema.extend(supersession::schema());
    schema
}
fn admit(db:&mut SqliteSession,inbox:&InboxIdentity)->Outcome<()> {
    let version=number(db,"PRAGMA user_version")?;
    match (number(db,"PRAGMA application_id")?,version) {
        (0,0)=>{
            verify_schema(db,vec![])?;
            create_schema(db,v1_schema())?;
            db.execute("PRAGMA application_id=0x53595256",&[])?;
            db.execute("INSERT INTO recipient_review_config(singleton,inbox_path,inbox_device,inbox_inode) VALUES(1,?,?,?)",&inbox.row()?)?;
        },
        (APP_ID,1)=>verify_schema(db,v1_schema())?,
        (APP_ID,2)=>verify_schema(db,v2_schema())?,
        (APP_ID,3)=>verify_schema(db,v3_schema())?,
        (APP_ID,VERSION)=>{
            let mut schema=v3_schema();
            schema.extend(reliance::schema());
            verify_schema(db,schema)?;
        },
        _=>return Err(fault(FaultCode::Unsupported)),
    }
    let stored=one(db.execute("SELECT inbox_path,inbox_device,inbox_inode FROM recipient_review_config WHERE singleton=1",&[])?)?;
    if stored!=inbox.row()? {return Err(fault(FaultCode::Identity));}
    if db.execute("PRAGMA integrity_check",&[])?!=vec![vec![t("ok")]]
        || !db.execute("PRAGMA foreign_key_check",&[])?.is_empty()
    {return Err(storage());}
    if version<2 {create_schema(db,correction::schema())?;}
    if version<3 {create_schema(db,supersession::schema())?;}
    if version<4 {
        create_schema(db,reliance::schema())?;
        db.execute("PRAGMA user_version=4",&[])?;
    }
    Ok(())
}

/// Only the trusted recipient host chooses the existing inbox. The single
/// derived sibling DB holds both N03 authority and its sole N10 review ledger.
/// Do not expose this administrative handle or its directory to requesters.
/// File replacement, copying/restore, arbitrary SQL and administrator tampering
/// are outside this first local fixture's authority boundary.
pub struct RecipientReviewAuthority {
    authority:LocalAuthority,
    inbox:InboxIdentity,
}

#[derive(Clone,Copy)]
pub struct ReviewRequest<'a> {
    pub audience:Audience,
    pub intent_id:&'a str,
    pub receipt:&'a Receipt,
    pub receipt_pin:&'a Digest,
    pub disposition:Disposition,
    pub reason:&'a str,
}

pub struct ReviewFinding {
    pub authority:Evaluation,
    pub result:String,
    pub review:Option<Review>,
    pub original_authority_position:Option<i64>,
}

fn request_digest(request:&ReviewRequest<'_>,version:ReleaseVersion)->Outcome<RawDigest> {
    // All offered inputs are independently committed; the authenticated actor
    // is bound by the authority evaluation and the resulting review document.
    Id::try_from_text(request.intent_id)?;
    if !matches!(request.receipt_pin.profile,DigestProfile::Wire)
        || request.reason.trim().is_empty() || request.reason.len()>1024
    {return Err(fault(FaultCode::BadArguments));}
    let actual=WireV1::digest_checked_wire(request.receipt);
    let pin=RawDigest::of(request.receipt.canonical_wire_bytes());
    // Wire and raw SHA-256 both hash these canonical bytes, but the offered
    // profile is separately checked above.
    if actual.sha256!=*pin.as_bytes() {return Err(fault(FaultCode::Identity));}
    let value=Value::Object([
        ("schema".to_owned(),Value::Text("syneqis-n10-initial-review/v1".to_owned())),
        ("audience".to_owned(),Value::Text(request.audience.as_str().to_owned())),
        ("intent_id".to_owned(),Value::Text(request.intent_id.to_owned())),
        ("binding_id".to_owned(),Value::Text(governed_review::binding_id(version).to_owned())),
        ("receipt_pin".to_owned(),Value::Text(hex(&request.receipt_pin.sha256))),
        ("offered_receipt".to_owned(),Value::Text(hex(&actual.sha256))),
        ("disposition".to_owned(),Value::Text(request.disposition.as_str().to_owned())),
        ("reason".to_owned(),Value::Text(request.reason.to_owned())),
    ].into_iter().collect());
    Ok(RawDigest::of(&WireV1::canonical_wire(&value,&Limits::hard())?))
}
fn hex(bytes:&[u8;32])->String {
    bytes.iter().map(|byte|format!("{byte:02x}")).collect()
}

fn finish(db:&mut SqliteSession,auth:Evaluation,request:&ReviewRequest<'_>,pin:&RawDigest,
    result:&str,review:Option<(Review,i64,String)>)->Outcome<ReviewFinding>
{
    let review_id=review.as_ref().map(|(_,_,id)|t(id)).unwrap_or(SqlValue::Null);
    let expected=vec![n(auth.position),t(request.audience.as_str()),t(request.intent_id),
        b(&request.receipt_pin.sha256),b(pin.as_bytes()),t(result),review_id];
    db.execute("INSERT INTO recipient_review_attempts(authority_position,audience,offered_intent,receipt_pin,request_digest,result,review_id) VALUES(?,?,?,?,?,?,?)",&expected)?;
    if one(db.execute("SELECT authority_position,audience,offered_intent,receipt_pin,request_digest,result,review_id FROM recipient_review_attempts WHERE authority_position=?",&[n(auth.position)])?)?!=expected
    {return Err(storage());}
    let (review,position)=match review {Some((review,pos,_))=>(Some(review),Some(pos)),None=>(None,None)};
    Ok(ReviewFinding{authority:auth,result:result.to_owned(),review,original_authority_position:position})
}

impl RecipientReviewAuthority {
    pub fn open(inbox_path:&Path)->Outcome<Self> {
        let inbox=InboxIdentity::capture(inbox_path)?;
        governed_review::check_inbox(&inbox.path)?;
        inbox.check()?;
        let path=inbox.review_path();
        // Reject symlink and hardlink aliases before opening. The recipient
        // host exclusively controls the parent and recovery of these files.
        match fs::symlink_metadata(&path) {
            Ok(meta) if !meta.is_file() || meta.nlink()!=1 =>return Err(fault(FaultCode::InvalidPath)),
            Ok(_)=>(),
            Err(err) if err.kind()==std::io::ErrorKind::NotFound=>(),
            Err(_)=>return Err(fault(FaultCode::Io)),
        }
        let mut authority=LocalAuthority{db:SqliteSession::open(&path)?,poisoned:false};
        authority.db.execute("PRAGMA recursive_triggers=ON",&[])?;
        // WAL/FULL is a property of the authority+review transaction DB,
        // not an attempt to coordinate two writable SQLite files.
        if authority.db.execute("PRAGMA journal_mode=WAL",&[])?!=vec![vec![t("wal")]]
            || number(&mut authority.db,"PRAGMA synchronous")?!=2
            || number(&mut authority.db,"PRAGMA foreign_keys")?!=1
        {return Err(storage());}
        authority.tx(|db|admit(db,&inbox))?;
        inbox.check()?;
        Ok(Self{authority,inbox})
    }

    /// Install a separately pinned recipient policy. Only explicit
    /// audience review permissions may be granted in this dedicated DB.
    pub fn install_policy(&mut self,expected_generation:Option<i64>,bytes:&[u8],pin:&RawDigest)->Outcome<i64> {
        self.inbox.check()?;
        let (scope,value)=policy_value(bytes)?;
        if scope!=fixture_scope()? {return Err(fault(FaultCode::Scope));}
        let p=super::Projection::read(object(&value)?)?;
        if p.permissions.iter().any(|(_,key)|!matches!(*key,FULL_PERMISSION|LIMITED_PERMISSION|FULL_CORRECTION_PERMISSION|LIMITED_CORRECTION_PERMISSION|FULL_SUPERSESSION_PERMISSION|LIMITED_SUPERSESSION_PERMISSION|ACTIVATE_PERMISSION|WITHDRAW_PERMISSION|INSPECT_PERMISSION)) {
            return Err(fault(FaultCode::Unsupported));
        }
        self.authority.install_policy(expected_generation,bytes,pin)
    }
    pub fn issue_session(&mut self,operator:&OperatorId,ttl_seconds:u32)->Outcome<IssuedSession> {
        self.inbox.check()?;
        self.authority.issue_session(operator,ttl_seconds)
    }
    pub fn revoke_session(&mut self,session_id:&str)->Outcome<()> {
        self.authority.revoke_session(session_id)
    }

    /// Authentication, exact audience permission, admission of the immutable
    /// P05 basis and review/attempt append share one authority writer lock.
    /// No arbitrary review object, actor label or cached grant is accepted.
    pub fn submit_initial_review(&mut self,secret:&SessionSecret,scope:&ProductScope,
        request:&ReviewRequest<'_>)->Outcome<ReviewFinding>{
        self.submit_initial_review_for(secret,scope,ReleaseVersion::V1,request)
    }
    /// Explicit profile selection. Initial review of another source
    /// revision never copies acknowledgement, disposition or reliance.
    pub fn submit_initial_review_for(&mut self,secret:&SessionSecret,scope:&ProductScope,
        version:ReleaseVersion,request:&ReviewRequest<'_>)->Outcome<ReviewFinding>
    {
        let pin=request_digest(request,version)?;
        let inbox=&self.inbox;
        self.authority.with_evaluation(secret,scope,permission(request.audience),|db,auth|{
            if !auth.may_request(){
                let reason=auth.reason.clone();
                return finish(db,auth,request,&pin,&reason,None);
            }
            // No basis is read for an unauthorized caller. Scope and
            // recipient intent are exact, even if the actor holds both roles.
            if *scope!=fixture_scope()? || request.intent_id!=governed_review::intent_id_for(request.audience,version)? {
                return finish(db,auth,request,&pin,"INTENT_SCOPE_MISMATCH",None);
            }
            let actual=WireV1::digest_checked_wire(request.receipt);
            if actual.sha256!=request.receipt_pin.sha256 {
                return finish(db,auth,request,&pin,"RECEIPT_PIN_MISMATCH",None);
            }
            inbox.check()?;
            let basis=match Basis::load_for(&inbox.path,request.audience,version,request.receipt) {
                Ok(value)=>value,
                Err(Fault{code:FaultCode::MissingPrerequisite,..})=>
                    return finish(db,auth,request,&pin,"INTAKE_MISSING",None),
                Err(Fault{code:FaultCode::Identity|FaultCode::Scope,..})=>
                    return finish(db,auth,request,&pin,"RECEIPT_BASIS_MISMATCH",None),
                Err(error)=>return Err(error),
            };
            inbox.check()?;
            if basis.intent_id()!=request.intent_id || basis.audience()!=request.audience || basis.version()!=version {
                return Err(fault(FaultCode::Identity));
            }
            let actor=auth.actor.as_deref().ok_or_else(storage)?;
            let review=match basis.initial_review(actor,request.disposition,request.reason) {
                Ok(value)=>value,
                Err(Fault{code:FaultCode::MissingPrerequisite,..})=>
                    return finish(db,auth,request,&pin,"EVIDENCE_INSUFFICIENT",None),
                Err(error)=>return Err(error),
            };
            let value=WireV1::parse_strict(review.canonical_wire_bytes(),&Limits::hard())?;
            let review_id=super::text(object(&value)?,"review_id")?.to_owned();
            let review_digest=WireV1::digest_checked_wire(&review);
            let mut desired=vec![t(&review_id),t(basis.intent_id()),t(basis.audience().as_str()),
                b(basis.key_bytes()),b(&basis.envelope_digest().sha256),b(&actual.sha256),
                b(basis.receipt().canonical_wire_bytes()),b(basis.binding().canonical_wire_bytes()),
                t(basis.evidence_status()),t(basis.intake_state()),b(review.canonical_wire_bytes()),
                b(&review_digest.sha256),b(pin.as_bytes())];
            let existing=db.execute(FIND,&[t(basis.intent_id())])?;
            if !existing.is_empty() {
                let row=one(existing)?;
                let [stored_id,stored_intent,stored_audience,_,_,_,_,_,_,_,_,_,stored_request,SqlValue::Integer(original)]=row.as_slice()
                    else {return Err(storage());};
                if *stored_id!=t(&review_id) || *stored_intent!=t(basis.intent_id()) || *stored_audience!=t(basis.audience().as_str())
                {return Err(storage());}
                // The exact same authenticated actor and command reproduce
                // the original immutable bytes. Another actor or changed
                // reason/disposition is a conflict, not an update.
                if *stored_request!=b(pin.as_bytes()) || row[10]!=b(review.canonical_wire_bytes()){
                    return finish(db,auth,request,&pin,"REVIEW_CONFLICT",None);
                }
                if row[..13]!=desired[..] {return Err(storage());}
                let prior=one(db.execute("SELECT actor,permission,reason,source_system,tenant,workspace FROM authority_evaluations WHERE position=?",&[n(*original)])?)?;
                if prior!=vec![t(actor),t(permission(request.audience)),t("GRANTED"),
                    t(scope.source_system.as_str()),t(scope.tenant.as_str()),
                    t(scope.workspace.as_ref().ok_or_else(storage)?.as_str())]
                {return Err(storage());}
                let stored=Review::try_from_wire(review.canonical_wire_bytes(),&Limits::hard())?;
                return finish(db,auth,request,&pin,"EXISTING",Some((stored,*original,review_id)));
            }
            let pos=auth.position;
            desired.push(n(pos));
            db.execute("INSERT INTO recipient_initial_reviews(review_id,intent_id,audience,key_json,envelope_digest,receipt_digest,receipt_json,binding_json,evidence_status,intake_state,review_json,review_digest,request_digest,authority_position) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",&desired)?;
            if one(db.execute(FIND,&[t(basis.intent_id())])?)?!=desired {return Err(storage());}
            finish(db,auth,request,&pin,"CREATED",Some((review,pos,review_id)))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;
    use std::sync::atomic::{AtomicU64,Ordering};
    use syneqis_recipient::RecipientV1;

    #[track_caller]
    fn ok<T>(value:Outcome<T>)->T {
        value.unwrap_or_else(|error| {
            let code=match error.code {
                FaultCode::Encoding=>"ENCODING",FaultCode::Duplicate=>"DUPLICATE",
                FaultCode::OutOfRange=>"OUT_OF_RANGE",FaultCode::Limit=>"LIMIT",
                FaultCode::Unsupported=>"UNSUPPORTED",FaultCode::Shape=>"SHAPE",
                FaultCode::Scope=>"SCOPE",FaultCode::Identity=>"IDENTITY",
                FaultCode::Conflict=>"CONFLICT",FaultCode::InvalidTransition=>"INVALID_TRANSITION",
                FaultCode::Storage=>"STORAGE",FaultCode::Io=>"IO",FaultCode::Busy=>"BUSY",
                FaultCode::MissingPrerequisite=>"MISSING_PREREQUISITE",
                FaultCode::InvalidPath=>"INVALID_PATH",FaultCode::InconsistentCut=>"INCONSISTENT_CUT",
                FaultCode::BadArguments=>"BAD_ARGUMENTS",
            };
            panic!("recipient authority fixture: {code}")
        })
    }

    struct Scratch(PathBuf);
    impl Scratch {
        fn new()->Self {
            static NEXT:AtomicU64=AtomicU64::new(0);
            for _ in 0..64 {
                let serial=NEXT.fetch_add(1,Ordering::Relaxed);
                let path=std::env::temp_dir().join(format!("syneqis-recipient-authority-{}-{serial}",std::process::id()));
                match fs::DirBuilder::new().mode(0o700).create(&path) {
                    Ok(())=>return Self(path),
                    Err(error) if error.kind()==std::io::ErrorKind::AlreadyExists=>(),
                    Err(error)=>panic!("scratch creation: {error}"),
                }
            }
            panic!("scratch exhausted")
        }
    }
    impl Drop for Scratch { fn drop(&mut self){let _=fs::remove_dir_all(&self.0);} }

    // Unit-test seam only: seed a checked historical v1 row, independently
    // pinned from the public full-audience T04 receipt reference. The installed
    // regression does not use this seam: it runs exporter, separate verifier
    // and P05 admission to create its real inbox.
    const RECEIPT:&[u8]=br#"{"bundle_digest":{"algorithm":"sha256","hex":"e87fa2259e5407c6a593f5e7782adb45cc4c5c4045b7007d4cde7d240e4b04a6","profile":"syneqis-wire-v1"},"checks":[{"basis":"RECOMPUTED_DISCLOSED","check_id":"DISCLOSED_INTEGRITY","checked_refs":[{"kind":"OUTCOME","native_id":"OUT-1","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"},{"kind":"CHECKPOINT","native_id":"CK-1","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"},{"kind":"REQUEST","native_id":"RQ-017","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"}],"gap":null,"status":"VALID"},{"basis":"INDEPENDENTLY_OBSERVED","check_id":"TRUST","checked_refs":[],"gap":null,"status":"VALID"},{"basis":"INDEPENDENTLY_OBSERVED","check_id":"EXPECTED_COVERAGE","checked_refs":[{"kind":"REQUEST","native_id":"RQ-017","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"},{"kind":"CHECKPOINT","native_id":"CK-1","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"},{"kind":"OUTCOME","native_id":"OUT-1","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"}],"gap":null,"status":"VALID"},{"basis":"RECOMPUTED_DISCLOSED","check_id":"REQUIRED_LINKS","checked_refs":[{"kind":"OUTCOME","native_id":"OUT-1","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"},{"kind":"CHECKPOINT","native_id":"CK-1","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"},{"kind":"REQUEST","native_id":"RQ-017","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"}],"gap":null,"status":"VALID"}],"coverage":{"expected":[{"kind":"REQUEST","native_id":"RQ-017","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"},{"kind":"CHECKPOINT","native_id":"CK-1","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"},{"kind":"OUTCOME","native_id":"OUT-1","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"}],"missing":[],"present":[{"kind":"REQUEST","native_id":"RQ-017","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"},{"kind":"CHECKPOINT","native_id":"CK-1","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"},{"kind":"OUTCOME","native_id":"OUT-1","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"}],"unexpected":[],"unresolved":[],"withheld":[]},"expected_set_digest":{"algorithm":"sha256","hex":"b842935499986d71df51880c00d35052de339ea262cda703ecfd38e610a57028","profile":"syneqis-wire-v1"},"limits":[{"affected_predicates":[],"code":"SYNTHETIC_N10_T04_ONLY","detail":"Fixed public synthetic T04 audience trace only; no native preimage, live authority, partner receipt or assessment established.","reference":null}],"observation_time":"2030-01-02T09:31:00.000Z","policy_digest":{"algorithm":"sha256","hex":"956632e16acd1e7df760b22ee73ee8c47a3bdca598d4692d4f60c4add24016b1","profile":"syneqis-wire-v1"},"receipt_id":"vr-a893a26b0246f34dc575b77c5a25356b6212ce00fb9d754e88d2c614582f8d4a","schema_version":"1.0","trust_digest":{"algorithm":"sha256","hex":"702b9171401c3ebcf66382390e2fca712ae03a61a9fab8110bf3376b34672fb6","profile":"syneqis-wire-v1"},"verifier_release":"syneqis-d0-verifier-2.4"}"#;
    const RECEIPT_PIN:&str="3e177feb212103e1d04b4ef0b43bcab03589def667ac776b30de3eb62be132c0";
    const INTENT:&str="intent-9dfd6b68febc3783d12a92c21bc7a4c2068dcd5398c8c5a7587d1b2e4de5184e";
    const KEY:&[u8]=br#"{"audience":"review-full","profile":"syneqis-audience-intake/v1","release_lineage":"n10-t04-release","release_version":"1","subject":{"kind":"REQUEST","native_id":"RQ-017","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"}}"#;

    struct Fixture {
        _scratch:Scratch,
        inbox:PathBuf,
        receipt:Receipt,
        pin:Digest,
        policy:String,
    }
    impl Fixture {
        fn new()->Self {
            let scratch=Scratch::new();
            let inbox=scratch.0.join("inbox.sqlite3");
            drop(ok(RecipientV1::open_n10_audience(&inbox,"review-full")));
            let receipt=ok(Receipt::try_from_wire(RECEIPT,&Limits::hard()));
            let pin=WireV1::digest_checked_wire(&receipt);
            assert_eq!(hex(&pin.sha256),RECEIPT_PIN);
            assert_eq!(ok(governed_review::intent_id(Audience::Full)),INTENT);
            {
                let mut db=ok(SqliteSession::open(&inbox));
                ok(db.execute("INSERT INTO intake_intents(intent_id,key_json,envelope_digest,bundle_digest,expected_digest,policy_digest,trust_digest,verifier_release,observed_at,receipt_digest,state) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    &[t(INTENT),b(KEY),t(&"11".repeat(32)),t("e87fa2259e5407c6a593f5e7782adb45cc4c5c4045b7007d4cde7d240e4b04a6"),
                      t("b842935499986d71df51880c00d35052de339ea262cda703ecfd38e610a57028"),t("956632e16acd1e7df760b22ee73ee8c47a3bdca598d4692d4f60c4add24016b1"),t("702b9171401c3ebcf66382390e2fca712ae03a61a9fab8110bf3376b34672fb6"),
                      t("syneqis-d0-verifier-2.4"),t("2030-01-02T09:31:00.000Z"),t(RECEIPT_PIN),t("RECEIVED")]));
            }
            let policy=super::super::tests::policy_for(FULL_PERMISSION)
                .replace("\"demo\"","\"fixture-source\"").replace("\"north\"","\"tenant-a\"")
                .replace("\"lab\"","\"lab-b\"");
            Self{_scratch:scratch,inbox,receipt,pin,policy}
        }
        fn open(&self)->RecipientReviewAuthority {
            let mut authority=ok(RecipientReviewAuthority::open(&self.inbox));
            assert_eq!(ok(authority.install_policy(None,self.policy.as_bytes(),&RawDigest::of(self.policy.as_bytes()))),1);
            authority
        }
        fn request(&self)->ReviewRequest<'_> {
            ReviewRequest{audience:Audience::Full,intent_id:INTENT,receipt:&self.receipt,
                receipt_pin:&self.pin,disposition:Disposition::SupportedScoped,reason:"Exact fixture evidence."}
        }
    }
    fn count(store:&mut RecipientReviewAuthority,table:&str)->i64 {
        // Test-owned constants only.
        ok(number(&mut store.authority.db,&format!("SELECT count(*) FROM {table}")))
    }
    fn reviewer()->OperatorId {ok(OperatorId::parse("auditor"))}

    #[test]
    fn native_review_retry_is_authorized_again_and_preserves_original_record() {
        let f=Fixture::new();
        let mut a=f.open();
        let scope=ok(fixture_scope());
        let session=ok(a.issue_session(&reviewer(),300));
        let created=ok(a.submit_initial_review(&session.secret,&scope,&f.request()));
        assert_eq!(created.result,"CREATED");
        let bytes=created.review.as_ref().expect("created review").canonical_wire_bytes().to_vec();
        let original=created.authority.position;
        assert_eq!(created.original_authority_position,Some(original));
        assert_eq!(count(&mut a,"recipient_initial_reviews"),1);
        drop(a);
        let mut a=ok(RecipientReviewAuthority::open(&f.inbox));
        let existing=ok(a.submit_initial_review(&session.secret,&scope,&f.request()));
        assert_eq!(existing.result,"EXISTING");
        assert_eq!(existing.original_authority_position,Some(original));
        assert_eq!(existing.review.expect("existing review").canonical_wire_bytes(),bytes.as_slice());
        ok(a.revoke_session(&session.session_id));
        let denied=ok(a.submit_initial_review(&session.secret,&scope,&f.request()));
        assert_eq!(denied.result,"SESSION_REVOKED");
        assert!(denied.review.is_none());
        assert_eq!(count(&mut a,"recipient_initial_reviews"),1);
        assert_eq!(count(&mut a,"recipient_review_attempts"),3);
        assert_eq!(count(&mut a,"authority_evaluations"),3);
    }

    #[test]
    fn expired_session_and_membership_cannot_create_review() {
        let f=Fixture::new();
        let mut a=f.open();
        let scope=ok(fixture_scope());
        // Deterministic expired session in the private test fixture; no
        // requester-supplied clock and no timing-dependent sleep.
        let secret=SessionSecret::from_bytes([9;32]);
        ok(a.authority.db.execute("INSERT INTO authority_sessions(session_id,secret_digest,actor,generation,issued_at,expires_at) VALUES(?,?,?,?,?,?)",
            &[t("00000000-0000-4000-8000-000000000001"),b(secret.digest().as_bytes()),t("auditor"),n(1),
              t("2001-01-01T00:00:00.000Z"),t("2001-01-01T00:00:01.000Z")]));
        let refused=ok(a.submit_initial_review(&secret,&scope,&f.request()));
        assert_eq!(refused.result,"SESSION_EXPIRED");
        assert!(refused.review.is_none());
        let policy=f.policy.replace("9999-12-31T23:59:59.999Z","2001-01-01T00:00:00.000Z");
        ok(a.install_policy(Some(1),policy.as_bytes(),&RawDigest::of(policy.as_bytes())));
        let session=ok(a.issue_session(&reviewer(),300));
        let refused=ok(a.submit_initial_review(&session.secret,&scope,&f.request()));
        assert_eq!(refused.result,"ROLE_ASSIGNMENT_NOT_ACTIVE");
        assert!(refused.review.is_none());
        assert_eq!(count(&mut a,"recipient_initial_reviews"),0);
        assert_eq!(count(&mut a,"recipient_review_attempts"),2);
    }

    #[test]
    fn failed_attempt_append_rolls_back_both_review_and_authority_evaluation() {
        let f=Fixture::new();
        let mut a=f.open();
        let scope=ok(fixture_scope());
        let session=ok(a.issue_session(&reviewer(),300));
        // Inject a fault only on this private SQLite connection, after the
        // review insert but before the attempt/evaluation can commit.
        ok(a.authority.db.execute("CREATE TEMP TRIGGER fail_review_attempt BEFORE INSERT ON recipient_review_attempts WHEN NEW.result='CREATED' BEGIN SELECT RAISE(ABORT,'injected receipt failure'); END",&[]));
        assert!(matches!(a.submit_initial_review(&session.secret,&scope,&f.request()),Err(Fault{code:FaultCode::Storage,..})));
        for table in ["recipient_initial_reviews","recipient_review_attempts","authority_evaluations"] {
            assert_eq!(count(&mut a,table),0);
        }
        ok(a.authority.db.execute("DROP TRIGGER temp.fail_review_attempt",&[]));
        let result=ok(a.submit_initial_review(&session.secret,&scope,&f.request()));
        assert_eq!(result.result,"CREATED");
        for table in ["recipient_initial_reviews","recipient_review_attempts","authority_evaluations"] {
            assert_eq!(count(&mut a,table),1);
        }
    }

    #[test]
    fn denied_evaluation_cannot_be_substituted_at_review_insert_boundary() {
        let f=Fixture::new();
        let mut a=f.open();
        let scope=ok(fixture_scope());
        let refused=ok(a.submit_initial_review(&SessionSecret::from_bytes([0;32]),&scope,&f.request()));
        assert_eq!(refused.result,"AUTHENTICATION_FAILED");
        let session=ok(a.issue_session(&reviewer(),300));
        let bad_pin=Digest{profile:DigestProfile::Wire,sha256:[0;32]};
        let consumed=ok(a.submit_initial_review(&session.secret,&scope,&ReviewRequest{receipt_pin:&bad_pin,..f.request()}));
        assert!(consumed.authority.may_request());
        assert_eq!(consumed.result,"RECEIPT_PIN_MISMATCH");
        assert_eq!(ok(a.submit_initial_review(&session.secret,&scope,&f.request())).result,"CREATED");
        // New IDs avoid unique-key failures: the insert guard must refuse
        // either a denied evaluation or an already consumed positive
        // evaluation whose domain operation was refused.
        for position in [refused.authority.position,consumed.authority.position] {
            assert!(matches!(a.authority.db.execute("INSERT INTO recipient_initial_reviews SELECT 'other-review','other-intent',audience,key_json,envelope_digest,receipt_digest,receipt_json,binding_json,evidence_status,intake_state,review_json,review_digest,request_digest,? FROM recipient_initial_reviews",&[n(position)]),Err(Fault{code:FaultCode::Storage,..})));
        }
        assert_eq!(count(&mut a,"recipient_initial_reviews"),1);
    }

    #[test]
    fn review_store_refuses_other_permissions_scope_and_inbox_aliases() {
        let f=Fixture::new();
        let mut a=f.open();
        let outside=f.policy.replace(FULL_PERMISSION,"release.publish_local");
        assert!(matches!(a.install_policy(Some(1),outside.as_bytes(),&RawDigest::of(outside.as_bytes())),Err(Fault{code:FaultCode::Unsupported,..})));
        let wrong=f.policy.replace("fixture-source","another-source");
        assert!(matches!(a.install_policy(Some(1),wrong.as_bytes(),&RawDigest::of(wrong.as_bytes())),Err(Fault{code:FaultCode::Scope,..})));
        assert_eq!(count(&mut a,"authority_policies"),1);
        let sidecar=a.inbox.review_path();
        drop(a);
        assert!(LocalAuthority::open(&sidecar).is_err());
        let alias=f._scratch.0.join("alias.sqlite3");
        fs::hard_link(&f.inbox,&alias).expect("fixture hardlink");
        assert!(matches!(RecipientReviewAuthority::open(&alias),Err(Fault{code:FaultCode::InvalidPath,..})));
        fs::remove_file(alias).expect("remove fixture alias");
        // Restoring or replacing a database at the same path must not
        // silently bind an earlier review ledger to a different inode.
        let previous=f._scratch.0.join("old-inbox.sqlite3");
        fs::rename(&f.inbox,&previous).expect("fixture rename");
        fs::copy(&previous,&f.inbox).expect("fixture copy");
        assert!(matches!(RecipientReviewAuthority::open(&f.inbox),Err(Fault{code:FaultCode::Identity,..})));
    }

    fn review_identity(review:&Review)->(String,Digest) {
        let value=ok(WireV1::parse_strict(review.canonical_wire_bytes(),&Limits::hard()));
        let id=ok(super::super::text(ok(object(&value)),"review_id")).to_owned();
        (id,WireV1::digest_checked_wire(review))
    }
    fn correction_policy(f:&Fixture)->String {
        let value=ok(WireV1::parse_strict(f.policy.as_bytes(),&Limits::hard()));
        let mut value=match value {Value::Object(value)=>value,_=>panic!("policy object")};
        let permissions=match value.get_mut("role_permissions").expect("permissions") {
            Value::Array(values)=>values,_=>panic!("policy permissions")
        };
        permissions.push(Value::Object([
            ("role_id".to_owned(),Value::Text("reviewer".to_owned())),
            ("permission_key".to_owned(),Value::Text(FULL_CORRECTION_PERMISSION.to_owned())),
        ].into_iter().collect()));
        String::from_utf8(ok(WireV1::canonical_wire(&Value::Object(value),&Limits::hard()))).expect("canonical text")
    }
    fn enable_correction(a:&mut RecipientReviewAuthority,f:&Fixture) -> IssuedSession {
        let policy=correction_policy(f);
        assert_eq!(ok(a.install_policy(Some(1),policy.as_bytes(),&RawDigest::of(policy.as_bytes()))),2);
        ok(a.issue_session(&reviewer(),300))
    }
    fn correction_request<'a>(f:&'a Fixture,id:&'a str,pin:&'a Digest)->CorrectionRequest<'a> {
        CorrectionRequest{audience:Audience::Full,intent_id:INTENT,receipt:&f.receipt,receipt_pin:&f.pin,
            predecessor_id:id,predecessor_pin:pin,disposition:Disposition::Gap,reason:"Correct the human disposition."}
    }

    #[test]
    fn correction_requires_distinct_permission_and_replays_bounded_chain() {
        let f=Fixture::new();
        let mut a=f.open();
        let scope=ok(fixture_scope());
        let old=ok(a.issue_session(&reviewer(),300));
        let root=ok(a.submit_initial_review(&old.secret,&scope,&f.request())).review.expect("root");
        let (root_id,root_pin)=review_identity(&root);
        let request=correction_request(&f,&root_id,&root_pin);
        let refused=ok(a.submit_correction(&old.secret,&scope,&request));
        assert_eq!(refused.result,"PERMISSION_NOT_GRANTED");
        assert!(refused.review.is_none());
        let session=enable_correction(&mut a,&f);
        assert_eq!(ok(a.submit_correction(&old.secret,&scope,&request)).result,"SESSION_POLICY_SUPERSEDED");
        let bad=Digest{profile:DigestProfile::Wire,sha256:[0;32]};
        assert_eq!(ok(a.submit_correction(&session.secret,&scope,&CorrectionRequest{predecessor_pin:&bad,..request})).result,"PREDECESSOR_PIN_MISMATCH");
        assert_eq!(ok(a.submit_correction(&session.secret,&scope,&CorrectionRequest{predecessor_id:"absent-review",..request})).result,"PREDECESSOR_NOT_IN_LINEAGE");
        let original=ok(a.authority.db.execute("SELECT * FROM recipient_initial_reviews",&[]));
        let first=ok(a.submit_correction(&session.secret,&scope,&request));
        assert_eq!(first.result,"CREATED");
        let first_position=first.authority.position;
        let first=first.review.expect("correction");
        let (id,pin)=review_identity(&first);
        let second_request=CorrectionRequest{disposition:Disposition::ReviewRequired,reason:"A second human decision.",..correction_request(&f,&id,&pin)};
        let second=ok(a.submit_correction(&session.secret,&scope,&second_request));
        assert_eq!(second.result,"CREATED");
        assert_eq!(count(&mut a,"recipient_review_corrections"),2);
        drop(a);
        let mut a=ok(RecipientReviewAuthority::open(&f.inbox));
        let retry=ok(a.submit_correction(&session.secret,&scope,&request));
        assert_eq!(retry.result,"EXISTING");
        assert_eq!(retry.original_authority_position,Some(first_position));
        assert_eq!(retry.review.expect("original successor").canonical_wire_bytes(),first.canonical_wire_bytes());
        assert_eq!(ok(a.submit_correction(&session.secret,&scope,&CorrectionRequest{reason:"A competing old correction.",..request})).result,"CORRECTION_CONFLICT");
        assert_eq!(ok(a.authority.db.execute("SELECT * FROM recipient_initial_reviews",&[])),original);
        ok(a.revoke_session(&session.session_id));
        assert_eq!(ok(a.submit_correction(&session.secret,&scope,&second_request)).result,"SESSION_REVOKED");
        assert_eq!(count(&mut a,"recipient_review_corrections"),2);
        assert_eq!(count(&mut a,"recipient_correction_attempts"),9);
    }

    #[test]
    fn correction_requires_current_session_and_membership() {
        let f=Fixture::new();
        let mut a=f.open();
        let scope=ok(fixture_scope());
        let root_session=ok(a.issue_session(&reviewer(),300));
        let root=ok(a.submit_initial_review(&root_session.secret,&scope,&f.request())).review.expect("root");
        let (id,pin)=review_identity(&root);
        let request=correction_request(&f,&id,&pin);
        let session=enable_correction(&mut a,&f);
        let expired=SessionSecret::from_bytes([7;32]);
        ok(a.authority.db.execute("INSERT INTO authority_sessions(session_id,secret_digest,actor,generation,issued_at,expires_at) VALUES(?,?,?,?,?,?)",
            &[t("00000000-0000-4000-8000-000000000007"),b(expired.digest().as_bytes()),t("auditor"),n(2),
              t("2001-01-01T00:00:00.000Z"),t("2001-01-01T00:00:01.000Z")]));
        assert_eq!(ok(a.submit_correction(&expired,&scope,&request)).result,"SESSION_EXPIRED");
        ok(a.revoke_session(&session.session_id));
        assert_eq!(ok(a.submit_correction(&session.secret,&scope,&request)).result,"SESSION_REVOKED");
        let expired_policy=correction_policy(&f).replace("9999-12-31T23:59:59.999Z","2001-01-01T00:00:00.000Z");
        ok(a.install_policy(Some(2),expired_policy.as_bytes(),&RawDigest::of(expired_policy.as_bytes())));
        let membership=ok(a.issue_session(&reviewer(),300));
        assert_eq!(ok(a.submit_correction(&membership.secret,&scope,&request)).result,"ROLE_ASSIGNMENT_NOT_ACTIVE");
        assert_eq!(count(&mut a,"recipient_review_corrections"),0);
    }

    #[test]
    fn correction_rollback_and_consumed_authority_refusal() {
        let f=Fixture::new();
        let mut a=f.open();
        let scope=ok(fixture_scope());
        let root_session=ok(a.issue_session(&reviewer(),300));
        let root=ok(a.submit_initial_review(&root_session.secret,&scope,&f.request())).review.expect("root");
        let (id,pin)=review_identity(&root);
        let request=correction_request(&f,&id,&pin);
        let session=enable_correction(&mut a,&f);
        let denied=ok(a.submit_correction(&SessionSecret::from_bytes([0;32]),&scope,&request));
        let wrong=Digest{profile:DigestProfile::Wire,sha256:[0;32]};
        let consumed=ok(a.submit_correction(&session.secret,&scope,&CorrectionRequest{predecessor_pin:&wrong,..request}));
        assert_eq!(denied.result,"AUTHENTICATION_FAILED");
        assert!(consumed.authority.may_request());
        assert_eq!(consumed.result,"PREDECESSOR_PIN_MISMATCH");
        ok(a.authority.db.execute("CREATE TEMP TRIGGER fail_correction_attempt BEFORE INSERT ON recipient_correction_attempts WHEN NEW.result='CREATED' BEGIN SELECT RAISE(ABORT,'injected correction attempt failure'); END",&[]));
        assert!(matches!(a.submit_correction(&session.secret,&scope,&request),Err(Fault{code:FaultCode::Storage,..})));
        assert_eq!(count(&mut a,"recipient_review_corrections"),0);
        assert_eq!(count(&mut a,"recipient_correction_attempts"),2);
        assert_eq!(count(&mut a,"authority_evaluations"),3);
        ok(a.authority.db.execute("DROP TRIGGER temp.fail_correction_attempt",&[]));
        let created=ok(a.submit_correction(&session.secret,&scope,&request));
        let review=created.review.expect("successor");
        let (successor_id,successor_pin)=review_identity(&review);
        // Use the *next* valid lineage position so UNIQUE constraints do not
        // mask the independent insert guard. These positions were consumed
        // by a denied attempt or a positive authority/domain refusal.
        for position in [denied.authority.position,consumed.authority.position] {
            assert!(matches!(a.authority.db.execute("INSERT INTO recipient_review_corrections SELECT 'forged-next',root_review_id,?,?,2,review_json,review_digest,request_digest,? FROM recipient_review_corrections WHERE sequence=1",
                &[t(&successor_id),b(&successor_pin.sha256),n(position)]),Err(Fault{code:FaultCode::Storage,..})));
        }
        assert_eq!(count(&mut a,"recipient_review_corrections"),1);
        assert_eq!(count(&mut a,"recipient_correction_attempts"),3);
        assert_eq!(count(&mut a,"authority_evaluations"),4);
    }

    #[test]
    fn exact_syrv_v1_upgrade_preserves_all_prior_rows_and_rejects_schema_damage() {
        let f=Fixture::new();
        let inbox=ok(InboxIdentity::capture(&f.inbox));
        let path=inbox.review_path();
        let mut authority=LocalAuthority{db:ok(SqliteSession::open(&path)),poisoned:false};
        ok(authority.db.execute("PRAGMA recursive_triggers=ON",&[]));
        ok(authority.db.execute("PRAGMA journal_mode=WAL",&[]));
        ok(authority.tx(|db|{
            create_schema(db,v1_schema())?;
            db.execute("PRAGMA application_id=0x53595256",&[])?;
            db.execute("PRAGMA user_version=1",&[])?;
            db.execute("INSERT INTO recipient_review_config(singleton,inbox_path,inbox_device,inbox_inode) VALUES(1,?,?,?)",&inbox.row()?)?;
            Ok(())
        }));
        let mut a=RecipientReviewAuthority{authority,inbox};
        ok(a.install_policy(None,f.policy.as_bytes(),&RawDigest::of(f.policy.as_bytes())));
        let session=ok(a.issue_session(&reviewer(),300));
        let scope=ok(fixture_scope());
        let root=ok(a.submit_initial_review(&session.secret,&scope,&f.request())).review.expect("v1 root");
        let mut saved=Vec::new();
        for table in ["authority_policies","authority_sessions","authority_revocations","authority_evaluations",
            "recipient_review_config","recipient_initial_reviews","recipient_review_attempts"] {
            saved.push((table,ok(a.authority.db.execute(&format!("SELECT * FROM {table} ORDER BY 1"),&[]))));
        }
        let guard=one(ok(a.authority.db.execute("SELECT sql FROM sqlite_schema WHERE name='recipient_initial_review_authority'",&[]))).ok().expect("old guard");
        let [SqlValue::Text(guard)]=guard.as_slice() else{panic!("old guard text")};
        ok(a.authority.db.execute("DROP TRIGGER recipient_initial_review_authority",&[]));
        assert!(a.authority.tx(|db|admit(db,&a.inbox)).is_err());
        assert_eq!(ok(number(&mut a.authority.db,"PRAGMA user_version")),1);
        assert_eq!(ok(number(&mut a.authority.db,"SELECT count(*) FROM sqlite_schema WHERE name='recipient_review_corrections'")),0);
        ok(a.authority.db.execute(guard,&[]));
        drop(a);
        let mut upgraded=ok(RecipientReviewAuthority::open(&f.inbox));
        assert_eq!(ok(number(&mut upgraded.authority.db,"PRAGMA user_version")),4);
        for (table,rows) in saved {
            assert_eq!(ok(upgraded.authority.db.execute(&format!("SELECT * FROM {table} ORDER BY 1"),&[])),rows);
        }
        let again=ok(upgraded.submit_initial_review(&session.secret,&scope,&f.request()));
        assert_eq!(again.result,"EXISTING");
        assert_eq!(again.review.expect("historical root").canonical_wire_bytes(),root.canonical_wire_bytes());
        assert_eq!(count(&mut upgraded,"recipient_review_corrections"),0);
    }

    #[test]
    fn exact_syrv_v2_upgrade_preserves_correction_and_authority_history() {
        let f=Fixture::new();
        let inbox=ok(InboxIdentity::capture(&f.inbox));
        let path=inbox.review_path();
        let mut authority=LocalAuthority{db:ok(SqliteSession::open(&path)),poisoned:false};
        ok(authority.db.execute("PRAGMA recursive_triggers=ON",&[]));
        ok(authority.db.execute("PRAGMA journal_mode=WAL",&[]));
        ok(authority.tx(|db|{
            create_schema(db,v2_schema())?;
            db.execute("PRAGMA application_id=0x53595256",&[])?;
            db.execute("PRAGMA user_version=2",&[])?;
            db.execute("INSERT INTO recipient_review_config(singleton,inbox_path,inbox_device,inbox_inode) VALUES(1,?,?,?)",&inbox.row()?)?;
            Ok(())
        }));
        let mut a=RecipientReviewAuthority{authority,inbox};
        ok(a.install_policy(None,f.policy.as_bytes(),&RawDigest::of(f.policy.as_bytes())));
        let session=ok(a.issue_session(&reviewer(),300));
        let scope=ok(fixture_scope());
        let root=ok(a.submit_initial_review(&session.secret,&scope,&f.request())).review.expect("v2-store initial review");
        let (id,pin)=review_identity(&root);
        let session=enable_correction(&mut a,&f);
        let request=correction_request(&f,&id,&pin);
        let correction=ok(a.submit_correction(&session.secret,&scope,&request)).review.expect("v2-store correction");
        let mut saved=Vec::new();
        for table in ["authority_policies","authority_sessions","authority_revocations","authority_evaluations",
            "recipient_review_config","recipient_initial_reviews","recipient_review_attempts",
            "recipient_review_corrections","recipient_correction_attempts"] {
            saved.push((table,ok(a.authority.db.execute(&format!("SELECT * FROM {table} ORDER BY 1"),&[]))));
        }
        let guard=ok(one(ok(a.authority.db.execute("SELECT sql FROM sqlite_schema WHERE name='recipient_correction_authority'",&[]))));
        let [SqlValue::Text(guard)]=guard.as_slice() else{panic!("old guard text")};
        ok(a.authority.db.execute("DROP TRIGGER recipient_correction_authority",&[]));
        assert!(a.authority.tx(|db|admit(db,&a.inbox)).is_err());
        assert_eq!(ok(number(&mut a.authority.db,"PRAGMA user_version")),2);
        assert_eq!(ok(number(&mut a.authority.db,"SELECT count(*) FROM sqlite_schema WHERE name='recipient_release_supersessions'")),0);
        ok(a.authority.db.execute(guard,&[]));
        drop(a);
        let mut upgraded=ok(RecipientReviewAuthority::open(&f.inbox));
        assert_eq!(ok(number(&mut upgraded.authority.db,"PRAGMA user_version")),4);
        for (table,rows) in saved {
            assert_eq!(ok(upgraded.authority.db.execute(&format!("SELECT * FROM {table} ORDER BY 1"),&[])),rows);
        }
        let replay=ok(upgraded.submit_correction(&session.secret,&scope,&request));
        assert_eq!(replay.result,"EXISTING");
        assert_eq!(replay.review.expect("retained correction").canonical_wire_bytes(),correction.canonical_wire_bytes());
        assert_eq!(count(&mut upgraded,"recipient_release_supersessions"),0);
    }

    // Private deterministic unit fixture. The installed test separately
    // executes the producer, verifier and real admission to obtain these
    // v2 inputs; this seam isolates the transaction's failure boundary.
    const V2_RECEIPT:&[u8]=br#"{"bundle_digest":{"algorithm":"sha256","hex":"4dc7dad002001632675413a4cdf930948bc49dfa1bba98ddfc75c3b85f22fbb8","profile":"syneqis-wire-v1"},"checks":[{"basis":"RECOMPUTED_DISCLOSED","check_id":"DISCLOSED_INTEGRITY","checked_refs":[{"kind":"OUTCOME","native_id":"OUT-1","source_system":"fixture-source","tenant":"tenant-a","version":"2","workspace":"lab-b"},{"kind":"CHECKPOINT","native_id":"CK-1","source_system":"fixture-source","tenant":"tenant-a","version":"2","workspace":"lab-b"},{"kind":"REQUEST","native_id":"RQ-017","source_system":"fixture-source","tenant":"tenant-a","version":"2","workspace":"lab-b"}],"gap":null,"status":"VALID"},{"basis":"INDEPENDENTLY_OBSERVED","check_id":"TRUST","checked_refs":[],"gap":null,"status":"VALID"},{"basis":"INDEPENDENTLY_OBSERVED","check_id":"EXPECTED_COVERAGE","checked_refs":[{"kind":"REQUEST","native_id":"RQ-017","source_system":"fixture-source","tenant":"tenant-a","version":"2","workspace":"lab-b"},{"kind":"CHECKPOINT","native_id":"CK-1","source_system":"fixture-source","tenant":"tenant-a","version":"2","workspace":"lab-b"},{"kind":"OUTCOME","native_id":"OUT-1","source_system":"fixture-source","tenant":"tenant-a","version":"2","workspace":"lab-b"}],"gap":null,"status":"VALID"},{"basis":"RECOMPUTED_DISCLOSED","check_id":"REQUIRED_LINKS","checked_refs":[{"kind":"OUTCOME","native_id":"OUT-1","source_system":"fixture-source","tenant":"tenant-a","version":"2","workspace":"lab-b"},{"kind":"CHECKPOINT","native_id":"CK-1","source_system":"fixture-source","tenant":"tenant-a","version":"2","workspace":"lab-b"},{"kind":"REQUEST","native_id":"RQ-017","source_system":"fixture-source","tenant":"tenant-a","version":"2","workspace":"lab-b"}],"gap":null,"status":"VALID"}],"coverage":{"expected":[{"kind":"REQUEST","native_id":"RQ-017","source_system":"fixture-source","tenant":"tenant-a","version":"2","workspace":"lab-b"},{"kind":"CHECKPOINT","native_id":"CK-1","source_system":"fixture-source","tenant":"tenant-a","version":"2","workspace":"lab-b"},{"kind":"OUTCOME","native_id":"OUT-1","source_system":"fixture-source","tenant":"tenant-a","version":"2","workspace":"lab-b"}],"missing":[],"present":[{"kind":"REQUEST","native_id":"RQ-017","source_system":"fixture-source","tenant":"tenant-a","version":"2","workspace":"lab-b"},{"kind":"CHECKPOINT","native_id":"CK-1","source_system":"fixture-source","tenant":"tenant-a","version":"2","workspace":"lab-b"},{"kind":"OUTCOME","native_id":"OUT-1","source_system":"fixture-source","tenant":"tenant-a","version":"2","workspace":"lab-b"}],"unexpected":[],"unresolved":[],"withheld":[]},"expected_set_digest":{"algorithm":"sha256","hex":"124be078ba22b3117d25e559486b0d551b6366ba774e807bc8f37b9efa067e79","profile":"syneqis-wire-v1"},"limits":[{"affected_predicates":[],"code":"SYNTHETIC_N10_T04_ONLY","detail":"Fixed corrected T04 source revision only; no new execution, supersession, native preimage, partner receipt or assessment established.","reference":null}],"observation_time":"2030-01-02T09:31:30.000Z","policy_digest":{"algorithm":"sha256","hex":"9c9e8844af3c71af88fe8a3b3b9bad07f6befb23afbdf448a1b35c499bc301ec","profile":"syneqis-wire-v1"},"receipt_id":"vr-2e568eaa2cf68ad12b80e0a740eacdc320b979dfe2c1589e0ae531b1b8d2b500","schema_version":"1.0","trust_digest":{"algorithm":"sha256","hex":"de60f704ac1069ccd8e5b6b90526c5f8e6efa7a8e9fb44b906a8895ee903cc97","profile":"syneqis-wire-v1"},"verifier_release":"syneqis-d0-verifier-2.4"}"#;
    const V2_INTENT:&str="intent-53ede8826f419fe30fe4c7605a225787ced2cd1bd3271c6a379cf30ed3a93855";
    const V2_KEY:&[u8]=br#"{"audience":"review-full","profile":"syneqis-audience-intake/v1","release_lineage":"n10-t04-release","release_version":"2","subject":{"kind":"REQUEST","native_id":"RQ-017","source_system":"fixture-source","tenant":"tenant-a","version":"2","workspace":"lab-b"}}"#;

    #[test]
    fn supersession_attempt_failure_rolls_back_event_and_authority_and_recovers() {
        let f=Fixture::new();
        let receipt=ok(Receipt::try_from_wire(V2_RECEIPT,&Limits::hard()));
        let receipt_pin=WireV1::digest_checked_wire(&receipt);
        assert_eq!(hex(&receipt_pin.sha256),"f8bd41ee8aa4a453c686bf661ed6b10424ae58291f0ccb722be3e8d022a2c7b0");
        {
            let mut db=ok(SqliteSession::open(&f.inbox));
            ok(db.execute("INSERT INTO intake_intents(intent_id,key_json,envelope_digest,bundle_digest,expected_digest,policy_digest,trust_digest,verifier_release,observed_at,receipt_digest,state) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                &[t(V2_INTENT),b(V2_KEY),t(&"22".repeat(32)),t("4dc7dad002001632675413a4cdf930948bc49dfa1bba98ddfc75c3b85f22fbb8"),
                  t("124be078ba22b3117d25e559486b0d551b6366ba774e807bc8f37b9efa067e79"),t("9c9e8844af3c71af88fe8a3b3b9bad07f6befb23afbdf448a1b35c499bc301ec"),
                  t("de60f704ac1069ccd8e5b6b90526c5f8e6efa7a8e9fb44b906a8895ee903cc97"),
                  t("syneqis-d0-verifier-2.4"),t("2030-01-02T09:31:30.000Z"),t(&hex(&receipt_pin.sha256)),t("RECEIVED")]));
        }
        let mut a=f.open();
        let scope=ok(fixture_scope());
        let policy=ok(WireV1::parse_strict(correction_policy(&f).as_bytes(),&Limits::hard()));
        let Value::Object(mut policy)=policy else{panic!("policy object");};
        let Some(Value::Array(permissions))=policy.get_mut("role_permissions") else{panic!("permission array");};
        permissions.push(Value::Object([
            ("role_id".to_owned(),Value::Text("reviewer".to_owned())),
            ("permission_key".to_owned(),Value::Text(FULL_SUPERSESSION_PERMISSION.to_owned())),
        ].into_iter().collect()));
        let policy=ok(WireV1::canonical_wire(&Value::Object(policy),&Limits::hard()));
        ok(a.install_policy(Some(1),&policy,&RawDigest::of(&policy)));
        let session=ok(a.issue_session(&reviewer(),300));
        let root=ok(a.submit_initial_review(&session.secret,&scope,&f.request())).review.expect("v1 root");
        let (root_id,root_pin)=review_identity(&root);
        let v2_request=ReviewRequest{audience:Audience::Full,intent_id:V2_INTENT,receipt:&receipt,
            receipt_pin:&receipt_pin,disposition:Disposition::SupportedScoped,reason:"Review corrected fixture."};
        let v2=ok(a.submit_initial_review_for(&session.secret,&scope,ReleaseVersion::V2,&v2_request)).review.expect("v2 root");
        let (v2_id,v2_pin)=review_identity(&v2);
        let request=SupersessionRequest{audience:Audience::Full,
            predecessor:VersionHead{intent_id:INTENT,receipt:&f.receipt,receipt_pin:&f.pin,review_id:&root_id,review_pin:&root_pin},
            successor:VersionHead{intent_id:V2_INTENT,receipt:&receipt,receipt_pin:&receipt_pin,review_id:&v2_id,review_pin:&v2_pin},
            reason:"Choose the corrected source version."};
        ok(a.authority.db.execute("CREATE TEMP TRIGGER fail_supersession_attempt BEFORE INSERT ON recipient_supersession_attempts WHEN NEW.result='CREATED' BEGIN SELECT RAISE(ABORT,'injected supersession attempt failure'); END",&[]));
        assert!(matches!(a.submit_supersession(&session.secret,&scope,&request),Err(Fault{code:FaultCode::Storage,..})));
        assert_eq!(count(&mut a,"recipient_initial_reviews"),2);
        assert_eq!(count(&mut a,"recipient_release_supersessions"),0);
        assert_eq!(count(&mut a,"recipient_supersession_attempts"),0);
        assert_eq!(count(&mut a,"authority_evaluations"),2);
        ok(a.authority.db.execute("DROP TRIGGER temp.fail_supersession_attempt",&[]));
        let first=ok(a.submit_supersession(&session.secret,&scope,&request));
        assert_eq!(first.result,"CREATED");
        let position=first.original_authority_position;
        let event=first.event.expect("supersession");
        let correction=CorrectionRequest{audience:Audience::Full,intent_id:V2_INTENT,receipt:&receipt,
            receipt_pin:&receipt_pin,predecessor_id:&v2_id,predecessor_pin:&v2_pin,
            disposition:Disposition::Gap,reason:"Later human correction."};
        assert_eq!(ok(a.submit_correction_for(&session.secret,&scope,ReleaseVersion::V2,&correction)).result,"CREATED");
        drop(a);
        let mut a=ok(RecipientReviewAuthority::open(&f.inbox));
        let retry=ok(a.submit_supersession(&session.secret,&scope,&request));
        assert_eq!(retry.result,"EXISTING");
        assert_eq!(retry.event.expect("original event"),event);
        assert_eq!(retry.original_authority_position,position);
        assert_eq!(count(&mut a,"recipient_release_supersessions"),1);
        assert_eq!(count(&mut a,"recipient_supersession_attempts"),2);
        assert_eq!(count(&mut a,"recipient_review_corrections"),1);
        assert_eq!(count(&mut a,"authority_evaluations"),5);
    }

    fn reliance_policy(f:&Fixture)->Vec<u8>{
        let value=ok(WireV1::parse_strict(correction_policy(f).as_bytes(),&Limits::hard()));
        let Value::Object(mut map)=value else{panic!("policy");};
        let Some(Value::Array(permissions))=map.get_mut("role_permissions") else{panic!("permissions");};
        for permission in [ACTIVATE_PERMISSION,WITHDRAW_PERMISSION,INSPECT_PERMISSION]{
            permissions.push(Value::Object([
                ("role_id".to_owned(),Value::Text("reviewer".to_owned())),
                ("permission_key".to_owned(),Value::Text(permission.to_owned())),
            ].into_iter().collect()));
        }
        ok(WireV1::canonical_wire(&Value::Object(map),&Limits::hard()))
    }
    fn reliance_trust()->(syneqis_wire::HandoffTrust,Digest){
        let raw=br#"{"schema_version":"1.0","trust_id":"n10-local-custodian-review-full","producer_id":"fixture-source","producer_release":"n10-fixture","package_digest":{"algorithm":"sha256","hex":"e87fa2259e5407c6a593f5e7782adb45cc4c5c4045b7007d4cde7d240e4b04a6","profile":"syneqis-wire-v1"},"expected_set_digest":{"algorithm":"sha256","hex":"b842935499986d71df51880c00d35052de339ea262cda703ecfd38e610a57028","profile":"syneqis-wire-v1"},"policy_digest":{"algorithm":"sha256","hex":"956632e16acd1e7df760b22ee73ee8c47a3bdca598d4692d4f60c4add24016b1","profile":"syneqis-wire-v1"},"issuer_id":"fixture-review-custodian","method":"OFFLINE_INDEPENDENT_HANDOFF","valid_until":"2030-01-02T09:40:00.000Z"}"#;
        let trust=ok(syneqis_wire::HandoffTrust::try_from_wire(raw,&Limits::hard()));
        let pin=WireV1::digest_checked_wire(&trust);
        assert_eq!(hex(&pin.sha256),"702b9171401c3ebcf66382390e2fca712ae03a61a9fab8110bf3376b34672fb6");
        (trust,pin)
    }
    fn reliance_ack(f:&Fixture)->(syneqis_wire::Ack,Digest){
        let raw=format!(r#"{{"schema_version":"1.0","ack_id":"ack-fixture-reliance","intake_key":"{INTENT}","bundle_digest":{{"algorithm":"sha256","hex":"e87fa2259e5407c6a593f5e7782adb45cc4c5c4045b7007d4cde7d240e4b04a6","profile":"syneqis-wire-v1"}},"receipt_digest":{{"algorithm":"sha256","hex":"{}","profile":"syneqis-wire-v1"}},"native_record_id":"local-synthetic-{INTENT}","state":"ACKNOWLEDGED","observed_time":"2030-01-02T09:32:00.000Z"}}"#,hex(&f.pin.sha256));
        let ack=ok(syneqis_wire::Ack::try_from_wire(raw.as_bytes(),&Limits::hard()));
        let pin=WireV1::digest_checked_wire(&ack);
        (ack,pin)
    }
    fn write_reliance_ack(f:&Fixture,ack:&syneqis_wire::Ack){
        use syneqis_recipient::Api01143DAF75B1;
        let mut store=ok(RecipientV1::open_n10_audience(&f.inbox,"review-full"));
        let subject=ok(syneqis_wire::NativeRef::try_from_wire(
            br#"{"kind":"REQUEST","native_id":"RQ-017","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"}"#,&Limits::hard()));
        let mut tx=ok(store.begin());
        let intent=ok(tx.find_intent(&subject)).expect("fixture intent");
        ok(tx.rollback());
        assert_eq!(ok(RecipientV1::record_ack(store.as_mut(),&intent,ack)).canonical_wire_bytes(),ack.canonical_wire_bytes());
    }
    fn reliance_state(a:&mut RecipientReviewAuthority,session:&IssuedSession,cut:Option<i64>,at:&str)
        ->syneqis_recipient::governed_review::reliance::Observation{
        let at=ok(syneqis_wire::Timestamp::try_from_text(at));
        let found=ok(a.inspect_reliance(&session.secret,&ok(fixture_scope()),ReleaseVersion::V1,cut,&at));
        assert_eq!(found.result,"OBSERVED");
        found.observation.expect("reliance observation")
    }
    #[test]
    fn reliance_activation_attempt_rollback_retry_expiry_and_withdrawal(){
        use syneqis_recipient::governed_review::reliance::{State,FIXTURE_RELIANCE_AT};
        let f=Fixture::new();let scope=ok(fixture_scope());let mut a=f.open();
        let initial=ok(a.issue_session(&reviewer(),300));
        let review=ok(a.submit_initial_review(&initial.secret,&scope,&f.request())).review.expect("review");
        let (id,review_pin)=review_identity(&review);
        let (trust,trust_pin)=reliance_trust();let (ack,ack_pin)=reliance_ack(&f);
        let request=RelianceRequest{version:ReleaseVersion::V1,intent_id:INTENT,receipt:&f.receipt,receipt_pin:&f.pin,
            review_id:&id,review_pin:&review_pin,trust:&trust,trust_pin:&trust_pin,acknowledgement_pin:&ack_pin,
            selection_pin:None,reason:"Activate bounded evidence reliance."};
        assert!(!ok(a.submit_reliance(&initial.secret,&scope,RelianceCommand::Activate,&request)).authority.may_request());
        let policy=reliance_policy(&f);
        ok(a.install_policy(Some(1),&policy,&RawDigest::of(&policy)));
        let session=ok(a.issue_session(&reviewer(),300));
        assert_eq!(ok(a.submit_reliance(&session.secret,&scope,RelianceCommand::Activate,&request)).result,"BASIS_INELIGIBLE");
        write_reliance_ack(&f,&ack);
        assert_eq!(reliance_state(&mut a,&session,None,FIXTURE_RELIANCE_AT).state,State::Unknown);
        let attempts=count(&mut a,"recipient_reliance_attempts");
        let evaluations=count(&mut a,"authority_evaluations");
        ok(a.authority.db.execute("CREATE TEMP TRIGGER fail_reliance_attempt BEFORE INSERT ON recipient_reliance_attempts WHEN NEW.result='CREATED' BEGIN SELECT RAISE(ABORT,'injected reliance attempt failure'); END",&[]));
        assert!(matches!(a.submit_reliance(&session.secret,&scope,RelianceCommand::Activate,&request),Err(Fault{code:FaultCode::Storage,..})));
        assert_eq!(count(&mut a,"recipient_reliance_events"),0);
        assert_eq!(count(&mut a,"recipient_reliance_attempts"),attempts);
        assert_eq!(count(&mut a,"authority_evaluations"),evaluations);
        ok(a.authority.db.execute("DROP TRIGGER temp.fail_reliance_attempt",&[]));
        let (first,second)=ok(std::thread::scope(|threads|->Outcome<_>{
            let x=threads.spawn(||{let mut b=RecipientReviewAuthority::open(&f.inbox)?;b.submit_reliance(&session.secret,&scope,RelianceCommand::Activate,&request)});
            let y=threads.spawn(||{let mut b=RecipientReviewAuthority::open(&f.inbox)?;b.submit_reliance(&session.secret,&scope,RelianceCommand::Activate,&request)});
            Ok((x.join().map_err(|_|storage())??,y.join().map_err(|_|storage())??))
        }));
        let mut results=[first.result.as_str(),second.result.as_str()];results.sort();
        assert_eq!(results,["CREATED","EXISTING"]);
        assert_eq!(first.event,second.event);
        let position=first.original_authority_position.expect("activation");
        assert_eq!(reliance_state(&mut a,&session,Some(position-1),FIXTURE_RELIANCE_AT).state,State::Unknown);
        let active=reliance_state(&mut a,&session,None,FIXTURE_RELIANCE_AT);
        assert_eq!(active.state,State::CurrentScoped);
        assert_eq!(reliance_state(&mut a,&session,None,"2030-01-02T09:40:00.000Z").state,State::Stale);
        let withdrawal=RelianceCommand::Withdraw{activation_position:position,basis_pin:active.basis_pin.expect("basis")};
        drop(a);let mut a=ok(RecipientReviewAuthority::open(&f.inbox));
        let next=RelianceRequest{reason:"Withdraw the exact historical activation.",..request};
        assert_eq!(ok(a.submit_reliance(&session.secret,&scope,withdrawal,&next)).result,"CREATED");
        assert_eq!(ok(a.submit_reliance(&session.secret,&scope,withdrawal,&next)).result,"EXISTING");
        assert_eq!(reliance_state(&mut a,&session,None,FIXTURE_RELIANCE_AT).state,State::Withdrawn);
        assert_eq!(reliance_state(&mut a,&session,Some(position),FIXTURE_RELIANCE_AT).state,State::CurrentScoped);
        assert_eq!(ok(a.submit_reliance(&session.secret,&scope,RelianceCommand::Activate,&RelianceRequest{reason:"Attempt to reactivate withdrawn basis.",..request})).result,"INVALID_RELIANCE_TRANSITION");
        assert_eq!(count(&mut a,"recipient_reliance_events"),2);
        ok(a.revoke_session(&session.session_id));
        assert!(!ok(a.submit_reliance(&session.secret,&scope,withdrawal,&next)).authority.may_request());
    }

    #[test]
    fn protective_withdrawal_is_durable_without_a_fabricated_activation(){
        use syneqis_recipient::governed_review::reliance::{State,FIXTURE_RELIANCE_AT};
        let f=Fixture::new();let scope=ok(fixture_scope());let mut a=f.open();
        let policy=reliance_policy(&f);
        ok(a.install_policy(Some(1),&policy,&RawDigest::of(&policy)));
        let session=ok(a.issue_session(&reviewer(),300));
        let review=ok(a.submit_initial_review(&session.secret,&scope,&f.request())).review.expect("review");
        let (id,review_pin)=review_identity(&review);
        let (trust,trust_pin)=reliance_trust();let (ack,ack_pin)=reliance_ack(&f);
        write_reliance_ack(&f,&ack);
        let request=RelianceRequest{version:ReleaseVersion::V1,intent_id:INTENT,receipt:&f.receipt,receipt_pin:&f.pin,
            review_id:&id,review_pin:&review_pin,trust:&trust,trust_pin:&trust_pin,acknowledgement_pin:&ack_pin,
            selection_pin:None,reason:"Protect the never-activated exact reviewed basis."};
        let p=ok(a.submit_reliance(&session.secret,&scope,RelianceCommand::Protect,&request));
        assert_eq!(p.result,"CREATED");
        let cut=p.original_authority_position.expect("protection");
        drop(a);let mut a=ok(RecipientReviewAuthority::open(&f.inbox));
        let state=reliance_state(&mut a,&session,None,FIXTURE_RELIANCE_AT);
        assert_eq!(state.state,State::Withdrawn);assert_eq!(state.activation_position,None);
        assert_eq!(reliance_state(&mut a,&session,Some(cut-1),FIXTURE_RELIANCE_AT).state,State::Unknown);
        assert_eq!(ok(a.submit_reliance(&session.secret,&scope,RelianceCommand::Activate,&request)).result,"INVALID_RELIANCE_TRANSITION");
        assert_eq!(ok(a.submit_reliance(&session.secret,&scope,RelianceCommand::Protect,&request)).result,"EXISTING");
        assert_eq!(count(&mut a,"recipient_reliance_events"),1);
    }

    #[test]
    fn exact_syrv_v3_upgrade_preserves_prior_review_rows(){
        let f=Fixture::new();let inbox=ok(InboxIdentity::capture(&f.inbox));
        let mut authority=LocalAuthority{db:ok(SqliteSession::open(&inbox.review_path())),poisoned:false};
        ok(authority.db.execute("PRAGMA recursive_triggers=ON",&[]));
        ok(authority.db.execute("PRAGMA journal_mode=WAL",&[]));
        ok(authority.tx(|db|{
            create_schema(db,v3_schema())?;
            db.execute("PRAGMA application_id=0x53595256",&[])?;
            db.execute("PRAGMA user_version=3",&[])?;
            db.execute("INSERT INTO recipient_review_config(singleton,inbox_path,inbox_device,inbox_inode) VALUES(1,?,?,?)",&inbox.row()?)?;
            Ok(())
        }));
        let mut a=RecipientReviewAuthority{authority,inbox};
        ok(a.install_policy(None,f.policy.as_bytes(),&RawDigest::of(f.policy.as_bytes())));
        let session=ok(a.issue_session(&reviewer(),300));
        let scope=ok(fixture_scope());
        let created=ok(a.submit_initial_review(&session.secret,&scope,&f.request())).review.expect("v3 review");
        let mut saved=Vec::new();
        for table in ["authority_policies","authority_sessions","authority_evaluations","recipient_review_config",
            "recipient_initial_reviews","recipient_review_attempts","recipient_review_corrections","recipient_correction_attempts",
            "recipient_release_supersessions","recipient_supersession_attempts"]{
            saved.push((table,ok(a.authority.db.execute(&format!("SELECT * FROM {table} ORDER BY 1"),&[]))));
        }
        drop(a);let mut a=ok(RecipientReviewAuthority::open(&f.inbox));
        assert_eq!(ok(number(&mut a.authority.db,"PRAGMA user_version")),4);
        for (table,rows) in saved {assert_eq!(ok(a.authority.db.execute(&format!("SELECT * FROM {table} ORDER BY 1"),&[])),rows);}
        let retry=ok(a.submit_initial_review(&session.secret,&scope,&f.request()));
        assert_eq!(retry.result,"EXISTING");
        assert_eq!(retry.review.expect("review").canonical_wire_bytes(),created.canonical_wire_bytes());
        assert_eq!(count(&mut a,"recipient_reliance_events"),0);
    }
}
