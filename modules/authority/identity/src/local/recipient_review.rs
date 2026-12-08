//! N10 initial review under current recipient-owned N03 authority.
//! The existing P05 inbox is an immutable evidence source, not a second
//! writable review ledger. No cached evaluation or public grant is accepted.
use super::{b,create_schema,history_schema,identity_schema,n,number,object,policy_value,
    one,storage,t,verify_schema,Evaluation,IssuedSession,LocalAuthority,SessionSecret};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path,PathBuf};
use syneqis_kernel::{OperatorId,ProductScope,RawDigest,SourceSystemId,TenantId,WorkspaceId};
use syneqis_recipient::governed_review::{self,Basis,BINDING_ID};
pub use syneqis_recipient::governed_review::{Audience,Disposition};
use syneqis_storage::{SqlValue,SqliteSession};
use syneqis_wire::{Api43BE90E95A9E,ApiC3938B54D1E7,Digest,DigestProfile,Fault,FaultCode,
    FromCheckedWire,Id,Limits,Outcome,Receipt,Review,ValidatedText,Value,WireRead,WireV1};

const APP_ID:i64=0x53595256; // SYRV: recipient-owned review authority, not producer SYNA.
const VERSION:i64=1;
pub const FULL_PERMISSION:&str="recipient.review.full";
pub const LIMITED_PERMISSION:&str="recipient.review.limited";
const TABLES:&[(&str,&str)]=&[
    ("recipient_review_config","CREATE TABLE recipient_review_config (singleton INTEGER PRIMARY KEY CHECK(singleton=1), inbox_path TEXT NOT NULL, inbox_device TEXT NOT NULL, inbox_inode TEXT NOT NULL) STRICT"),
    ("recipient_initial_reviews","CREATE TABLE recipient_initial_reviews (review_id TEXT PRIMARY KEY NOT NULL, intent_id TEXT NOT NULL UNIQUE, audience TEXT NOT NULL CHECK(audience IN ('review-full','review-limited')), key_json BLOB NOT NULL, envelope_digest BLOB NOT NULL CHECK(length(envelope_digest)=32), receipt_digest BLOB NOT NULL CHECK(length(receipt_digest)=32), receipt_json BLOB NOT NULL, binding_json BLOB NOT NULL, evidence_status TEXT NOT NULL CHECK(evidence_status IN ('VALID','INCOMPLETE','UNVERIFIED')), intake_state TEXT NOT NULL CHECK(intake_state IN ('RECEIVED','PENDING')), review_json BLOB NOT NULL, review_digest BLOB NOT NULL CHECK(length(review_digest)=32), request_digest BLOB NOT NULL CHECK(length(request_digest)=32), authority_position INTEGER NOT NULL UNIQUE REFERENCES authority_evaluations(position)) STRICT"),
    ("recipient_review_attempts","CREATE TABLE recipient_review_attempts (authority_position INTEGER PRIMARY KEY REFERENCES authority_evaluations(position), audience TEXT NOT NULL CHECK(audience IN ('review-full','review-limited')), offered_intent TEXT NOT NULL, receipt_pin BLOB NOT NULL CHECK(length(receipt_pin)=32), request_digest BLOB NOT NULL CHECK(length(request_digest)=32), result TEXT NOT NULL, review_id TEXT REFERENCES recipient_initial_reviews(review_id)) STRICT"),
];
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

fn admit(db:&mut SqliteSession,inbox:&InboxIdentity)->Outcome<()> {
    let mut schema=identity_schema();
    schema.extend(history_schema(TABLES));
    match (number(db,"PRAGMA application_id")?,number(db,"PRAGMA user_version")?) {
        (0,0)=>{
            verify_schema(db,vec![])?;
            create_schema(db,schema)?;
            db.execute("PRAGMA application_id=0x53595256",&[])?;
            db.execute("PRAGMA user_version=1",&[])?;
            db.execute("INSERT INTO recipient_review_config(singleton,inbox_path,inbox_device,inbox_inode) VALUES(1,?,?,?)",&inbox.row()?)?;
        },
        (APP_ID,VERSION)=>verify_schema(db,schema)?,
        _=>return Err(fault(FaultCode::Unsupported)),
    }
    let stored=one(db.execute("SELECT inbox_path,inbox_device,inbox_inode FROM recipient_review_config WHERE singleton=1",&[])?)?;
    if stored!=inbox.row()? {return Err(fault(FaultCode::Identity));}
    if db.execute("PRAGMA integrity_check",&[])?!=vec![vec![t("ok")]]
        || !db.execute("PRAGMA foreign_key_check",&[])?.is_empty()
    {return Err(storage());}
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

fn request_digest(request:&ReviewRequest<'_>)->Outcome<RawDigest> {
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
        ("binding_id".to_owned(),Value::Text(BINDING_ID.to_owned())),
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
        if p.permissions.iter().any(|(_,key)|!matches!(*key,FULL_PERMISSION|LIMITED_PERMISSION)) {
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
        request:&ReviewRequest<'_>)->Outcome<ReviewFinding>
    {
        let pin=request_digest(request)?;
        let inbox=&self.inbox;
        self.authority.with_evaluation(secret,scope,permission(request.audience),|db,auth|{
            if !auth.may_request(){
                let reason=auth.reason.clone();
                return finish(db,auth,request,&pin,&reason,None);
            }
            // No basis is read for an unauthorized caller. Scope and
            // recipient intent are exact, even if the actor holds both roles.
            if *scope!=fixture_scope()? || request.intent_id!=governed_review::intent_id(request.audience)? {
                return finish(db,auth,request,&pin,"INTENT_SCOPE_MISMATCH",None);
            }
            let actual=WireV1::digest_checked_wire(request.receipt);
            if actual.sha256!=request.receipt_pin.sha256 {
                return finish(db,auth,request,&pin,"RECEIPT_PIN_MISMATCH",None);
            }
            inbox.check()?;
            let basis=match Basis::load(&inbox.path,request.audience,request.receipt) {
                Ok(value)=>value,
                Err(Fault{code:FaultCode::MissingPrerequisite,..})=>
                    return finish(db,auth,request,&pin,"INTAKE_MISSING",None),
                Err(Fault{code:FaultCode::Identity|FaultCode::Scope,..})=>
                    return finish(db,auth,request,&pin,"RECEIPT_BASIS_MISMATCH",None),
                Err(error)=>return Err(error),
            };
            inbox.check()?;
            if basis.intent_id()!=request.intent_id || basis.audience()!=request.audience {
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
