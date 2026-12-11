//! N10-F06: immutable review corrections, distinct from release revisions.
//! The existing recipient owner, policy and SQLite writer transaction
//! govern the correction; no independent mutable review ledger exists.
use super::*;
use super::super::{text as field_text,Schema};
use syneqis_recipient::governed_review::MAX_CORRECTIONS;

pub const FULL_CORRECTION_PERMISSION:&str="recipient.correct.full";
pub const LIMITED_CORRECTION_PERMISSION:&str="recipient.correct.limited";
const TABLES:&[(&str,&str)]=&[
    ("recipient_review_corrections","CREATE TABLE recipient_review_corrections (review_id TEXT PRIMARY KEY NOT NULL, root_review_id TEXT NOT NULL REFERENCES recipient_initial_reviews(review_id), predecessor_id TEXT NOT NULL UNIQUE, predecessor_digest BLOB NOT NULL CHECK(length(predecessor_digest)=32), sequence INTEGER NOT NULL CHECK(sequence BETWEEN 1 AND 64), review_json BLOB NOT NULL, review_digest BLOB NOT NULL CHECK(length(review_digest)=32), request_digest BLOB NOT NULL CHECK(length(request_digest)=32), authority_position INTEGER NOT NULL UNIQUE REFERENCES authority_evaluations(position), UNIQUE(root_review_id,sequence)) STRICT"),
    ("recipient_correction_attempts","CREATE TABLE recipient_correction_attempts (authority_position INTEGER PRIMARY KEY REFERENCES authority_evaluations(position), audience TEXT NOT NULL CHECK(audience IN ('review-full','review-limited')), offered_intent TEXT NOT NULL, offered_predecessor TEXT NOT NULL, predecessor_pin BLOB NOT NULL CHECK(length(predecessor_pin)=32), receipt_pin BLOB NOT NULL CHECK(length(receipt_pin)=32), request_digest BLOB NOT NULL CHECK(length(request_digest)=32), result TEXT NOT NULL, review_id TEXT REFERENCES recipient_review_corrections(review_id), CHECK((result IN ('CREATED','EXISTING'))=(review_id IS NOT NULL))) STRICT"),
];
const GUARD:&str="CREATE TRIGGER recipient_correction_authority BEFORE INSERT ON recipient_review_corrections WHEN NOT EXISTS (SELECT 1 FROM recipient_initial_reviews r JOIN authority_evaluations e ON e.position=NEW.authority_position JOIN authority_sessions s ON s.session_id=e.session_id AND s.actor=e.actor WHERE r.review_id=NEW.root_review_id AND e.reason='GRANTED' AND e.generation=s.generation AND e.generation=(SELECT max(generation) FROM authority_policies) AND s.issued_at<=e.evaluated_at AND e.evaluated_at<s.expires_at AND NOT EXISTS (SELECT 1 FROM authority_revocations v WHERE v.session_id=s.session_id) AND NOT EXISTS (SELECT 1 FROM recipient_review_attempts a WHERE a.authority_position=e.position) AND NOT EXISTS (SELECT 1 FROM recipient_correction_attempts a WHERE a.authority_position=e.position) AND e.source_system='fixture-source' AND e.tenant='tenant-a' AND e.workspace='lab-b' AND e.permission=CASE r.audience WHEN 'review-full' THEN 'recipient.correct.full' WHEN 'review-limited' THEN 'recipient.correct.limited' END AND ((NEW.sequence=1 AND NEW.predecessor_id=r.review_id AND NEW.predecessor_digest=r.review_digest) OR (NEW.sequence>1 AND EXISTS (SELECT 1 FROM recipient_review_corrections p WHERE p.root_review_id=r.review_id AND p.sequence=NEW.sequence-1 AND p.review_id=NEW.predecessor_id AND p.review_digest=NEW.predecessor_digest)))) BEGIN SELECT RAISE(ABORT, 'missing exact correction authority or predecessor'); END";
const HISTORY:&str="SELECT review_id,root_review_id,predecessor_id,predecessor_digest,sequence,review_json,review_digest,request_digest,authority_position FROM recipient_review_corrections WHERE root_review_id=? ORDER BY sequence LIMIT 65";
const FIND_CORRECTION:&str="SELECT review_id,root_review_id,predecessor_id,predecessor_digest,sequence,review_json,review_digest,request_digest,authority_position FROM recipient_review_corrections WHERE review_id=?";
pub(super) fn schema()->Schema {
    let mut schema=history_schema(TABLES);
    schema.push(("recipient_correction_authority".to_owned(),GUARD.to_owned()));
    schema
}
fn permission_for(audience:Audience)->&'static str {
    match audience {Audience::Full=>FULL_CORRECTION_PERMISSION,Audience::Limited=>LIMITED_CORRECTION_PERMISSION}
}

#[derive(Clone,Copy)]
pub struct CorrectionRequest<'a> {
    pub audience:Audience,
    pub intent_id:&'a str,
    pub receipt:&'a Receipt,
    pub receipt_pin:&'a Digest,
    pub predecessor_id:&'a str,
    pub predecessor_pin:&'a Digest,
    pub disposition:Disposition,
    pub reason:&'a str,
}

fn correction_pin(request:&CorrectionRequest<'_>,version:ReleaseVersion)->Outcome<RawDigest> {
    Id::try_from_text(request.intent_id)?;
    Id::try_from_text(request.predecessor_id)?;
    if !matches!(request.receipt_pin.profile,DigestProfile::Wire)
        || !matches!(request.predecessor_pin.profile,DigestProfile::Wire)
        || request.reason.trim().is_empty() || request.reason.len()>1024
    {return Err(fault(FaultCode::BadArguments));}
    let actual=WireV1::digest_checked_wire(request.receipt);
    let value=Value::Object([
        ("schema".to_owned(),Value::Text("syneqis-n10-review-correction/v1".to_owned())),
        ("audience".to_owned(),Value::Text(request.audience.as_str().to_owned())),
        ("intent_id".to_owned(),Value::Text(request.intent_id.to_owned())),
        ("binding_id".to_owned(),Value::Text(governed_review::binding_id(version).to_owned())),
        ("receipt_pin".to_owned(),Value::Text(hex(&request.receipt_pin.sha256))),
        ("offered_receipt".to_owned(),Value::Text(hex(&actual.sha256))),
        ("predecessor_id".to_owned(),Value::Text(request.predecessor_id.to_owned())),
        ("predecessor_pin".to_owned(),Value::Text(hex(&request.predecessor_pin.sha256))),
        ("disposition".to_owned(),Value::Text(request.disposition.as_str().to_owned())),
        ("reason".to_owned(),Value::Text(request.reason.to_owned())),
    ].into_iter().collect());
    Ok(RawDigest::of(&WireV1::canonical_wire(&value,&Limits::hard())?))
}

fn complete(db:&mut SqliteSession,auth:Evaluation,request:&CorrectionRequest<'_>,pin:&RawDigest,
    result:&str,review:Option<(Review,i64,String)>)->Outcome<ReviewFinding>
{
    let id=review.as_ref().map(|(_,_,id)|t(id)).unwrap_or(SqlValue::Null);
    let desired=vec![n(auth.position),t(request.audience.as_str()),t(request.intent_id),
        t(request.predecessor_id),b(&request.predecessor_pin.sha256),b(&request.receipt_pin.sha256),
        b(pin.as_bytes()),t(result),id];
    db.execute("INSERT INTO recipient_correction_attempts(authority_position,audience,offered_intent,offered_predecessor,predecessor_pin,receipt_pin,request_digest,result,review_id) VALUES(?,?,?,?,?,?,?,?,?)",&desired)?;
    if one(db.execute("SELECT authority_position,audience,offered_intent,offered_predecessor,predecessor_pin,receipt_pin,request_digest,result,review_id FROM recipient_correction_attempts WHERE authority_position=?",&[n(auth.position)])?)?!=desired {return Err(storage());}
    let (review,position)=match review {Some((review,pos,_))=>(Some(review),Some(pos)),None=>(None,None)};
    Ok(ReviewFinding{authority:auth,result:result.to_owned(),review,original_authority_position:position})
}

pub(super) struct Retained {
    pub(super) id:String,
    pub(super) review:Review,
    sequence:i64,
    request_pin:Vec<u8>,
    pub(super) authority_position:i64,
}
fn decode_review(bytes:&[u8])->Outcome<Review> {
    let value=Review::try_from_wire(bytes,&Limits::hard()).map_err(|_|storage())?;
    if value.canonical_wire_bytes()!=bytes {return Err(storage());}
    Ok(value)
}
fn fields(review:&Review)->Outcome<(String,String,Disposition,String)> {
    let value=WireV1::parse_strict(review.canonical_wire_bytes(),&Limits::hard())?;
    let map=object(&value)?;
    Ok((field_text(map,"review_id")?.to_owned(),field_text(map,"reviewer_id")?.to_owned(),
        Disposition::parse(field_text(map,"disposition")?)?,field_text(map,"reason")?.to_owned()))
}
pub(super) fn historical_authority(db:&mut SqliteSession,position:i64,actor:&str,permission:&str)->Outcome<()> {
    // Historical authority is checked as it was recorded, not re-evaluated
    // using the current policy/session. The new operation has its own check.
    let row=one(db.execute("SELECT e.actor,e.permission,e.reason,e.source_system,e.tenant,e.workspace FROM authority_evaluations e JOIN authority_sessions s ON e.session_id=s.session_id AND e.actor=s.actor AND e.generation=s.generation WHERE e.position=? AND s.issued_at<=e.evaluated_at AND e.evaluated_at<s.expires_at",&[n(position)])?)?;
    if row!=vec![t(actor),t(permission),t("GRANTED"),t("fixture-source"),t("tenant-a"),t("lab-b")] {return Err(storage());}
    Ok(())
}

/// Verify the original review and every bounded successor against the
/// selected immutable P05 row and separately supplied receipt. Reject
/// inconsistent history rather than using its last row as authority.
pub(super) fn history(db:&mut SqliteSession,basis:&Basis,receipt_pin:&Digest)->Outcome<Option<Vec<Retained>>> {
    history_at(db,basis,receipt_pin,i64::MAX)
}
pub(super) fn history_at(db:&mut SqliteSession,basis:&Basis,receipt_pin:&Digest,cut:i64)->Outcome<Option<Vec<Retained>>> {
    let rows=db.execute(&format!("{FIND} AND authority_position<=?"),&[t(basis.intent_id()),n(cut)])?;
    if rows.is_empty(){return Ok(None);}
    let row=one(rows)?;
    let [SqlValue::Text(id),intent,audience,key,envelope,receipt_digest,receipt_json,binding,status,state,
        SqlValue::Blob(review_bytes),review_digest,request_digest,SqlValue::Integer(position)]=row.as_slice()
        else{return Err(storage());};
    if *intent!=t(basis.intent_id()) || *audience!=t(basis.audience().as_str())
        || *key!=b(basis.key_bytes()) || *envelope!=b(&basis.envelope_digest().sha256)
        || *receipt_digest!=b(&receipt_pin.sha256) || *receipt_json!=b(basis.receipt().canonical_wire_bytes())
        || *binding!=b(basis.binding().canonical_wire_bytes()) || *status!=t(basis.evidence_status())
        || *state!=t(basis.intake_state()) {return Err(storage());}
    let original=decode_review(review_bytes)?;
    let (observed,actor,disposition,reason)=fields(&original)?;
    let expected=basis.initial_review(&actor,disposition,&reason)?;
    let initial_request=ReviewRequest{audience:basis.audience(),intent_id:basis.intent_id(),
        receipt:basis.receipt(),receipt_pin,disposition,reason:&reason};
    let pin=super::request_digest(&initial_request,basis.version())?;
    if &observed!=id || expected.canonical_wire_bytes()!=review_bytes.as_slice()
        || *review_digest!=b(&WireV1::digest_checked_wire(&original).sha256)
        || *request_digest!=b(pin.as_bytes()) {return Err(storage());}
    historical_authority(db,*position,&actor,super::permission(basis.audience()))?;
    if one(db.execute("SELECT result,review_id,request_digest FROM recipient_review_attempts WHERE authority_position=?",&[n(*position)])?)?
        !=vec![t("CREATED"),t(id),b(pin.as_bytes())]{return Err(storage());}
    let root=id.clone();
    let mut retained=vec![Retained{id:id.clone(),review:original,sequence:0,request_pin:pin.as_bytes().to_vec(),authority_position:*position}];
    let prefix=HISTORY.replace(" ORDER BY sequence LIMIT 65"," AND authority_position<=? ORDER BY sequence LIMIT 65");
    let corrections=db.execute(&prefix,&[t(&root),n(cut)])?;
    if corrections.len()>MAX_CORRECTIONS as usize {return Err(storage());}
    for row in corrections {
        let [SqlValue::Text(id),root_id,predecessor,predecessor_digest,SqlValue::Integer(seq),
            SqlValue::Blob(bytes),digest,request_digest,SqlValue::Integer(position)]=row.as_slice() else{return Err(storage());};
        let prior=retained.last().ok_or_else(storage)?;
        let prior_pin=WireV1::digest_checked_wire(&prior.review);
        if *root_id!=t(&root)||*predecessor!=t(&prior.id)||*predecessor_digest!=b(&prior_pin.sha256)||*seq!=prior.sequence+1||*position<=prior.authority_position
        {return Err(storage());}
        let review=decode_review(bytes)?;
        let (observed,actor,disposition,reason)=fields(&review)?;
        let expected=basis.corrected_review(&prior.review,*seq,&actor,disposition,&reason)?;
        let request=CorrectionRequest{audience:basis.audience(),intent_id:basis.intent_id(),receipt:basis.receipt(),
            receipt_pin,predecessor_id:&prior.id,predecessor_pin:&prior_pin,disposition,reason:&reason};
        let pin=correction_pin(&request,basis.version())?;
        if &observed!=id||expected.canonical_wire_bytes()!=bytes.as_slice()
            || *digest!=b(&WireV1::digest_checked_wire(&review).sha256)||*request_digest!=b(pin.as_bytes())
        {return Err(storage());}
        historical_authority(db,*position,&actor,permission_for(basis.audience()))?;
        if one(db.execute("SELECT result,review_id,request_digest FROM recipient_correction_attempts WHERE authority_position=?",&[n(*position)])?)?
            !=vec![t("CREATED"),t(id),b(pin.as_bytes())] {return Err(storage());}
        retained.push(Retained{id:id.clone(),review,sequence:*seq,request_pin:pin.as_bytes().to_vec(),authority_position:*position});
    }
    Ok(Some(retained))
}

impl RecipientReviewAuthority {
    pub fn submit_correction(&mut self,secret:&SessionSecret,scope:&ProductScope,
        request:&CorrectionRequest<'_>)->Outcome<ReviewFinding>{
        self.submit_correction_for(secret,scope,ReleaseVersion::V1,request)
    }
    pub fn submit_correction_for(&mut self,secret:&SessionSecret,scope:&ProductScope,
        version:ReleaseVersion,request:&CorrectionRequest<'_>)->Outcome<ReviewFinding>
    {
        let pin=correction_pin(request,version)?;
        let inbox=&self.inbox;
        self.authority.with_evaluation(secret,scope,permission_for(request.audience),|db,auth|{
            if !auth.may_request(){
                let reason=auth.reason.clone();
                return complete(db,auth,request,&pin,&reason,None);
            }
            if *scope!=fixture_scope()? || request.intent_id!=governed_review::intent_id_for(request.audience,version)? {
                return complete(db,auth,request,&pin,"INTENT_SCOPE_MISMATCH",None);
            }
            if WireV1::digest_checked_wire(request.receipt).sha256!=request.receipt_pin.sha256 {
                return complete(db,auth,request,&pin,"RECEIPT_PIN_MISMATCH",None);
            }
            inbox.check()?;
            let basis=match Basis::load_for(&inbox.path,request.audience,version,request.receipt) {
                Ok(value)=>value,
                Err(Fault{code:FaultCode::MissingPrerequisite,..})=>return complete(db,auth,request,&pin,"INTAKE_MISSING",None),
                Err(Fault{code:FaultCode::Identity|FaultCode::Scope,..})=>return complete(db,auth,request,&pin,"RECEIPT_BASIS_MISMATCH",None),
                Err(error)=>return Err(error),
            };
            inbox.check()?;
            let Some(history)=history(db,&basis,request.receipt_pin)? else{
                return complete(db,auth,request,&pin,"INITIAL_REVIEW_MISSING",None);
            };
            let Some(index)=history.iter().position(|row|row.id==request.predecessor_id) else{
                return complete(db,auth,request,&pin,"PREDECESSOR_NOT_IN_LINEAGE",None);
            };
            let prior=&history[index];
            if WireV1::digest_checked_wire(&prior.review).sha256!=request.predecessor_pin.sha256 {
                return complete(db,auth,request,&pin,"PREDECESSOR_PIN_MISMATCH",None);
            }
            let sequence=prior.sequence+1;
            if sequence>MAX_CORRECTIONS {
                return complete(db,auth,request,&pin,"CORRECTION_LIMIT",None);
            }
            let actor=auth.actor.as_deref().ok_or_else(storage)?;
            let successor=match basis.corrected_review(&prior.review,sequence,actor,request.disposition,request.reason) {
                Ok(value)=>value,
                Err(Fault{code:FaultCode::MissingPrerequisite,..})=>return complete(db,auth,request,&pin,"EVIDENCE_INSUFFICIENT",None),
                Err(error)=>return Err(error),
            };
            if let Some(existing)=history.get(index+1) {
                // Exact historical retry is allowed, but never changes the
                // current head. All other non-head corrections conflict.
                if existing.request_pin.as_slice()==pin.as_bytes()
                    && existing.review.canonical_wire_bytes()==successor.canonical_wire_bytes()
                {return complete(db,auth,request,&pin,"EXISTING",Some((decode_review(existing.review.canonical_wire_bytes())?,existing.authority_position,existing.id.clone())));}
                return complete(db,auth,request,&pin,"CORRECTION_CONFLICT",None);
            }
            let (id,_,_,_)=fields(&successor)?;
            let pos=auth.position;
            let desired=vec![t(&id),t(&history[0].id),t(&prior.id),b(&request.predecessor_pin.sha256),n(sequence),
                b(successor.canonical_wire_bytes()),b(&WireV1::digest_checked_wire(&successor).sha256),b(pin.as_bytes()),n(pos)];
            db.execute("INSERT INTO recipient_review_corrections(review_id,root_review_id,predecessor_id,predecessor_digest,sequence,review_json,review_digest,request_digest,authority_position) VALUES(?,?,?,?,?,?,?,?,?)",&desired)?;
            if one(db.execute(FIND_CORRECTION,&[t(&id)])?)?!=desired{return Err(storage());}
            complete(db,auth,request,&pin,"CREATED",Some((successor,pos,id)))
        })
    }
}
