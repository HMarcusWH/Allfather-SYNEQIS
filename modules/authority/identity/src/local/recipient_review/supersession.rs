//! Local recipient supersession of two independently admitted source
//! releases. Version selection is not positive reliance or an assertion
//! that the recipient independently authenticated producer publication.
use super::*;
use super::super::{text as field_text,Schema};

pub const FULL_SUPERSESSION_PERMISSION:&str="recipient.supersede.full";
pub const LIMITED_SUPERSESSION_PERMISSION:&str="recipient.supersede.limited";
const TABLES:&[(&str,&str)]=&[
    ("recipient_release_supersessions","CREATE TABLE recipient_release_supersessions (event_id TEXT PRIMARY KEY NOT NULL, audience TEXT NOT NULL CHECK(audience IN ('review-full','review-limited')), predecessor_intent TEXT NOT NULL UNIQUE REFERENCES recipient_initial_reviews(intent_id), successor_intent TEXT NOT NULL UNIQUE REFERENCES recipient_initial_reviews(intent_id), predecessor_review TEXT NOT NULL, predecessor_review_digest BLOB NOT NULL CHECK(length(predecessor_review_digest)=32), successor_review TEXT NOT NULL, successor_review_digest BLOB NOT NULL CHECK(length(successor_review_digest)=32), event_json BLOB NOT NULL, event_digest BLOB NOT NULL UNIQUE CHECK(length(event_digest)=32), request_digest BLOB NOT NULL CHECK(length(request_digest)=32), authority_position INTEGER NOT NULL UNIQUE REFERENCES authority_evaluations(position), CHECK(predecessor_intent!=successor_intent)) STRICT"),
    ("recipient_supersession_attempts","CREATE TABLE recipient_supersession_attempts (authority_position INTEGER PRIMARY KEY REFERENCES authority_evaluations(position), audience TEXT NOT NULL CHECK(audience IN ('review-full','review-limited')), predecessor_intent TEXT NOT NULL, successor_intent TEXT NOT NULL, request_digest BLOB NOT NULL CHECK(length(request_digest)=32), request_json BLOB NOT NULL, result TEXT NOT NULL, event_id TEXT REFERENCES recipient_release_supersessions(event_id), CHECK((result IN ('CREATED','EXISTING'))=(event_id IS NOT NULL))) STRICT"),
];
// Version-specific head membership is checked at the durable boundary as
// well as by the application. The schema remains owner-custodied; these
// triggers do not protect against a malicious database administrator.
const GUARD:&str="CREATE TRIGGER recipient_supersession_authority BEFORE INSERT ON recipient_release_supersessions WHEN NOT EXISTS (SELECT 1 FROM recipient_initial_reviews p JOIN recipient_initial_reviews q ON q.intent_id=NEW.successor_intent JOIN authority_evaluations e ON e.position=NEW.authority_position JOIN authority_sessions s ON s.session_id=e.session_id AND s.actor=e.actor WHERE p.intent_id=NEW.predecessor_intent AND p.audience=NEW.audience AND q.audience=NEW.audience AND p.intent_id=CASE NEW.audience WHEN 'review-full' THEN 'intent-9dfd6b68febc3783d12a92c21bc7a4c2068dcd5398c8c5a7587d1b2e4de5184e' WHEN 'review-limited' THEN 'intent-5f642bb6056723a5a8adc6a774b19dae8557ab968ba3c08a3538ec901d79cf1f' END AND q.intent_id=CASE NEW.audience WHEN 'review-full' THEN 'intent-53ede8826f419fe30fe4c7605a225787ced2cd1bd3271c6a379cf30ed3a93855' WHEN 'review-limited' THEN 'intent-6b81da302c6cb4ab4be46832874de8d74c12c4f642c574e411f2eb62707c90ce' END AND e.reason='GRANTED' AND e.generation=s.generation AND e.generation=(SELECT max(generation) FROM authority_policies) AND s.issued_at<=e.evaluated_at AND e.evaluated_at<s.expires_at AND NOT EXISTS (SELECT 1 FROM authority_revocations v WHERE v.session_id=s.session_id) AND NOT EXISTS (SELECT 1 FROM recipient_review_attempts a WHERE a.authority_position=e.position) AND NOT EXISTS (SELECT 1 FROM recipient_correction_attempts a WHERE a.authority_position=e.position) AND NOT EXISTS (SELECT 1 FROM recipient_supersession_attempts a WHERE a.authority_position=e.position) AND e.source_system='fixture-source' AND e.tenant='tenant-a' AND e.workspace='lab-b' AND e.permission=CASE NEW.audience WHEN 'review-full' THEN 'recipient.supersede.full' WHEN 'review-limited' THEN 'recipient.supersede.limited' END AND NEW.predecessor_review=COALESCE((SELECT c.review_id FROM recipient_review_corrections c WHERE c.root_review_id=p.review_id ORDER BY c.sequence DESC LIMIT 1),p.review_id) AND NEW.predecessor_review_digest=COALESCE((SELECT c.review_digest FROM recipient_review_corrections c WHERE c.root_review_id=p.review_id ORDER BY c.sequence DESC LIMIT 1),p.review_digest) AND NEW.successor_review=COALESCE((SELECT c.review_id FROM recipient_review_corrections c WHERE c.root_review_id=q.review_id ORDER BY c.sequence DESC LIMIT 1),q.review_id) AND NEW.successor_review_digest=COALESCE((SELECT c.review_digest FROM recipient_review_corrections c WHERE c.root_review_id=q.review_id ORDER BY c.sequence DESC LIMIT 1),q.review_digest)) BEGIN SELECT RAISE(ABORT, 'missing exact supersession authority or current heads'); END";
const FIND_EVENT:&str="SELECT event_id,audience,predecessor_intent,successor_intent,predecessor_review,predecessor_review_digest,successor_review,successor_review_digest,event_json,event_digest,request_digest,authority_position FROM recipient_release_supersessions WHERE predecessor_intent=?";
pub(super) fn schema()->Schema {
    let mut schema=history_schema(TABLES);
    schema.push(("recipient_supersession_authority".to_owned(),GUARD.to_owned()));
    schema
}
fn permission_for(audience:Audience)->&'static str {
    match audience {Audience::Full=>FULL_SUPERSESSION_PERMISSION,Audience::Limited=>LIMITED_SUPERSESSION_PERMISSION}
}

#[derive(Clone,Copy)]
pub struct VersionHead<'a>{
    pub intent_id:&'a str,
    pub receipt:&'a Receipt,
    pub receipt_pin:&'a Digest,
    pub review_id:&'a str,
    pub review_pin:&'a Digest,
}
#[derive(Clone,Copy)]
pub struct SupersessionRequest<'a>{
    pub audience:Audience,
    pub predecessor:VersionHead<'a>,
    pub successor:VersionHead<'a>,
    pub reason:&'a str,
}
pub struct SupersessionFinding{
    pub authority:Evaluation,
    pub result:String,
    pub event:Option<Vec<u8>>,
    pub original_authority_position:Option<i64>,
}
fn value<const N:usize>(entries:[(&str,Value);N])->Value {
    Value::Object(entries.into_iter().map(|(k,v)|(k.to_owned(),v)).collect())
}
fn string(s:&str)->Value {Value::Text(s.to_owned())}
fn wire(v:&Value)->Outcome<Vec<u8>>{WireV1::canonical_wire(v,&Limits::hard())}
fn head_value(head:VersionHead<'_>,version:ReleaseVersion)->Outcome<Value>{
    Id::try_from_text(head.intent_id)?;
    Id::try_from_text(head.review_id)?;
    if !matches!(head.receipt_pin.profile,DigestProfile::Wire) || !matches!(head.review_pin.profile,DigestProfile::Wire){
        return Err(fault(FaultCode::BadArguments));
    }
    Ok(value([("release_version",string(version.as_str())),("intent_id",string(head.intent_id)),
        ("receipt_pin",string(&hex(&head.receipt_pin.sha256))),
        ("offered_receipt",string(&hex(&WireV1::digest_checked_wire(head.receipt).sha256))),
        ("review_id",string(head.review_id)),("review_pin",string(&hex(&head.review_pin.sha256)))]))
}
pub(super) fn request_bytes(request:&SupersessionRequest<'_>)->Outcome<Vec<u8>>{
    if request.reason.trim().is_empty()||request.reason.len()>1024{return Err(fault(FaultCode::BadArguments));}
    wire(&value([("schema",string("syneqis-n10-recipient-supersession-request/v1")),
        ("release_lineage",string("n10-t04-release")),("audience",string(request.audience.as_str())),
        ("predecessor",head_value(request.predecessor,ReleaseVersion::V1)?),
        ("successor",head_value(request.successor,ReleaseVersion::V2)?),("reason",string(request.reason))]))
}
pub(super) fn event_id(request:&SupersessionRequest<'_>)->Outcome<String>{
    let bytes=wire(&value([("schema",string("syneqis-n10-recipient-supersession/v1")),
        ("release_lineage",string("n10-t04-release")),("audience",string(request.audience.as_str())),
        ("predecessor_intent",string(request.predecessor.intent_id)),
        ("successor_intent",string(request.successor.intent_id))]))?;
    Ok(format!("supersession-{}",hex(RawDigest::of(&bytes).as_bytes())))
}
pub(super) fn event(request:&SupersessionRequest<'_>,prior:&Basis,next:&Basis,actor:&str,
    position:i64,observed:&str,id:&str)->Outcome<Vec<u8>>{
    let head=|offer:VersionHead<'_>,basis:&Basis|value([
        ("release_version",string(basis.version().as_str())),("intent_id",string(offer.intent_id)),
        ("receipt_sha256",string(&hex(&offer.receipt_pin.sha256))),
        ("review_id",string(offer.review_id)),("review_sha256",string(&hex(&offer.review_pin.sha256))),
        ("intake_state",string(basis.intake_state())),("evidence_status",string(basis.evidence_status())),
    ]);
    wire(&value([
        ("schema",string("syneqis-n10-recipient-supersession/v1")),("event_id",string(id)),
        ("release_lineage",string("n10-t04-release")),("audience",string(request.audience.as_str())),
        ("predecessor",head(request.predecessor,prior)),("successor",head(request.successor,next)),
        ("actor",string(actor)),("authority_position",Value::Integer(position)),
        ("observed_at",string(observed)),("reason",string(request.reason)),
        ("current_reliance",string("UNKNOWN")),("native_partner_assessment",string("NOT_ASSESSED")),
        ("producer_publication_authentication",string("NOT_ASSESSED")),
    ]))
}
fn finish(db:&mut SqliteSession,auth:Evaluation,request:&SupersessionRequest<'_>,raw:&[u8],
    result:&str,record:Option<(Vec<u8>,i64,String)>)->Outcome<SupersessionFinding>{
    let desired=vec![n(auth.position),t(request.audience.as_str()),t(request.predecessor.intent_id),
        t(request.successor.intent_id),b(RawDigest::of(raw).as_bytes()),b(raw),t(result),
        record.as_ref().map(|(_,_,id)|t(id)).unwrap_or(SqlValue::Null)];
    db.execute("INSERT INTO recipient_supersession_attempts(authority_position,audience,predecessor_intent,successor_intent,request_digest,request_json,result,event_id) VALUES(?,?,?,?,?,?,?,?)",&desired)?;
    if one(db.execute("SELECT authority_position,audience,predecessor_intent,successor_intent,request_digest,request_json,result,event_id FROM recipient_supersession_attempts WHERE authority_position=?",&[n(auth.position)])?)?!=desired{
        return Err(storage());
    }
    let (event,original)=match record {Some((bytes,pos,_))=>(Some(bytes),Some(pos)),None=>(None,None)};
    Ok(SupersessionFinding{authority:auth,result:result.to_owned(),event,original_authority_position:original})
}
fn head_matches(row:&correction::Retained,offer:VersionHead<'_>)->bool {
    row.id==offer.review_id&&WireV1::digest_checked_wire(&row.review).sha256==offer.review_pin.sha256
}
pub(super) fn trust_valid(basis:&Basis)->Outcome<bool>{
    let value=WireV1::parse_strict(basis.receipt().canonical_wire_bytes(),&Limits::hard())?;
    let Some(Value::Array(checks))=object(&value)?.get("checks") else{return Err(storage());};
    let [_,trust,_,_]=checks.as_slice() else{return Err(storage());};
    Ok(field_text(object(trust)?,"status")?=="VALID")
}

impl RecipientReviewAuthority {
    /// Record a local choice of successor source release. It does not
    /// overwrite either review or receipt, establish current reliance,
    /// or inherit acknowledgement. A separately authorized subsequent
    /// reliance lifecycle will consume this immutable event.
    pub fn submit_supersession(&mut self,secret:&SessionSecret,scope:&ProductScope,
        request:&SupersessionRequest<'_>)->Outcome<SupersessionFinding>
    {
        let raw=request_bytes(request)?;
        let request_pin=RawDigest::of(&raw);
        let inbox=&self.inbox;
        self.authority.with_evaluation(secret,scope,permission_for(request.audience),|db,auth|{
            if !auth.may_request(){
                let reason=auth.reason.clone();
                return finish(db,auth,request,&raw,&reason,None);
            }
            if *scope!=fixture_scope()? ||
                request.predecessor.intent_id!=governed_review::intent_id_for(request.audience,ReleaseVersion::V1)? ||
                request.successor.intent_id!=governed_review::intent_id_for(request.audience,ReleaseVersion::V2)? {
                return finish(db,auth,request,&raw,"VERSION_OR_AUDIENCE_MISMATCH",None);
            }
            for head in [request.predecessor,request.successor]{
                if WireV1::digest_checked_wire(head.receipt).sha256!=head.receipt_pin.sha256 {
                    return finish(db,auth,request,&raw,"RECEIPT_PIN_MISMATCH",None);
                }
            }
            inbox.check()?;
            let load=|head:VersionHead<'_>,version|Basis::load_for(&inbox.path,request.audience,version,head.receipt);
            let prior=match load(request.predecessor,ReleaseVersion::V1){
                Ok(basis)=>basis,
                Err(Fault{code:FaultCode::MissingPrerequisite,..})=>return finish(db,auth,request,&raw,"INTAKE_MISSING",None),
                Err(Fault{code:FaultCode::Identity|FaultCode::Scope,..})=>return finish(db,auth,request,&raw,"RECEIPT_BASIS_MISMATCH",None),
                Err(error)=>return Err(error),
            };
            let next=match load(request.successor,ReleaseVersion::V2){
                Ok(basis)=>basis,
                Err(Fault{code:FaultCode::MissingPrerequisite,..})=>return finish(db,auth,request,&raw,"INTAKE_MISSING",None),
                Err(Fault{code:FaultCode::Identity|FaultCode::Scope,..})=>return finish(db,auth,request,&raw,"RECEIPT_BASIS_MISMATCH",None),
                Err(error)=>return Err(error),
            };
            inbox.check()?;
            // A reviewed gap may be a successor. Unverified origin is not
            // sufficient to select it in place of another source version.
            if !trust_valid(&next)?{
                return finish(db,auth,request,&raw,"SUCCESSOR_TRUST_UNVERIFIED",None);
            }
            let Some(prior_history)=correction::history(db,&prior,request.predecessor.receipt_pin)? else{
                return finish(db,auth,request,&raw,"REVIEW_MISSING",None);
            };
            let Some(next_history)=correction::history(db,&next,request.successor.receipt_pin)? else{
                return finish(db,auth,request,&raw,"REVIEW_MISSING",None);
            };
            let actor=auth.actor.as_deref().ok_or_else(storage)?;
            let id=event_id(request)?;
            let retained=db.execute(FIND_EVENT,&[t(request.predecessor.intent_id)])?;
            if !retained.is_empty(){
                let row=one(retained)?;
                let [stored_id,audience,p,q,p_review,p_pin,q_review,q_pin,SqlValue::Blob(bytes),digest,
                    stored_request,SqlValue::Integer(position)]=row.as_slice() else{return Err(storage());};
                if *stored_id!=t(&id)||*audience!=t(request.audience.as_str())||
                    *p!=t(request.predecessor.intent_id)||*q!=t(request.successor.intent_id)||
                    *digest!=b(RawDigest::of(bytes).as_bytes()) {return Err(storage());}
                // Exact historical retry returns the original event, even
                // if a review was later corrected; it cannot move the head.
                let event_value=WireV1::parse_strict(bytes,&Limits::hard())?;
                let stored_actor=field_text(object(&event_value)?,"actor")?;
                if *stored_request!=b(request_pin.as_bytes()) || stored_actor!=actor{
                    return finish(db,auth,request,&raw,"SUPERSESSION_CONFLICT",None);
                }
                if *p_review!=t(request.predecessor.review_id)||*p_pin!=b(&request.predecessor.review_pin.sha256)||
                    *q_review!=t(request.successor.review_id)||*q_pin!=b(&request.successor.review_pin.sha256)||
                    !prior_history.iter().any(|row|head_matches(row,request.predecessor))||
                    !next_history.iter().any(|row|head_matches(row,request.successor)) {return Err(storage());}
                correction::historical_authority(db,*position,actor,permission_for(request.audience))?;
                let when=one(db.execute("SELECT evaluated_at FROM authority_evaluations WHERE position=?",&[n(*position)])?)?;
                let [SqlValue::Text(observed)]=when.as_slice() else{return Err(storage());};
                if event(request,&prior,&next,actor,*position,observed,&id)?.as_slice()!=bytes.as_slice()||
                    one(db.execute("SELECT result,event_id,request_digest,request_json FROM recipient_supersession_attempts WHERE authority_position=?",&[n(*position)])?)?
                        !=vec![t("CREATED"),t(&id),b(request_pin.as_bytes()),b(&raw)]{return Err(storage());}
                return finish(db,auth,request,&raw,"EXISTING",Some((bytes.clone(),*position,id)));
            }
            if !head_matches(prior_history.last().ok_or_else(storage)?,request.predecessor) ||
                !head_matches(next_history.last().ok_or_else(storage)?,request.successor){
                return finish(db,auth,request,&raw,"REVIEW_HEAD_MISMATCH",None);
            }
            let pos=auth.position;
            let bytes=event(request,&prior,&next,actor,pos,&auth.evaluated_at,&id)?;
            let desired=vec![t(&id),t(request.audience.as_str()),t(request.predecessor.intent_id),
                t(request.successor.intent_id),t(request.predecessor.review_id),b(&request.predecessor.review_pin.sha256),
                t(request.successor.review_id),b(&request.successor.review_pin.sha256),b(&bytes),
                b(RawDigest::of(&bytes).as_bytes()),b(request_pin.as_bytes()),n(pos)];
            db.execute("INSERT INTO recipient_release_supersessions(event_id,audience,predecessor_intent,successor_intent,predecessor_review,predecessor_review_digest,successor_review,successor_review_digest,event_json,event_digest,request_digest,authority_position) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",&desired)?;
            if one(db.execute(FIND_EVENT,&[t(request.predecessor.intent_id)])?)?!=desired{return Err(storage());}
            finish(db,auth,request,&raw,"CREATED",Some((bytes,pos,id)))
        })
    }
}
