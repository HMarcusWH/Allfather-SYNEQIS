//! Authenticated, append-only, bounded synthetic N10 reliance lifecycle.
//! The caller owns the inbox and separate pins. No external authority,
//! assessment, remediation or general release-version promotion is implied.
use super::*;
use syneqis_recipient::{with_n10_snapshot, InboxSnapshot};
use super::super::{AccessFinding,Projection,Schema};
use syneqis_recipient::governed_review::reliance::{
    self as model,Event,Fact,Observation,PreparedBasis,RelianceInputs,FIXTURE_RELIANCE_AT,
};
use syneqis_wire::{HandoffTrust,Timestamp};

pub const ACTIVATE_PERMISSION:&str="recipient.reliance.activate.full";
pub const WITHDRAW_PERMISSION:&str="recipient.reliance.withdraw.full";
pub const INSPECT_PERMISSION:&str="recipient.reliance.inspect.full";
const MAX_EVENTS:usize=4096;
const TABLES:&[(&str,&str)]=&[
    ("recipient_reliance_events","CREATE TABLE recipient_reliance_events (authority_position INTEGER PRIMARY KEY REFERENCES authority_evaluations(position), intent_id TEXT NOT NULL REFERENCES recipient_initial_reviews(intent_id), release_version TEXT NOT NULL CHECK(release_version IN ('1','2')), command TEXT NOT NULL CHECK(command IN ('ACTIVATE','WITHDRAW','PROTECT')), review_id TEXT NOT NULL, review_digest BLOB NOT NULL CHECK(length(review_digest)=32), basis_digest BLOB NOT NULL CHECK(length(basis_digest)=32), target_position INTEGER REFERENCES recipient_reliance_events(authority_position), selection_digest BLOB CHECK(selection_digest IS NULL OR length(selection_digest)=32), basis_json BLOB NOT NULL, trust_json BLOB NOT NULL, request_json BLOB NOT NULL, request_digest BLOB NOT NULL UNIQUE CHECK(length(request_digest)=32), event_json BLOB NOT NULL, event_digest BLOB NOT NULL UNIQUE CHECK(length(event_digest)=32), CHECK((command='WITHDRAW')=(target_position IS NOT NULL)), CHECK(target_position IS NULL OR target_position<authority_position), CHECK(command='ACTIVATE' OR selection_digest IS NULL)) STRICT"),
    ("recipient_reliance_attempts","CREATE TABLE recipient_reliance_attempts (authority_position INTEGER PRIMARY KEY REFERENCES authority_evaluations(position), request_json BLOB NOT NULL, request_digest BLOB NOT NULL CHECK(length(request_digest)=32), result TEXT NOT NULL, event_position INTEGER REFERENCES recipient_reliance_events(authority_position), CHECK((result IN ('CREATED','EXISTING'))=(event_position IS NOT NULL))) STRICT"),
];
const GUARD:&str="CREATE TRIGGER recipient_reliance_authority BEFORE INSERT ON recipient_reliance_events WHEN NOT EXISTS (SELECT 1 FROM authority_evaluations e JOIN authority_sessions s ON s.session_id=e.session_id AND s.actor=e.actor JOIN recipient_initial_reviews r ON r.intent_id=NEW.intent_id WHERE e.position=NEW.authority_position AND r.audience='review-full' AND e.reason='GRANTED' AND e.generation=s.generation AND e.generation=(SELECT max(generation) FROM authority_policies) AND s.issued_at<=e.evaluated_at AND e.evaluated_at<s.expires_at AND NOT EXISTS (SELECT 1 FROM authority_revocations v WHERE v.session_id=s.session_id) AND NOT EXISTS (SELECT 1 FROM recipient_review_attempts a WHERE a.authority_position=e.position) AND NOT EXISTS (SELECT 1 FROM recipient_correction_attempts a WHERE a.authority_position=e.position) AND NOT EXISTS (SELECT 1 FROM recipient_supersession_attempts a WHERE a.authority_position=e.position) AND NOT EXISTS (SELECT 1 FROM recipient_reliance_attempts a WHERE a.authority_position=e.position) AND e.source_system='fixture-source' AND e.tenant='tenant-a' AND e.workspace='lab-b' AND e.permission=CASE NEW.command WHEN 'ACTIVATE' THEN 'recipient.reliance.activate.full' ELSE 'recipient.reliance.withdraw.full' END AND ((NEW.command='WITHDRAW' AND EXISTS (SELECT 1 FROM recipient_reliance_events a WHERE a.authority_position=NEW.target_position AND a.command='ACTIVATE' AND a.intent_id=NEW.intent_id AND a.basis_digest=NEW.basis_digest AND a.review_id=NEW.review_id AND a.review_digest=NEW.review_digest)) OR (NEW.command!='WITHDRAW' AND NEW.review_id=COALESCE((SELECT c.review_id FROM recipient_review_corrections c WHERE c.root_review_id=r.review_id ORDER BY c.sequence DESC LIMIT 1),r.review_id) AND NEW.review_digest=COALESCE((SELECT c.review_digest FROM recipient_review_corrections c WHERE c.root_review_id=r.review_id ORDER BY c.sequence DESC LIMIT 1),r.review_digest)))) BEGIN SELECT RAISE(ABORT, 'missing exact reliance authority or review basis'); END";
const EVENT_COLUMNS:&str="authority_position,intent_id,release_version,command,review_id,review_digest,basis_digest,target_position,selection_digest,basis_json,trust_json,request_json,request_digest,event_json,event_digest";
pub(super) fn schema()->Schema {
    let mut s=history_schema(TABLES);
    s.push(("recipient_reliance_authority".to_owned(),GUARD.to_owned()));
    s
}
#[derive(Clone,Copy)]
pub enum RelianceCommand {
    Activate,
    Withdraw { activation_position:i64,basis_pin:[u8;32] },
    Protect,
}
impl RelianceCommand {
    fn name(self)->&'static str {
        match self {Self::Activate=>"ACTIVATE",Self::Withdraw{..}=>"WITHDRAW",Self::Protect=>"PROTECT"}
    }
    fn permission(self)->&'static str {
        match self {Self::Activate=>ACTIVATE_PERMISSION,_=>WITHDRAW_PERMISSION}
    }
    fn target(self)->Option<i64> {
        match self {Self::Withdraw{activation_position,..}=>Some(activation_position),_=>None}
    }
    fn target_pin(self)->Option<[u8;32]> {
        match self {Self::Withdraw{basis_pin,..}=>Some(basis_pin),_=>None}
    }
}
#[derive(Clone,Copy)]
pub struct RelianceRequest<'a>{
    pub version:ReleaseVersion,
    pub intent_id:&'a str,
    pub receipt:&'a Receipt,
    pub receipt_pin:&'a Digest,
    pub review_id:&'a str,
    pub review_pin:&'a Digest,
    pub trust:&'a HandoffTrust,
    pub trust_pin:&'a Digest,
    pub acknowledgement_pin:&'a Digest,
    pub selection_pin:Option<[u8;32]>,
    pub reason:&'a str,
}
pub struct RelianceFinding {
    pub authority:Evaluation,
    pub result:String,
    pub event:Option<Vec<u8>>,
    pub original_authority_position:Option<i64>,
}
pub struct RelianceInspection {
    pub authority:Evaluation,
    pub result:String,
    pub cut:Option<i64>,
    pub observation:Option<Observation>,
}
fn value<const N:usize>(entries:[(&str,Value);N])->Value{
    Value::Object(entries.into_iter().map(|(k,v)|(k.to_owned(),v)).collect())
}
fn text(v:&str)->Value{Value::Text(v.to_owned())}
fn digest_value(v:&[u8;32])->Value{text(&hex(v))}
fn nullable_pin(v:Option<[u8;32]>)->Value{v.as_ref().map(digest_value).unwrap_or(Value::Null)}
fn nullable_position(v:Option<i64>)->Value{v.map(Value::Integer).unwrap_or(Value::Null)}
fn sql_pin(v:Option<[u8;32]>)->SqlValue{v.as_ref().map(|x|b(x)).unwrap_or(SqlValue::Null)}
fn sql_position(v:Option<i64>)->SqlValue{v.map(n).unwrap_or(SqlValue::Null)}
fn read_pin(v:&str)->Outcome<[u8;32]>{Ok(*RawDigest::from_hex(v)?.as_bytes())}
fn wire_pin(v:&str)->Outcome<Digest>{Ok(Digest{profile:DigestProfile::Wire,sha256:read_pin(v)?})}
fn parse_version(v:&str)->Outcome<ReleaseVersion>{
    match v {"1"=>Ok(ReleaseVersion::V1),"2"=>Ok(ReleaseVersion::V2),_=>Err(storage())}
}
fn pos(v:i64)->Outcome<u64>{u64::try_from(v).map_err(|_|storage())}
fn field<'a>(map:&'a std::collections::BTreeMap<String,Value>,key:&str)->Outcome<&'a str>{
    super::super::text(map,key)
}
fn request_bytes(command:RelianceCommand,r:&RelianceRequest<'_>)->Outcome<Vec<u8>>{
    Id::try_from_text(r.intent_id)?;
    Id::try_from_text(r.review_id)?;
    if r.reason.trim().is_empty()||r.reason.len()>1024||
        [r.receipt_pin,r.review_pin,r.trust_pin,r.acknowledgement_pin].iter().any(|d|!matches!(d.profile,DigestProfile::Wire))||
        (!matches!(command,RelianceCommand::Activate)&&r.selection_pin.is_some())||
        command.target().is_some_and(|p|p<=0) {
        return Err(fault(FaultCode::BadArguments));
    }
    WireV1::canonical_wire(&value([
        ("schema",text("syneqis-n10-reliance-request/v1")),
        ("scope",text("SYNTHETIC_T04_ONLY")),("audience",text("review-full")),
        ("release_lineage",text("n10-t04-release")),("release_version",text(r.version.as_str())),
        ("command",text(command.name())),("intent_id",text(r.intent_id)),
        ("receipt_pin",digest_value(&r.receipt_pin.sha256)),
        ("offered_receipt",digest_value(&WireV1::digest_checked_wire(r.receipt).sha256)),
        ("review_id",text(r.review_id)),("review_pin",digest_value(&r.review_pin.sha256)),
        ("trust_pin",digest_value(&r.trust_pin.sha256)),
        ("offered_trust",digest_value(&WireV1::digest_checked_wire(r.trust).sha256)),
        ("acknowledgement_pin",digest_value(&r.acknowledgement_pin.sha256)),
        ("selection_pin",nullable_pin(r.selection_pin)),("target_position",nullable_position(command.target())),
        ("target_basis_pin",nullable_pin(command.target_pin())),("reason",text(r.reason)),
    ]),&Limits::hard())
}
struct HistoricalAuth { actor:String, at:String, generation:i64, policy_pin:[u8;32] }
fn granted(db:&mut SqliteSession,position:i64,actor:&str,permission:&str)->Outcome<HistoricalAuth>{
    let row=one(db.execute("SELECT e.actor,e.permission,e.reason,e.source_system,e.tenant,e.workspace,e.evaluated_at,e.generation,e.policy_digest,e.matched_roles,p.payload,p.digest,p.installed_at,s.issued_at,s.expires_at,r.revoked_at FROM authority_evaluations e JOIN authority_sessions s ON s.session_id=e.session_id AND s.actor=e.actor AND s.generation=e.generation JOIN authority_policies p ON p.generation=e.generation LEFT JOIN authority_revocations r ON r.session_id=s.session_id WHERE e.position=?",&[n(position)])?)?;
    let [a,perm,reason,source,tenant,workspace,SqlValue::Text(at),SqlValue::Integer(generation),
        SqlValue::Blob(policy_pin),SqlValue::Blob(roles),SqlValue::Blob(payload),digest,
        SqlValue::Text(installed),SqlValue::Text(issued),SqlValue::Text(expires),revoked]=row.as_slice() else{return Err(storage());};
    if a!=&t(actor)||perm!=&t(permission)||reason!=&t("GRANTED")||source!=&t("fixture-source")||
        tenant!=&t("tenant-a")||workspace!=&t("lab-b")||digest!=&b(policy_pin)||
        RawDigest::of(payload).as_bytes().as_slice()!=policy_pin.as_slice()||
        installed>at||issued>at||at>=expires||
        matches!(revoked,SqlValue::Text(v) if v<at){return Err(storage());}
    let policy_pin:[u8;32]=policy_pin.as_slice().try_into().map_err(|_|storage())?;
    let (scope,policy)=policy_value(payload)?;
    if scope!=fixture_scope()?{return Err(storage());}
    let time=Timestamp::try_from_text(at)?;
    let projection=Projection::read(object(&policy)?)?;
    let AccessFinding::Matched{role_ids}=projection.evaluate(&scope,&OperatorId::parse(actor)?,&time,permission)?
        else{return Err(storage());};
    let expected=WireV1::canonical_wire(&Value::Array(role_ids.into_iter().map(Value::Text).collect()),&Limits::hard())?;
    if &expected!=roles{return Err(storage());}
    // Equal millisecond timestamps cannot establish the relative order of
    // policy installation or revocation; the retained generation/session
    // and writer-transaction guard supply that boundary under owner custody.
    let later=one(db.execute("SELECT count(*) FROM authority_policies WHERE generation>? AND installed_at<?",&[n(*generation),t(at)])?)?;
    if later!=vec![n(0)]{return Err(storage());}
    Ok(HistoricalAuth{actor:actor.to_owned(),at:at.clone(),generation:*generation,policy_pin})
}
fn event_bytes(command:RelianceCommand,r:&RelianceRequest<'_>,prepared:&PreparedBasis,
    request:&[u8],position:i64,auth:&HistoricalAuth)->Outcome<Vec<u8>>{
    WireV1::canonical_wire(&value([
        ("schema",text("syneqis-n10-reliance-event/v1")),
        ("scope",text("SYNTHETIC_T04_ONLY")),("audience",text("review-full")),
        ("release_lineage",text("n10-t04-release")),("release_version",text(r.version.as_str())),
        ("command",text(command.name())),("intent_id",text(prepared.intent_id())),
        ("review_id",text(prepared.review_id())),("review_pin",digest_value(prepared.review_pin())),
        ("basis_pin",digest_value(prepared.pin())),("request_pin",digest_value(RawDigest::of(request).as_bytes())),
        ("selection_pin",nullable_pin(r.selection_pin)),("target_position",nullable_position(command.target())),
        ("target_basis_pin",nullable_pin(command.target_pin())),
        ("actor",text(&auth.actor)),("authority_position",Value::Integer(position)),
        ("authority_time",text(&auth.at)),("policy_generation",Value::Integer(auth.generation)),
        ("policy_pin",digest_value(&auth.policy_pin)),("fixture_at",text(FIXTURE_RELIANCE_AT)),
        ("native_partner_assessment",text("NOT_ASSESSED")),
    ]),&Limits::hard())
}
fn finish(db:&mut SqliteSession,auth:Evaluation,raw:&[u8],result:&str,
    event:Option<(i64,Vec<u8>)>)->Outcome<RelianceFinding>{
    let position=event.as_ref().map(|(p,_)|*p);
    let desired=vec![n(auth.position),b(raw),b(RawDigest::of(raw).as_bytes()),t(result),sql_position(position)];
    db.execute("INSERT INTO recipient_reliance_attempts(authority_position,request_json,request_digest,result,event_position) VALUES(?,?,?,?,?)",&desired)?;
    if one(db.execute("SELECT authority_position,request_json,request_digest,result,event_position FROM recipient_reliance_attempts WHERE authority_position=?",&[n(auth.position)])?)?!=desired{return Err(storage());}
    Ok(RelianceFinding{authority:auth,result:result.to_owned(),event:event.map(|(_,v)|v),original_authority_position:position})
}
struct History {
    basis:Basis,
    pin:Digest,
    reviews:Vec<correction::Retained>,
}
fn load_history(db:&mut SqliteSession,snapshot:&mut InboxSnapshot,version:ReleaseVersion,cut:i64)->Outcome<Option<History>>{
    let intent=governed_review::intent_id_for(Audience::Full,version)?;
    let rows=db.execute("SELECT receipt_json,receipt_digest FROM recipient_initial_reviews WHERE intent_id=? AND authority_position<=?",&[t(&intent),n(cut)])?;
    if rows.is_empty(){return Ok(None);}
    let row=one(rows)?;
    let [SqlValue::Blob(bytes),SqlValue::Blob(pin)]=row.as_slice() else{return Err(storage());};
    let receipt=Receipt::try_from_wire(bytes,&Limits::hard())?;
    let actual=WireV1::digest_checked_wire(&receipt);
    if receipt.canonical_wire_bytes()!=bytes.as_slice()||actual.sha256.as_slice()!=pin.as_slice(){return Err(storage());}
    let basis=Basis::load_at(snapshot,Audience::Full,version,&receipt)?;
    let reviews=correction::history_at(db,&basis,&actual,cut)?.ok_or_else(storage)?;
    for review in &reviews {
        let v=WireV1::parse_strict(review.review.canonical_wire_bytes(),&Limits::hard())?;
        granted(db,review.authority_position,field(object(&v)?,"reviewer_id")?,
            if review.authority_position==reviews[0].authority_position {FULL_PERMISSION}else{FULL_CORRECTION_PERMISSION})?;
    }
    Ok(Some(History{basis,pin:actual,reviews}))
}
struct Stored {
    position:i64, command:&'static str, basis:PreparedBasis,
    request:Vec<u8>, event:Vec<u8>, actor:String,
}
struct Cut {
    histories:[Option<History>;2],
    facts:Vec<Fact>,
    events:Vec<Stored>,
}
fn index(version:ReleaseVersion)->usize {match version {ReleaseVersion::V1=>0,ReleaseVersion::V2=>1}}
fn head_at(h:&History,p:i64)->Outcome<&correction::Retained>{
    h.reviews.iter().rev().find(|r|r.authority_position<p).ok_or_else(storage)
}
fn retained_review<'a>(h:&'a History,id:&str,pin:&[u8;32],position:i64)->Option<&'a correction::Retained>{
    h.reviews.iter().find(|r|r.authority_position<position&&r.id==id&&WireV1::digest_checked_wire(&r.review).sha256==*pin)
}
fn prepare(snapshot:&mut InboxSnapshot,h:&History,r:&RelianceRequest<'_>,position:i64)->Outcome<PreparedBasis>{
    if h.basis.intent_id()!=r.intent_id||h.basis.version()!=r.version||
        r.receipt.canonical_wire_bytes()!=h.basis.receipt().canonical_wire_bytes()||
        r.receipt_pin.sha256!=h.pin.sha256{return Err(fault(FaultCode::Identity));}
    let review=retained_review(h,r.review_id,&r.review_pin.sha256,position).ok_or_else(||fault(FaultCode::MissingPrerequisite))?;
    model::prepare_at(snapshot,&h.basis,&RelianceInputs{receipt_pin:r.receipt_pin,review:&review.review,
        review_pin:r.review_pin,trust:r.trust,trust_pin:r.trust_pin,acknowledgement_pin:r.acknowledgement_pin})
}
fn fact(position:i64,command:RelianceCommand,prepared:&PreparedBasis,selection:Option<[u8;32]>,events:&[Stored])->Outcome<Fact>{
    let event=match command{
        RelianceCommand::Activate=>Event::Activation{basis:prepared.clone(),selection_pin:selection},
        RelianceCommand::Protect=>Event::ProtectiveWithdrawal{basis:prepared.clone()},
        RelianceCommand::Withdraw{activation_position,basis_pin}=>{
            let target=events.iter().find(|e|e.position==activation_position&&e.command=="ACTIVATE")
                .ok_or_else(||fault(FaultCode::InvalidTransition))?;
            if activation_position>=position||target.basis!=*prepared||basis_pin!=*prepared.pin(){
                return Err(fault(FaultCode::InvalidTransition));}
            Event::Withdrawal{activation_position:pos(activation_position)?,basis_pin}
        }
    };
    Ok(Fact{position:pos(position)?,event})
}
fn load_cut(db:&mut SqliteSession,inbox:&InboxIdentity,snapshot:&mut InboxSnapshot,cut:i64)->Outcome<Cut>{
    if cut<0{return Err(fault(FaultCode::BadArguments));}
    inbox.check()?;
    let histories=[load_history(db,snapshot,ReleaseVersion::V1,cut)?,load_history(db,snapshot,ReleaseVersion::V2,cut)?];
    let mut facts=Vec::new();
    for h in histories.iter().flatten(){
        for r in &h.reviews{
            facts.push(Fact{position:pos(r.authority_position)?,event:Event::ReviewHead{
                version:h.basis.version(),review_pin:WireV1::digest_checked_wire(&r.review).sha256}});
        }
    }
    let count=one(db.execute("SELECT (SELECT count(*) FROM recipient_initial_reviews WHERE audience='review-full' AND authority_position<=?1)+(SELECT count(*) FROM recipient_review_corrections c JOIN recipient_initial_reviews r ON r.review_id=c.root_review_id WHERE r.audience='review-full' AND c.authority_position<=?1)",&[n(cut)])?)?;
    if count!=vec![n(facts.len() as i64)]{return Err(storage());}
    let supersessions=db.execute("SELECT event_id,predecessor_intent,successor_intent,predecessor_review,predecessor_review_digest,successor_review,successor_review_digest,event_json,event_digest,request_digest,authority_position FROM recipient_release_supersessions WHERE audience='review-full' AND authority_position<=? LIMIT 2",&[n(cut)])?;
    if !supersessions.is_empty(){
        let row=one(supersessions)?;
        let [SqlValue::Text(id),pi,ni,pr,pp,nr,np,SqlValue::Blob(event),event_pin,request_pin,SqlValue::Integer(position)]=row.as_slice() else{return Err(storage());};
        let [Some(prior),Some(next)]=&histories else{return Err(storage());};
        let ph=head_at(prior,*position)?;let nh=head_at(next,*position)?;
        let ppin=WireV1::digest_checked_wire(&ph.review);let npin=WireV1::digest_checked_wire(&nh.review);
        if *pi!=t(prior.basis.intent_id())||*ni!=t(next.basis.intent_id())||*pr!=t(&ph.id)||*nr!=t(&nh.id)||
            *pp!=b(&ppin.sha256)||*np!=b(&npin.sha256)||!supersession::trust_valid(&next.basis)?{return Err(storage());}
        let attempt=one(db.execute("SELECT result,event_id,request_digest,request_json FROM recipient_supersession_attempts WHERE authority_position=?",&[n(*position)])?)?;
        let [result,stored_id,stored_pin,SqlValue::Blob(raw)]=attempt.as_slice() else{return Err(storage());};
        let req=WireV1::parse_strict(raw,&Limits::hard())?;
        let request=SupersessionRequest{audience:Audience::Full,
            predecessor:VersionHead{intent_id:prior.basis.intent_id(),receipt:prior.basis.receipt(),receipt_pin:&prior.pin,review_id:&ph.id,review_pin:&ppin},
            successor:VersionHead{intent_id:next.basis.intent_id(),receipt:next.basis.receipt(),receipt_pin:&next.pin,review_id:&nh.id,review_pin:&npin},
            reason:field(object(&req)?,"reason")?};
        let ev=WireV1::parse_strict(event,&Limits::hard())?;
        let actor=field(object(&ev)?,"actor")?;
        let auth=granted(db,*position,actor,FULL_SUPERSESSION_PERMISSION)?;
        if *result!=t("CREATED")||*stored_id!=t(id)||stored_pin!=request_pin||
            *request_pin!=b(RawDigest::of(raw).as_bytes())||supersession::request_bytes(&request)?.as_slice()!=raw.as_slice()||
            supersession::event_id(&request)?!=*id||
            supersession::event(&request,&prior.basis,&next.basis,actor,*position,&auth.at,id)?.as_slice()!=event.as_slice()||
            *event_pin!=b(RawDigest::of(event).as_bytes()){return Err(storage());}
        facts.push(Fact{position:pos(*position)?,event:Event::Supersession{prior_head:ppin.sha256,next_head:npin.sha256,event_pin:*RawDigest::of(event).as_bytes()}});
    }
    let rows=db.execute(&format!("SELECT {EVENT_COLUMNS} FROM recipient_reliance_events WHERE authority_position<=? ORDER BY authority_position LIMIT 4097"),&[n(cut)])?;
    if rows.len()>MAX_EVENTS{return Err(fault(FaultCode::Limit));}
    let mut events=Vec::new();
    for row in rows {
        let [SqlValue::Integer(position),SqlValue::Text(intent),SqlValue::Text(version),SqlValue::Text(command),SqlValue::Text(review_id),
            SqlValue::Blob(review_pin),basis_pin,target,selection,SqlValue::Blob(basis_json),SqlValue::Blob(trust_json),
            SqlValue::Blob(raw),request_pin,SqlValue::Blob(event),event_pin]=row.as_slice() else{return Err(storage());};
        let version=parse_version(version)?;
        let h=histories[index(version)].as_ref().ok_or_else(storage)?;
        let req_value=WireV1::parse_strict(raw,&Limits::hard())?;
        let req=object(&req_value)?;
        let receipt_pin=wire_pin(field(req,"receipt_pin")?)?;
        let review_digest=wire_pin(field(req,"review_pin")?)?;
        let trust_pin=wire_pin(field(req,"trust_pin")?)?;
        let ack_pin=wire_pin(field(req,"acknowledgement_pin")?)?;
        let trust=HandoffTrust::try_from_wire(trust_json,&Limits::hard())?;
        let selection=match selection {SqlValue::Null=>None,SqlValue::Blob(v)=>Some(v.as_slice().try_into().map_err(|_|storage())?),_=>return Err(storage())};
        let command=match (command.as_str(),target){
            ("ACTIVATE",SqlValue::Null)=>RelianceCommand::Activate,
            ("PROTECT",SqlValue::Null)=>RelianceCommand::Protect,
            ("WITHDRAW",SqlValue::Integer(p))=>RelianceCommand::Withdraw{activation_position:*p,basis_pin:read_pin(field(req,"target_basis_pin")?)?},
            _=>return Err(storage()),
        };
        let request=RelianceRequest{version,intent_id:intent,receipt:h.basis.receipt(),receipt_pin:&receipt_pin,
            review_id,review_pin:&review_digest,trust:&trust,trust_pin:&trust_pin,acknowledgement_pin:&ack_pin,
            selection_pin:selection,reason:field(req,"reason")?};
        if trust.canonical_wire_bytes()!=trust_json.as_slice()||review_pin.as_slice()!=review_digest.sha256.as_slice()||
            request_bytes(command,&request)?.as_slice()!=raw.as_slice()||
            *request_pin!=b(RawDigest::of(raw).as_bytes())||*event_pin!=b(RawDigest::of(event).as_bytes()){
            return Err(storage());}
        let prepared=prepare(snapshot,h,&request,*position)?;
        if prepared.canonical_bytes()!=basis_json.as_slice()||*basis_pin!=b(prepared.pin()){return Err(storage());}
        let ev=WireV1::parse_strict(event,&Limits::hard())?;
        let actor=field(object(&ev)?,"actor")?;
        let auth=granted(db,*position,actor,command.permission())?;
        if event_bytes(command,&request,&prepared,raw,*position,&auth)?.as_slice()!=event.as_slice()||
            one(db.execute("SELECT result,event_position,request_json,request_digest FROM recipient_reliance_attempts WHERE authority_position=?",&[n(*position)])?)?
            !=vec![t("CREATED"),n(*position),b(raw),b(RawDigest::of(raw).as_bytes())]{return Err(storage());}
        facts.push(fact(*position,command,&prepared,selection,&events)?);
        events.push(Stored{position:*position,command:command.name(),basis:prepared,request:raw.clone(),event:event.clone(),actor:actor.to_owned()});
    }
    facts.sort_by_key(|f|f.position);
    model::derive(Audience::Full,ReleaseVersion::V1,&facts,pos(cut)?,&Timestamp::try_from_text(FIXTURE_RELIANCE_AT)?)?;
    inbox.check()?;
    Ok(Cut{histories,facts,events})
}
impl RecipientReviewAuthority {
    /// Each reliance write reauthenticates under the recipient writer lock.
    /// The historical prepared basis and complete prior cut are reconstructed
    /// from retained immutable inputs, not caller-created reducer facts.
    pub fn submit_reliance(&mut self,secret:&SessionSecret,scope:&ProductScope,
        command:RelianceCommand,request:&RelianceRequest<'_>)->Outcome<RelianceFinding>{
        let raw=request_bytes(command,request)?;
        let inbox=&self.inbox;
        self.authority.with_evaluation(secret,scope,command.permission(),|db,auth|{
            if !auth.may_request(){
                let reason=auth.reason.clone();
                return finish(db,auth,&raw,&reason,None);
            }
            if *scope!=fixture_scope()?||request.intent_id!=governed_review::intent_id_for(Audience::Full,request.version)?{
                return finish(db,auth,&raw,"INTENT_SCOPE_MISMATCH",None);}
            let actor=auth.actor.as_deref().ok_or_else(storage)?.to_owned();
            with_n10_snapshot(&inbox.path, |snapshot| {
                let mut cut=load_cut(db,inbox,snapshot,auth.position-1)?;
                if let Some(old)=cut.events.iter().find(|e|e.request==raw){
                    if old.actor!=actor{return finish(db,auth,&raw,"RELIANCE_CONFLICT",None);}
                    return finish(db,auth,&raw,"EXISTING",Some((old.position,old.event.clone())));
                }
                let Some(h)=cut.histories[index(request.version)].as_ref() else{
                    return finish(db,auth,&raw,"REVIEW_MISSING",None);};
                let prepared=match prepare(snapshot,h,request,auth.position){
                    Ok(p)=>p,
                    Err(Fault{code:FaultCode::MissingPrerequisite,..})=>return finish(db,auth,&raw,"BASIS_INELIGIBLE",None),
                    Err(Fault{code:FaultCode::Identity|FaultCode::Scope,..})=>return finish(db,auth,&raw,"BASIS_PIN_MISMATCH",None),
                    Err(e)=>return Err(e),
                };
                let position=auth.position;
                let next=match fact(position,command,&prepared,request.selection_pin,&cut.events){
                    Ok(f)=>f,
                    Err(Fault{code:FaultCode::InvalidTransition,..})=>return finish(db,auth,&raw,"INVALID_RELIANCE_TRANSITION",None),
                    Err(e)=>return Err(e),
                };
                cut.facts.push(next);
                match model::derive(Audience::Full,request.version,&cut.facts,pos(position)?,&Timestamp::try_from_text(FIXTURE_RELIANCE_AT)?){
                    Ok(_)=>(),
                    Err(Fault{code:FaultCode::InvalidTransition,..})=>return finish(db,auth,&raw,"INVALID_RELIANCE_TRANSITION",None),
                    Err(e)=>return Err(e),
                }
                inbox.check()?;
                let historical=HistoricalAuth{actor,at:auth.evaluated_at.clone(),generation:auth.generation,policy_pin:*auth.policy_digest.as_bytes()};
                let event=event_bytes(command,request,&prepared,&raw,position,&historical)?;
                let desired=vec![n(position),t(prepared.intent_id()),t(request.version.as_str()),t(command.name()),t(prepared.review_id()),
                    b(prepared.review_pin()),b(prepared.pin()),sql_position(command.target()),sql_pin(request.selection_pin),b(prepared.canonical_bytes()),
                    b(request.trust.canonical_wire_bytes()),b(&raw),b(RawDigest::of(&raw).as_bytes()),b(&event),b(RawDigest::of(&event).as_bytes())];
                db.execute(&format!("INSERT INTO recipient_reliance_events({EVENT_COLUMNS}) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"),&desired)?;
                if one(db.execute(&format!("SELECT {EVENT_COLUMNS} FROM recipient_reliance_events WHERE authority_position=?"),&[n(position)])?)?!=desired{return Err(storage());}
                finish(db,auth,&raw,"CREATED",Some((position,event)))
            })
        })
    }

    /// The historical cut uses durable N03 position, not the fixture clock.
    /// Current inspection selects the preceding position under the writer
    /// transaction; a request beyond that cut is refused.
    pub fn inspect_reliance(&mut self,secret:&SessionSecret,scope:&ProductScope,
        version:ReleaseVersion,as_of:Option<i64>,at:&Timestamp)->Outcome<RelianceInspection>{
        let inbox=&self.inbox;
        self.authority.with_evaluation(secret,scope,INSPECT_PERMISSION,|db,auth|{
            if !auth.may_request()||*scope!=fixture_scope()?{
                let result=if auth.may_request(){"SCOPE_MISMATCH".to_owned()}else{auth.reason.clone()};
                return Ok(RelianceInspection{authority:auth,result,cut:None,observation:None});
            }
            let cutoff=as_of.unwrap_or(auth.position-1);
            if cutoff<0||cutoff>=auth.position||at.as_str()<FIXTURE_RELIANCE_AT {
                return Ok(RelianceInspection{authority:auth,result:"CUT_OUT_OF_RANGE".to_owned(),cut:None,observation:None});
            }
            let cut=with_n10_snapshot(&inbox.path, |snapshot| load_cut(db,inbox,snapshot,cutoff))?;
            let observation=model::derive(Audience::Full,version,&cut.facts,pos(cutoff)?,at)?;
            Ok(RelianceInspection{authority:auth,result:"OBSERVED".to_owned(),cut:Some(cutoff),observation:Some(observation)})
        })
    }
}
