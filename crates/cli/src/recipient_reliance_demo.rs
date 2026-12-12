//! Installed synthetic reliance lifecycle witness. All evidence inputs are
//! independently supplied by the observer; authority remains local N03.
use super::{database_sidecars,distinct_paths,fault,flag_values,limits,read_input,success};
use super::recipient_review_demo::{receipt,review_db};
use std::collections::BTreeMap;
use std::path::Path;
use syneqis_identity::local::recipient_review::{
    fixture_scope,Audience,Disposition,RecipientReviewAuthority,ReviewRequest,CorrectionRequest,
    ReleaseVersion,VersionHead,SupersessionRequest,RelianceCommand,RelianceRequest,RelianceFinding,
};
use syneqis_identity::local::SessionSecret;
use syneqis_kernel::{OperatorId,RawDigest};
use syneqis_recipient::governed_review::intent_id_for;
use syneqis_recipient::governed_review::reliance::FIXTURE_RELIANCE_AT;
use syneqis_wire::{Api43BE90E95A9E,ApiC3938B54D1E7,CliReply,Digest,DigestProfile,
    FaultCode,FromCheckedWire,HandoffTrust,Outcome,Review,Timestamp,ValidatedText,Value,WireRead,WireV1};

fn text(s:&str)->Value{Value::Text(s.to_owned())}
fn obj<const N:usize>(entries:[(&str,Value);N])->Value{
    Value::Object(entries.into_iter().map(|(k,v)|(k.to_owned(),v)).collect())
}
fn missing()->syneqis_wire::Fault{fault(FaultCode::MissingPrerequisite)}
fn hex(p:&[u8;32])->String{p.iter().map(|b|format!("{b:02x}")).collect()}
fn string<'a>(v:&'a Value,k:&str)->Outcome<&'a str>{
    match v {Value::Object(m)=>match m.get(k){Some(Value::Text(s))=>Ok(s),_=>Err(missing())},_=>Err(missing())}
}
fn identity(r:&Review)->Outcome<(String,Digest)>{
    let v=WireV1::parse_strict(r.canonical_wire_bytes(),&limits())?;
    Ok((string(&v,"review_id")?.to_owned(),WireV1::digest_checked_wire(r)))
}
fn pin(s:&str)->Outcome<Digest>{Ok(Digest{profile:DigestProfile::Wire,sha256:*RawDigest::from_hex(s)?.as_bytes()})}
fn trust(path:&Path,offered:&str)->Outcome<(HandoffTrust,Digest)>{
    let v=HandoffTrust::try_from_wire(&read_input(path,limits().object_bytes)?,&limits())?;
    let actual=WireV1::digest_checked_wire(&v);
    if actual.sha256!=pin(offered)?.sha256{return Err(fault(FaultCode::Identity));}
    Ok((v,actual))
}
fn add(attempts:&mut BTreeMap<String,Value>,name:&str,f:RelianceFinding)->Outcome<Option<(i64,[u8;32])>>{
    let position=f.original_authority_position;
    let event=match f.event {Some(raw)=>WireV1::parse_strict(&raw,&limits())?,None=>Value::Null};
    let basis=match position{Some(p)=>Some((p,*RawDigest::from_hex(string(&event,"basis_pin")?)?.as_bytes())),None=>None};
    if attempts.insert(name.to_owned(),obj([
        ("authority_position",Value::Integer(f.authority.position)),
        ("actor",f.authority.actor.as_deref().map(text).unwrap_or(Value::Null)),
        ("permission",text(&f.authority.permission)),("authority_reason",text(&f.authority.reason)),
        ("result",text(&f.result)),("event",event),
        ("original_authority_position",position.map(Value::Integer).unwrap_or(Value::Null)),
    ])).is_some(){return Err(fault(FaultCode::Conflict));}
    Ok(basis)
}
fn observe(a:&mut RecipientReviewAuthority,secret:&SessionSecret,version:ReleaseVersion,
    cut:Option<i64>,at:&str,observations:&mut BTreeMap<String,Value>,name:&str)->Outcome<()>{
    let result=a.inspect_reliance(secret,&fixture_scope()?,version,cut,&Timestamp::try_from_text(at)?)?;
    let state=result.observation.map(|o|obj([
        ("state",text(o.state.as_str())),
        ("activation_position",o.activation_position.map(|p|Value::Integer(p as i64)).unwrap_or(Value::Null)),
        ("basis_pin",o.basis_pin.as_ref().map(|p|text(&hex(p))).unwrap_or(Value::Null)),
    ])).unwrap_or(Value::Null);
    if observations.insert(name.to_owned(),obj([
        ("authority_position",Value::Integer(result.authority.position)),
        ("authority_reason",text(&result.authority.reason)),("result",text(&result.result)),
        ("version",text(version.as_str())),("cut",result.cut.map(Value::Integer).unwrap_or(Value::Null)),
        ("fixture_at",text(at)),("observation",state),
    ])).is_some(){return Err(fault(FaultCode::Conflict));}
    Ok(())
}
/// Inspect the latest durable decision cut using a separate N10 credential.
/// Evaluation is audited in N03. Never initialize or migrate the review ledger here.
pub(super) fn inspect(args: &[String]) -> Outcome<CliReply> {
    use syneqis_storage::{SqlValue, SqliteSession};
    let flags = flag_values(args, &["--db", "--version", "--as-of"])?;
    let inbox = Path::new(flags["--db"]);
    let version = match flags["--version"] {
        "1" => ReleaseVersion::V1,
        "2" => ReleaseVersion::V2,
        _ => return Err(fault(FaultCode::BadArguments)),
    };
    let secret = super::authority_local::read_session()?;
    let review = review_db(inbox)?;
    if !review.is_file() || review.is_symlink() {
        return Err(missing());
    }
    let mut existing = SqliteSession::open_read_only(&review)?;
    if existing.execute("PRAGMA user_version", &[])? != vec![vec![SqlValue::Integer(4)]] {
        return Err(fault(FaultCode::Unsupported));
    }
    drop(existing);
    let mut authority = RecipientReviewAuthority::open(inbox)?;
    let mut results = BTreeMap::new();
    observe(&mut authority, &secret, version, None, flags["--as-of"], &mut results, "current")?;
    let current = results.remove("current").ok_or_else(missing)?;
    if string(&current, "result")? != "OBSERVED" {
        return Err(fault(FaultCode::Scope));
    }
    success(current)
}

pub(super) fn run(args:&[String])->Outcome<CliReply>{
    let f=flag_values(args,&["--db","--protect-db","--v1-full","--v1-full-sha256","--v2-full","--v2-full-sha256",
        "--v1-trust","--v1-trust-sha256","--v2-trust","--v2-trust-sha256",
        "--v1-ack-sha256","--v2-ack-sha256","--protect-ack-sha256","--policy","--policy-sha256"])?;
    let inbox=Path::new(f["--db"]);let protected=Path::new(f["--protect-db"]);
    let inputs=["--v1-full","--v2-full","--v1-trust","--v2-trust","--policy"].map(|k|Path::new(f[k]));
    let databases=[inbox.to_path_buf(),protected.to_path_buf(),review_db(inbox)?,review_db(protected)?];
    let mut files=databases.to_vec();for db in &databases{files.extend(database_sidecars(db));}
    let mut guarded:Vec<&Path>=files.iter().map(|p|p.as_path()).collect();guarded.extend(inputs);distinct_paths(&guarded)?;
    let (receipt1,pin1)=receipt(inputs[0],f["--v1-full-sha256"])?;
    let (receipt2,pin2)=receipt(inputs[1],f["--v2-full-sha256"])?;
    let (trust1,tp1)=trust(inputs[2],f["--v1-trust-sha256"])?;
    let (trust2,tp2)=trust(inputs[3],f["--v2-trust-sha256"])?;
    let ack1=pin(f["--v1-ack-sha256"])?;let ack2=pin(f["--v2-ack-sha256"])?;let protect_ack=pin(f["--protect-ack-sha256"])?;
    let policy=read_input(inputs[4],limits().object_bytes)?;
    let policy_pin=RawDigest::from_hex(f["--policy-sha256"])?;
    let scope=fixture_scope()?;
    let actor=OperatorId::parse("full-reviewer")?;
    let f1=intent_id_for(Audience::Full,ReleaseVersion::V1)?;
    let f2=intent_id_for(Audience::Full,ReleaseVersion::V2)?;
    let review1=ReviewRequest{audience:Audience::Full,intent_id:&f1,receipt:&receipt1,receipt_pin:&pin1,
        disposition:Disposition::SupportedScoped,reason:"Review the original reliance evidence."};
    let review2=ReviewRequest{intent_id:&f2,receipt:&receipt2,receipt_pin:&pin2,reason:"Review corrected reliance evidence.",..review1};
    let mut a=RecipientReviewAuthority::open(inbox)?;
    a.install_policy(None,&policy,&policy_pin)?;
    let session=a.issue_session(&actor,300)?;
    let limited=a.issue_session(&OperatorId::parse("limited-reviewer")?,300)?;
    let one=a.submit_initial_review(&session.secret,&scope,&review1)?.review.ok_or_else(missing)?;
    let two=a.submit_initial_review_for(&session.secret,&scope,ReleaseVersion::V2,&review2)?.review.ok_or_else(missing)?;
    let (id1,rp1)=identity(&one)?;let (id2,rp2)=identity(&two)?;
    let req1=RelianceRequest{version:ReleaseVersion::V1,intent_id:&f1,receipt:&receipt1,receipt_pin:&pin1,
        review_id:&id1,review_pin:&rp1,trust:&trust1,trust_pin:&tp1,acknowledgement_pin:&ack1,
        selection_pin:None,reason:"Activate original synthetic reliance."};
    let req2=RelianceRequest{version:ReleaseVersion::V2,intent_id:&f2,receipt:&receipt2,receipt_pin:&pin2,
        review_id:&id2,review_pin:&rp2,trust:&trust2,trust_pin:&tp2,acknowledgement_pin:&ack2,
        selection_pin:None,reason:"Activate corrected synthetic reliance."};
    let mut attempts=BTreeMap::new();let mut observations=BTreeMap::new();
    let at=FIXTURE_RELIANCE_AT;
    observe(&mut a,&session.secret,ReleaseVersion::V1,None,at,&mut observations,"before_activation")?;
    add(&mut attempts,"wrong_secret",a.submit_reliance(&SessionSecret::from_bytes([0;32]),&scope,RelianceCommand::Activate,&req1)?)?;
    add(&mut attempts,"limited_actor",a.submit_reliance(&limited.secret,&scope,RelianceCommand::Activate,&req1)?)?;
    let wrong=Digest{profile:DigestProfile::Wire,sha256:[0;32]};
    add(&mut attempts,"wrong_ack",a.submit_reliance(&session.secret,&scope,RelianceCommand::Activate,&RelianceRequest{acknowledgement_pin:&wrong,..req1})?)?;
    add(&mut attempts,"v2_before_selection",a.submit_reliance(&session.secret,&scope,RelianceCommand::Activate,&req2)?)?;
    let (p1,b1)=add(&mut attempts,"activate_v1",a.submit_reliance(&session.secret,&scope,RelianceCommand::Activate,&req1)?)?.ok_or_else(missing)?;
    drop(a);let mut a=RecipientReviewAuthority::open(inbox)?;
    add(&mut attempts,"v1_restart_retry",a.submit_reliance(&session.secret,&scope,RelianceCommand::Activate,&req1)?)?;
    observe(&mut a,&session.secret,ReleaseVersion::V1,None,at,&mut observations,"v1_current")?;
    let supersession=SupersessionRequest{audience:Audience::Full,
        predecessor:VersionHead{intent_id:&f1,receipt:&receipt1,receipt_pin:&pin1,review_id:&id1,review_pin:&rp1},
        successor:VersionHead{intent_id:&f2,receipt:&receipt2,receipt_pin:&pin2,review_id:&id2,review_pin:&rp2},
        reason:"Select corrected evidence before reliance."};
    let selection=a.submit_supersession(&session.secret,&scope,&supersession)?;
    let selection=selection.event.ok_or_else(missing)?;
    let selection_pin=*RawDigest::of(&selection).as_bytes();
    let selection_value=WireV1::parse_strict(&selection,&limits())?;
    observe(&mut a,&session.secret,ReleaseVersion::V1,None,at,&mut observations,"v1_superseded")?;
    observe(&mut a,&session.secret,ReleaseVersion::V2,None,at,&mut observations,"v2_selected_not_active")?;
    let req2=RelianceRequest{selection_pin:Some(selection_pin),..req2};
    let (p2,b2)=add(&mut attempts,"activate_v2",a.submit_reliance(&session.secret,&scope,RelianceCommand::Activate,&req2)?)?.ok_or_else(missing)?;
    observe(&mut a,&session.secret,ReleaseVersion::V2,None,at,&mut observations,"v2_current")?;
    observe(&mut a,&session.secret,ReleaseVersion::V2,None,"2030-01-02T09:40:00.000Z",&mut observations,"v2_expired")?;
    let correction=CorrectionRequest{audience:Audience::Full,intent_id:&f2,receipt:&receipt2,receipt_pin:&pin2,
        predecessor_id:&id2,predecessor_pin:&rp2,disposition:Disposition::SupportedScoped,reason:"Review the corrected human basis again."};
    let corrected=a.submit_correction_for(&session.secret,&scope,ReleaseVersion::V2,&correction)?.review.ok_or_else(missing)?;
    let (id3,rp3)=identity(&corrected)?;
    observe(&mut a,&session.secret,ReleaseVersion::V2,None,at,&mut observations,"v2_review_corrected")?;
    let req3=RelianceRequest{review_id:&id3,review_pin:&rp3,reason:"Activate fresh reviewed basis.",..req2};
    let (p3,b3)=add(&mut attempts,"activate_fresh_v2",a.submit_reliance(&session.secret,&scope,RelianceCommand::Activate,&req3)?)?.ok_or_else(missing)?;
    let withdraw_old=RelianceCommand::Withdraw{activation_position:p2,basis_pin:b2};
    let old=RelianceRequest{selection_pin:None,reason:"Withdraw older corrected activation.",..req2};
    add(&mut attempts,"withdraw_old_v2",a.submit_reliance(&session.secret,&scope,withdraw_old,&old)?)?;
    observe(&mut a,&session.secret,ReleaseVersion::V2,None,at,&mut observations,"fresh_v2_survives_old_withdrawal")?;
    let withdraw=RelianceCommand::Withdraw{activation_position:p3,basis_pin:b3};
    let new=RelianceRequest{selection_pin:None,reason:"Withdraw fresh reviewed basis.",..req3};
    add(&mut attempts,"withdraw_fresh_v2",a.submit_reliance(&session.secret,&scope,withdraw,&new)?)?;
    add(&mut attempts,"withdraw_retry",a.submit_reliance(&session.secret,&scope,withdraw,&new)?)?;
    observe(&mut a,&session.secret,ReleaseVersion::V2,None,at,&mut observations,"v2_withdrawn")?;
    add(&mut attempts,"v2_reactivation_refused",a.submit_reliance(&session.secret,&scope,RelianceCommand::Activate,
        &RelianceRequest{reason:"Attempt reactivation of withdrawn basis.",..req3})?)?;
    let stale=RelianceRequest{reason:"Withdraw the superseded original activation.",..req1};
    add(&mut attempts,"withdraw_stale_v1",a.submit_reliance(&session.secret,&scope,RelianceCommand::Withdraw{activation_position:p1,basis_pin:b1},&stale)?)?;
    observe(&mut a,&session.secret,ReleaseVersion::V1,None,at,&mut observations,"v1_withdrawn")?;
    observe(&mut a,&session.secret,ReleaseVersion::V1,Some(p1),at,&mut observations,"v1_historical")?;
    observe(&mut a,&session.secret,ReleaseVersion::V2,Some(p2),at,&mut observations,"v2_historical")?;
    a.revoke_session(&session.session_id)?;
    add(&mut attempts,"revoked_withdraw_retry",a.submit_reliance(&session.secret,&scope,withdraw,&new)?)?;
    observe(&mut a,&session.secret,ReleaseVersion::V1,None,at,&mut observations,"revoked_inspection")?;
    drop(a);

    let mut a=RecipientReviewAuthority::open(protected)?;
    a.install_policy(None,&policy,&policy_pin)?;
    let session=a.issue_session(&actor,300)?;
    let review=a.submit_initial_review(&session.secret,&scope,&review1)?.review.ok_or_else(missing)?;
    let (pid,ppin)=identity(&review)?;
    let req=RelianceRequest{review_id:&pid,review_pin:&ppin,acknowledgement_pin:&protect_ack,
        reason:"Protect the never-activated exact reviewed basis.",..req1};
    let mut protect_attempts=BTreeMap::new();let mut protect_observations=BTreeMap::new();
    observe(&mut a,&session.secret,ReleaseVersion::V1,None,at,&mut protect_observations,"before_protection")?;
    let (p,_)=add(&mut protect_attempts,"protect",a.submit_reliance(&session.secret,&scope,RelianceCommand::Protect,&req)?)?.ok_or_else(missing)?;
    drop(a);let mut a=RecipientReviewAuthority::open(protected)?;
    add(&mut protect_attempts,"protect_retry",a.submit_reliance(&session.secret,&scope,RelianceCommand::Protect,&req)?)?;
    add(&mut protect_attempts,"protected_activation_refused",a.submit_reliance(&session.secret,&scope,RelianceCommand::Activate,&req)?)?;
    observe(&mut a,&session.secret,ReleaseVersion::V1,None,at,&mut protect_observations,"protected")?;
    observe(&mut a,&session.secret,ReleaseVersion::V1,Some(p-1),at,&mut protect_observations,"before_protection_historical")?;
    success(obj([
        ("schema",text("syneqis-n10-reliance-witness/v1")),
        ("attempts",Value::Object(attempts)),("observations",Value::Object(observations)),
        ("supersession",selection_value),
        ("protect_attempts",Value::Object(protect_attempts)),("protect_observations",Value::Object(protect_observations)),
        ("native_partner_assessment",text("NOT_ASSESSED")),
    ]))
}
