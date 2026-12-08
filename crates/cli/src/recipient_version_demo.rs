//! Installed synthetic recipient v1/v2 and explicit supersession witness.
//! No external actor, transport, assessment or positive reliance is admitted.
use super::{database_sidecars,distinct_paths,fault,flag_values,limits,read_input,success};
use super::recipient_review_demo::{add,receipt,review_db};
use std::collections::BTreeMap;
use std::path::Path;
use syneqis_identity::local::recipient_review::{
    fixture_scope,Audience,Disposition,RecipientReviewAuthority,ReviewRequest,CorrectionRequest,
    ReleaseVersion,VersionHead,SupersessionRequest,SupersessionFinding,
};
use syneqis_identity::local::SessionSecret;
use syneqis_kernel::{OperatorId,RawDigest};
use syneqis_recipient::governed_review::intent_id_for;
use syneqis_wire::{Api43BE90E95A9E,ApiC3938B54D1E7,CliReply,Digest,DigestProfile,
    FaultCode,FromCheckedWire,Outcome,Review,Value,WireRead,WireV1};

fn identity(review:&Review)->Outcome<(String,Digest)>{
    let value=WireV1::parse_strict(review.canonical_wire_bytes(),&limits())?;
    let Value::Object(map)=value else{return Err(fault(FaultCode::Shape));};
    let Some(Value::Text(id))=map.get("review_id") else{return Err(fault(FaultCode::Shape));};
    Ok((id.clone(),WireV1::digest_checked_wire(review)))
}
fn text(s:&str)->Value{Value::Text(s.to_owned())}
fn add_sup(cases:&mut BTreeMap<String,Value>,name:&str,f:SupersessionFinding)->Outcome<()>{
    let event=match f.event {Some(bytes)=>WireV1::parse_strict(&bytes,&limits())?,None=>Value::Null};
    let value=Value::Object(BTreeMap::from([
        ("authority_position".into(),Value::Integer(f.authority.position)),
        ("actor".into(),f.authority.actor.as_deref().map(text).unwrap_or(Value::Null)),
        ("permission".into(),text(&f.authority.permission)),("authority_reason".into(),text(&f.authority.reason)),
        ("result".into(),text(&f.result)),("event".into(),event),
        ("original_authority_position".into(),f.original_authority_position.map(Value::Integer).unwrap_or(Value::Null)),
    ]));
    if cases.insert(name.to_owned(),value).is_some(){return Err(fault(FaultCode::Conflict));}
    Ok(())
}
fn copy_review(f:&syneqis_identity::local::recipient_review::ReviewFinding)->Outcome<Review>{
    Review::try_from_wire(f.review.as_ref().ok_or_else(||fault(FaultCode::MissingPrerequisite))?.canonical_wire_bytes(),&limits())
}
pub(super) fn run(args:&[String])->Outcome<CliReply>{
    let flags=flag_values(args,&["--db","--pending-db","--v1-full","--v1-full-sha256","--v1-limited","--v1-limited-sha256",
        "--v2-full","--v2-full-sha256","--v2-limited","--v2-limited-sha256","--v2-untrusted","--v2-untrusted-sha256",
        "--policy","--policy-sha256","--next-policy","--next-policy-sha256"])?;
    let inbox=Path::new(flags["--db"]);let pending=Path::new(flags["--pending-db"]);
    let inputs=["--v1-full","--v1-limited","--v2-full","--v2-limited","--v2-untrusted","--policy","--next-policy"].map(|k|Path::new(flags[k]));
    let databases=[inbox.to_path_buf(),pending.to_path_buf(),review_db(inbox)?,review_db(pending)?];
    let mut files=databases.to_vec();for db in &databases{files.extend(database_sidecars(db));}
    let mut guarded:Vec<&Path>=files.iter().map(|p|p.as_path()).collect();guarded.extend(inputs);distinct_paths(&guarded)?;
    let (full1,pin1)=receipt(inputs[0],flags["--v1-full-sha256"])?;
    let (limited1,lpin1)=receipt(inputs[1],flags["--v1-limited-sha256"])?;
    let (full2,pin2)=receipt(inputs[2],flags["--v2-full-sha256"])?;
    let (limited2,lpin2)=receipt(inputs[3],flags["--v2-limited-sha256"])?;
    let (untrusted,upin)=receipt(inputs[4],flags["--v2-untrusted-sha256"])?;
    let policy=read_input(inputs[5],limits().object_bytes)?;
    let next=read_input(inputs[6],limits().object_bytes)?;
    let policy_pin=RawDigest::from_hex(flags["--policy-sha256"])?;
    let next_pin=RawDigest::from_hex(flags["--next-policy-sha256"])?;
    let scope=fixture_scope()?;
    let full_actor=OperatorId::parse("full-reviewer")?;
    let limited_actor=OperatorId::parse("limited-reviewer")?;
    let f1=intent_id_for(Audience::Full,ReleaseVersion::V1)?;let f2=intent_id_for(Audience::Full,ReleaseVersion::V2)?;
    let l1=intent_id_for(Audience::Limited,ReleaseVersion::V1)?;let l2=intent_id_for(Audience::Limited,ReleaseVersion::V2)?;
    let req1=ReviewRequest{audience:Audience::Full,intent_id:&f1,receipt:&full1,receipt_pin:&pin1,
        disposition:Disposition::SupportedScoped,reason:"Review the original source version."};
    let req2=ReviewRequest{intent_id:&f2,receipt:&full2,receipt_pin:&pin2,reason:"Review the corrected source version.",..req1};
    let lim1=ReviewRequest{audience:Audience::Limited,intent_id:&l1,receipt:&limited1,receipt_pin:&lpin1,
        disposition:Disposition::Gap,reason:"Original limited coverage."};
    let lim2=ReviewRequest{intent_id:&l2,receipt:&limited2,receipt_pin:&lpin2,reason:"Corrected limited coverage remains incomplete.",..lim1};
    let mut reviews=BTreeMap::new();let mut supersessions=BTreeMap::new();
    let mut a=RecipientReviewAuthority::open(inbox)?;
    a.install_policy(None,&policy,&policy_pin)?;
    let first=a.issue_session(&full_actor,300)?;
    let first_limited=a.issue_session(&limited_actor,300)?;
    let root=a.submit_initial_review(&first.secret,&scope,&req1)?;
    let (root_id,root_pin)=identity(&copy_review(&root)?)?;
    add(&mut reviews,"v1_full",root)?;
    let root=a.submit_initial_review(&first_limited.secret,&scope,&lim1)?;
    let (lroot_id,lroot_pin)=identity(&copy_review(&root)?)?;
    add(&mut reviews,"v1_limited",root)?;
    let wrong=Digest{profile:DigestProfile::Wire,sha256:[0;32]};
    let initial=SupersessionRequest{audience:Audience::Full,
        predecessor:VersionHead{intent_id:&f1,receipt:&full1,receipt_pin:&pin1,review_id:&root_id,review_pin:&root_pin},
        successor:VersionHead{intent_id:&f2,receipt:&full2,receipt_pin:&pin2,review_id:"not-yet-reviewed",review_pin:&wrong},
        reason:"Select the explicitly corrected source version."};
    add_sup(&mut supersessions,"review_only",a.submit_supersession(&first.secret,&scope,&initial)?)?;
    a.install_policy(Some(1),&next,&next_pin)?;
    add_sup(&mut supersessions,"superseded_session",a.submit_supersession(&first.secret,&scope,&initial)?)?;
    let full=a.issue_session(&full_actor,300)?;let limited=a.issue_session(&limited_actor,300)?;
    add_sup(&mut supersessions,"missing_v2_review",a.submit_supersession(&full.secret,&scope,&initial)?)?;
    add(&mut reviews,"v1_route_rejects_v2",a.submit_initial_review(&full.secret,&scope,&req2)?)?;
    add(&mut reviews,"v2_route_rejects_v1_receipt",a.submit_initial_review_for(&full.secret,&scope,ReleaseVersion::V2,
        &ReviewRequest{receipt:&full1,receipt_pin:&pin1,..req2})?)?;
    add(&mut reviews,"v2_cross_audience",a.submit_initial_review_for(&full.secret,&scope,ReleaseVersion::V2,&lim2)?)?;
    add(&mut reviews,"v2_limited_promotion",a.submit_initial_review_for(&limited.secret,&scope,ReleaseVersion::V2,
        &ReviewRequest{disposition:Disposition::SupportedScoped,..lim2})?)?;
    let created=a.submit_initial_review_for(&full.secret,&scope,ReleaseVersion::V2,&req2)?;
    let (v2_id,v2_pin)=identity(&copy_review(&created)?)?;
    add(&mut reviews,"v2_full",created)?;
    let created=a.submit_initial_review_for(&limited.secret,&scope,ReleaseVersion::V2,&lim2)?;
    let (lv2_id,lv2_pin)=identity(&copy_review(&created)?)?;
    add(&mut reviews,"v2_limited",created)?;
    add(&mut reviews,"v2_retry",a.submit_initial_review_for(&full.secret,&scope,ReleaseVersion::V2,&req2)?)?;

    // Correct both review lineages separately. The source-version event
    // must bind the current head of each, never a merely matching receipt.
    let correction1=CorrectionRequest{audience:Audience::Full,intent_id:&f1,receipt:&full1,receipt_pin:&pin1,
        predecessor_id:&root_id,predecessor_pin:&root_pin,disposition:Disposition::Gap,reason:"Correct original human disposition."};
    let c1=a.submit_correction(&full.secret,&scope,&correction1)?;
    let (head1,hpin1)=identity(&copy_review(&c1)?)?;
    add(&mut reviews,"v1_correction",c1)?;
    let correction2=CorrectionRequest{intent_id:&f2,receipt:&full2,receipt_pin:&pin2,
        predecessor_id:&v2_id,predecessor_pin:&v2_pin,reason:"Correct v2 human disposition.",..correction1};
    add(&mut reviews,"cross_version_correction",a.submit_correction_for(&full.secret,&scope,ReleaseVersion::V2,
        &CorrectionRequest{predecessor_id:&root_id,predecessor_pin:&root_pin,..correction2})?)?;
    let c2=a.submit_correction_for(&full.secret,&scope,ReleaseVersion::V2,&correction2)?;
    let (head2,hpin2)=identity(&copy_review(&c2)?)?;
    add(&mut reviews,"v2_correction",c2)?;
    let request=SupersessionRequest{
        predecessor:VersionHead{review_id:&head1,review_pin:&hpin1,..initial.predecessor},
        successor:VersionHead{review_id:&head2,review_pin:&hpin2,..initial.successor},..initial};
    let limited_request=SupersessionRequest{audience:Audience::Limited,
        predecessor:VersionHead{intent_id:&l1,receipt:&limited1,receipt_pin:&lpin1,review_id:&lroot_id,review_pin:&lroot_pin},
        successor:VersionHead{intent_id:&l2,receipt:&limited2,receipt_pin:&lpin2,review_id:&lv2_id,review_pin:&lv2_pin},
        reason:"Select the corrected limited source; coverage remains incomplete."};
    add_sup(&mut supersessions,"wrong_secret",a.submit_supersession(&SessionSecret::from_bytes([0;32]),&scope,&request)?)?;
    add_sup(&mut supersessions,"cross_audience",a.submit_supersession(&limited.secret,&scope,&request)?)?;
    add_sup(&mut supersessions,"reverse",a.submit_supersession(&full.secret,&scope,&SupersessionRequest{predecessor:request.successor,successor:request.predecessor,..request})?)?;
    add_sup(&mut supersessions,"cross_audience_intent",a.submit_supersession(&full.secret,&scope,&SupersessionRequest{successor:limited_request.successor,..request})?)?;
    add_sup(&mut supersessions,"wrong_receipt_pin",a.submit_supersession(&full.secret,&scope,&SupersessionRequest{
        successor:VersionHead{receipt_pin:&wrong,..request.successor},..request})?)?;
    add_sup(&mut supersessions,"stale_review_head",a.submit_supersession(&full.secret,&scope,&SupersessionRequest{predecessor:initial.predecessor,..request})?)?;
    add_sup(&mut supersessions,"wrong_review_pin",a.submit_supersession(&full.secret,&scope,&SupersessionRequest{
        successor:VersionHead{review_pin:&wrong,..request.successor},..request})?)?;
    let (one,two)=std::thread::scope(|threads|->Outcome<_>{
        let x=threads.spawn(||{let mut b=RecipientReviewAuthority::open(inbox)?;b.submit_supersession(&full.secret,&scope,&request)});
        let y=threads.spawn(||{let mut b=RecipientReviewAuthority::open(inbox)?;b.submit_supersession(&full.secret,&scope,&request)});
        Ok((x.join().map_err(|_|fault(FaultCode::Storage))??,y.join().map_err(|_|fault(FaultCode::Storage))??))
    })?;
    if one.event.is_none()||one.event!=two.event{return Err(fault(FaultCode::Conflict));}
    add_sup(&mut supersessions,"race_a",one)?;add_sup(&mut supersessions,"race_b",two)?;
    add_sup(&mut supersessions,"limited_created",a.submit_supersession(&limited.secret,&scope,&limited_request)?)?;
    drop(a);let mut a=RecipientReviewAuthority::open(inbox)?;
    add_sup(&mut supersessions,"restart_retry",a.submit_supersession(&full.secret,&scope,&request)?)?;
    add_sup(&mut supersessions,"changed_reason",a.submit_supersession(&full.secret,&scope,&SupersessionRequest{reason:"A conflicting supersession request.",..request})?)?;
    ok_revoke(&mut a,&full.session_id)?;
    add_sup(&mut supersessions,"revoked_retry",a.submit_supersession(&full.secret,&scope,&request)?)?;

    // Separate actual inbox with untrusted v2. Both versions can receive
    // human reviews, but unverified origin cannot select a new version.
    let mut a=RecipientReviewAuthority::open(pending)?;
    a.install_policy(None,&next,&next_pin)?;
    let actor=a.issue_session(&full_actor,300)?;
    let prior=a.submit_initial_review(&actor.secret,&scope,&req1)?;
    let (pending_prior_id,pending_prior_pin)=identity(&copy_review(&prior)?)?;
    add(&mut reviews,"pending_v1",prior)?;
    let pending_request=ReviewRequest{receipt:&untrusted,receipt_pin:&upin,disposition:Disposition::ReviewRequired,
        reason:"Untrusted corrected evidence needs review.",..req2};
    let successor=a.submit_initial_review_for(&actor.secret,&scope,ReleaseVersion::V2,&pending_request)?;
    let (pending_id,pending_pin)=identity(&copy_review(&successor)?)?;
    add(&mut reviews,"pending_v2",successor)?;
    let offered=SupersessionRequest{
        predecessor:VersionHead{review_id:&pending_prior_id,review_pin:&pending_prior_pin,..initial.predecessor},
        successor:VersionHead{receipt:&untrusted,receipt_pin:&upin,review_id:&pending_id,review_pin:&pending_pin,..initial.successor},..initial};
    add_sup(&mut supersessions,"untrusted_successor",a.submit_supersession(&actor.secret,&scope,&offered)?)?;
    success(Value::Object(BTreeMap::from([
        ("schema".into(),text("syneqis-n10-versioned-recipient-witness/v1")),
        ("reviews".into(),Value::Object(reviews)),("supersessions".into(),Value::Object(supersessions)),
        ("current_reliance".into(),text("UNKNOWN")),("native_partner_assessment".into(),text("NOT_ASSESSED")),
    ])))
}
fn ok_revoke(a:&mut RecipientReviewAuthority,session:&str)->Outcome<()>{a.revoke_session(session)}
