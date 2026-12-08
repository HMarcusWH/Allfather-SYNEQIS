//! Installed N10 correction witness over already admitted and reviewed
//! fixture evidence. Every correction uses the native current-authority API.
use super::{database_sidecars,distinct_paths,fault,flag_values,limits,read_input,success};
use super::recipient_review_demo::{add,receipt,review_db};
use std::collections::BTreeMap;
use std::path::Path;
use syneqis_identity::local::recipient_review::{
    fixture_scope,Audience,Disposition,RecipientReviewAuthority,CorrectionRequest,
};
use syneqis_identity::local::SessionSecret;
use syneqis_kernel::{OperatorId,RawDigest,WorkspaceId};
use syneqis_recipient::governed_review::intent_id;
use syneqis_wire::{Api43BE90E95A9E,ApiC3938B54D1E7,CliReply,Digest,DigestProfile,
    FaultCode,FromCheckedWire,Outcome,Review,Value,WireRead,WireV1};

fn identity(review:&Review)->Outcome<(String,Digest)> {
    let value=WireV1::parse_strict(review.canonical_wire_bytes(),&limits())?;
    let Value::Object(map)=value else{return Err(fault(FaultCode::Shape));};
    let Some(Value::Text(id))=map.get("review_id") else{return Err(fault(FaultCode::Shape));};
    Ok((id.clone(),WireV1::digest_checked_wire(review)))
}
fn predecessor(path:&Path,pin:&str)->Outcome<(String,Digest)> {
    let review=Review::try_from_wire(&read_input(path,limits().object_bytes)?,&limits())?;
    let (id,actual)=identity(&review)?;
    if actual.sha256!=*RawDigest::from_hex(pin)?.as_bytes(){return Err(fault(FaultCode::Identity));}
    Ok((id,actual))
}

pub(super) fn run(args:&[String])->Outcome<CliReply> {
    let flags=flag_values(args,&["--db","--pending-db","--full-receipt","--full-sha256",
        "--limited-receipt","--limited-sha256","--pending-receipt","--pending-sha256",
        "--full-prior","--full-prior-sha256","--limited-prior","--limited-prior-sha256",
        "--pending-prior","--pending-prior-sha256","--policy","--policy-sha256"])?;
    let inbox=Path::new(flags["--db"]);
    let pending=Path::new(flags["--pending-db"]);
    let inputs=["--full-receipt","--limited-receipt","--pending-receipt",
        "--full-prior","--limited-prior","--pending-prior","--policy"].map(|k|Path::new(flags[k]));
    let databases=[inbox.to_path_buf(),pending.to_path_buf(),review_db(inbox)?,review_db(pending)?];
    let mut files=databases.to_vec();
    for db in &databases {files.extend(database_sidecars(db));}
    let mut guarded:Vec<&Path>=files.iter().map(|p|p.as_path()).collect();
    guarded.extend(inputs);
    distinct_paths(&guarded)?;
    let (full,full_pin)=receipt(inputs[0],flags["--full-sha256"])?;
    let (limited,limited_pin)=receipt(inputs[1],flags["--limited-sha256"])?;
    let (untrusted,untrusted_pin)=receipt(inputs[2],flags["--pending-sha256"])?;
    let (root_id,root_pin)=predecessor(inputs[3],flags["--full-prior-sha256"])?;
    let (limited_root_id,limited_root_pin)=predecessor(inputs[4],flags["--limited-prior-sha256"])?;
    let (pending_root_id,pending_root_pin)=predecessor(inputs[5],flags["--pending-prior-sha256"])?;
    let policy=read_input(inputs[6],limits().object_bytes)?;
    let policy_pin=RawDigest::from_hex(flags["--policy-sha256"])?;
    let scope=fixture_scope()?;
    let full_actor=OperatorId::parse("full-reviewer")?;
    let limited_actor=OperatorId::parse("limited-reviewer")?;
    let full_id=intent_id(Audience::Full)?;
    let limited_id=intent_id(Audience::Limited)?;
    let request=CorrectionRequest{audience:Audience::Full,intent_id:&full_id,
        receipt:&full,receipt_pin:&full_pin,predecessor_id:&root_id,predecessor_pin:&root_pin,
        disposition:Disposition::Gap,reason:"Correct the original human disposition."};
    let limited_request=CorrectionRequest{audience:Audience::Limited,intent_id:&limited_id,
        receipt:&limited,receipt_pin:&limited_pin,predecessor_id:&limited_root_id,predecessor_pin:&limited_root_pin,
        disposition:Disposition::ReviewRequired,reason:"Retain the limited coverage gap."};
    let mut cases=BTreeMap::new();
    let mut authority=RecipientReviewAuthority::open(inbox)?;
    let prior_session=authority.issue_session(&limited_actor,300)?;
    add(&mut cases,"initial_only_permission",authority.submit_correction(&prior_session.secret,&scope,&limited_request)?)?;
    authority.install_policy(Some(2),&policy,&policy_pin)?;
    add(&mut cases,"superseded_session",authority.submit_correction(&prior_session.secret,&scope,&limited_request)?)?;
    let full_session=authority.issue_session(&full_actor,300)?;
    let limited_session=authority.issue_session(&limited_actor,300)?;
    let other=authority.issue_session(&OperatorId::parse("other-full-reviewer")?,300)?;
    let unassigned=authority.issue_session(&OperatorId::parse("no-reviewer")?,300)?;
    let revoked=authority.issue_session(&full_actor,300)?;
    authority.revoke_session(&revoked.session_id)?;
    add(&mut cases,"wrong_secret",authority.submit_correction(&SessionSecret::from_bytes([0;32]),&scope,&request)?)?;
    add(&mut cases,"unassigned",authority.submit_correction(&unassigned.secret,&scope,&request)?)?;
    add(&mut cases,"full_to_limited",authority.submit_correction(&full_session.secret,&scope,&limited_request)?)?;
    add(&mut cases,"limited_to_full",authority.submit_correction(&limited_session.secret,&scope,&request)?)?;
    let mut foreign=scope.clone();foreign.workspace=Some(WorkspaceId::parse("foreign-workspace")?);
    add(&mut cases,"wrong_workspace",authority.submit_correction(&full_session.secret,&foreign,&request)?)?;
    add(&mut cases,"revoked",authority.submit_correction(&revoked.secret,&scope,&request)?)?;
    add(&mut cases,"wrong_intent",authority.submit_correction(&full_session.secret,&scope,
        &CorrectionRequest{intent_id:&limited_id,..request})?)?;
    let wrong=Digest{profile:DigestProfile::Wire,sha256:[0;32]};
    add(&mut cases,"wrong_receipt_pin",authority.submit_correction(&full_session.secret,&scope,
        &CorrectionRequest{receipt_pin:&wrong,..request})?)?;
    add(&mut cases,"substituted_receipt",authority.submit_correction(&full_session.secret,&scope,
        &CorrectionRequest{receipt:&limited,receipt_pin:&limited_pin,..request})?)?;
    add(&mut cases,"foreign_predecessor",authority.submit_correction(&full_session.secret,&scope,
        &CorrectionRequest{predecessor_id:&limited_root_id,predecessor_pin:&limited_root_pin,..request})?)?;
    add(&mut cases,"wrong_predecessor_pin",authority.submit_correction(&full_session.secret,&scope,
        &CorrectionRequest{predecessor_pin:&wrong,..request})?)?;
    add(&mut cases,"limited_promotion",authority.submit_correction(&limited_session.secret,&scope,
        &CorrectionRequest{disposition:Disposition::SupportedScoped,..limited_request})?)?;

    // Different competing dispositions from the same head. Both actors
    // have current authority; uniqueness and the writer lock select one.
    let alternative=CorrectionRequest{disposition:Disposition::ReviewRequired,
        reason:"Competing correction of the same predecessor.",..request};
    let (first,second)=std::thread::scope(|threads|->Outcome<_>{
        let a=threads.spawn(||{
            let mut store=RecipientReviewAuthority::open(inbox)?;
            store.submit_correction(&full_session.secret,&scope,&request)
        });
        let b=threads.spawn(||{
            let mut store=RecipientReviewAuthority::open(inbox)?;
            store.submit_correction(&other.secret,&scope,&alternative)
        });
        Ok((a.join().map_err(|_|fault(FaultCode::Storage))??,
            b.join().map_err(|_|fault(FaultCode::Storage))??))
    })?;
    let (winner,winning_secret,winning_request)=match (first.review.as_ref(),second.review.as_ref()) {
        (Some(review),None) if first.result=="CREATED"&&second.result=="CORRECTION_CONFLICT"=>
            (review,&full_session.secret,request),
        (None,Some(review)) if second.result=="CREATED"&&first.result=="CORRECTION_CONFLICT"=>
            (review,&other.secret,alternative),
        _=>return Err(fault(FaultCode::Conflict)),
    };
    let (successor_id,successor_pin)=identity(winner)?;
    add(&mut cases,"race_a",first)?;
    add(&mut cases,"race_b",second)?;
    let next=CorrectionRequest{predecessor_id:&successor_id,predecessor_pin:&successor_pin,
        disposition:Disposition::Gap,reason:"Second correction in the same lineage.",..request};
    add(&mut cases,"second_created",authority.submit_correction(&full_session.secret,&scope,&next)?)?;
    add(&mut cases,"limited_created",authority.submit_correction(&limited_session.secret,&scope,&limited_request)?)?;
    drop(authority);
    let mut authority=RecipientReviewAuthority::open(inbox)?;
    add(&mut cases,"restart_retry",authority.submit_correction(&full_session.secret,&scope,&next)?)?;
    add(&mut cases,"old_exact_retry",authority.submit_correction(winning_secret,&scope,&winning_request)?)?;
    add(&mut cases,"old_changed",authority.submit_correction(&full_session.secret,&scope,
        &CorrectionRequest{reason:"A new request against a non-head review.",..request})?)?;

    let mut pending_authority=RecipientReviewAuthority::open(pending)?;
    pending_authority.install_policy(Some(1),&policy,&policy_pin)?;
    let pending_session=pending_authority.issue_session(&full_actor,300)?;
    let pending_request=CorrectionRequest{receipt:&untrusted,receipt_pin:&untrusted_pin,
        predecessor_id:&pending_root_id,predecessor_pin:&pending_root_pin,
        disposition:Disposition::Gap,reason:"Origin trust is still unverified.",..request};
    add(&mut cases,"untrusted_promotion",pending_authority.submit_correction(&pending_session.secret,&scope,
        &CorrectionRequest{disposition:Disposition::SupportedScoped,..pending_request})?)?;
    add(&mut cases,"pending_created",pending_authority.submit_correction(&pending_session.secret,&scope,&pending_request)?)?;
    add(&mut cases,"pending_retry",pending_authority.submit_correction(&pending_session.secret,&scope,&pending_request)?)?;
    success(Value::Object(BTreeMap::from([
        ("schema".to_owned(),Value::Text("syneqis-n10-correction-witness/v1".to_owned())),
        ("cases".to_owned(),Value::Object(cases)),
        ("current_reliance".to_owned(),Value::Text("UNKNOWN".to_owned())),
        ("native_partner_assessment".to_owned(),Value::Text("NOT_ASSESSED".to_owned())),
    ])))
}
