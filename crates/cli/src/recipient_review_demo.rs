//! Installed, synthetic N10 recipient review witness. The trusted local
//! owner provisions the two explicitly pinned example policies. Session
//! secrets remain in memory; no live actor or native partner is represented.
use super::{database_sidecars,distinct_paths,fault,flag_values,limits,read_input,success};
use std::collections::BTreeMap;
use std::path::{Path,PathBuf};
use syneqis_identity::local::recipient_review::{
    fixture_scope,Audience,Disposition,RecipientReviewAuthority,ReviewFinding,ReviewRequest,
};
use syneqis_identity::local::SessionSecret;
use syneqis_kernel::{OperatorId,RawDigest,SourceSystemId,TenantId,WorkspaceId};
use syneqis_recipient::governed_review::intent_id;
use syneqis_recipient::RecipientV1;
use syneqis_wire::{Api43BE90E95A9E,ApiC3938B54D1E7,CliReply,Digest,DigestProfile,
    FaultCode,FromCheckedWire,NativeRef,Outcome,Receipt,Value,WireRead,WireV1};

fn text(s:&str)->Value {Value::Text(s.to_owned())}
fn finding(f:ReviewFinding)->Outcome<Value> {
    let review=match f.review {Some(r)=>WireV1::parse_strict(r.canonical_wire_bytes(),&limits())?,None=>Value::Null};
    Ok(Value::Object(BTreeMap::from([
        ("authority_position".to_owned(),Value::Integer(f.authority.position)),
        ("actor".to_owned(),f.authority.actor.as_deref().map(text).unwrap_or(Value::Null)),
        ("permission".to_owned(),text(&f.authority.permission)),
        ("authority_reason".to_owned(),text(&f.authority.reason)),
        ("result".to_owned(),text(&f.result)),
        ("original_authority_position".to_owned(),f.original_authority_position.map(Value::Integer).unwrap_or(Value::Null)),
        ("review".to_owned(),review),
    ])))
}
pub(super) fn receipt(path:&Path,pin:&str)->Outcome<(Receipt,Digest)> {
    let receipt=Receipt::try_from_wire(&read_input(path,limits().object_bytes)?,&limits())?;
    let actual=WireV1::digest_checked_wire(&receipt);
    if actual.sha256!=*RawDigest::from_hex(pin)?.as_bytes(){return Err(fault(FaultCode::Identity));}
    Ok((receipt,actual))
}
pub(super) fn review_db(inbox:&Path)->Outcome<PathBuf> {
    let mut name=inbox.canonicalize().map_err(|_|fault(FaultCode::Io))?.into_os_string();
    name.push(".n10-review.sqlite3");
    Ok(PathBuf::from(name))
}
pub(super) fn add(cases:&mut BTreeMap<String,Value>,name:&str,result:ReviewFinding)->Outcome<()> {
    if cases.insert(name.to_owned(),finding(result)?).is_some(){return Err(fault(FaultCode::Conflict));}
    Ok(())
}

pub(super) fn run(args:&[String])->Outcome<CliReply> {
    let flags=flag_values(args,&["--db","--pending-db","--full-receipt","--full-sha256",
        "--limited-receipt","--limited-sha256","--pending-receipt","--pending-sha256",
        "--policy","--policy-sha256","--next-policy","--next-policy-sha256"])?;
    let inbox=Path::new(flags["--db"]);
    let pending=Path::new(flags["--pending-db"]);
    let input_paths=["--full-receipt","--limited-receipt","--pending-receipt","--policy","--next-policy"].map(|k|Path::new(flags[k]));
    let databases=[inbox.to_path_buf(),pending.to_path_buf(),review_db(inbox)?,review_db(pending)?];
    let mut files=databases.to_vec();
    for db in &databases {files.extend(database_sidecars(db));}
    let mut guarded:Vec<&Path>=files.iter().map(|p|p.as_path()).collect();
    guarded.extend(input_paths);
    distinct_paths(&guarded)?;
    let (full,full_pin)=receipt(input_paths[0],flags["--full-sha256"])?;
    let (limited,limited_pin)=receipt(input_paths[1],flags["--limited-sha256"])?;
    let (untrusted,untrusted_pin)=receipt(input_paths[2],flags["--pending-sha256"])?;
    let policy=read_input(input_paths[3],limits().object_bytes)?;
    let next_policy=read_input(input_paths[4],limits().object_bytes)?;
    let policy_pin=RawDigest::from_hex(flags["--policy-sha256"])?;
    let next_pin=RawDigest::from_hex(flags["--next-policy-sha256"])?;
    let scope=fixture_scope()?;
    let mut authority=RecipientReviewAuthority::open(inbox)?;
    authority.install_policy(None,&policy,&policy_pin)?;
    let full_actor=OperatorId::parse("full-reviewer")?;
    let limited_actor=OperatorId::parse("limited-reviewer")?;
    let other_actor=OperatorId::parse("other-full-reviewer")?;
    let full_session=authority.issue_session(&full_actor,300)?;
    let limited_session=authority.issue_session(&limited_actor,300)?;
    let other_session=authority.issue_session(&other_actor,300)?;
    let unassigned=authority.issue_session(&OperatorId::parse("no-reviewer")?,300)?;
    let revoked=authority.issue_session(&full_actor,300)?;
    authority.revoke_session(&revoked.session_id)?;
    let full_id=intent_id(Audience::Full)?;
    let limited_id=intent_id(Audience::Limited)?;
    let request=ReviewRequest{audience:Audience::Full,intent_id:&full_id,receipt:&full,
        receipt_pin:&full_pin,disposition:Disposition::SupportedScoped,reason:"Exact synthetic full-audience evidence."};
    let limited_request=ReviewRequest{audience:Audience::Limited,intent_id:&limited_id,receipt:&limited,
        receipt_pin:&limited_pin,disposition:Disposition::Gap,reason:"Two required events were withheld."};
    let mut cases=BTreeMap::new();

    add(&mut cases,"wrong_secret",authority.submit_initial_review(&SessionSecret::from_bytes([0;32]),&scope,&request)?)?;
    add(&mut cases,"unassigned",authority.submit_initial_review(&unassigned.secret,&scope,&request)?)?;
    add(&mut cases,"full_to_limited",authority.submit_initial_review(&full_session.secret,&scope,&limited_request)?)?;
    add(&mut cases,"limited_to_full",authority.submit_initial_review(&limited_session.secret,&scope,&request)?)?;
    let mut foreign=scope.clone();
    foreign.source_system=SourceSystemId::parse("foreign-source")?;
    add(&mut cases,"wrong_source",authority.submit_initial_review(&full_session.secret,&foreign,&request)?)?;
    foreign=scope.clone();foreign.tenant=TenantId::parse("foreign-tenant")?;
    add(&mut cases,"wrong_tenant",authority.submit_initial_review(&full_session.secret,&foreign,&request)?)?;
    foreign=scope.clone();foreign.workspace=Some(WorkspaceId::parse("foreign-workspace")?);
    add(&mut cases,"wrong_workspace",authority.submit_initial_review(&full_session.secret,&foreign,&request)?)?;
    add(&mut cases,"revoked",authority.submit_initial_review(&revoked.secret,&scope,&request)?)?;
    add(&mut cases,"wrong_intent",authority.submit_initial_review(&full_session.secret,&scope,
        &ReviewRequest{intent_id:&limited_id,..request})?)?;
    let wrong_pin=Digest{profile:DigestProfile::Wire,sha256:[0;32]};
    add(&mut cases,"wrong_receipt_pin",authority.submit_initial_review(&full_session.secret,&scope,
        &ReviewRequest{receipt_pin:&wrong_pin,..request})?)?;
    add(&mut cases,"substituted_receipt",authority.submit_initial_review(&full_session.secret,&scope,
        &ReviewRequest{receipt:&limited,receipt_pin:&limited_pin,..request})?)?;
    add(&mut cases,"limited_promotion",authority.submit_initial_review(&limited_session.secret,&scope,
        &ReviewRequest{disposition:Disposition::SupportedScoped,..limited_request})?)?;

    // Both concurrent calls traverse the same native authority gate and
    // immutable unique intent key. Exactly one can create the review.
    let (first,second)=std::thread::scope(|threads|->Outcome<_>{
        let a=threads.spawn(||{
            let mut store=RecipientReviewAuthority::open(inbox)?;
            store.submit_initial_review(&full_session.secret,&scope,&request)
        });
        let b=threads.spawn(||{
            let mut store=RecipientReviewAuthority::open(inbox)?;
            store.submit_initial_review(&full_session.secret,&scope,&request)
        });
        Ok((a.join().map_err(|_|fault(FaultCode::Storage))??,
            b.join().map_err(|_|fault(FaultCode::Storage))??))
    })?;
    let retained=match (first.review.as_ref(),second.review.as_ref()){
        (Some(review),Some(other)) if review.canonical_wire_bytes()==other.canonical_wire_bytes()=>
            syneqis_wire::Review::try_from_wire(review.canonical_wire_bytes(),&limits())?,
        _=>return Err(fault(FaultCode::Identity)),
    };
    add(&mut cases,"full_concurrent_a",first)?;
    add(&mut cases,"full_concurrent_b",second)?;
    add(&mut cases,"limited_created",authority.submit_initial_review(&limited_session.secret,&scope,&limited_request)?)?;

    // The historical native inbox interface still cannot write N10 reviews,
    // even with a correctly constructed typed review from the new API.
    let mut raw=RecipientV1::open_n10_audience(inbox,Audience::Full.as_str())?;
    let mut tx=raw.begin()?;
    let native=NativeRef::try_from_wire(br#"{"kind":"REQUEST","native_id":"RQ-017","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"}"#,&limits())?;
    let direct=matches!(tx.append_disposition(&retained),Err(syneqis_wire::Fault{code:FaultCode::Unsupported,..}))
        && matches!(tx.append_bound_disposition(&native,&retained),Err(syneqis_wire::Fault{code:FaultCode::Unsupported,..}));
    tx.rollback()?;
    if !direct {return Err(fault(FaultCode::Identity));}

    // Reopen without recreating the policy or sessions.
    drop(authority);
    let mut authority=RecipientReviewAuthority::open(inbox)?;
    add(&mut cases,"restart_retry",authority.submit_initial_review(&full_session.secret,&scope,&request)?)?;
    add(&mut cases,"changed_reason",authority.submit_initial_review(&full_session.secret,&scope,
        &ReviewRequest{reason:"A competing review decision.",..request})?)?;
    add(&mut cases,"other_reviewer",authority.submit_initial_review(&other_session.secret,&scope,&request)?)?;
    authority.install_policy(Some(1),&next_policy,&next_pin)?;
    add(&mut cases,"superseded_session",authority.submit_initial_review(&full_session.secret,&scope,&request)?)?;
    let new_full=authority.issue_session(&full_actor,300)?;
    let new_limited=authority.issue_session(&limited_actor,300)?;
    add(&mut cases,"permission_removed",authority.submit_initial_review(&new_full.secret,&scope,&request)?)?;
    add(&mut cases,"limited_retry_after_policy",authority.submit_initial_review(&new_limited.secret,&scope,&limited_request)?)?;

    // The other inbox holds the original untrusted full receipt and a
    // same-version conflict, not a received/acknowledged replacement.
    let mut pending_authority=RecipientReviewAuthority::open(pending)?;
    pending_authority.install_policy(None,&policy,&policy_pin)?;
    let pending_full=pending_authority.issue_session(&full_actor,300)?;
    let pending_limited=pending_authority.issue_session(&limited_actor,300)?;
    let pending_request=ReviewRequest{receipt:&untrusted,receipt_pin:&untrusted_pin,..request};
    add(&mut cases,"untrusted_promotion",pending_authority.submit_initial_review(&pending_full.secret,&scope,&pending_request)?)?;
    add(&mut cases,"missing_intake",pending_authority.submit_initial_review(&pending_limited.secret,&scope,&limited_request)?)?;
    add(&mut cases,"untrusted_review",pending_authority.submit_initial_review(&pending_full.secret,&scope,
        &ReviewRequest{disposition:Disposition::ReviewRequired,reason:"Origin trust remains unverified.",..pending_request})?)?;

    success(Value::Object(BTreeMap::from([
        ("schema".to_owned(),text("syneqis-n10-review-witness/v1")),
        ("scope".to_owned(),text("SYNTHETIC_LOCAL_ONLY")),
        ("direct_legacy_writes_refused".to_owned(),Value::Bool(direct)),
        ("cases".to_owned(),Value::Object(cases)),
        ("native_partner_assessment".to_owned(),text("NOT_ASSESSED")),
        ("current_reliance".to_owned(),text("UNKNOWN")),
    ])))
}
