//! Installed owner-side two-version release witness. It uses the actual
//! native source store and the original N03/N06 publication route.
use super::*;
use syneqis_identity::local::admission::EvidenceInput;
use syneqis_release::{ReleasePredecessor,Plan,CUT_PIN,CORRECTED_CUT_PIN};

fn directory(path:&Path)->Outcome<()>{
    fs::create_dir(path).map_err(|_|fault(FaultCode::Io))
}
fn arg(p:&Path)->Outcome<String>{
    p.to_str().map(str::to_owned).ok_or_else(||fault(FaultCode::BadArguments))
}
pub(super) fn correct(out:&Path,target:&Path)->Outcome<Vec<u8>>{
    let reply=super::super::fixture::correct_t04(&[
        "--db".into(),arg(&out.join("source.sqlite3"))?,
        "--predecessor".into(),arg(&out.join("source-cut.json"))?,
        "--predecessor-sha256".into(),CUT_PIN.into(),
        "--snapshot".into(),arg(target)?,
    ])?;
    if reply.exit_code!=0{return Err(missing());}
    let bytes=read_input(target,65536)?;
    if RawDigest::of(&bytes)!=RawDigest::from_hex(CORRECTED_CUT_PIN)?{
        return Err(fault(FaultCode::Identity));
    }
    Ok(bytes)
}
fn publish(db:&mut LocalAuthority,users:&Operators,mission:&Mission,approved:&OutcomeRecord,
    plan:&Plan,dir:&Path,path:&Path)->Outcome<(RawDigest,Value)>
{
    let destination=dir.join("release");
    private_file(&dir.join("approved-plan.json"),plan.action_bytes())?;
    let input=approved.release_input(plan.action_bytes(),&mission.reference,&destination);
    let producer=&users.producer.secret;
    let reserve=db.release(producer,&mission.scope,Release::Reserve,&input)?;
    let reserved=release_result(&reserve,"RELEASE_RESERVED")?;
    let mut reopened=LocalAuthority::open(path)?;
    let finding=reopened.release(producer,&mission.scope,Release::Publish,&input)?;
    let publication=release_result(&finding,"RELEASE_PUBLISHED")?;
    let receipt=finding.receipt.ok_or_else(missing)?;
    drop(reopened);
    let again=db.release(producer,&mission.scope,Release::Publish,&input)?;
    if again.receipt!=Some(receipt){return Err(missing());}
    let retry=release_result(&again,"ALREADY_PUBLISHED")?;
    Ok((receipt,object([
        ("request_sha256",pin(&approved.request)),("action_sha256",pin(&approved.action)),
        ("publication_sha256",pin(&receipt)),("consume",result(&approved.consume)),
        ("reservation",reserved),("publication",publication),("retry",retry),
        ("history",object([("sequence",Value::Integer(approved.consume.sequence.ok_or_else(missing)?)),
            ("tip",pin(&approved.consume.entry_digest.ok_or_else(missing)?))])),
    ])))
}
pub(super) fn run(args:&[String])->Outcome<CliReply>{
    let flags=flag_values(args,&["--out"])?;
    let out=Path::new(flags["--out"]);
    let (mut db,path)=open_store(out)?;
    let users=Operators::issue(&mut db)?;
    let human=db.issue_session(&OperatorId::parse("human")?,300)?;
    let scope=scope()?;
    let work=(||->Outcome<CliReply>{
        let (original,plan)=fixture_plan(out,&scope)?;
        let mut mission=prepare_named(&mut db,&users,&original,RawDigest::of(&original),scope.clone(),
            ("local-versioned-release-review","source-cut","Review original and corrected synthetic source releases"))?;
        let v1=out.join("v1");let v2=out.join("v2");
        directory(&v1)?;directory(&v2)?;
        let approved=approve_case(&mut db,&users,&human,&mission,"release-v1-approved",plan.action_bytes(),false,&path)?;
        let (publication,first)=publish(&mut db,&users,&mission,&approved,&plan,&v1,&path)?;
        let prior=ReleasePredecessor{request:approved.request,action:approved.action,publication};
        let corrected=correct(out,&out.join("corrected-source-cut.json"))?;
        // A restart reads back the same newly stored native source revision.
        let retry=correct(out,&out.join("corrected-source-retry.json"))?;
        if retry!=corrected{return Err(fault(FaultCode::Identity));}
        let plan2=syneqis_release::prepare_corrected_fixture(&scope,&corrected,&prior)?;
        if plan.action_bytes()==plan2.action_bytes(){return Err(fault(FaultCode::Identity));}

        mission.reference=scope.record_ref("EVIDENCE","source-cut","02",&super::super::limits())?;
        mission.evidence_pin=RawDigest::of(&corrected);
        let evidence=EvidenceInput{mission:&mission.id,reference:&mission.reference,
            payload:&corrected,digest:&mission.evidence_pin};
        if db.attach_evidence(&users.producer.secret,&scope,&evidence)?.digest.is_none(){return Err(missing());}
        let producer=&users.producer.secret;
        let destination=v2.join("release");

        // The original approval cannot authorize the corrected plan.
        let hash=RawDigest::of(plan2.action_bytes());
        let stale=approved.release_input(plan2.action_bytes(),&mission.reference,&destination);
        let stale=ReleaseInput{action:Action{digest:&hash,..stale.action},..stale};
        let wrong_version=release_result(&db.release(producer,&scope,Release::Reserve,&stale)?,"ACTION_NOT_PROPOSED")?;

        // A fresh approval cannot substitute a nonexistent predecessor receipt.
        let wrong_prior=ReleasePredecessor{publication:RawDigest::of(b"not a retained publication"),..prior};
        let invalid=syneqis_release::prepare_corrected_fixture(&scope,&corrected,&wrong_prior)?;
        let invalid_approval=approve_case(&mut db,&users,&human,&mission,"release-v2-wrong-predecessor",
            invalid.action_bytes(),false,&path)?;
        let invalid_input=invalid_approval.release_input(invalid.action_bytes(),&mission.reference,&destination);
        let wrong_predecessor=release_result(&db.release(producer,&scope,Release::Reserve,&invalid_input)?,
            "PREDECESSOR_PUBLICATION_MISMATCH")?;
        if destination.exists(){return Err(missing());}
        let approved2=approve_case(&mut db,&users,&human,&mission,"release-v2-approved",plan2.action_bytes(),false,&path)?;
        let input=approved2.release_input(plan2.action_bytes(),&mission.reference,&destination);
        // Missing historical files must not be silently regenerated.
        let old=v1.join("release");
        let saved=v1.join("retained-release");
        fs::rename(&old,&saved).map_err(|_|fault(FaultCode::Io))?;
        let refused=db.release(producer,&scope,Release::Reserve,&input);
        fs::rename(&saved,&old).map_err(|_|fault(FaultCode::Io))?;
        let missing_predecessor=release_result(&refused?,"PREDECESSOR_PUBLICATION_MISMATCH")?;
        if destination.exists(){return Err(missing());}
        let (publication2,second)=publish(&mut db,&users,&mission,&approved2,&plan2,&v2,&path)?;
        if publication==publication2 || !plan.confirm_local(&old)? {return Err(missing());}
        let duplicate=out.join("duplicate");directory(&duplicate)?;
        let duplicate_approval=approve_case(&mut db,&users,&human,&mission,"release-v2-duplicate",
            plan2.action_bytes(),false,&path)?;
        let duplicate_path=duplicate.join("release");
        let duplicate_input=duplicate_approval.release_input(plan2.action_bytes(),&mission.reference,&duplicate_path);
        let duplicate=release_result(&db.release(producer,&scope,Release::Reserve,&duplicate_input)?,"SUCCESSOR_ALREADY_RESERVED")?;
        if duplicate_path.exists(){return Err(missing());}
        success(object([
            ("schema",text("syneqis-n10-versioned-release-witness/v1")),
            ("database",text(DATABASE)),("v1",first),("v2",second),
            ("source_cut_v1",pin(&RawDigest::of(&original))),
            ("source_cut_v2",pin(&RawDigest::of(&corrected))),
            ("terminal_history",object([("sequence",Value::Integer(duplicate_approval.consume.sequence.ok_or_else(missing)?)),
                ("tip",pin(&duplicate_approval.consume.entry_digest.ok_or_else(missing)?))])),
            ("controls",object([("old_approval",wrong_version),("wrong_predecessor",wrong_predecessor),
                ("missing_predecessor",missing_predecessor),("duplicate_successor",duplicate)])),
            ("recipient_supersession",text("NOT_IMPLEMENTED")),
            ("new_execution",Value::Bool(false)),
        ]))
    })();
    users.revoke(&mut db)?;
    db.revoke_session(&human.session_id)?;
    work
}
