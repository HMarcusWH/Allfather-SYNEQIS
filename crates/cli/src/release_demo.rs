//! Owner-private synthetic N10 demonstration. The local fixture's exact audience
//! plan is approved as a native record before a grouped file publication.
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use syneqis_identity::local::adjudication::{PinnedProposal, Recommendation};
use syneqis_identity::local::approval::{Action, Command, Finding};
use syneqis_identity::local::{IssuedSession, LocalAuthority};
use syneqis_kernel::{OperatorId, ProductScope, RawDigest, SourceSystemId, TenantId, WorkspaceId};
use syneqis_wire::{CliReply, Fault, FaultCode, Outcome, Value};
use super::adjudication_demo::{object, prepare_named, review, text, Mission, Operators};
use super::demo_authority::{open_new_at,DATABASE};
use super::{fault,flag_values,hex,read_input,success};

fn missing() -> Fault { fault(FaultCode::MissingPrerequisite) }
fn pin(value: &RawDigest) -> Value { text(&hex(value.as_bytes())) }
fn require(f: Finding, expected: &str) -> Outcome<Finding> {
    if f.reason != expected { return Err(missing()); }
    Ok(f)
}
fn scope() -> Outcome<ProductScope> {
    Ok(ProductScope { source_system: SourceSystemId::parse("fixture-source")?,
        tenant: TenantId::parse("tenant-a")?, workspace: Some(WorkspaceId::parse("lab-b")?) })
}
fn private_file(path: &Path, data: &[u8]) -> Outcome<()> {
    let mut f = OpenOptions::new().mode(0o600).write(true).create_new(true).open(path)
        .map_err(|_|fault(FaultCode::Io))?;
    f.write_all(data).and_then(|_|f.sync_all()).map_err(|_|fault(FaultCode::Io))
}
fn result(f: &Finding) -> Value {
    object([("reason",text(&f.reason)),("authority_position",Value::Integer(f.authority_position)),
        ("entry_digest",f.entry_digest.as_ref().map(pin).unwrap_or(Value::Null)),
        ("effect_digest",f.effect_digest.as_ref().map(pin).unwrap_or(Value::Null)),
        ("sequence",f.sequence.map(Value::Integer).unwrap_or(Value::Null))])
}
struct OutcomeRecord {
    request: RawDigest,
    action: RawDigest,
    consume: Finding,
    retry: Option<Finding>,
    controls: Value,
}
fn approve_case(
    db: &mut LocalAuthority, users: &Operators, human: &IssuedSession,
    mission: &Mission, name: &str, bytes: &[u8], deny: bool, path: &Path,
) -> Outcome<OutcomeRecord> {
    let reviewed=review(db,users,mission,(name,bytes,"Review both exact local audience projections."),
        Recommendation::ProceedToReview)?;
    let hash=RawDigest::of(bytes);
    let action=Action { proposal:PinnedProposal{id:&reviewed.id,digest:&reviewed.proposal_pin},
        verdict:&reviewed.verdict_pin,bytes,digest:&hash };
    let scope=&mission.scope;
    let producer=&users.producer.secret;
    let request=require(db.approval(producer,scope,Command::Request{action,ttl_seconds:180})?,
        "APPROVAL_REQUESTED")?.request_digest.ok_or_else(missing)?;
    let consume=Command::Consume{action,request:&request};
    let premature=require(db.approval(producer,scope,consume)?,"APPROVAL_REQUIRED")?;
    let foreign=ProductScope{workspace:Some(WorkspaceId::parse("lab-a")?),..scope.clone()};
    let wrong=require(db.approval(producer,&foreign,consume)?,"SCOPE_MISMATCH")?;
    let altered=b"not the approved release plan";
    let altered_pin=RawDigest::of(altered);
    let changed=db.approval(&human.secret,scope,Command::Approve {
        action:Action{bytes:altered,digest:&altered_pin,..action},request:&request})?;
    if changed.entry_digest.is_some() || changed.effect_digest.is_some() {
        return Err(missing());
    }
    let decision=if deny {Command::Deny{action,request:&request}} else {Command::Approve{action,request:&request}};
    let _decision_finding = require(db.approval(&human.secret,scope,decision)?,if deny {"DENIED"} else {"APPROVED"})?;
    let finding=require(db.approval(producer,scope,consume)?,
        if deny {"APPROVAL_DENIED"} else {"LOCAL_RECORD_WRITTEN"})?;
    let retry=if deny { None } else {
        let mut reopened=LocalAuthority::open(path)?;
        let f=require(reopened.approval(producer,scope,consume)?,"ALREADY_RECORDED")?;
        if f.entry_digest!=finding.entry_digest || f.effect_digest!=Some(hash) {
            return Err(missing());
        }
        Some(f)
    };
    Ok(OutcomeRecord{request,action:hash,consume:finding,retry,
        controls:object([("premature",result(&premature)),("wrong_workspace",result(&wrong)),
            ("substituted_action",result(&changed))])})
}

pub(super) fn run(args: &[String]) -> Outcome<CliReply> {
    if matches!(args,[flag] if flag=="--help") {
        return success(object([("command",text("release-demo")),
            ("usage",text("syneqis-cli release-demo --out NEW_DIRECTORY")),
            ("description",text("Approve two fixed audience projections of a public synthetic cut, then materialize them locally."))]));
    }
    let flags=flag_values(args,&["--out"])?;
    let out=Path::new(flags["--out"]);
    // Derive only from the compile-time synthetic policy, checking its original pin.
    if RawDigest::of(super::approval_demo::POLICY)!=RawDigest::from_hex(super::approval_demo::POLICY_PIN)? {
        return Err(fault(FaultCode::Conflict));
    }
    let policy=std::str::from_utf8(super::approval_demo::POLICY).map_err(|_|fault(FaultCode::Encoding))?
        .replace("\"demo\"","\"fixture-source\"").replace("\"synthetic\"","\"tenant-a\"")
        .replace("\"council-lab\"","\"lab-b\"");
    let policy_pin=hex(RawDigest::of(policy.as_bytes()).as_bytes());
    let (mut db,path)=open_new_at(out,policy.as_bytes(),&policy_pin)?;
    let users=Operators::issue(&mut db)?;
    let human=db.issue_session(&OperatorId::parse("human")?,300)?;
    let observer=db.issue_session(&OperatorId::parse("observer")?,300)?;
    let scope=scope()?;
    let work=(|| -> Outcome<CliReply> {
        let trace=out.join("source-trace");
        fs::create_dir(&trace).map_err(|_|fault(FaultCode::Io))?;
        let cut=out.join("source-cut.json");
        let fixture_db=out.join("source.sqlite3");
        let arg=|p:&Path| p.to_str().map(str::to_owned).ok_or_else(||fault(FaultCode::BadArguments));
        let reply=super::fixture::command(&[
            "--case".into(),"T04-foreign-workspace".into(),"--db".into(),arg(&fixture_db)?,
            "--snapshot".into(),arg(&cut)?,"--trace".into(),arg(&trace)?,
            "--release".into(),"n10-fixture".into()])?;
        if reply.exit_code!=0 { return Err(missing()); }
        let data=read_input(&cut,65536)?;
        let evidence=RawDigest::of(&data);
        let plan=syneqis_release::prepare_fixture(&scope,&data)?;
        // Use the SAME valid, pinned cut as the positive control. Each negative
        // changes exactly one scope field and requires the precise refusal.
        let wrong_scopes = [
            ProductScope { workspace: None, ..scope.clone() },
            ProductScope { workspace: Some(WorkspaceId::parse("lab-a")?), ..scope.clone() },
            ProductScope { tenant: TenantId::parse("tenant-b")?, ..scope.clone() },
            ProductScope { source_system: SourceSystemId::parse("other-source")?, ..scope.clone() },
        ];
        for wrong_scope in &wrong_scopes {
            if !matches!(syneqis_release::prepare_fixture(wrong_scope,&data),
                Err(Fault { code: FaultCode::Scope, .. })) {
                return Err(missing());
            }
        }
        if !matches!(syneqis_release::prepare_fixture(&scope,b"not the frozen cut"),
            Err(Fault { code: FaultCode::Conflict, .. })) {
            return Err(missing());
        }
        let mission=prepare_named(&mut db,&users,&data,evidence,scope.clone(),
            ("local-release-review","source-cut","Review local synthetic evidence release"))?;
        let denied=approve_case(&mut db,&users,&human,&mission,"release-denied",plan.action_bytes(),true,&path)?;
        if denied.consume.effect_digest.is_some() || out.join("release").exists() {
            return Err(missing());
        }
        let approved=approve_case(&mut db,&users,&human,&mission,"release-approved",plan.action_bytes(),false,&path)?;
        let effect=approved.consume.effect_digest.ok_or_else(missing)?;
        if effect!=approved.action { return Err(missing()); }
        let sequence=approved.consume.sequence.ok_or_else(missing)?;
        let tip=approved.consume.entry_digest.ok_or_else(missing)?;
        let check=db.verify_decision_history(&observer.secret,&scope,sequence,&tip)?;
        if check.reason!="VERIFIED" || check.entry.as_ref().is_none_or(|e|RawDigest::of(e)!=tip) {
            return Err(missing());
        }
        // The private exact approved descriptor and source never enter audience bundles.
        private_file(&out.join("approved-plan.json"),plan.action_bytes())?;
        let release=out.join("release");
        if plan.materialize(&release,&RawDigest::of(b"wrong pin")).is_ok() || release.exists() {
            return Err(missing());
        }
        plan.materialize(&release,&effect)?;
        if plan.materialize(&release,&effect).is_ok() { return Err(missing()); }
        success(object([
            ("mode",text("LOCAL_SYNTHETIC_RELEASE_DEMO")),("database",text(DATABASE)),
            ("source_cut_sha256",pin(&evidence)),("action_sha256",pin(&approved.action)),
            ("request_sha256",pin(&approved.request)),("denied_request_sha256",pin(&denied.request)),
            ("consume",result(&approved.consume)),("retry",result(approved.retry.as_ref().ok_or_else(missing)?)),
            ("denied",result(&denied.consume)),("controls",approved.controls),
            ("scope_refusals",Value::Integer(4)),
            ("history",object([("sequence",Value::Integer(sequence)),("tip",pin(&tip))])),
        ]))
    })();
    users.revoke(&mut db)?;
    db.revoke_session(&human.session_id)?;
    db.revoke_session(&observer.session_id)?;
    work
}
