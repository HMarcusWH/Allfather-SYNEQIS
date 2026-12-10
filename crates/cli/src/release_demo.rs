//! Owner-private synthetic N10 demonstration. The local fixture's exact audience
//! plan is approved as a native record before a grouped file publication.
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use syneqis_identity::local::adjudication::{PinnedProposal, Recommendation};
use syneqis_identity::local::approval::{Action, Command, Finding};
use syneqis_identity::local::{IssuedSession, LocalAuthority};
use syneqis_identity::local::release::{Command as Release, Finding as ReleaseFinding, Input as ReleaseInput};
use syneqis_kernel::{NativeRef, OperatorId, ProductScope, ProposalId, RawDigest, SourceSystemId, TenantId, WorkspaceId};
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
    proposal_id: ProposalId,
    proposal_pin: RawDigest,
    verdict_pin: RawDigest,
    consume: Finding,
    retry: Option<Finding>,
    controls: Value,
}
impl OutcomeRecord {
    fn release_input<'a>(&'a self, bytes:&'a [u8], source:&'a NativeRef, destination:&'a Path)->ReleaseInput<'a> {
        ReleaseInput{action:Action{proposal:PinnedProposal{id:&self.proposal_id,digest:&self.proposal_pin},
            verdict:&self.verdict_pin,bytes,digest:&self.action},request:&self.request,source,destination}
    }
}
fn release_result(f:&ReleaseFinding,expected:&str)->Outcome<Value> {
    if f.reason!=expected { return Err(missing()); }
    Ok(object([("reason",text(&f.reason)),("authority_position",Value::Integer(f.authority_position)),
        ("receipt_sha256",f.receipt.as_ref().map(pin).unwrap_or(Value::Null))]))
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
    Ok(OutcomeRecord{request,action:hash,proposal_id:reviewed.id,proposal_pin:reviewed.proposal_pin,
        verdict_pin:reviewed.verdict_pin,consume:finding,retry,
        controls:object([("premature",result(&premature)),("wrong_workspace",result(&wrong)),
            ("substituted_action",result(&changed))])})
}

fn open_store(out:&Path)->Outcome<(LocalAuthority,std::path::PathBuf)> {
    // Derive only from the compile-time synthetic policy, checking its original pin.
    if RawDigest::of(super::approval_demo::POLICY)!=RawDigest::from_hex(super::approval_demo::POLICY_PIN)? {
        return Err(fault(FaultCode::Conflict));
    }
    let policy=std::str::from_utf8(super::approval_demo::POLICY).map_err(|_|fault(FaultCode::Encoding))?
        .replace("\"demo\"","\"fixture-source\"").replace("\"synthetic\"","\"tenant-a\"")
        .replace("\"council-lab\"","\"lab-b\"")
        .replace("{\"role_id\":\"observer\",\"permission_key\":\"decision.verify_integrity\"}",
                 "{\"role_id\":\"producer\",\"permission_key\":\"release.publish_local\"},\n    {\"role_id\":\"observer\",\"permission_key\":\"decision.verify_integrity\"}");
    let policy_pin=hex(RawDigest::of(policy.as_bytes()).as_bytes());
    open_new_at(out,policy.as_bytes(),&policy_pin)
}

fn fixture_plan(out:&Path,scope:&ProductScope)->Outcome<(Vec<u8>,syneqis_release::Plan)> {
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
        let plan=syneqis_release::prepare_fixture(scope,&data)?;
        Ok((data,plan))
}

pub(super) fn run(args: &[String]) -> Outcome<CliReply> {
    if matches!(args,[flag] if flag=="--help") {
        return success(object([("command",text("release-demo")),
            ("usage",text("syneqis-cli release-demo --out NEW_DIRECTORY")),
            ("description",text("Approve two fixed audience projections of a public synthetic cut, then materialize them locally."))]));
    }
    let flags=flag_values(args,&["--out"])?;
    let out=Path::new(flags["--out"]);
    let (mut db,path)=open_store(out)?;
    let users=Operators::issue(&mut db)?;
    let human=db.issue_session(&OperatorId::parse("human")?,300)?;
    let observer=db.issue_session(&OperatorId::parse("observer")?,300)?;
    let scope=scope()?;
    let work=(|| -> Outcome<CliReply> {
        let (data,plan)=fixture_plan(out,&scope)?;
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
        let evidence=RawDigest::of(&data);
        let mission=prepare_named(&mut db,&users,&data,evidence,scope.clone(),
            ("local-release-review","source-cut","Review local synthetic evidence release"))?;
        let denied=approve_case(&mut db,&users,&human,&mission,"release-denied",plan.action_bytes(),true,&path)?;
        let destination=out.join("release");
        let denied_input=denied.release_input(plan.action_bytes(),&mission.reference,&destination);
        let denied_release=db.release(&users.producer.secret,&scope,Release::Reserve,&denied_input)?;
        let refused=release_result(&denied_release,"ACTION_NOT_CONSUMED")?;
        if denied.consume.effect_digest.is_some() || destination.exists() {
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
        let input=approved.release_input(plan.action_bytes(),&mission.reference,&destination);
        let producer=&users.producer.secret;
        let absent=release_result(&db.release(producer,&scope,Release::Publish,&input)?,"RESERVATION_REQUIRED")?;
        let wrong_pin=RawDigest::of(b"wrong pin");
        let substituted=ReleaseInput{action:Action{digest:&wrong_pin,..input.action},..input};
        let wrong=release_result(&db.release(producer,&scope,Release::Reserve,&substituted)?,"ACTION_PIN_MISMATCH")?;
        let foreign=ProductScope{workspace:Some(WorkspaceId::parse("lab-a")?),..scope.clone()};
        let outside=release_result(&db.release(producer,&foreign,Release::Reserve,&input)?,"SCOPE_MISMATCH")?;
        if destination.exists() { return Err(missing()); }
        let reserved=release_result(&db.release(producer,&scope,Release::Reserve,&input)?,"RELEASE_RESERVED")?;
        // A separate connection must use the original authenticated session and
        // committed reservation. Both files and the completion are checked.
        let mut reopened=LocalAuthority::open(&path)?;
        let publication=reopened.release(producer,&scope,Release::Publish,&input)?;
        let published=release_result(&publication,"RELEASE_PUBLISHED")?;
        let publication_pin=publication.receipt.ok_or_else(missing)?;
        drop(reopened);
        let retry=db.release(producer,&scope,Release::Publish,&input)?;
        if retry.receipt!=Some(publication_pin) { return Err(missing()); }
        let recovered=release_result(&retry,"ALREADY_PUBLISHED")?;
        success(object([
            ("mode",text("LOCAL_SYNTHETIC_RELEASE_DEMO")),("database",text(DATABASE)),
            ("source_cut_sha256",pin(&evidence)),("action_sha256",pin(&approved.action)),
            ("request_sha256",pin(&approved.request)),("denied_request_sha256",pin(&denied.request)),
            ("consume",result(&approved.consume)),("retry",result(approved.retry.as_ref().ok_or_else(missing)?)),
            ("denied",result(&denied.consume)),("controls",approved.controls),
            ("scope_refusals",Value::Integer(4)),
            ("release",object([("denied",refused),("without_reservation",absent),
                ("substituted_action",wrong),("foreign_workspace",outside),
                ("reservation",reserved),("publication",published),("retry",recovered)])),
            ("history",object([("sequence",Value::Integer(sequence)),("tip",pin(&tip))])),
        ]))
    })();
    users.revoke(&mut db)?;
    db.revoke_session(&human.session_id)?;
    db.revoke_session(&observer.session_id)?;
    work
}

mod versioned;
pub(super) fn run_versioned(args:&[String])->Outcome<CliReply>{versioned::run(args)}

mod briefing;
pub(super) fn run_briefing(args: &[String]) -> Outcome<CliReply> { briefing::run(args) }

#[cfg(test)]
#[path = "release_demo_tests.rs"]
mod tests;
