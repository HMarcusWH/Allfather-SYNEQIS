//! Exercise configured tenant versions through the local decision and approval path.
use std::path::{Path, PathBuf};

use syneqis_identity::local::adaptation::{Candidate, Content, Finding, Pins, SelectionPlan};
use syneqis_identity::local::adjudication::{PinnedProposal, Recommendation};
use syneqis_identity::local::admission::{ConfigurationUse, EvidenceInput};
use syneqis_identity::local::approval::{Action, Command};
use syneqis_identity::local::{IssuedSession, LocalAuthority, SessionSecret};
use syneqis_kernel::{OperatorId, ProductScope, RawDigest, SourceSystemId, TenantId, WorkspaceId};
use syneqis_wire::{ApiC3938B54D1E7, CliReply, FaultCode, Outcome, Value, WireV1};

use super::adjudication_demo::{input, object, prepare_named, review, review_with_configuration, text, DemoInput, Mission, Operators};
use super::approval_demo::{POLICY, POLICY_PIN};
use super::demo_authority::open_new_at;
use super::{fault, hex, limits, success};

const SLOT: &str = "briefing";
const CONFIG: &[u8] = br#"{"output":"local-note"}"#;
const SCHEMA: &[u8] = br#"{"type":"object"}"#;

struct Demo {
    authority: LocalAuthority,
    path: PathBuf,
    users: Operators,
    human: IssuedSession,
    evaluator: IssuedSession,
    mission: Mission,
}

struct Evaluated {
    candidate: RawDigest,
    byte_pins: Pins,
    assessment: RawDigest,
    report: Vec<u8>,
}

fn missing() -> syneqis_wire::Fault {
    fault(FaultCode::MissingPrerequisite)
}

fn require(finding: Finding, expected: &str) -> Outcome<RawDigest> {
    if finding.reason != expected { return Err(missing()); }
    finding.digest.ok_or_else(missing)
}

fn raw_pin(pin: RawDigest) -> Value {
    text(&hex(pin.as_bytes()))
}

fn nullable_pin(pin: Option<RawDigest>) -> Value {
    pin.map(raw_pin).unwrap_or(Value::Null)
}

fn owner_command(operation: &str, scope: &ProductScope, details: Value) -> Outcome<syneqis_configuration::Request> {
    let workspace = scope.workspace.as_ref().ok_or_else(missing)?;
    let bytes = WireV1::canonical_wire(&object([
        ("schema", text("syneqis-configuration-command/v1")),
        ("operation", text(operation)),
        ("scope", object([
            ("source_system", text(scope.source_system.as_str())),
            ("tenant", text(scope.tenant.as_str())),
            ("workspace", text(workspace.as_str())),
        ])),
        ("details", details),
    ]), &limits())?;
    syneqis_configuration::Request::parse(&bytes, RawDigest::of(&bytes))
}

fn resolve(
    authority: &mut LocalAuthority,
    secret: &SessionSecret,
    scope: &ProductScope,
    selection: Option<RawDigest>,
    pins: Pins,
) -> Outcome<syneqis_configuration::Reply> {
    owner_command("resolve", scope, object([
        ("slot", text(SLOT)),
        ("selection_sha256", nullable_pin(selection)),
        ("pins", object([
            ("configuration", raw_pin(pins.configuration)),
            ("prompt", raw_pin(pins.prompt)),
            ("provider", raw_pin(pins.provider)),
            ("schema", raw_pin(pins.schema)),
        ])),
    ]))?.execute(authority, secret)
}

impl Demo {
    fn open(data: &DemoInput<'_>, output: &Path, tenant: &str) -> Outcome<Self> {
        if RawDigest::of(POLICY) != RawDigest::from_hex(POLICY_PIN)? {
            return Err(fault(FaultCode::Conflict));
        }
        let policy = std::str::from_utf8(POLICY).map_err(|_| fault(FaultCode::Encoding))?
            .replace("\"synthetic\"", &format!("\"{tenant}\""))
            .replace(
                "{\"role_id\":\"observer\",\"permission_key\":\"decision.verify_integrity\"}",
                concat!(
                    "{\"role_id\":\"producer\",\"permission_key\":\"adaptation.stage\"},",
                    "{\"role_id\":\"producer\",\"permission_key\":\"adaptation.apply\"},",
                    "{\"role_id\":\"producer\",\"permission_key\":\"adaptation.read\"},",
                    "{\"role_id\":\"observer\",\"permission_key\":\"adaptation.assess\"},",
                    "{\"role_id\":\"observer\",\"permission_key\":\"adaptation.read\"},",
                    "{\"role_id\":\"observer\",\"permission_key\":\"decision.verify_integrity\"}",
                ),
            );
        let policy_pin = hex(RawDigest::of(policy.as_bytes()).as_bytes());
        let (mut authority, path) = open_new_at(output, policy.as_bytes(), &policy_pin)?;
        let users = Operators::issue(&mut authority)?;
        let human = authority.issue_session(&OperatorId::parse("human")?, 300)?;
        let evaluator = authority.issue_session(&OperatorId::parse("observer")?, 300)?;
        let scope = ProductScope {
            source_system: SourceSystemId::parse("demo")?,
            tenant: TenantId::parse(tenant)?,
            workspace: Some(WorkspaceId::parse("council-lab")?),
        };
        let mission = prepare_named(
            &mut authority, &users, &data.payload, data.pin, scope,
            ("adaptation", "context", "Review an exact local configuration revision."),
        )?;
        Ok(Self { authority, path, users, human, evaluator, mission })
    }

    fn stage(
        &mut self,
        version: &str,
        modality: &str,
        prompt: &[u8],
        provider: &[u8],
        pass: bool,
    ) -> Outcome<Evaluated> {
        let content = Content { configuration: CONFIG, prompt, provider, schema: SCHEMA };
        let byte_pins = content.pins();
        let candidate = Candidate { slot: SLOT, version, modality, content, expected: byte_pins };
        let candidate = require(self.authority.stage_adaptation(
            &self.users.producer.secret, &self.mission.scope, &candidate,
        )?, "STAGED")?;
        let suite = hex(RawDigest::of(b"public N18 local selection fixture/v1").as_bytes());
        let pin = hex(candidate.as_bytes());
        let (passed, regressions) = if pass { (3, 0) } else { (2, 1) };
        let report = format!(
            "{{\"schema\":\"syneqis-adaptation-assessment/v1\",\"evaluator\":\"fixture-v1\",\
            \"candidate_sha256\":\"{pin}\",\"suite_sha256\":\"{suite}\",\"cases\":3,\
            \"passed\":{passed},\"blocking_regressions\":{regressions}}}",
        ).into_bytes();
        let assessment = RawDigest::of(&report);
        let report_text = std::str::from_utf8(&report).map_err(|_| fault(FaultCode::Encoding))?;
        let command = owner_command("assess", &self.mission.scope, object([
            ("slot", text(SLOT)),
            ("report", text(report_text)),
            ("report_sha256", raw_pin(assessment)),
        ]))?;
        require(command.execute(&mut self.authority, &self.evaluator.secret)?.finding,
                if pass { "ASSESSMENT_PASSED" } else { "ASSESSMENT_FAILED" })?;
        Ok(Evaluated { candidate, byte_pins, assessment, report })
    }

    fn note(&mut self, name: &str, selection: RawDigest, pins: Pins) -> Outcome<(RawDigest, i64, RawDigest)> {
        let scope = &self.mission.scope;
        let actor = &self.users.producer.secret;
        let version = resolve(&mut self.authority, actor, scope, Some(selection), pins)?
            .selected.ok_or_else(missing)?;
        let usage = ConfigurationUse {
            slot: SLOT, selection, configuration: pins.configuration, prompt: pins.prompt,
            provider: pins.provider, schema: pins.schema,
        };
        let reviewed = review_with_configuration(
            &mut self.authority, &self.users, &self.mission,
            (name, &version.prompt, "Check the selected local note template."), Recommendation::ProceedToReview,
            Some(usage),
        )?;
        let action = Action {
            proposal: PinnedProposal { id: &reviewed.id, digest: &reviewed.proposal_pin },
            verdict: &reviewed.verdict_pin,
            bytes: &version.prompt,
            digest: &pins.prompt,
        };
        let request = self.authority.approval(actor, scope, Command::Request {
            action, ttl_seconds: 180,
        })?.request_digest.ok_or_else(missing)?;
        let approval = self.authority.approval(&self.human.secret, scope, Command::Approve {
            action, request: &request,
        })?;
        if approval.reason != "APPROVED" { return Err(missing()); }
        let receipt = self.authority.approval(actor, scope, Command::Consume { action, request: &request })?;
        if receipt.reason != "LOCAL_RECORD_WRITTEN" { return Err(missing()); }
        Ok((request, receipt.sequence.ok_or_else(missing)?, receipt.entry_digest.ok_or_else(missing)?))
    }

    fn apply(
        &mut self,
        name: &str,
        version: &Evaluated,
        expected_current: Option<RawDigest>,
        restore: Option<RawDigest>,
        expected_result: &str,
    ) -> Outcome<Finding> {
        let scope = &self.mission.scope;
        let actor = &self.users.producer.secret;
        let reference = scope.record_ref("EVIDENCE", name, "assessment-v1", &limits())?;
        let evidence = self.authority.attach_evidence(actor, scope, &EvidenceInput {
            mission: &self.mission.id,
            reference: &reference,
            payload: &version.report,
            digest: &version.assessment,
        })?;
        if evidence.digest.is_none() { return Err(missing()); }
        self.mission.reference = reference;
        self.mission.evidence_pin = version.assessment;
        let plan = SelectionPlan {
            slot: SLOT, candidate: version.candidate, assessment: version.assessment,
            expected_current, restore,
        };
        let plan_details = || object([
            ("slot", text(SLOT)),
            ("candidate_sha256", raw_pin(plan.candidate)),
            ("assessment_sha256", raw_pin(plan.assessment)),
            ("expected_current_sha256", nullable_pin(plan.expected_current)),
            ("restore_sha256", nullable_pin(plan.restore)),
        ]);
        let preview = owner_command("preview", scope, plan_details())?.preview()?;
        let Value::Object(preview) = preview else { return Err(missing()); };
        let Some(Value::Text(preview_bytes)) = preview.get("action") else { return Err(missing()); };
        let bytes = plan.action_bytes(scope)?;
        if preview_bytes.as_bytes() != bytes { return Err(missing()); }
        let reviewed = review(
            &mut self.authority, &self.users, &self.mission,
            (name, &bytes, "Review the exact assessed local configuration selection."),
            Recommendation::ProceedToReview,
        )?;
        let action_pin = RawDigest::of(&bytes);
        let action = Action {
            proposal: PinnedProposal { id: &reviewed.id, digest: &reviewed.proposal_pin },
            verdict: &reviewed.verdict_pin,
            bytes: &bytes,
            digest: &action_pin,
        };
        let request = self.authority.approval(actor, scope, Command::Request {
            action, ttl_seconds: 180,
        })?.request_digest.ok_or_else(missing)?;
        let approve = self.authority.approval(&self.human.secret, scope, Command::Approve {
            action, request: &request,
        })?;
        if approve.reason != "APPROVED" { return Err(missing()); }
        let consumed = self.authority.approval(actor, scope, Command::Consume {
            action, request: &request,
        })?;
        if consumed.reason != "LOCAL_RECORD_WRITTEN" { return Err(missing()); }
        let operation = if restore.is_some() { "rollback" } else { "activate" };
        let command = owner_command(operation, scope, object([
            ("plan", plan_details()),
            ("approval", object([
                ("proposal", text(reviewed.id.as_str())),
                ("proposal_sha256", raw_pin(reviewed.proposal_pin)),
                ("verdict_sha256", raw_pin(reviewed.verdict_pin)),
                ("action_sha256", raw_pin(action_pin)),
                ("request_sha256", raw_pin(request)),
            ])),
        ]))?;
        let finding = command.execute(&mut self.authority, actor)?.finding;
        if finding.reason != expected_result { return Err(missing()); }
        if finding.digest.is_some() {
            let retry = command.execute(&mut self.authority, actor)?.finding;
            if retry.reason != "ALREADY_APPLIED" || retry.digest != finding.digest {
                return Err(missing());
            }
        }
        Ok(finding)
    }
}

pub(super) fn run(args: &[String]) -> Outcome<CliReply> {
    if matches!(args, [flag] if flag == "--help") {
        return success(object([
            ("command", text("adaptation-demo")),
            ("usage", text("syneqis-cli adaptation-demo --out NEW_DIRECTORY")),
            ("description", text("Select and restore exact, independently assessed local versions under scoped decision and approval.")),
        ]));
    }
    let data = input(args)?;
    let mut first = Demo::open(&data, data.directory, "synthetic")?;
    let v1 = first.stage("01", "services", b"Prepare a local services note.",
        br#"{"backend":"fixture","model":"small-local"}"#, true)?;
    let v2 = first.stage("02", "services", b"Prepare an evidence-linked services note.",
        br#"{"backend":"fixture","model":"wide-local"}"#, true)?;
    let failed = first.stage("03", "services", b"Unsuccessful template revision.",
        br#"{"backend":"fixture","model":"small-local"}"#, false)?;
    let scope = &first.mission.scope;
    let observer = &first.evaluator.secret;
    let before = resolve(&mut first.authority, observer, scope, None, v1.byte_pins)?;
    if before.finding.reason != "SELECTION_NOT_FOUND" { return Err(missing()); }
    let first_event = require(first.apply("activate-v1", &v1, None, None, "ACTIVATED")?, "ACTIVATED")?;
    let (original_note, _, _) = first.note("note-original", first_event, v1.byte_pins)?;
    let second_event = require(first.apply("activate-v2", &v2, Some(first_event), None, "ACTIVATED")?, "ACTIVATED")?;
    let (updated_note, _, _) = first.note("note-updated", second_event, v2.byte_pins)?;
    let stale = first.apply("stale-selection", &v1, Some(first_event), None, "STALE_SELECTION")?;
    if stale.digest.is_some() { return Err(missing()); }
    let adverse = first.apply("failed-assessment", &failed, Some(second_event), None, "ASSESSMENT_NOT_PASSING")?;
    if adverse.digest.is_some() { return Err(missing()); }
    let rollback = require(first.apply("restore-v1", &v1, Some(second_event), Some(first_event), "ROLLED_BACK")?, "ROLLED_BACK")?;
    let (restored_note, sequence, tip) = first.note("note-restored", rollback, v1.byte_pins)?;
    drop(first.authority);
    let mut reopened = LocalAuthority::open(&first.path)?;
    let scope = &first.mission.scope;
    let observer = &first.evaluator.secret;
    let active = resolve(&mut reopened, observer, scope, None, v1.byte_pins)?
        .selected.ok_or_else(missing)?;
    let past = resolve(&mut reopened, observer, scope, Some(second_event), v2.byte_pins)?
        .selected.ok_or_else(missing)?;
    if active.selection.digest != rollback || active.selection.restores != Some(first_event)
        || active.selection.predecessor != Some(second_event) || past.version != "02"
    {
        return Err(missing());
    }
    let bad_pins = Pins { provider: v2.byte_pins.provider, ..v1.byte_pins };
    let mismatch = resolve(&mut reopened, observer, scope, None, bad_pins)?;
    if mismatch.finding.reason != "CONTENT_PIN_MISMATCH" || mismatch.selected.is_some() {
        return Err(missing());
    }
    let bad_pins = Pins { prompt: v2.byte_pins.prompt, ..v1.byte_pins };
    let mismatched_prompt = resolve(&mut reopened, observer, scope, None, bad_pins)?;
    if mismatched_prompt.finding.reason != "CONTENT_PIN_MISMATCH" || mismatched_prompt.selected.is_some() {
        return Err(missing());
    }

    let mut second = Demo::open(&data, &data.directory.join("tenant-b"), "tenant-b")?;
    let own = second.stage("01", "manufacturing", b"Prepare a local manufacturing note.",
        br#"{"backend":"fixture","model":"small-local"}"#, true)?;
    require(second.apply("activate-v1", &own, None, None, "ACTIVATED")?, "ACTIVATED")?;
    let own_resolved = resolve(
        &mut second.authority, &second.evaluator.secret, &second.mission.scope, None, own.byte_pins,
    )?.selected.ok_or_else(missing)?;
    let foreign = resolve(&mut reopened, observer, &second.mission.scope, None, own.byte_pins)?;
    if foreign.finding.reason != "SCOPE_MISMATCH" || foreign.selected.is_some()
        || active.modality == own_resolved.modality || active.prompt == own_resolved.prompt
    {
        return Err(missing());
    }
    first.users.revoke(&mut reopened)?;
    reopened.revoke_session(&first.human.session_id)?;
    reopened.revoke_session(&first.evaluator.session_id)?;
    second.users.revoke(&mut second.authority)?;
    second.authority.revoke_session(&second.human.session_id)?;
    second.authority.revoke_session(&second.evaluator.session_id)?;
    success(object([
        ("command", text("adaptation-demo")),
        ("configured_requests", object([
            ("original", raw_pin(original_note)),
            ("updated", raw_pin(updated_note)),
            ("restored", raw_pin(restored_note)),
        ])),
        ("decision_sequence", Value::Integer(sequence)),
        ("decision_tip_sha256", raw_pin(tip)),
        ("tenant_a_active", text(&active.version)),
        ("tenant_a_history", text(&past.version)),
        ("tenant_b_active", text(&own_resolved.version)),
        ("tenant_b_modality", text(&own_resolved.modality)),
        ("rollback_sha256", text(&hex(rollback.as_bytes()))),
        ("before_first_approval", text(&before.finding.reason)),
        ("failed_assessment", text(&adverse.reason)),
        ("stale_selection", text(&stale.reason)),
        ("provider_pin_substitution", text(&mismatch.finding.reason)),
        ("prompt_pin_substitution", text(&mismatched_prompt.finding.reason)),
        ("cross_tenant_read", text(&foreign.finding.reason)),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adjudication_demo::Reviewed;
    use syneqis_identity::local::approval::{CaseOperation, QueueQuery};

    #[test]
    fn scoped_configuration_selects_and_restores_exact_versions_after_restart() {
        let id = OperatorId::new_v4().expect("test identity");
        let directory = std::env::temp_dir().join(format!("syneqis-adaptation-{}", id.as_str()));
        let out = directory.to_str().expect("UTF-8 test path").to_owned();
        let result = run(&["--out".to_owned(), out]);
        let cleanup = std::fs::remove_dir_all(directory);
        assert_eq!(result.unwrap_or_else(|_| panic!("adaptation fixture failed")).exit_code, 0);
        cleanup.expect("remove adaptation fixture");
    }

    #[test]
    fn scoped_approval_and_recovery_follow_an_existing_long_ledger() {
        const NOTE: &[u8] = b"A synthetic record to fill the decision ledger.";
        fn observe<T>(result: Outcome<T>, message: &str) -> T {
            result.unwrap_or_else(|fault| match fault.code {
                FaultCode::Limit => panic!("{message}: LIMIT"),
                _ => panic!("{message}: unexpected fault"),
            })
        }
        fn artifact<'a>(reviewed: &'a Reviewed, note_pin: &'a RawDigest) -> Action<'a> {
            Action {
                proposal: PinnedProposal { id: &reviewed.id, digest: &reviewed.proposal_pin },
                verdict: &reviewed.verdict_pin, bytes: NOTE, digest: note_pin,
            }
        }
        let id = OperatorId::new_v4().expect("test identity");
        let directory = std::env::temp_dir().join(format!("syneqis-ledger-{}", id.as_str()));
        let setup = ["--out".to_owned(), directory.to_str().unwrap().to_owned()];
        let data = observe(input(&setup), "test fixture input");
        let mut demo = observe(Demo::open(&data, &directory, "synthetic"), "open fixture");
        let candidate = observe(
            demo.stage("01", "services", b"Prepare a local services note.",
                br#"{"backend":"fixture","model":"small-local"}"#, true),
            "stage test configuration",
        );
        let selection = observe(
            demo.apply("activate-v1", &candidate, None, None, "ACTIVATED"),
            "activate test configuration",
        ).digest.unwrap();
        let scope = demo.mission.scope.clone();
        let note_pin = RawDigest::of(NOTE);
        let request = |demo: &mut Demo, name: &str| {
            let reviewed = observe(review(&mut demo.authority, &demo.users, &demo.mission,
                (name, NOTE, "Independent review of a synthetic ledger entry."), Recommendation::ProceedToReview),
                "record council and arbiter review");
            let result = observe(demo.authority.approval(&demo.users.producer.secret, &scope, Command::Request {
                action: artifact(&reviewed, &note_pin), ttl_seconds: 900,
            }), "request approval");
            assert_eq!(result.reason, "APPROVAL_REQUESTED");
            (reviewed, result.request_digest.unwrap(), result.entry_digest.unwrap(), result.sequence.unwrap())
        };
        for index in 0..1_022 {
            let (reviewed, request_pin, _, _) = request(&mut demo, &format!("archived-{index}"));
            let result = observe(demo.authority.approval(&demo.human.secret, &scope, Command::Deny {
                action: artifact(&reviewed, &note_pin), request: &request_pin,
            }), "deny archived request");
            assert_eq!(result.reason, "DENIED");
        }
        let (reviewed, boundary_request, boundary_entry, boundary) = request(&mut demo, "ledger-boundary");
        let (_, later_request, _, later) = request(&mut demo, "ledger-after-boundary");
        assert_eq!((boundary, later), (2_048, 2_049));
        let first = demo.authority.approval_queue(&demo.human.secret, &scope, QueueQuery::Pending { after: 2_047, limit: 1 });
        let next = demo.authority.approval_queue(&demo.human.secret, &scope, QueueQuery::Pending { after: boundary, limit: 1 });
        let approved = observe(demo.authority.approval_case(&demo.human.secret, &scope, artifact(&reviewed, &note_pin), &boundary_request,
            CaseOperation::Approve { request_entry: &boundary_entry }), "approve boundary request").case.unwrap();
        assert_eq!((approved.sequence, approved.state.as_str()), (2_050, "APPROVED"));
        let read_back = demo.authority.approval_queue(&demo.human.secret, &scope, QueueQuery::Case(&boundary_request));
        drop(demo.authority);
        let recovered = LocalAuthority::verify_recovery_copy(&demo.path, &scope, SLOT, selection, approved.sequence, &approved.entry_digest);
        let changed_tip = LocalAuthority::verify_recovery_copy(
            &demo.path, &scope, SLOT, selection, approved.sequence, &RawDigest::of(b"changed ledger tip"),
        );
        std::fs::remove_dir_all(&directory).expect("remove long ledger fixture");

        let first = observe(first, "list at former bound").1.unwrap();
        assert_eq!(first.after, Some(boundary));
        assert_eq!(first.cases[0].request, boundary_request);
        let next = observe(next, "paginate beyond former bound").1.unwrap();
        assert_eq!(next.after, None);
        assert_eq!(next.cases[0].request, later_request);
        let read_back = observe(read_back, "read exact decision beyond former bound").1.unwrap();
        assert_eq!(read_back.cases[0].case.entry_digest, approved.entry_digest);
        assert_eq!(observe(recovered, "verify full pinned recovery copy")[0].0.digest, selection);
        assert!(matches!(changed_tip, Err(error) if matches!(error.code, FaultCode::Conflict)));
    }
}
