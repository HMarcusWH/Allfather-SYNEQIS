//! Local mission admission exercise using a fresh store and synthetic evidence.
use std::collections::BTreeMap;
use syneqis_identity::local::admission::{
    Admission, Citation, EvidenceInput, EvidenceRestriction, MissionSpec, ProposalInput,
    ProposalProfile, RestrictionInput,
};
use syneqis_identity::local::inspection::{Inspection, ReadOutcome};
use syneqis_identity::local::registry::{AgentState, ContractProfile};
use syneqis_identity::local::{LocalAuthority, SessionSecret};
use syneqis_kernel::{
    CapabilityContractId, MissionId, OperatorId, ProductScope, ProposalId, RawDigest,
    SourceSystemId, TenantId, ValkyrieId, WorkspaceId,
};
use syneqis_wire::{ApiC3938B54D1E7, CliReply, FaultCode, Outcome, Value, WireV1};

use super::demo_authority::{activate_agent, applied, open_new, DATABASE};
use super::{fault, hex, limits, success};

const POLICY: &[u8] = include_bytes!("mission_demo_policy.json");
const POLICY_PIN: &str = "c1ee5e76bb4cd2c3edb4414c1e0269cc0df57d7f915d372a8944a72aa5dfb593";
const EVIDENCE: &[u8] = b"twelve synthetic readings\n";
const EVIDENCE_PIN: &str = "be2c729c7df3cc538ba213798b9ef927b4ff0b4ab6659d09ac166f8e0c1a986a";

pub(super) fn run(args: &[String]) -> Outcome<CliReply> {
    let (mut authority, _) = open_new(args, POLICY, POLICY_PIN)?;
    let scope = ProductScope {
        source_system: SourceSystemId::parse("demo")?,
        tenant: TenantId::parse("synthetic")?,
        workspace: Some(WorkspaceId::parse("mission-lab")?),
    };
    let agent = ValkyrieId::parse("research-agent")?;
    let contract = CapabilityContractId::parse("research-contract")?;
    let mission_id = MissionId::parse("catalogue-mission")?;
    let mission = MissionSpec {
        id: &mission_id,
        objective: "Summarize the synthetic catalogue sample",
        agent: &agent,
        contract: &contract,
        version: 1,
    };
    let reference = scope.record_ref("EVIDENCE", "catalogue-sample", "01", &limits())?;
    let digest = RawDigest::from_hex(EVIDENCE_PIN)?;
    let evidence = EvidenceInput {
        mission: &mission_id,
        reference: &reference,
        payload: EVIDENCE,
        digest: &digest,
    };
    let citations = [Citation {
        reference: &reference,
        digest: &digest,
    }];
    let proposal_id = ProposalId::parse("sample-note")?;
    let proposal = ProposalInput {
        id: &proposal_id,
        mission: &mission_id,
        agent: &agent,
        contract: &contract,
        version: 1,
        profile: ProposalProfile::ResearchNote,
        content: b"Catalogue sample contains twelve synthetic readings.",
        evidence: &citations,
    };
    let session = authority.issue_session(&OperatorId::parse("mission-operator")?, 300)?;
    let result = exercise(
        &mut authority,
        &session.secret,
        &scope,
        &mission,
        &evidence,
        &proposal,
    );
    authority.revoke_session(&session.session_id)?;
    let mut report = result?;
    report.record(
        "revoked_session",
        authority.submit_proposal(
            &session.secret,
            &scope,
            &ProposalInput {
                id: &ProposalId::parse("revoked-session-note")?,
                ..proposal
            },
        )?,
    )?;
    success(Value::Object(BTreeMap::from([
        ("mode".into(), Value::Text("LOCAL_MISSION_DEMO".into())),
        ("database".into(), Value::Text(DATABASE.into())),
        ("cases".into(), Value::Object(report.cases)),
        ("readback".into(), Value::Object(report.readback)),
    ])))
}

fn exercise(
    authority: &mut LocalAuthority,
    secret: &SessionSecret,
    scope: &ProductScope,
    mission: &MissionSpec<'_>,
    evidence: &EvidenceInput<'_>,
    proposal: &ProposalInput<'_>,
) -> Outcome<Report> {
    activate_agent(
        authority,
        secret,
        scope,
        mission.agent,
        mission.contract,
        mission.version,
        ContractProfile::ResearchNote,
    )?;
    let mut report = Report::default();
    report.record(
        "mission_created",
        authority.create_mission(secret, scope, mission)?,
    )?;
    report.record(
        "draft_mission",
        authority.submit_proposal(secret, scope, proposal)?,
    )?;
    report.record(
        "mission_activated",
        authority.activate_mission(secret, scope, mission.id)?,
    )?;
    report.record(
        "missing_evidence",
        authority.submit_proposal(secret, scope, proposal)?,
    )?;
    report.record(
        "evidence_attached",
        authority.attach_evidence(secret, scope, evidence)?,
    )?;
    let submitted = authority.submit_proposal(secret, scope, proposal)?;
    let submission_pin = submitted
        .digest
        .ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
    report.record("submitted", submitted)?;
    let inspection = authority.inspect_proposal(secret, scope, proposal.id, &submission_pin)?;
    report.readback.insert(
        "proposal".into(),
        verify_read(inspection, proposal.content, Some(&submission_pin))?,
    );
    let inspection =
        authority.inspect_evidence(secret, scope, evidence.reference, evidence.digest)?;
    report.readback.insert(
        "evidence".into(),
        verify_read(inspection, evidence.payload, None)?,
    );
    report.record("retry", authority.submit_proposal(secret, scope, proposal)?)?;
    let restriction = RestrictionInput {
        mission: mission.id,
        reference: evidence.reference,
        digest: evidence.digest,
        restriction: EvidenceRestriction::Withheld,
    };
    report.record(
        "evidence_withheld",
        authority.restrict_evidence(secret, scope, &restriction)?,
    )?;
    report.record(
        "retry_after_withholding",
        authority.submit_proposal(secret, scope, proposal)?,
    )?;
    let closed = authority.inspect_evidence(secret, scope, evidence.reference, evidence.digest)?;
    let ReadOutcome::Refused(reason) = closed.outcome else {
        return Err(fault(FaultCode::Conflict));
    };
    if reason != "EVIDENCE_WITHHELD" {
        return Err(fault(FaultCode::Conflict));
    }
    report.readback.insert(
        "withheld_evidence".into(),
        Value::Object(BTreeMap::from([
            (
                "authority_position".into(),
                Value::Integer(closed.authority_position),
            ),
            ("reason".into(), Value::Text(reason)),
        ])),
    );
    let foreign_scope = ProductScope {
        workspace: Some(WorkspaceId::parse("other-workspace")?),
        ..scope.clone()
    };
    report.record(
        "wrong_workspace",
        authority.submit_proposal(
            secret,
            &foreign_scope,
            &ProposalInput {
                id: &ProposalId::parse("foreign-note")?,
                ..*proposal
            },
        )?,
    )?;
    applied(authority.transition_agent(
        secret,
        scope,
        mission.agent,
        AgentState::Active,
        AgentState::Revoked,
    )?)?;
    report.record(
        "revoked_agent",
        authority.submit_proposal(
            secret,
            scope,
            &ProposalInput {
                id: &ProposalId::parse("revoked-agent-note")?,
                ..*proposal
            },
        )?,
    )?;
    Ok(report)
}

fn verify_read(
    inspection: Inspection,
    expected: &[u8],
    envelope_pin: Option<&RawDigest>,
) -> Outcome<Value> {
    let ReadOutcome::Found {
        payload,
        envelope,
        original_position,
    } = inspection.outcome
    else {
        return Err(fault(FaultCode::MissingPrerequisite));
    };
    let envelope_digest = envelope.as_deref().map(RawDigest::of);
    if payload != expected || envelope_pin.is_some_and(|pin| Some(pin) != envelope_digest.as_ref())
    {
        return Err(fault(FaultCode::Conflict));
    }
    Ok(Value::Object(BTreeMap::from([
        (
            "authority_position".into(),
            Value::Integer(inspection.authority_position),
        ),
        (
            "original_position".into(),
            Value::Integer(original_position),
        ),
        (
            "payload_sha256".into(),
            Value::Text(hex(RawDigest::of(&payload).as_bytes())),
        ),
        (
            "envelope_sha256".into(),
            envelope_digest
                .map(|d| Value::Text(hex(d.as_bytes())))
                .unwrap_or(Value::Null),
        ),
    ])))
}

#[derive(Default)]
struct Report {
    cases: BTreeMap<String, Value>,
    readback: BTreeMap<String, Value>,
}

impl Report {
    fn record(&mut self, label: &str, admission: Admission) -> Outcome<()> {
        let blocking = admission
            .blocking_reference
            .as_deref()
            .map(|bytes| WireV1::parse_strict(bytes, &limits()))
            .transpose()?;
        self.cases.insert(
            label.to_owned(),
            Value::Object(BTreeMap::from([
                (
                    "authority_position".into(),
                    Value::Integer(admission.authority_position),
                ),
                ("reason".into(), Value::Text(admission.reason)),
                (
                    "record_digest".into(),
                    admission
                        .digest
                        .map(|d| Value::Text(hex(d.as_bytes())))
                        .unwrap_or(Value::Null),
                ),
                ("blocking_reference".into(), blocking.unwrap_or(Value::Null)),
            ])),
        );
        Ok(())
    }
}
