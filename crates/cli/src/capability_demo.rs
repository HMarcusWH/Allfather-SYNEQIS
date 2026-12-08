use std::collections::BTreeMap;
use std::fs::DirBuilder;
use std::io::ErrorKind;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;

use syneqis_identity::local::registry::{AgentRole, AgentState, ContractProfile, ContractState};
use syneqis_identity::local::{
    CapabilityFinding, CapabilityRequest, Governed, LocalAuthority, SessionSecret,
};
use syneqis_kernel::{
    CapabilityContractId, OperatorId, ProductScope, RawDigest, SourceSystemId, TenantId, Timestamp,
    ValidatedText, ValkyrieId, WorkspaceId,
};
use syneqis_wire::{CliReply, FaultCode, Outcome, Value};

use super::{fault, flag_values, success};

const DATABASE: &str = "authority.sqlite3";
const POLICY: &[u8] = include_bytes!("capability_demo_policy.json");
const POLICY_SHA256: &str = "ea05af6bc4bb0945972c1b64550a602e92c7bb9ad732b172cd3145062c9e4439";

pub(super) fn run(args: &[String]) -> Outcome<CliReply> {
    let flags = flag_values(args, &["--out"])?;
    let output = Path::new(flags["--out"]);
    // A single mkdir operation claims a fresh owner-private directory.
    DirBuilder::new()
        .mode(0o700)
        .create(output)
        .map_err(|error| {
            fault(if error.kind() == ErrorKind::AlreadyExists {
                FaultCode::Conflict
            } else {
                FaultCode::Io
            })
        })?;
    let mut authority = LocalAuthority::open(&output.join(DATABASE))?;
    authority.install_policy(None, POLICY, &RawDigest::from_hex(POLICY_SHA256)?)?;
    let scope = ProductScope {
        source_system: SourceSystemId::parse("demo")?,
        tenant: TenantId::parse("example")?,
        workspace: Some(WorkspaceId::parse("capability-lab")?),
    };
    let agent = ValkyrieId::parse("research-agent")?;
    let contract = CapabilityContractId::parse("research-contract")?;
    let request = CapabilityRequest {
        agent: &agent,
        contract: &contract,
        version: 1,
        tool: "evidence_catalogue",
        operation: "read",
        action_class: "OBSERVE",
        output: "INTERNAL_RESEARCH_NOTE",
        data_scope: "SYNTHETIC_TEST_FIXTURES",
    };
    let session = authority.issue_session(&OperatorId::parse("demo-operator")?, 300)?;
    let cases = exercise(&mut authority, &session.secret, &scope, &request);
    // Revoke even if any intermediate registry operation failed.
    authority.revoke_session(&session.session_id)?;
    let mut cases = cases?;
    cases.insert(
        "revoked_session".into(),
        finding(authority.check_capability(&session.secret, &scope, &request)?),
    );
    success(Value::Object(BTreeMap::from([
        ("mode".into(), Value::Text("LOCAL_CAPABILITY_DEMO".into())),
        ("database".into(), Value::Text(DATABASE.into())),
        ("cases".into(), Value::Object(cases)),
    ])))
}

fn exercise(
    authority: &mut LocalAuthority,
    secret: &SessionSecret,
    scope: &ProductScope,
    request: &CapabilityRequest<'_>,
) -> Outcome<BTreeMap<String, Value>> {
    let agent = request.agent;
    let contract = request.contract;
    allowed(authority.register_agent(secret, scope, agent, AgentRole::Researcher)?)?;
    allowed(authority.draft_contract(
        secret,
        scope,
        agent,
        contract,
        request.version,
        ContractProfile::ResearchNote,
        &Timestamp::try_from_text("2000-01-01T00:00:00.000Z")?,
        None,
    )?)?;
    allowed(authority.transition_contract(
        secret,
        scope,
        agent,
        contract,
        ContractState::Draft,
        ContractState::Active,
    )?)?;
    allowed(authority.transition_agent(
        secret,
        scope,
        agent,
        AgentState::Draft,
        AgentState::Active,
    )?)?;

    let exact = authority.check_capability(secret, scope, request)?;
    let substituted = authority.check_capability(
        secret,
        scope,
        &CapabilityRequest {
            operation: "write",
            ..*request
        },
    )?;
    allowed(authority.transition_agent(
        secret,
        scope,
        agent,
        AgentState::Active,
        AgentState::Revoked,
    )?)?;
    let revoked = authority.check_capability(secret, scope, request)?;
    Ok(BTreeMap::from([
        ("exact".into(), finding(exact)),
        ("substituted_operation".into(), finding(substituted)),
        ("revoked_agent".into(), finding(revoked)),
    ]))
}

fn allowed(outcome: Governed<()>) -> Outcome<()> {
    match outcome {
        Governed::Completed(()) => Ok(()),
        Governed::Denied(_) => Err(fault(FaultCode::Identity)),
    }
}

fn finding(outcome: Governed<CapabilityFinding>) -> Value {
    let (position, reason) = match outcome {
        Governed::Completed(finding) => (
            finding.authority_position,
            finding.compatibility.reason().to_owned(),
        ),
        Governed::Denied(evaluation) => (evaluation.position, evaluation.reason),
    };
    Value::Object(BTreeMap::from([
        ("authority_position".into(), Value::Integer(position)),
        ("reason".into(), Value::Text(reason)),
    ]))
}
