//! One authenticated transition at a time in the local synthetic decision workflow.
use std::collections::BTreeMap;
use std::path::Path;

use syneqis_history::{object, text};
use syneqis_identity::local::adjudication::{
    Assessment, Command as Review, PinnedProposal, Recommendation, RecordKind,
};
use syneqis_identity::local::admission::{
    Citation, ConfigurationUse, EvidenceInput, EvidenceRestriction, MissionSpec, ProposalInput, ProposalProfile,
    RestrictionInput, MAX_EVIDENCE_BYTES,
};
use syneqis_identity::local::approval::{Action, Command as Approval, MAX_ACTION_BYTES};
use syneqis_identity::local::inspection::{Inspection, ReadOutcome};
use syneqis_identity::local::registry::{AgentRole, AgentState, ContractProfile, ContractState};
use syneqis_identity::local::{Governed, LocalAuthority, SessionSecret};
use syneqis_kernel::{
    CapabilityContractId, MissionId, NativeRef, ProductScope, ProposalId, RawDigest, SourceSystemId,
    TenantId, Timestamp, ValidatedText, ValkyrieId, WorkspaceId,
};
use syneqis_wire::{ApiC3938B54D1E7, CliReply, FaultCode, FromCheckedWire, Outcome, Value, WireV1};

use super::authority_local::read_session;
use super::{database_sidecars, distinct_paths, fault, flag_values, hex, limits, read_input, success};

const SCHEMA: &str = "syneqis-operator-decision/v1";
const OUTCOME_SCHEMA: &str = "syneqis-operator-decision-result/v1";
const MAX_COMMAND: u64 = 65_536;
const MAX_CITATIONS: usize = 16;
const BASIC_FLAGS: &[&str] = &["--db", "--request", "--request-sha256"];
const PAYLOAD_FLAGS: &[&str] = &["--db", "--request", "--request-sha256", "--payload"];
const OPERATIONS: &[&str] = &[
    "REGISTER_AGENT", "DRAFT_CONTRACT", "TRANSITION_AGENT", "TRANSITION_CONTRACT",
    "CREATE_MISSION", "ACTIVATE_MISSION", "ATTACH_EVIDENCE", "RESTRICT_EVIDENCE",
    "SUBMIT_PROPOSAL", "SUBMIT_CONFIGURED_PROPOSAL", "OPEN_COUNCIL", "ASSESS", "FREEZE_COUNCIL", "ARBITRATE",
    "PROPOSE_ARBITER_POLICY", "REQUEST_APPROVAL", "CONSUME_APPROVAL", "REVOKE_APPROVAL",
    "INSPECT_EVIDENCE", "INSPECT_PROPOSAL", "INSPECT_COUNCIL", "INSPECT_VERDICT", "VERIFY_HISTORY",
];
type Fields = BTreeMap<String, Value>;

pub(super) fn run(args: &[String]) -> Outcome<CliReply> {
    if matches!(args, [flag] if flag == "--help") {
        return success(object([
            ("usage", text("syneqis-cli operator-decision --db DB --request FILE --request-sha256 HEX [--payload FILE]")),
            ("schema", text(SCHEMA)),
            ("input", text("Read the current operator's 64 hexadecimal session characters from stdin, with an optional final newline.")),
            ("operations", Value::Array(OPERATIONS.iter().map(|operation| text(operation)).collect())),
        ]));
    }

    let flags = flag_values(args, if args.len() == 6 { BASIC_FLAGS } else { PAYLOAD_FLAGS })?;
    let db = Path::new(flags["--db"]);
    let request = Path::new(flags["--request"]);
    let payload = flags.get("--payload").map(Path::new);
    let sidecars = database_sidecars(db);
    let mut paths = vec![db, request, &sidecars[0], &sidecars[1], &sidecars[2]];
    paths.extend(payload);
    distinct_paths(&paths)?;
    if !db.is_file() {
        return Err(fault(FaultCode::InvalidPath));
    }

    let request_pin = RawDigest::from_hex(flags["--request-sha256"])?;
    let bytes = read_input(request, MAX_COMMAND)?;
    if RawDigest::of(&bytes) != request_pin {
        return Err(fault(FaultCode::Conflict));
    }
    let entry = WireV1::parse_strict(&bytes, &limits())?;
    let entry = closed(&entry, &["schema", "operation", "scope", "arguments"])?;
    if string(entry, "schema")? != SCHEMA {
        return Err(fault(FaultCode::Unsupported));
    }
    let operation = string(entry, "operation")?;
    if !OPERATIONS.contains(&operation) {
        return Err(fault(FaultCode::Unsupported));
    }
    let needs_payload = matches!(operation, "ATTACH_EVIDENCE" | "SUBMIT_PROPOSAL" | "SUBMIT_CONFIGURED_PROPOSAL"
        | "PROPOSE_ARBITER_POLICY" | "REQUEST_APPROVAL" | "CONSUME_APPROVAL" | "REVOKE_APPROVAL");
    if needs_payload != payload.is_some() {
        return Err(fault(FaultCode::BadArguments));
    }

    let fields = closed(field(entry, "scope")?, &["source_system", "tenant", "workspace"])?;
    let scope = ProductScope {
        source_system: SourceSystemId::parse(string(fields, "source_system")?)?,
        tenant: TenantId::parse(string(fields, "tenant")?)?,
        workspace: Some(WorkspaceId::parse(string(fields, "workspace")?)?),
    };
    let secret = read_session()?;
    let mut authority = LocalAuthority::open(db)?;
    let request = Request { fields: fields_of(field(entry, "arguments")?)?, payload };
    let (receipt, accepted) = request.apply(&mut authority, &secret, &scope, operation)?;
    let mut response = success(object([
        ("schema", text(OUTCOME_SCHEMA)),
        ("operation", text(operation)),
        ("command_sha256", pin(Some(request_pin))),
        ("receipt", receipt),
    ]))?;
    if !accepted {
        response.exit_code = 20;
    }
    Ok(response)
}

struct Request<'a> {
    fields: &'a Fields,
    payload: Option<&'a Path>,
}

impl Request<'_> {
    fn apply(
        &self, authority: &mut LocalAuthority, secret: &SessionSecret, scope: &ProductScope,
        operation: &str,
    ) -> Outcome<(Value, bool)> {
        let fields = self.fields;
        match operation {
            "REGISTER_AGENT" => {
                exact(fields, &["agent", "role"])?;
                let role = match string(fields, "role")? {
                    "RESEARCHER" => AgentRole::Researcher,
                    "REVIEWER" => AgentRole::Reviewer,
                    _ => return Err(fault(FaultCode::Unsupported)),
                };
                registry(authority.register_agent(secret, scope, &agent(fields)?, role)?)
            }
            "DRAFT_CONTRACT" => {
                exact(fields, &["agent", "contract", "version", "profile", "valid_from", "valid_until"])?;
                let profile = match profile(fields)? {
                    ProposalProfile::ResearchNote => ContractProfile::ResearchNote,
                    ProposalProfile::ReplayAssessment => ContractProfile::ReplayAssessment,
                };
                let until = match field(fields, "valid_until")? {
                    Value::Null => None,
                    Value::Text(value) => Some(Timestamp::try_from_text(value)?),
                    _ => return Err(fault(FaultCode::Shape)),
                };
                registry(authority.draft_contract(
                    secret, scope, &agent(fields)?, &contract(fields)?, integer(fields, "version")?,
                    profile, &Timestamp::try_from_text(string(fields, "valid_from")?)?, until.as_ref(),
                )?)
            }
            "TRANSITION_AGENT" => {
                exact(fields, &["agent", "expected", "next"])?;
                registry(authority.transition_agent(
                    secret, scope, &agent(fields)?, agent_state(fields, "expected")?, agent_state(fields, "next")?,
                )?)
            }
            "TRANSITION_CONTRACT" => {
                exact(fields, &["agent", "contract", "expected", "next"])?;
                registry(authority.transition_contract(
                    secret, scope, &agent(fields)?, &contract(fields)?,
                    contract_state(fields, "expected")?, contract_state(fields, "next")?,
                )?)
            }
            "CREATE_MISSION" => {
                exact(fields, &["mission", "objective", "agent", "contract", "version"])?;
                let result = authority.create_mission(secret, scope, &MissionSpec {
                    id: &mission(fields)?,
                    objective: string(fields, "objective")?,
                    agent: &agent(fields)?,
                    contract: &contract(fields)?,
                    version: integer(fields, "version")?,
                })?;
                admission(result)
            }
            "ACTIVATE_MISSION" => {
                exact(fields, &["mission"])?;
                admission(authority.activate_mission(secret, scope, &mission(fields)?)?)
            }
            "ATTACH_EVIDENCE" => {
                exact(fields, &["mission", "reference", "payload_sha256"])?;
                let (payload, digest) = self.read_payload("payload_sha256", MAX_EVIDENCE_BYTES)?;
                let result = authority.attach_evidence(secret, scope, &EvidenceInput {
                    mission: &mission(fields)?,
                    reference: &native_ref(field(fields, "reference")?)?,
                    payload: &payload,
                    digest: &digest,
                })?;
                admission(result)
            }
            "RESTRICT_EVIDENCE" => {
                exact(fields, &["mission", "reference", "payload_sha256", "restriction"])?;
                let restriction = match string(fields, "restriction")? {
                    "WITHHELD" => EvidenceRestriction::Withheld,
                    "QUARANTINED" => EvidenceRestriction::Quarantined,
                    _ => return Err(fault(FaultCode::Unsupported)),
                };
                admission(authority.restrict_evidence(secret, scope, &RestrictionInput {
                    mission: &mission(fields)?,
                    reference: &native_ref(field(fields, "reference")?)?,
                    digest: &digest(fields, "payload_sha256")?,
                    restriction,
                })?)
            }
            "SUBMIT_PROPOSAL" | "SUBMIT_CONFIGURED_PROPOSAL" => {
                let mut keys = vec!["proposal", "mission", "agent", "contract", "version", "profile", "payload_sha256", "citations"];
                let configured = operation == "SUBMIT_CONFIGURED_PROPOSAL";
                if configured { keys.push("configuration_use"); }
                exact(fields, &keys)?;
                let (content, _) = self.read_payload("payload_sha256", MAX_ACTION_BYTES)?;
                let Value::Array(citations) = field(fields, "citations")? else {
                    return Err(fault(FaultCode::Shape));
                };
                if citations.len() > MAX_CITATIONS {
                    return Err(fault(FaultCode::Limit));
                }
                let records = citations.iter().map(citation).collect::<Outcome<Vec<_>>>()?;
                let evidence = records.iter().map(|(reference, digest)| Citation { reference, digest }).collect::<Vec<_>>();
                let input = ProposalInput {
                    id: &proposal(fields)?,
                    mission: &mission(fields)?,
                    agent: &agent(fields)?,
                    contract: &contract(fields)?,
                    version: integer(fields, "version")?,
                    profile: profile(fields)?,
                    content: &content,
                    evidence: &evidence,
                };
                if configured {
                    let usage = closed(field(fields, "configuration_use")?, &[
                        "slot", "selection_sha256", "configuration_sha256", "prompt_sha256",
                        "provider_sha256", "contract_schema_sha256",
                    ])?;
                    let configured = authority.submit_configured_proposal(secret, scope, &input, ConfigurationUse {
                        slot: string(usage, "slot")?,
                        selection: digest(usage, "selection_sha256")?,
                        configuration: digest(usage, "configuration_sha256")?,
                        prompt: digest(usage, "prompt_sha256")?,
                        provider: digest(usage, "provider_sha256")?,
                        schema: digest(usage, "contract_schema_sha256")?,
                    })?;
                    let basis = configured.proposal_basis.as_deref().map(RawDigest::of);
                    let (Value::Object(mut receipt), accepted) = admission(configured)? else {
                        return Err(fault(FaultCode::Shape));
                    };
                    receipt.insert("proposal_basis_sha256".into(), pin(basis));
                    Ok((Value::Object(receipt), accepted))
                } else {
                    admission(authority.submit_proposal(secret, scope, &input)?)
                }
            }
            "OPEN_COUNCIL" | "FREEZE_COUNCIL" => {
                exact(fields, &["proposal", "proposal_sha256"])?;
                let (id, digest) = proposal_key(fields)?;
                let proposal = PinnedProposal { id: &id, digest: &digest };
                let command = if operation == "OPEN_COUNCIL" { Review::Open(proposal) } else { Review::Freeze(proposal) };
                review(authority.adjudicate(secret, scope, command)?)
            }
            "ASSESS" => {
                exact(fields, &["proposal", "proposal_sha256", "agent", "contract", "version", "recommendation", "citation", "rationale"])?;
                let (id, digest) = proposal_key(fields)?;
                let (reference, evidence_pin) = citation(field(fields, "citation")?)?;
                let recommendation = match string(fields, "recommendation")? {
                    "BLOCK" => Recommendation::Block,
                    "HOLD" => Recommendation::Hold,
                    "PROCEED_TO_ARBITER" => Recommendation::ProceedToReview,
                    _ => return Err(fault(FaultCode::Unsupported)),
                };
                review(authority.adjudicate(secret, scope, Review::Assess(Assessment {
                    proposal: PinnedProposal { id: &id, digest: &digest },
                    reviewer_agent: &agent(fields)?,
                    reviewer_contract: &contract(fields)?,
                    version: integer(fields, "version")?,
                    recommendation,
                    evidence: Citation { reference: &reference, digest: &evidence_pin },
                    rationale: string(fields, "rationale")?,
                }))?)
            }
            "ARBITRATE" => {
                exact(fields, &["proposal", "proposal_sha256", "council_sha256"])?;
                let (id, digest) = proposal_key(fields)?;
                let council = optional_digest(field(fields, "council_sha256")?)?;
                review(authority.adjudicate(secret, scope, Review::Arbitrate {
                    proposal: PinnedProposal { id: &id, digest: &digest },
                    council_digest: council.as_ref(),
                })?)
            }
            "PROPOSE_ARBITER_POLICY" => {
                exact(fields, &["payload_sha256"])?;
                let (payload, digest) = self.read_payload("payload_sha256", MAX_ACTION_BYTES)?;
                let found = authority.propose_arbiter_policy(secret, scope, &payload, &digest)?;
                Ok((object([
                    ("reason", Value::Text(found.reason)),
                    ("authority_position", Value::Integer(found.authority_position)),
                    ("sha256", pin(found.digest)),
                ]), found.digest.is_some()))
            }
            "REQUEST_APPROVAL" | "CONSUME_APPROVAL" | "REVOKE_APPROVAL" => {
                self.approval(authority, secret, scope, operation)
            }
            "INSPECT_EVIDENCE" => {
                exact(fields, &["reference", "payload_sha256"])?;
                inspected(authority.inspect_evidence(secret, scope, &native_ref(field(fields, "reference")?)?,
                    &digest(fields, "payload_sha256")?)?, false)
            }
            "INSPECT_PROPOSAL" => {
                exact(fields, &["proposal", "proposal_sha256"])?;
                let (id, digest) = proposal_key(fields)?;
                inspected(authority.inspect_proposal(secret, scope, &id, &digest)?, false)
            }
            "INSPECT_COUNCIL" | "INSPECT_VERDICT" => {
                exact(fields, &["proposal", "proposal_sha256", "record_sha256"])?;
                let (id, digest) = proposal_key(fields)?;
                let kind = if operation == "INSPECT_COUNCIL" { RecordKind::Council } else { RecordKind::Verdict };
                inspected(authority.inspect_adjudication(secret, scope, PinnedProposal { id: &id, digest: &digest },
                    kind, &RawDigest::from_hex(string(fields, "record_sha256")?)?)?, true)
            }
            "VERIFY_HISTORY" => {
                exact(fields, &["sequence", "tip_sha256"])?;
                let history = authority.verify_decision_history(secret, scope, integer(fields, "sequence")?,
                    &digest(fields, "tip_sha256")?)?;
                let accepted = history.entry.is_some();
                Ok((object([
                    ("reason", Value::Text(history.reason)),
                    ("authority_position", Value::Integer(history.authority_position)),
                    ("entry", json_bytes(history.entry.as_deref())?),
                ]), accepted))
            }
            _ => Err(fault(FaultCode::Unsupported)),
        }
    }

    fn read_payload(&self, key: &str, cap: usize) -> Outcome<(Vec<u8>, RawDigest)> {
        let expected = digest(self.fields, key)?;
        let path = self.payload.ok_or_else(|| fault(FaultCode::BadArguments))?;
        let bytes = read_input(path, cap as u64)?;
        if RawDigest::of(&bytes) != expected {
            return Err(fault(FaultCode::Conflict));
        }
        Ok((bytes, expected))
    }

    fn approval(&self, authority: &mut LocalAuthority, secret: &SessionSecret, scope: &ProductScope,
        operation: &str,
    ) -> Outcome<(Value, bool)> {
        let fields = self.fields;
        let request_field = if operation == "REQUEST_APPROVAL" { "ttl_seconds" } else { "request_sha256" };
        exact(fields, &["proposal", "proposal_sha256", "verdict_sha256", "action_sha256", request_field])?;
        let (bytes, action_digest) = self.read_payload("action_sha256", MAX_ACTION_BYTES)?;
        let (id, proposal_digest) = proposal_key(fields)?;
        let verdict = digest(fields, "verdict_sha256")?;
        let action = Action {
            proposal: PinnedProposal { id: &id, digest: &proposal_digest }, verdict: &verdict,
            bytes: &bytes, digest: &action_digest,
        };
        let request;
        let command = match operation {
            "REQUEST_APPROVAL" => Approval::Request {
                action,
                ttl_seconds: u32::try_from(integer(fields, "ttl_seconds")?).map_err(|_| fault(FaultCode::OutOfRange))?,
            },
            "CONSUME_APPROVAL" | "REVOKE_APPROVAL" => {
                request = digest(fields, "request_sha256")?;
                if operation == "CONSUME_APPROVAL" {
                    Approval::Consume { action, request: &request }
                } else {
                    Approval::Revoke { action, request: &request }
                }
            }
            _ => return Err(fault(FaultCode::Unsupported)),
        };
        let found = authority.approval(secret, scope, command)?;
        Ok((object([
            ("reason", Value::Text(found.reason)),
            ("authority_position", Value::Integer(found.authority_position)),
            ("request_sha256", pin(found.request_digest)),
            ("entry_sha256", pin(found.entry_digest)),
            ("effect_sha256", pin(found.effect_digest)),
            ("sequence", found.sequence.map(Value::Integer).unwrap_or(Value::Null)),
        ]), found.sequence.is_some()))
    }
}

fn registry(result: Governed<()>) -> Outcome<(Value, bool)> {
    let (reason, position, accepted) = match result {
        Governed::Completed(()) => (text("RECORDED"), Value::Null, true),
        Governed::Denied(denied) => (Value::Text(denied.reason), Value::Integer(denied.position), false),
    };
    Ok((object([("reason", reason), ("authority_position", position)]), accepted))
}

fn admission(result: syneqis_identity::local::admission::Admission) -> Outcome<(Value, bool)> {
    Ok((object([
        ("reason", Value::Text(result.reason)),
        ("authority_position", Value::Integer(result.authority_position)),
        ("sha256", pin(result.digest)),
        ("blocking_reference", json_bytes(result.blocking_reference.as_deref())?),
    ]), result.digest.is_some()))
}

fn review(result: syneqis_identity::local::adjudication::Finding) -> Outcome<(Value, bool)> {
    Ok((object([
        ("reason", Value::Text(result.reason)),
        ("authority_position", Value::Integer(result.authority_position)),
        ("sha256", pin(result.digest)),
        ("verdict", result.verdict.map(Value::Text).unwrap_or(Value::Null)),
    ]), result.digest.is_some()))
}

fn inspected(result: Inspection, payload_is_envelope: bool) -> Outcome<(Value, bool)> {
    let position = Value::Integer(result.authority_position);
    match result.outcome {
        ReadOutcome::Found { payload, envelope, original_position } => Ok((object([
            ("reason", text("FOUND")),
            ("authority_position", position),
            ("record_position", Value::Integer(original_position)),
            ("payload_sha256", pin(Some(RawDigest::of(&payload)))),
            ("envelope", json_bytes(if payload_is_envelope { Some(&payload) } else { envelope.as_deref() })?),
        ]), true)),
        ReadOutcome::Refused(reason) => Ok((object([
            ("reason", Value::Text(reason)), ("authority_position", position),
        ]), false)),
    }
}

fn exact(fields: &Fields, keys: &[&str]) -> Outcome<()> {
    if fields.len() != keys.len() || keys.iter().any(|key| !fields.contains_key(*key)) {
        return Err(fault(FaultCode::Shape));
    }
    Ok(())
}

fn fields_of(value: &Value) -> Outcome<&Fields> {
    match value {
        Value::Object(fields) => Ok(fields),
        _ => Err(fault(FaultCode::Shape)),
    }
}

fn closed<'a>(value: &'a Value, keys: &[&str]) -> Outcome<&'a Fields> {
    let fields = fields_of(value)?;
    exact(fields, keys)?;
    Ok(fields)
}

fn field<'a>(fields: &'a Fields, key: &str) -> Outcome<&'a Value> {
    fields.get(key).ok_or_else(|| fault(FaultCode::Shape))
}

fn string<'a>(fields: &'a Fields, key: &str) -> Outcome<&'a str> {
    match field(fields, key)? {
        Value::Text(value) => Ok(value),
        _ => Err(fault(FaultCode::Shape)),
    }
}

fn integer(fields: &Fields, key: &str) -> Outcome<i64> {
    match field(fields, key)? {
        Value::Integer(value) => Ok(*value),
        _ => Err(fault(FaultCode::Shape)),
    }
}

fn digest(fields: &Fields, key: &str) -> Outcome<RawDigest> {
    RawDigest::from_hex(string(fields, key)?)
}

fn optional_digest(value: &Value) -> Outcome<Option<RawDigest>> {
    match value {
        Value::Null => Ok(None),
        Value::Text(value) => Ok(Some(RawDigest::from_hex(value)?)),
        _ => Err(fault(FaultCode::Shape)),
    }
}

fn pin(digest: Option<RawDigest>) -> Value {
    digest.map(|digest| text(&hex(digest.as_bytes()))).unwrap_or(Value::Null)
}

fn json_bytes(bytes: Option<&[u8]>) -> Outcome<Value> {
    bytes.map(|value| WireV1::parse_strict(value, &limits())).unwrap_or(Ok(Value::Null))
}

fn native_ref(value: &Value) -> Outcome<NativeRef> {
    NativeRef::try_from_wire(&WireV1::canonical_wire(value, &limits())?, &limits())
}

fn citation(value: &Value) -> Outcome<(NativeRef, RawDigest)> {
    let fields = closed(value, &["reference", "payload_sha256"])?;
    Ok((native_ref(field(fields, "reference")?)?, digest(fields, "payload_sha256")?))
}

fn mission(fields: &Fields) -> Outcome<MissionId> { MissionId::parse(string(fields, "mission")?) }
fn agent(fields: &Fields) -> Outcome<ValkyrieId> { ValkyrieId::parse(string(fields, "agent")?) }
fn contract(fields: &Fields) -> Outcome<CapabilityContractId> { CapabilityContractId::parse(string(fields, "contract")?) }
fn proposal(fields: &Fields) -> Outcome<ProposalId> { ProposalId::parse(string(fields, "proposal")?) }
fn proposal_key(fields: &Fields) -> Outcome<(ProposalId, RawDigest)> {
    Ok((proposal(fields)?, digest(fields, "proposal_sha256")?))
}

fn profile(fields: &Fields) -> Outcome<ProposalProfile> {
    match string(fields, "profile")? {
        "RESEARCH_NOTE" => Ok(ProposalProfile::ResearchNote),
        "REPLAY_ASSESSMENT" => Ok(ProposalProfile::ReplayAssessment),
        _ => Err(fault(FaultCode::Unsupported)),
    }
}

fn agent_state(fields: &Fields, key: &str) -> Outcome<AgentState> {
    match string(fields, key)? {
        "DRAFT" => Ok(AgentState::Draft),
        "ACTIVE" => Ok(AgentState::Active),
        "SUSPENDED" => Ok(AgentState::Suspended),
        "REVOKED" => Ok(AgentState::Revoked),
        _ => Err(fault(FaultCode::Unsupported)),
    }
}

fn contract_state(fields: &Fields, key: &str) -> Outcome<ContractState> {
    Ok(match agent_state(fields, key)? {
        AgentState::Draft => ContractState::Draft,
        AgentState::Active => ContractState::Active,
        AgentState::Suspended => ContractState::Suspended,
        AgentState::Revoked => ContractState::Revoked,
    })
}
