//! Current agent eligibility for the two local, synthetic capability profiles.

use super::registry::{AgentRole, ContractProfile};
use super::{fault, n, storage, t, Evaluation, Governed, LocalAuthority, SessionSecret};
use syneqis_kernel::{CapabilityContractId, ProductScope, Timestamp, ValidatedText, ValkyrieId};
use syneqis_proposals::ProposalProfile;
use syneqis_storage::{SqlValue, SqliteSession};
use syneqis_wire::{FaultCode, Outcome};

/// The consuming module must identify the exact contract version and declare
/// the complete intended use. All five labels are case-sensitive.
pub struct CapabilityRequest<'a> {
    pub agent: &'a ValkyrieId,
    pub contract: &'a CapabilityContractId,
    pub version: i64,
    pub tool: &'a str,
    pub operation: &'a str,
    pub action_class: &'a str,
    pub output: &'a str,
    pub data_scope: &'a str,
}

/// This is a recorded compatibility finding. It does not dispatch a tool.
#[derive(Debug, Eq, PartialEq)]
pub struct CapabilityFinding {
    pub authority_position: i64,
    pub compatibility: Compatibility,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Compatibility {
    MatchesProfile,
    Refused(&'static str),
}

impl Compatibility {
    pub fn reason(self) -> &'static str {
        match self {
            Self::MatchesProfile => "PERMITTED_BY_CONTRACT",
            Self::Refused(reason) => reason,
        }
    }

    /// Both supported profiles require the caller to capture evidence of use.
    pub fn evidence_capture_required(self) -> bool {
        self == Self::MatchesProfile
    }
}

impl LocalAuthority {
    /// Check current M02 and M03 authority in one transaction. A denial at
    /// M02 retains the attempted tuple without inspecting the registry.
    pub fn check_capability(
        &mut self,
        secret: &SessionSecret,
        scope: &ProductScope,
        request: &CapabilityRequest<'_>,
    ) -> Outcome<Governed<CapabilityFinding>> {
        validate_request(request)?;
        self.with_evaluation(secret, scope, "valkyrie.read", |db, authority| {
            let compatibility = record_check(db, &authority, request)?;
            match compatibility {
                Some(compatibility) => Ok(Governed::Completed(CapabilityFinding {
                    authority_position: authority.position,
                    compatibility,
                })),
                None => Ok(Governed::Denied(authority)),
            }
        })
    }
}

pub(super) fn validate_request(request: &CapabilityRequest<'_>) -> Outcome<()> {
    let labels = [
        request.tool,
        request.operation,
        request.action_class,
        request.output,
        request.data_scope,
    ];
    if request.version <= 0
        || labels.iter().any(|label| {
            label.is_empty() || label.len() > 191 || !label.bytes().all(|ch| ch.is_ascii_graphic())
        })
    {
        return Err(fault(FaultCode::BadArguments));
    }
    Ok(())
}

// Admission uses the same checker and audit row under its proposal.submit
// evaluation. It never accepts a prior inspection as a current capability.
pub(super) fn record_check(
    db: &mut SqliteSession,
    authority: &Evaluation,
    request: &CapabilityRequest<'_>,
) -> Outcome<Option<Compatibility>> {
    let compatibility = if authority.may_request() {
        Some(evaluate(db, authority, request)?)
    } else {
        None
    };
    let reason = compatibility
        .map(Compatibility::reason)
        .unwrap_or(&authority.reason);
    db.execute(
        "INSERT INTO capability_checks(authority_position,agent_id,expected_contract,\
                 expected_version,tool,operation,action_class,output,data_scope,reason) \
                 VALUES(?,?,?,?,?,?,?,?,?,?)",
        &[
            n(authority.position),
            t(request.agent.as_str()),
            t(request.contract.as_str()),
            n(request.version),
            t(request.tool),
            t(request.operation),
            t(request.action_class),
            t(request.output),
            t(request.data_scope),
            t(reason),
        ],
    )?;
    Ok(compatibility)
}

fn evaluate(
    db: &mut SqliteSession,
    authority: &Evaluation,
    request: &CapabilityRequest<'_>,
) -> Outcome<Compatibility> {
    let agents = db.execute(
        "SELECT role, (SELECT state FROM capability_agent_states s WHERE s.agent_id=a.agent_id \
         ORDER BY position DESC LIMIT 1) FROM capability_agents a WHERE agent_id=?",
        &[t(request.agent.as_str())],
    )?;
    let role = match agents.first().map(Vec::as_slice) {
        None => return Ok(Compatibility::Refused("VALKYRIE_NOT_REGISTERED")),
        Some([SqlValue::Text(role), SqlValue::Text(state)]) => match state.as_str() {
            "ACTIVE" => role.as_str(),
            "DRAFT" => return Ok(Compatibility::Refused("VALKYRIE_NOT_ACTIVE")),
            "SUSPENDED" => return Ok(Compatibility::Refused("VALKYRIE_SUSPENDED")),
            "REVOKED" => return Ok(Compatibility::Refused("VALKYRIE_REVOKED")),
            _ => return Err(storage()),
        },
        _ => return Err(storage()),
    };

    let contracts = db.execute(
        "SELECT profile, valid_from, valid_until, \
         (SELECT state FROM capability_transitions s WHERE s.contract_id=c.contract_id \
         ORDER BY position DESC LIMIT 1) FROM capability_contracts c \
         WHERE contract_id=? AND agent_id=? AND version=?",
        &[
            t(request.contract.as_str()),
            t(request.agent.as_str()),
            n(request.version),
        ],
    )?;
    let (profile, start, end, state) = match contracts.first().map(Vec::as_slice) {
        None => return Ok(Compatibility::Refused("CONTRACT_VERSION_MISMATCH")),
        Some([SqlValue::Text(profile), SqlValue::Text(start), end, SqlValue::Text(state)]) => {
            (profile.as_str(), start, end, state.as_str())
        }
        _ => return Err(storage()),
    };
    match state {
        "ACTIVE" => (),
        "DRAFT" | "SUPERSEDED" | "SUSPENDED" | "REVOKED" => {
            return Ok(Compatibility::Refused("CONTRACT_NOT_ACTIVE"))
        }
        _ => return Err(storage()),
    }
    let start = Timestamp::try_from_text(start)?;
    let end = match end {
        SqlValue::Null => None,
        SqlValue::Text(end) => Some(Timestamp::try_from_text(end)?),
        _ => return Err(storage()),
    };
    let now = authority.evaluated_at.as_str();
    if now < start.as_str() || end.as_ref().is_some_and(|end| now >= end.as_str()) {
        return Ok(Compatibility::Refused("CONTRACT_OUTSIDE_VALIDITY"));
    }

    let permitted = if profile == ContractProfile::ResearchNote.label()
        && role == AgentRole::Researcher.label()
    {
        ProposalProfile::ResearchNote
    } else if profile == ContractProfile::ReplayAssessment.label()
        && role == AgentRole::Reviewer.label()
    {
        ProposalProfile::ReplayAssessment
    } else {
        return Err(storage());
    };
    Ok(
        if request.tool != permitted.tool() || request.operation != permitted.operation() {
            Compatibility::Refused("CONTRACT_TOOL_RIGHT_VIOLATION")
        } else if request.action_class != permitted.action_class() {
            Compatibility::Refused("ACTION_CLASS_EXCEEDS_CONTRACT_MAXIMUM")
        } else if request.output != permitted.output() {
            Compatibility::Refused("CONTRACT_OUTPUT_CLASS_VIOLATION")
        } else if request.data_scope != permitted.data_scope() {
            Compatibility::Refused("CONTRACT_DATA_SCOPE_VIOLATION")
        } else {
            Compatibility::MatchesProfile
        },
    )
}
