//! Versioned contracts for local synthetic agents. Registry writes use a live
//! human session and commit with its permission evaluation.
use super::{
    fault, n, one, opt, storage, t, Command, Evaluation, Governed, LocalAuthority, SessionSecret,
};
use syneqis_kernel::{CapabilityContractId, ProductScope, Timestamp, ValkyrieId};
use syneqis_storage::{SqlValue, SqliteSession};
use syneqis_wire::{FaultCode, Outcome, Value};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AgentRole {
    Researcher,
    Reviewer,
}

impl AgentRole {
    pub fn label(self) -> &'static str {
        match self {
            Self::Researcher => "RESEARCHER",
            Self::Reviewer => "REVIEWER",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContractProfile {
    ResearchNote,
    ReplayAssessment,
}

impl ContractProfile {
    pub fn label(self) -> &'static str {
        match self {
            Self::ResearchNote => "RESEARCH_NOTE",
            Self::ReplayAssessment => "REPLAY_ASSESSMENT",
        }
    }

    fn role(self) -> AgentRole {
        match self {
            Self::ResearchNote => AgentRole::Researcher,
            Self::ReplayAssessment => AgentRole::Reviewer,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AgentState {
    Draft,
    Active,
    Suspended,
    Revoked,
}

impl AgentState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Draft => "DRAFT",
            Self::Active => "ACTIVE",
            Self::Suspended => "SUSPENDED",
            Self::Revoked => "REVOKED",
        }
    }

    fn can_transition(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Draft | Self::Suspended, Self::Active)
                | (Self::Active, Self::Suspended)
                | (Self::Draft | Self::Active | Self::Suspended, Self::Revoked)
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContractState {
    Draft,
    Active,
    Suspended,
    Revoked,
    Superseded,
}

impl ContractState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Draft => "DRAFT",
            Self::Active => "ACTIVE",
            Self::Suspended => "SUSPENDED",
            Self::Revoked => "REVOKED",
            Self::Superseded => "SUPERSEDED",
        }
    }

    fn can_transition(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Draft | Self::Suspended, Self::Active)
                | (Self::Active, Self::Suspended)
                | (Self::Draft | Self::Active | Self::Suspended, Self::Revoked)
        )
    }
}

fn command_details<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Object(
        fields
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value))
            .collect(),
    )
}

fn transition_details(expected: &str, next: &str) -> Value {
    command_details([
        ("expected", Value::Text(expected.to_owned())),
        ("next", Value::Text(next.to_owned())),
    ])
}

fn check_administrator(evaluation: &Evaluation, agent: &ValkyrieId) -> Outcome<()> {
    match evaluation.actor.as_deref() {
        Some(actor) if actor != agent.as_str() => Ok(()),
        _ => Err(fault(FaultCode::Identity)),
    }
}

fn agent_row(db: &mut SqliteSession, agent: &ValkyrieId) -> Outcome<(String, String)> {
    let rows = db.execute(
        "SELECT a.role, s.state FROM capability_agents a JOIN capability_agent_states s
         ON s.agent_id=a.agent_id WHERE a.agent_id=?1 ORDER BY s.position DESC LIMIT 1",
        &[t(agent.as_str())],
    )?;
    match rows.first().map(Vec::as_slice) {
        Some([SqlValue::Text(role), SqlValue::Text(state)]) => Ok((role.clone(), state.clone())),
        None => Err(fault(FaultCode::MissingPrerequisite)),
        _ => Err(storage()),
    }
}

fn agent_event(
    db: &mut SqliteSession,
    agent: &ValkyrieId,
    state: AgentState,
    authority: i64,
) -> Outcome<()> {
    db.execute(
        "INSERT INTO capability_agent_states(agent_id,state,authority_position) VALUES(?,?,?)",
        &[t(agent.as_str()), t(state.label()), n(authority)],
    )?;
    Ok(())
}

fn contract_event(
    db: &mut SqliteSession,
    agent: &ValkyrieId,
    contract_id: &str,
    state: ContractState,
    authority: i64,
) -> Outcome<()> {
    db.execute(
        "INSERT INTO capability_transitions(agent_id,contract_id,state,authority_position) VALUES(?,?,?,?)",
        &[t(agent.as_str()), t(contract_id), t(state.label()), n(authority)],
    )?;
    Ok(())
}

// An activation establishes the highest version ever in force for this agent.
// Its latest transition independently determines whether that contract is still active.
const LAST_ACTIVATION: &str = "SELECT h.contract_id, c.version, c.valid_from, c.valid_until,
    (SELECT state FROM capability_transitions WHERE contract_id=h.contract_id
     ORDER BY position DESC LIMIT 1)
    FROM capability_transitions h JOIN capability_contracts c ON c.contract_id=h.contract_id
    WHERE h.agent_id=?1 AND h.state='ACTIVE' ORDER BY h.position DESC LIMIT 1";

struct LastActivation {
    contract_id: String,
    version: i64,
    state: String,
    valid_from: String,
    valid_until: Option<String>,
}

impl LastActivation {
    fn effective_at(&self, now: &str) -> bool {
        self.state == ContractState::Active.label()
            && self.valid_from.as_str() <= now
            && self
                .valid_until
                .as_ref()
                .is_none_or(|end| now < end.as_str())
    }
}

fn last_activation(db: &mut SqliteSession, agent: &ValkyrieId) -> Outcome<Option<LastActivation>> {
    let rows = db.execute(LAST_ACTIVATION, &[t(agent.as_str())])?;
    match rows.first().map(Vec::as_slice) {
        None => Ok(None),
        Some(
            [SqlValue::Text(contract), SqlValue::Integer(version), SqlValue::Text(start), until, SqlValue::Text(state)],
        ) => {
            let valid_until = match until {
                SqlValue::Null => None,
                SqlValue::Text(end) => Some(end.clone()),
                _ => return Err(storage()),
            };
            Ok(Some(LastActivation {
                contract_id: contract.clone(),
                version: *version,
                state: state.clone(),
                valid_from: start.clone(),
                valid_until,
            }))
        }
        _ => Err(storage()),
    }
}

fn supersede_predecessor(
    db: &mut SqliteSession,
    agent: &ValkyrieId,
    version: i64,
    authority: i64,
) -> Outcome<()> {
    if let Some(prior) = last_activation(db, agent)? {
        if prior.version > version {
            return Err(fault(FaultCode::InvalidTransition));
        }
        if prior.version < version && prior.state == ContractState::Active.label() {
            contract_event(
                db,
                agent,
                &prior.contract_id,
                ContractState::Superseded,
                authority,
            )?;
        }
    }
    Ok(())
}

impl LocalAuthority {
    pub fn register_agent(
        &mut self,
        secret: &SessionSecret,
        scope: &ProductScope,
        agent: &ValkyrieId,
        role: AgentRole,
    ) -> Outcome<Governed<()>> {
        self.govern_registry(
            secret,
            scope,
            "valkyrie.register",
            Command {
                name: "REGISTER_AGENT",
                agent: agent.as_str(),
                contract: None,
                details: command_details([("role", Value::Text(role.label().to_owned()))]),
            },
            |db, evaluation| {
                check_administrator(evaluation, agent)?;
                if !db
                    .execute(
                        "SELECT 1 FROM capability_agents WHERE agent_id=?1",
                        &[t(agent.as_str())],
                    )?
                    .is_empty()
                {
                    return Err(fault(FaultCode::Conflict));
                }
                db.execute(
                    "INSERT INTO capability_agents(agent_id,role,registered_at) VALUES(?,?,?)",
                    &[t(agent.as_str()), t(role.label()), n(evaluation.position)],
                )?;
                agent_event(db, agent, AgentState::Draft, evaluation.position)
            },
        )
    }

    pub fn transition_agent(
        &mut self,
        secret: &SessionSecret,
        scope: &ProductScope,
        agent: &ValkyrieId,
        expected: AgentState,
        next: AgentState,
    ) -> Outcome<Governed<()>> {
        self.govern_registry(
            secret,
            scope,
            "valkyrie.administer_contract",
            Command {
                name: "TRANSITION_AGENT",
                agent: agent.as_str(),
                contract: None,
                details: transition_details(expected.label(), next.label()),
            },
            |db, evaluation| {
                check_administrator(evaluation, agent)?;
                let (_, state) = agent_row(db, agent)?;
                if state != expected.label() || !expected.can_transition(next) {
                    return Err(fault(FaultCode::InvalidTransition));
                }
                if next == AgentState::Active
                    && !last_activation(db, agent)?
                        .is_some_and(|head| head.effective_at(&evaluation.evaluated_at))
                {
                    return Err(fault(FaultCode::MissingPrerequisite));
                }
                agent_event(db, agent, next, evaluation.position)
            },
        )
    }

    pub fn draft_contract(
        &mut self,
        secret: &SessionSecret,
        scope: &ProductScope,
        agent: &ValkyrieId,
        contract: &CapabilityContractId,
        version: i64,
        profile: ContractProfile,
        valid_from: &Timestamp,
        valid_until: Option<&Timestamp>,
    ) -> Outcome<Governed<()>> {
        self.govern_registry(
            secret,
            scope,
            "valkyrie.administer_contract",
            Command {
                name: "DRAFT_CONTRACT",
                agent: agent.as_str(),
                contract: Some(contract.as_str()),
                details: command_details([
                    // Decimal text preserves even out-of-range attempts in the wire v1 audit.
                    ("version", Value::Text(version.to_string())),
                    ("profile", Value::Text(profile.label().to_owned())),
                    ("valid_from", Value::Text(valid_from.as_str().to_owned())),
                    (
                        "valid_until",
                        valid_until.map_or(Value::Null, |end| Value::Text(end.as_str().to_owned())),
                    ),
                ]),
            },
            |db, evaluation| {
                check_administrator(evaluation, agent)?;
                if version <= 0
                    || valid_until.is_some_and(|end| valid_from.as_str() >= end.as_str())
                {
                    return Err(fault(FaultCode::OutOfRange));
                }
                let (role, state) = agent_row(db, agent)?;
                if state == AgentState::Revoked.label() {
                    return Err(fault(FaultCode::InvalidTransition));
                }
                if role != profile.role().label() {
                    return Err(fault(FaultCode::Conflict));
                }
                let highest = one(db.execute(
                    "SELECT COALESCE(MAX(version),0) FROM capability_contracts WHERE agent_id=?1",
                    &[t(agent.as_str())],
                )?)?;
                let [SqlValue::Integer(highest)] = highest.as_slice() else {
                    return Err(storage());
                };
                if highest.checked_add(1) != Some(version)
                    || !db
                        .execute(
                            "SELECT 1 FROM capability_contracts WHERE contract_id=?1",
                            &[t(contract.as_str())],
                        )?
                        .is_empty()
                {
                    return Err(fault(FaultCode::Conflict));
                }
                db.execute(
                    "INSERT INTO capability_contracts
                 (contract_id,agent_id,version,profile,valid_from,valid_until,drafted_at)
                 VALUES(?,?,?,?,?,?,?)",
                    &[
                        t(contract.as_str()),
                        t(agent.as_str()),
                        n(version),
                        t(profile.label()),
                        t(valid_from.as_str()),
                        opt(valid_until.map(Timestamp::as_str)),
                        n(evaluation.position),
                    ],
                )?;
                contract_event(
                    db,
                    agent,
                    contract.as_str(),
                    ContractState::Draft,
                    evaluation.position,
                )
            },
        )
    }

    pub fn transition_contract(
        &mut self,
        secret: &SessionSecret,
        scope: &ProductScope,
        agent: &ValkyrieId,
        contract: &CapabilityContractId,
        expected: ContractState,
        next: ContractState,
    ) -> Outcome<Governed<()>> {
        let command = Command {
            name: "TRANSITION_CONTRACT",
            agent: agent.as_str(),
            contract: Some(contract.as_str()),
            details: transition_details(expected.label(), next.label()),
        };
        self.govern_registry(
            secret,
            scope,
            "valkyrie.administer_contract",
            command,
            |db, evaluation| {
                check_administrator(evaluation, agent)?;
                let (_, agent_state) = agent_row(db, agent)?;
                let rows = db.execute(
                    "SELECT c.version, s.state, c.valid_until FROM capability_contracts c
                 JOIN capability_transitions s
                 ON s.contract_id=c.contract_id WHERE c.agent_id=?1 AND c.contract_id=?2
                 ORDER BY s.position DESC LIMIT 1",
                    &[t(agent.as_str()), t(contract.as_str())],
                )?;
                let (version, state, until) = match rows.first().map(Vec::as_slice) {
                    Some([SqlValue::Integer(v), SqlValue::Text(s), SqlValue::Null]) => {
                        (*v, s, None)
                    }
                    Some([SqlValue::Integer(v), SqlValue::Text(s), SqlValue::Text(end)]) => {
                        (*v, s, Some(end))
                    }
                    None => return Err(fault(FaultCode::MissingPrerequisite)),
                    _ => return Err(storage()),
                };
                if state != expected.label() || !expected.can_transition(next) {
                    return Err(fault(FaultCode::InvalidTransition));
                }
                if next == ContractState::Active {
                    if agent_state == AgentState::Revoked.label()
                        || until.is_some_and(|end| end <= &evaluation.evaluated_at)
                    {
                        return Err(fault(FaultCode::InvalidTransition));
                    }
                    supersede_predecessor(db, agent, version, evaluation.position)?;
                }
                contract_event(db, agent, contract.as_str(), next, evaluation.position)
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn last_activation_seeks_agent_and_contract_event_heads() {
        let mut db = SqliteSession::in_memory().unwrap_or_else(|_| panic!("open memory store"));
        super::super::admit(&mut db).unwrap_or_else(|_| panic!("admit authority schema"));
        let plan = db
            .execute(
                &format!("EXPLAIN QUERY PLAN {LAST_ACTIVATION}"),
                &[t("agent")],
            )
            .unwrap_or_else(|_| panic!("explain activation lookup"));
        let detail: Vec<_> = plan
            .iter()
            .filter_map(|row| match row.last() {
                Some(SqlValue::Text(detail)) => Some(detail.as_str()),
                _ => None,
            })
            .collect();
        for index in ["capability_last_activation", "capability_contract_head"] {
            assert!(
                detail
                    .iter()
                    .any(|line| line.starts_with("SEARCH ") && line.contains(index)),
                "{detail:?}"
            );
        }
        assert!(
            !detail
                .iter()
                .any(|line| line.starts_with("SCAN ") || line.contains("TEMP B-TREE")),
            "{detail:?}"
        );
    }
}
