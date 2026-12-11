use std::{fs, path::PathBuf, sync::Barrier, thread};

use syneqis_identity::local::{
    eligibility::{CapabilityFinding, CapabilityRequest},
    registry::{AgentRole, AgentState, ContractProfile, ContractState},
    Governed, LocalAuthority, SessionSecret,
};
use syneqis_kernel::{
    CapabilityContractId, OperatorId, ProductScope, RawDigest, SourceSystemId, TenantId, Timestamp,
    ValidatedText, ValkyrieId, WorkspaceId,
};
use syneqis_storage::{SqlValue, SqliteSession};
use syneqis_wire::{Fault, FaultCode, Outcome};

const ADMIN: &[&str] = &[
    "valkyrie.read",
    "valkyrie.register",
    "valkyrie.administer_contract",
];

#[track_caller]
fn ok<T>(result: Outcome<T>) -> T {
    result.unwrap_or_else(|_| panic!("unexpected local authority fault"))
}

#[track_caller]
fn allowed<T>(result: Outcome<Governed<T>>) -> T {
    match ok(result) {
        Governed::Completed(value) => value,
        Governed::Denied(evaluation) => panic!("denied: {}", evaluation.reason),
    }
}

#[track_caller]
fn denied<T>(result: Outcome<Governed<T>>, reason: &str) {
    match ok(result) {
        Governed::Denied(evaluation) => assert_eq!(evaluation.reason, reason),
        Governed::Completed(_) => panic!("expected refusal for {reason}"),
    }
}

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "syneqis-capabilities-{}",
            ValkyrieId::new_v4().unwrap().as_str()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn database(&self) -> PathBuf {
        self.0.join("authority.sqlite3")
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn timestamp(value: &str) -> Timestamp {
    ok(Timestamp::try_from_text(value))
}

fn since() -> Timestamp {
    timestamp("2000-01-01T00:00:00.000Z")
}

struct Fixture {
    directory: Directory,
    db: LocalAuthority,
    scope: ProductScope,
    secret: SessionSecret,
    agent: ValkyrieId,
    contract: CapabilityContractId,
}

impl Fixture {
    fn new(permissions: &[&str]) -> Self {
        let directory = Directory::new();
        let mut db = ok(LocalAuthority::open(&directory.database()));
        let grants = permissions
            .iter()
            .map(|p| format!(r#"{{"role_id":"reviewer","permission_key":"{p}"}}"#))
            .collect::<Vec<_>>()
            .join(",");
        let policy = include_str!("fixtures/evidence_read.json")
            .replace(
                "syneqis-m02-evidence-read/v1",
                "syneqis-m02-local-policy/v1",
            )
            .replace("  \"observed_at\": \"2030-01-01T12:00:00.000Z\",\n", "")
            .replace("2030-01-01T12:00:00.000Z", "2000-01-01T00:00:00.000Z")
            .replace("2030-01-01T13:00:00.000Z", "9999-12-31T23:59:59.999Z")
            .replace(
                r#"{"role_id":"reviewer","permission_key":"evidence.read"}"#,
                &grants,
            );
        ok(db.install_policy(None, policy.as_bytes(), &RawDigest::of(policy.as_bytes())));
        let secret = ok(db.issue_session(&ok(OperatorId::parse("auditor")), 3600)).secret;
        let scope = ProductScope {
            source_system: ok(SourceSystemId::parse("demo")),
            tenant: ok(TenantId::parse("north")),
            workspace: Some(ok(WorkspaceId::parse("lab"))),
        };
        Self {
            directory,
            db,
            scope,
            secret,
            agent: ok(ValkyrieId::parse("agent-a")),
            contract: ok(CapabilityContractId::parse("contract-1")),
        }
    }

    fn register(&mut self, role: AgentRole) {
        allowed(
            self.db
                .register_agent(&self.secret, &self.scope, &self.agent, role),
        );
    }

    fn draft(&mut self, profile: ContractProfile) {
        allowed(self.db.draft_contract(
            &self.secret,
            &self.scope,
            &self.agent,
            &self.contract,
            1,
            profile,
            &since(),
            None,
        ));
    }

    fn promote(&mut self) {
        allowed(self.db.transition_contract(
            &self.secret,
            &self.scope,
            &self.agent,
            &self.contract,
            ContractState::Draft,
            ContractState::Active,
        ));
        allowed(self.db.transition_agent(
            &self.secret,
            &self.scope,
            &self.agent,
            AgentState::Draft,
            AgentState::Active,
        ));
    }

    fn check(&mut self) -> CapabilityFinding {
        allowed(self.db.check_capability(
            &self.secret,
            &self.scope,
            &research(&self.agent, &self.contract),
        ))
    }

    fn reader(&self) -> SqliteSession {
        ok(SqliteSession::open_read_only(&self.directory.database()))
    }
}

fn research<'a>(
    agent: &'a ValkyrieId,
    contract: &'a CapabilityContractId,
) -> CapabilityRequest<'a> {
    CapabilityRequest {
        agent,
        contract,
        version: 1,
        tool: "evidence_catalogue",
        operation: "read",
        action_class: "OBSERVE",
        output: "INTERNAL_RESEARCH_NOTE",
        data_scope: "SYNTHETIC_TEST_FIXTURES",
    }
}

fn count(db: &mut SqliteSession, from: &str) -> i64 {
    let rows = ok(db.execute(&format!("SELECT count(*) FROM {from}"), &[]));
    match rows.as_slice() {
        [row] => match row.as_slice() {
            [SqlValue::Integer(value)] => *value,
            _ => panic!("expected one integer"),
        },
        _ => panic!("expected one row"),
    }
}

#[test]
fn denied_operator_leaves_registry_unchanged_and_each_refusal_is_auditable() {
    let mut f = Fixture::new(&["valkyrie.read"]);
    denied(
        f.db.register_agent(&f.secret, &f.scope, &f.agent, AgentRole::Researcher),
        "PERMISSION_NOT_GRANTED",
    );
    denied(
        f.db.draft_contract(
            &f.secret,
            &f.scope,
            &f.agent,
            &f.contract,
            1,
            ContractProfile::ResearchNote,
            &since(),
            None,
        ),
        "PERMISSION_NOT_GRANTED",
    );
    denied(
        f.db.transition_agent(
            &f.secret,
            &f.scope,
            &f.agent,
            AgentState::Draft,
            AgentState::Active,
        ),
        "PERMISSION_NOT_GRANTED",
    );
    denied(
        f.db.transition_contract(
            &f.secret,
            &f.scope,
            &f.agent,
            &f.contract,
            ContractState::Draft,
            ContractState::Active,
        ),
        "PERMISSION_NOT_GRANTED",
    );
    let mut foreign = f.scope.clone();
    foreign.workspace = Some(ok(WorkspaceId::parse("other")));
    denied(
        f.db.check_capability(&f.secret, &foreign, &research(&f.agent, &f.contract)),
        "SCOPE_MISMATCH",
    );
    denied(
        f.db.check_capability(
            &SessionSecret::from_bytes([0; 32]),
            &f.scope,
            &research(&f.agent, &f.contract),
        ),
        "AUTHENTICATION_FAILED",
    );
    let mut rows = f.reader();
    assert_eq!(count(&mut rows, "authority_evaluations"), 6);
    assert_eq!(count(&mut rows,
        "capability_commands c JOIN authority_evaluations e ON e.position=c.authority_position WHERE e.reason='PERMISSION_NOT_GRANTED' AND c.agent_id='agent-a'"), 4);
    assert_eq!(count(&mut rows,
        "capability_checks c JOIN authority_evaluations e ON e.position=c.authority_position WHERE c.reason=e.reason AND c.expected_contract='contract-1' AND c.tool='evidence_catalogue' AND c.operation='read'"), 2);
    for table in [
        "capability_agents",
        "capability_contracts",
        "capability_transitions",
        "capability_agent_states",
    ] {
        assert_eq!(count(&mut rows, table), 0, "{table}");
    }
}

#[test]
fn authorized_human_must_activate_the_contract_and_agent_before_eligibility() {
    let mut f = Fixture::new(ADMIN);
    assert_eq!(f.check().compatibility.reason(), "VALKYRIE_NOT_REGISTERED");
    f.register(AgentRole::Researcher);
    f.draft(ContractProfile::ResearchNote);
    assert!(matches!(
        f.db.transition_agent(
            &f.secret,
            &f.scope,
            &f.agent,
            AgentState::Draft,
            AgentState::Active
        ),
        Err(Fault {
            code: FaultCode::MissingPrerequisite,
            ..
        })
    ));
    assert_eq!(f.check().compatibility.reason(), "VALKYRIE_NOT_ACTIVE");
    allowed(f.db.transition_contract(
        &f.secret,
        &f.scope,
        &f.agent,
        &f.contract,
        ContractState::Draft,
        ContractState::Active,
    ));
    assert_eq!(f.check().compatibility.reason(), "VALKYRIE_NOT_ACTIVE");
    allowed(f.db.transition_agent(
        &f.secret,
        &f.scope,
        &f.agent,
        AgentState::Draft,
        AgentState::Active,
    ));
    let finding = f.check();
    assert_eq!(finding.compatibility.reason(), "PERMITTED_BY_CONTRACT");
    assert!(finding.compatibility.evidence_capture_required());
    let authority_position = finding.authority_position;
    let path = f.directory.database();
    drop(f.db);
    let mut reopened = ok(LocalAuthority::open(&path));
    let next =
        allowed(reopened.check_capability(&f.secret, &f.scope, &research(&f.agent, &f.contract)));
    assert!(next.authority_position > authority_position);
    let mut rows = ok(SqliteSession::open_read_only(&path));
    assert_eq!(count(&mut rows,
        "capability_checks c JOIN authority_evaluations e ON e.position=c.authority_position WHERE e.permission='valkyrie.read' AND e.reason='GRANTED'"), 5);
    assert_eq!(count(&mut rows, "capability_agents"), 1);
    assert_eq!(count(&mut rows, "capability_contracts"), 1);
    drop(rows);
    let mut writer = ok(SqliteSession::open(&path));
    for table in [
        "capability_agents",
        "capability_contracts",
        "capability_transitions",
        "capability_agent_states",
        "capability_checks",
        "capability_commands",
    ] {
        assert!(
            writer
                .execute(&format!("DELETE FROM {table}"), &[])
                .is_err(),
            "{table}"
        );
    }
}

#[test]
fn every_requested_dimension_is_checked_against_the_pinned_profile() {
    let mut f = Fixture::new(ADMIN);
    f.register(AgentRole::Researcher);
    f.draft(ContractProfile::ResearchNote);
    f.promote();
    let states = count(&mut f.reader(), "capability_agent_states");
    let transitions = count(&mut f.reader(), "capability_transitions");
    let request = || research(&f.agent, &f.contract);
    let attempts = [
        (
            CapabilityRequest {
                version: 2,
                ..request()
            },
            "CONTRACT_VERSION_MISMATCH",
        ),
        (
            CapabilityRequest {
                tool: "other",
                ..request()
            },
            "CONTRACT_TOOL_RIGHT_VIOLATION",
        ),
        (
            CapabilityRequest {
                operation: "write",
                ..request()
            },
            "CONTRACT_TOOL_RIGHT_VIOLATION",
        ),
        (
            CapabilityRequest {
                action_class: "ANALYZE",
                ..request()
            },
            "ACTION_CLASS_EXCEEDS_CONTRACT_MAXIMUM",
        ),
        (
            CapabilityRequest {
                output: "REPLAY_TEST_ASSESSMENT",
                ..request()
            },
            "CONTRACT_OUTPUT_CLASS_VIOLATION",
        ),
        (
            CapabilityRequest {
                data_scope: "OTHER_FIXTURES",
                ..request()
            },
            "CONTRACT_DATA_SCOPE_VIOLATION",
        ),
    ];
    for (input, reason) in attempts {
        let finding = allowed(f.db.check_capability(&f.secret, &f.scope, &input));
        assert_eq!(finding.compatibility.reason(), reason);
    }
    assert_eq!(f.check().compatibility.reason(), "PERMITTED_BY_CONTRACT");
    let mut rows = f.reader();
    assert_eq!(count(&mut rows, "capability_checks"), 7);
    assert_eq!(count(&mut rows, "capability_agent_states"), states);
    assert_eq!(count(&mut rows, "capability_transitions"), transitions);
}

#[test]
fn reviewer_can_use_only_its_assigned_profile() {
    let mut f = Fixture::new(ADMIN);
    f.register(AgentRole::Reviewer);
    assert!(matches!(
        f.db.draft_contract(
            &f.secret,
            &f.scope,
            &f.agent,
            &f.contract,
            1,
            ContractProfile::ResearchNote,
            &since(),
            None
        ),
        Err(Fault {
            code: FaultCode::Conflict,
            ..
        })
    ));
    assert_eq!(count(&mut f.reader(), "capability_contracts"), 0);
    f.draft(ContractProfile::ReplayAssessment);
    f.promote();
    let replay = CapabilityRequest {
        tool: "replay_catalogue",
        operation: "inspect",
        action_class: "ANALYZE",
        output: "REPLAY_TEST_ASSESSMENT",
        ..research(&f.agent, &f.contract)
    };
    assert_eq!(
        allowed(f.db.check_capability(&f.secret, &f.scope, &replay))
            .compatibility
            .reason(),
        "PERMITTED_BY_CONTRACT"
    );
}

#[test]
fn suspension_revocation_and_supersession_preserve_each_original_pin() {
    let mut f = Fixture::new(ADMIN);
    f.register(AgentRole::Researcher);
    f.draft(ContractProfile::ResearchNote);
    f.promote();
    allowed(f.db.transition_agent(
        &f.secret,
        &f.scope,
        &f.agent,
        AgentState::Active,
        AgentState::Suspended,
    ));
    assert_eq!(f.check().compatibility.reason(), "VALKYRIE_SUSPENDED");
    allowed(f.db.transition_agent(
        &f.secret,
        &f.scope,
        &f.agent,
        AgentState::Suspended,
        AgentState::Active,
    ));
    allowed(f.db.transition_contract(
        &f.secret,
        &f.scope,
        &f.agent,
        &f.contract,
        ContractState::Active,
        ContractState::Suspended,
    ));
    assert_eq!(f.check().compatibility.reason(), "CONTRACT_NOT_ACTIVE");
    allowed(f.db.transition_contract(
        &f.secret,
        &f.scope,
        &f.agent,
        &f.contract,
        ContractState::Suspended,
        ContractState::Active,
    ));
    let second = ok(CapabilityContractId::parse("contract-2"));
    allowed(f.db.draft_contract(
        &f.secret,
        &f.scope,
        &f.agent,
        &second,
        2,
        ContractProfile::ResearchNote,
        &since(),
        None,
    ));
    assert_eq!(f.check().compatibility.reason(), "PERMITTED_BY_CONTRACT");
    allowed(f.db.transition_contract(
        &f.secret,
        &f.scope,
        &f.agent,
        &second,
        ContractState::Draft,
        ContractState::Active,
    ));
    assert_eq!(f.check().compatibility.reason(), "CONTRACT_NOT_ACTIVE");
    let lookup = |version| CapabilityRequest {
        version,
        ..research(&f.agent, &second)
    };
    assert_eq!(
        allowed(f.db.check_capability(&f.secret, &f.scope, &lookup(1)))
            .compatibility
            .reason(),
        "CONTRACT_VERSION_MISMATCH"
    );
    assert_eq!(
        allowed(f.db.check_capability(&f.secret, &f.scope, &lookup(2)))
            .compatibility
            .reason(),
        "PERMITTED_BY_CONTRACT"
    );
    assert!(matches!(
        f.db.transition_contract(
            &f.secret,
            &f.scope,
            &f.agent,
            &f.contract,
            ContractState::Superseded,
            ContractState::Active
        ),
        Err(Fault {
            code: FaultCode::InvalidTransition,
            ..
        })
    ));
    allowed(f.db.transition_agent(
        &f.secret,
        &f.scope,
        &f.agent,
        AgentState::Active,
        AgentState::Revoked,
    ));
    assert_eq!(
        allowed(f.db.check_capability(&f.secret, &f.scope, &lookup(2)))
            .compatibility
            .reason(),
        "VALKYRIE_REVOKED"
    );
    assert!(matches!(
        f.db.transition_agent(
            &f.secret,
            &f.scope,
            &f.agent,
            AgentState::Revoked,
            AgentState::Active
        ),
        Err(Fault {
            code: FaultCode::InvalidTransition,
            ..
        })
    ));
}

#[test]
fn concurrent_contract_activation_commits_one_transition() {
    let mut f = Fixture::new(ADMIN);
    f.register(AgentRole::Researcher);
    f.draft(ContractProfile::ResearchNote);
    let before = count(&mut f.reader(), "capability_transitions");
    let path = f.directory.database();
    let barrier = Barrier::new(2);
    let results = thread::scope(|threads| {
        let attempt = || {
            let mut db = ok(LocalAuthority::open(&path));
            barrier.wait();
            db.transition_contract(
                &f.secret,
                &f.scope,
                &f.agent,
                &f.contract,
                ContractState::Draft,
                ContractState::Active,
            )
        };
        let left = threads.spawn(attempt);
        let right = threads.spawn(attempt);
        [left.join().unwrap(), right.join().unwrap()]
    });
    assert_eq!(
        results
            .iter()
            .filter(|r| matches!(r, Ok(Governed::Completed(()))))
            .count(),
        1
    );
    assert_eq!(
        results
            .iter()
            .filter(|r| matches!(
                r,
                Err(Fault {
                    code: FaultCode::InvalidTransition,
                    ..
                })
            ))
            .count(),
        1
    );
    assert_eq!(count(&mut f.reader(), "capability_transitions"), before + 1);
}

#[test]
fn future_contract_refuses_until_valid_and_retired_contract_cannot_be_reused() {
    let mut f = Fixture::new(ADMIN);
    f.register(AgentRole::Researcher);
    f.draft(ContractProfile::ResearchNote);
    f.promote();
    let future = ok(CapabilityContractId::parse("later"));
    let before = timestamp("9998-01-01T00:00:00.000Z");
    allowed(f.db.draft_contract(
        &f.secret,
        &f.scope,
        &f.agent,
        &future,
        2,
        ContractProfile::ResearchNote,
        &before,
        None,
    ));
    allowed(f.db.transition_contract(
        &f.secret,
        &f.scope,
        &f.agent,
        &future,
        ContractState::Draft,
        ContractState::Active,
    ));
    let req = CapabilityRequest {
        version: 2,
        ..research(&f.agent, &future)
    };
    assert_eq!(
        allowed(f.db.check_capability(&f.secret, &f.scope, &req))
            .compatibility
            .reason(),
        "CONTRACT_OUTSIDE_VALIDITY"
    );
    assert_eq!(f.check().compatibility.reason(), "CONTRACT_NOT_ACTIVE");
    allowed(f.db.transition_contract(
        &f.secret,
        &f.scope,
        &f.agent,
        &future,
        ContractState::Active,
        ContractState::Revoked,
    ));
    assert!(matches!(
        f.db.transition_contract(
            &f.secret,
            &f.scope,
            &f.agent,
            &future,
            ContractState::Revoked,
            ContractState::Active
        ),
        Err(Fault {
            code: FaultCode::InvalidTransition,
            ..
        })
    ));
    assert_eq!(f.check().compatibility.reason(), "CONTRACT_NOT_ACTIVE");
}

#[test]
fn malformed_requests_and_self_registration_create_no_registry_rows() {
    let mut f = Fixture::new(ADMIN);
    let human = ok(ValkyrieId::parse("auditor"));
    assert!(matches!(
        f.db.register_agent(&f.secret, &f.scope, &human, AgentRole::Reviewer),
        Err(Fault {
            code: FaultCode::Identity,
            ..
        })
    ));
    assert_eq!(count(&mut f.reader(), "capability_agents"), 0);
    let long = "x".repeat(192);
    for tool in ["", "a\nb", long.as_str()] {
        let req = CapabilityRequest {
            tool,
            ..research(&f.agent, &f.contract)
        };
        assert!(matches!(
            f.db.check_capability(&f.secret, &f.scope, &req),
            Err(Fault {
                code: FaultCode::BadArguments,
                ..
            })
        ));
    }
    let req = CapabilityRequest {
        version: 0,
        ..research(&f.agent, &f.contract)
    };
    assert!(matches!(
        f.db.check_capability(&f.secret, &f.scope, &req),
        Err(Fault {
            code: FaultCode::BadArguments,
            ..
        })
    ));
    assert_eq!(count(&mut f.reader(), "capability_checks"), 0);
}

#[test]
fn revoked_session_cannot_check_or_change_an_active_contract() {
    let mut f = Fixture::new(ADMIN);
    f.register(AgentRole::Researcher);
    f.draft(ContractProfile::ResearchNote);
    f.promote();
    let session = ok(f.db.issue_session(&ok(OperatorId::parse("auditor")), 3600));
    let before = count(&mut f.reader(), "capability_transitions");
    let mut owner = ok(LocalAuthority::open(&f.directory.database()));
    ok(owner.revoke_session(&session.session_id));
    denied(
        f.db.check_capability(&session.secret, &f.scope, &research(&f.agent, &f.contract)),
        "SESSION_REVOKED",
    );
    denied(
        f.db.transition_contract(
            &session.secret,
            &f.scope,
            &f.agent,
            &f.contract,
            ContractState::Active,
            ContractState::Revoked,
        ),
        "SESSION_REVOKED",
    );
    let mut rows = f.reader();
    assert_eq!(count(&mut rows, "capability_transitions"), before);
    assert_eq!(
        count(
            &mut rows,
            "capability_checks WHERE reason='SESSION_REVOKED'"
        ),
        1
    );
    assert_eq!(
        count(
            &mut rows,
            "capability_commands WHERE result='SESSION_REVOKED'"
        ),
        1
    );
    assert_eq!(f.check().compatibility.reason(), "PERMITTED_BY_CONTRACT");
}

#[path = "cases/decision_reads.rs"]
mod decision_reads;

#[test]
fn proposal_only_operator_cannot_query_unassigned_agents_through_submission() {
    use syneqis_identity::local::admission::{MissionSpec, ProposalInput, ProposalProfile};
    use syneqis_kernel::{MissionId, ProposalId};

    let mut f = Fixture::new(&["proposal.submit", "mission.create", "mission.activate"]);
    let mission = ok(MissionId::parse("assigned"));
    let spec = MissionSpec {
        id: &mission,
        objective: "Review a synthetic observation",
        agent: &f.agent,
        contract: &f.contract,
        version: 1,
    };
    assert_eq!(
        ok(f.db.create_mission(&f.secret, &f.scope, &spec)).reason,
        "MISSION_CREATED"
    );
    assert_eq!(
        ok(f.db.activate_mission(&f.secret, &f.scope, &mission)).reason,
        "MISSION_ACTIVATED"
    );

    let missing = ok(MissionId::parse("missing"));
    let different = ok(ValkyrieId::parse("other-agent"));
    let id = ok(ProposalId::parse("submission"));
    for (target, expected) in [
        (&mission, "MISSION_ASSIGNMENT_MISMATCH"),
        (&missing, "MISSION_NOT_FOUND"),
    ] {
        let proposal = ProposalInput {
            id: &id,
            mission: target,
            agent: &different,
            contract: &f.contract,
            version: 1,
            profile: ProposalProfile::ResearchNote,
            content: b"note",
            evidence: &[],
        };
        let result = ok(f.db.submit_proposal(&f.secret, &f.scope, &proposal));
        assert_eq!(result.reason, expected);
        assert!(result.digest.is_none());
    }
    let mut reader = f.reader();
    assert_eq!(count(&mut reader, "capability_checks"), 0);
    assert_eq!(
        count(
            &mut reader,
            "decision_attempts WHERE command='SUBMIT_PROPOSAL'"
        ),
        2
    );
    assert_eq!(count(&mut reader, "decision_proposals"), 0);
}
