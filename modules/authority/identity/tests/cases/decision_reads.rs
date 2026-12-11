use super::{count, ok, AgentRole, ContractProfile, Fixture, SqlValue, SqliteSession, ADMIN};
use syneqis_identity::local::{
    admission::{Citation, EvidenceInput, MissionSpec, ProposalInput, ProposalProfile},
    inspection::{Inspection, ReadOutcome},
};
use syneqis_kernel::{MissionId, NativeRef, OperatorId, ProposalId, RawDigest, WireRead};
use syneqis_wire::{FaultCode, Limits, Outcome};

struct Stored {
    proposal: ProposalId,
    submission_pin: RawDigest,
    evidence: NativeRef,
    evidence_pin: RawDigest,
}

fn populated(read_permissions: &[&str]) -> (Fixture, Stored) {
    let mut grants = ADMIN.to_vec();
    grants.extend([
        "mission.create",
        "mission.activate",
        "evidence.submit",
        "proposal.submit",
    ]);
    grants.extend_from_slice(read_permissions);
    let mut f = Fixture::new(&grants);
    f.register(AgentRole::Researcher);
    f.draft(ContractProfile::ResearchNote);
    f.promote();
    let mission = ok(MissionId::parse("read-test"));
    let spec = MissionSpec {
        id: &mission,
        objective: "Read a synthetic fixture",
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
    let evidence = ok(f
        .scope
        .record_ref("EVIDENCE", "observation", "1", &Limits::hard()));
    let payload = b"synthetic readings";
    let evidence_pin = RawDigest::of(payload);
    let input = EvidenceInput {
        mission: &mission,
        reference: &evidence,
        payload,
        digest: &evidence_pin,
    };
    assert_eq!(
        ok(f.db.attach_evidence(&f.secret, &f.scope, &input)).reason,
        "EVIDENCE_ATTACHED"
    );
    let proposal = ok(ProposalId::parse("read-note"));
    let note = ProposalInput {
        id: &proposal,
        mission: &mission,
        agent: &f.agent,
        contract: &f.contract,
        version: 1,
        profile: ProposalProfile::ResearchNote,
        content: b"synthetic summary",
        evidence: &[Citation {
            reference: &evidence,
            digest: &evidence_pin,
        }],
    };
    let submitted = ok(f.db.submit_proposal(&f.secret, &f.scope, &note));
    assert_eq!(submitted.reason, "PROPOSAL_SUBMITTED");
    (
        f,
        Stored {
            proposal,
            submission_pin: submitted.digest.unwrap(),
            evidence,
            evidence_pin,
        },
    )
}

fn check_refusal(
    db: &mut SqliteSession,
    result: Outcome<Inspection>,
    permission: &str,
    target: &[u8],
    pin: &RawDigest,
    authority: &str,
    reason: &str,
) {
    let read = ok(result);
    assert!(
        matches!(read.outcome, ReadOutcome::Refused(ref actual) if actual == reason),
        "expected {reason}, received {:?}",
        read.outcome
    );
    let rows = ok(db.execute(
        "SELECT a.actor,a.permission,a.reason,r.target,r.expected_digest,r.outcome
         FROM decision_reads r JOIN authority_evaluations a ON a.position=r.authority_position
         WHERE r.authority_position=?",
        &[SqlValue::Integer(read.authority_position)],
    ));
    assert_eq!(
        rows,
        vec![vec![
            SqlValue::Text("auditor".into()),
            SqlValue::Text(permission.into()),
            SqlValue::Text(authority.into()),
            SqlValue::Blob(target.to_vec()),
            SqlValue::Blob(pin.as_bytes().to_vec()),
            SqlValue::Text(reason.into()),
        ]]
    );
}

#[test]
fn wrong_pins_and_revocation_deny_both_reads_and_record_the_exact_request() {
    let (mut f, records) = populated(&["proposal.read", "evidence.read"]);
    let session = ok(f.db.issue_session(&ok(OperatorId::parse("auditor")), 3600));
    let wrong = RawDigest::of(b"different");
    let mut db = f.reader();
    for revoked in [false, true] {
        if revoked {
            ok(f.db.revoke_session(&session.session_id));
        }
        let (authority, reason, proposal_pin, evidence_pin) = if revoked {
            (
                "SESSION_REVOKED",
                "SESSION_REVOKED",
                &records.submission_pin,
                &records.evidence_pin,
            )
        } else {
            ("GRANTED", "PIN_MISMATCH", &wrong, &wrong)
        };
        check_refusal(
            &mut db,
            f.db.inspect_proposal(&session.secret, &f.scope, &records.proposal, proposal_pin),
            "proposal.read",
            records.proposal.as_str().as_bytes(),
            proposal_pin,
            authority,
            reason,
        );
        check_refusal(
            &mut db,
            f.db.inspect_evidence(&session.secret, &f.scope, &records.evidence, evidence_pin),
            "evidence.read",
            records.evidence.canonical_wire_bytes(),
            evidence_pin,
            authority,
            reason,
        );
    }
}

#[test]
fn each_read_requires_its_own_permission_even_when_the_other_is_granted() {
    for grant in ["proposal.read", "evidence.read"] {
        let (mut f, records) = populated(&[grant]);
        let mut db = f.reader();
        let proposal = f.db.inspect_proposal(
            &f.secret,
            &f.scope,
            &records.proposal,
            &records.submission_pin,
        );
        let evidence = f.db.inspect_evidence(
            &f.secret,
            &f.scope,
            &records.evidence,
            &records.evidence_pin,
        );
        let (allowed, denied, permission, target, pin) = if grant == "proposal.read" {
            (
                proposal,
                evidence,
                "evidence.read",
                records.evidence.canonical_wire_bytes(),
                &records.evidence_pin,
            )
        } else {
            (
                evidence,
                proposal,
                "proposal.read",
                records.proposal.as_str().as_bytes(),
                &records.submission_pin,
            )
        };
        assert!(matches!(ok(allowed).outcome, ReadOutcome::Found { .. }));
        check_refusal(
            &mut db,
            denied,
            permission,
            target,
            pin,
            "PERMISSION_NOT_GRANTED",
            "PERMISSION_NOT_GRANTED",
        );
    }
}

#[test]
fn corrupted_original_bytes_roll_back_the_read_and_its_authority_evaluation() {
    let (mut f, records) = populated(&["proposal.read", "evidence.read"]);
    let mut db = ok(SqliteSession::open(&f.directory.database()));
    for (table, column) in [
        ("decision_evidence", "payload"),
        ("decision_proposals", "content"),
    ] {
        // Inject a storage fault into the isolated fixture and restore its exact schema.
        let trigger = format!("{table}_no_update");
        let rows = ok(db.execute(
            "SELECT sql FROM sqlite_schema WHERE name=?",
            &[SqlValue::Text(trigger.clone())],
        ));
        let [SqlValue::Text(sql)] = rows[0].as_slice() else {
            panic!("missing immutable history trigger")
        };
        ok(db.execute(&format!("DROP TRIGGER {trigger}"), &[]));
        ok(db.execute(
            &format!("UPDATE {table} SET {column}=?"),
            &[SqlValue::Blob(b"altered".to_vec())],
        ));
        ok(db.execute(sql, &[]));
    }
    let before = count(&mut db, "authority_evaluations");
    for read in [
        f.db.inspect_evidence(
            &f.secret,
            &f.scope,
            &records.evidence,
            &records.evidence_pin,
        ),
        f.db.inspect_proposal(
            &f.secret,
            &f.scope,
            &records.proposal,
            &records.submission_pin,
        ),
    ] {
        assert!(matches!(read, Err(fault) if matches!(fault.code, FaultCode::Storage)));
    }
    assert_eq!(count(&mut db, "decision_reads"), 0);
    assert_eq!(count(&mut db, "authority_evaluations"), before);
}

#[test]
fn cross_workspace_reads_refuse_existing_targets_and_record_requested_scope() {
    let (mut f, records) = populated(&["proposal.read", "evidence.read"]);
    let mut db = f.reader();
    let mut other = f.scope.clone();
    other.workspace = Some(ok(syneqis_kernel::WorkspaceId::parse("another-lab")));
    check_refusal(
        &mut db,
        f.db.inspect_proposal(
            &f.secret,
            &other,
            &records.proposal,
            &records.submission_pin,
        ),
        "proposal.read",
        records.proposal.as_str().as_bytes(),
        &records.submission_pin,
        "SCOPE_MISMATCH",
        "SCOPE_MISMATCH",
    );
    check_refusal(
        &mut db,
        f.db.inspect_evidence(&f.secret, &other, &records.evidence, &records.evidence_pin),
        "evidence.read",
        records.evidence.canonical_wire_bytes(),
        &records.evidence_pin,
        "SCOPE_MISMATCH",
        "SCOPE_MISMATCH",
    );
    assert_eq!(count(&mut db,"decision_reads r JOIN authority_evaluations a ON a.position=r.authority_position WHERE a.workspace='another-lab'"),2);
}

#[test]
fn independent_critics_cannot_use_one_anothers_agent_and_revocation_blocks_retry() {
    use super::{allowed, since};
    use syneqis_identity::local::{
        adjudication::{Assessment, Command, PinnedProposal, Recommendation},
        registry::{AgentState, ContractState},
    };
    use syneqis_kernel::{CapabilityContractId, ValkyrieId};
    use syneqis_wire::{ApiC3938B54D1E7, Value, WireV1};

    let (mut f, records) = populated(&["hmwh.assess", "hmwh.initiate_review"]);
    let rows = ok(f.reader().execute(
        "SELECT payload FROM authority_policies WHERE generation=1",
        &[],
    ));
    let [SqlValue::Blob(bytes)] = rows[0].as_slice() else {
        panic!("missing installed policy");
    };
    let Value::Object(mut policy) = ok(WireV1::parse_strict(bytes, &Limits::hard())) else {
        panic!("expected policy");
    };
    for (table, key) in [
        ("operators", "operator_id"),
        ("workspace_memberships", "principal_id"),
    ] {
        let Some(Value::Array(rows)) = policy.get_mut(table) else {
            panic!("expected policy rows");
        };
        let template = ok(WireV1::canonical_wire(&rows[0], &Limits::hard()));
        for critic in ["critic-one", "critic-two"] {
            let Value::Object(mut row) = ok(WireV1::parse_strict(&template, &Limits::hard()))
            else {
                panic!("expected policy row")
            };
            row.insert(key.to_owned(), Value::Text(critic.to_owned()));
            if key == "principal_id" {
                row.insert(
                    "membership_id".to_owned(),
                    Value::Text(format!("member-{critic}")),
                );
            }
            rows.push(Value::Object(row));
        }
    }
    let bytes = ok(WireV1::canonical_wire(
        &Value::Object(policy),
        &Limits::hard(),
    ));
    ok(f.db.install_policy(Some(1), &bytes, &RawDigest::of(&bytes)));
    let first =
        ok(f.db.issue_session(&ok(OperatorId::parse("critic-one")), 3600)).secret;
    let second =
        ok(f.db.issue_session(&ok(OperatorId::parse("critic-two")), 3600)).secret;

    let agent = ok(ValkyrieId::parse("critic-agent"));
    let contract = ok(CapabilityContractId::parse("critic-contract"));
    allowed(f.db.register_agent(&first, &f.scope, &agent, AgentRole::Reviewer));
    allowed(f.db.draft_contract(
        &first,
        &f.scope,
        &agent,
        &contract,
        1,
        ContractProfile::ReplayAssessment,
        &since(),
        None,
    ));
    allowed(f.db.transition_contract(
        &first,
        &f.scope,
        &agent,
        &contract,
        ContractState::Draft,
        ContractState::Active,
    ));
    allowed(f.db.transition_agent(
        &first,
        &f.scope,
        &agent,
        AgentState::Draft,
        AgentState::Active,
    ));
    let proposal = PinnedProposal {
        id: &records.proposal,
        digest: &records.submission_pin,
    };
    let open = ok(f.db.adjudicate(&first, &f.scope, Command::Open(proposal)));
    assert!(open.digest.is_some());
    let input = Assessment {
        proposal,
        reviewer_agent: &agent,
        reviewer_contract: &contract,
        version: 1,
        recommendation: Recommendation::Block,
        rationale: "Evidence does not justify progression",
        evidence: Citation {
            reference: &records.evidence,
            digest: &records.evidence_pin,
        },
    };
    let refusal = ok(f.db.adjudicate(&second, &f.scope, Command::Assess(input)));
    assert_eq!(refusal.reason, "REVIEWER_OPERATOR_MISMATCH");
    // The last insert fails after the reviewer was authenticated, the current agent was
    // checked and the assessment was inserted. All four writes must roll back together.
    let mut writer = ok(SqliteSession::open(&f.directory.database()));
    let tables = [
        "authority_evaluations",
        "capability_checks",
        "adjudication_assessments",
        "adjudication_attempts",
    ];
    let before = tables.map(|table| count(&mut writer, table));
    ok(writer.execute(
        "CREATE TRIGGER abort_final_audit BEFORE INSERT ON adjudication_attempts
         BEGIN SELECT RAISE(ABORT,'injected failure'); END",
        &[],
    ));
    assert!(f
        .db
        .adjudicate(&first, &f.scope, Command::Assess(input))
        .is_err());
    assert_eq!(tables.map(|table| count(&mut writer, table)), before);
    ok(writer.execute("DROP TRIGGER abort_final_audit", &[]));
    let accepted = ok(f.db.adjudicate(&first, &f.scope, Command::Assess(input)));
    assert!(accepted.digest.is_some());

    allowed(f.db.transition_agent(
        &first,
        &f.scope,
        &agent,
        AgentState::Active,
        AgentState::Revoked,
    ));
    let revoked = ok(f.db.adjudicate(&first, &f.scope, Command::Assess(input)));
    assert_eq!(revoked.reason, "VALKYRIE_REVOKED");
    assert!(revoked.digest.is_none());
    let mut reader = f.reader();
    assert_eq!(count(&mut reader, "adjudication_assessments"), 1);
    assert_eq!(
        count(
            &mut reader,
            "adjudication_attempts WHERE reason='REVIEWER_OPERATOR_MISMATCH'"
        ),
        1
    );
    assert_eq!(count(&mut reader,"capability_checks c JOIN authority_evaluations a ON a.position=c.authority_position WHERE a.actor='critic-two'"),0);
}
