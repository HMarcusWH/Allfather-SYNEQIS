//! Upgrade and authority-boundary regressions for the council writer.
use super::adjudication::{Command as CouncilCommand, PinnedProposal, RecordKind};
use super::inspection::ReadOutcome;
use super::tests::{assert_schema_pin, ok, policy_for, previous_capability_store};
use super::*;
use syneqis_kernel::{CapabilityContractId, MissionId, ProposalId, ValkyrieId};

pub(super) fn v3_store() -> LocalAuthority {
    let mut authority = previous_capability_store();
    ok(create_schema(&mut authority.db, admission::schema()));
    ok(authority.db.execute("PRAGMA user_version=3", &[]));
    // All 63 objects in the database emitted by ab270085fa53's installed mission-demo.
    assert_schema_pin(
        &mut authority.db,
        "55aff45f264272910efdd8392256623e89d1da8b2af930e537e433910fa6ec86",
    );
    authority
}

#[test]
fn v3_upgrade_keeps_the_original_mission_and_its_operator_evaluation() {
    let mut authority = v3_store();
    let policy = policy_for("mission.create");
    let (scope, _) = ok(policy_value(policy.as_bytes()));
    ok(authority.install_policy(None, policy.as_bytes(), &RawDigest::of(policy.as_bytes())));
    let session = ok(authority.issue_session(&ok(OperatorId::parse("auditor")), 3600));
    let id = ok(MissionId::parse("prior-mission"));
    let spec = admission::MissionSpec {
        id: &id,
        objective: "Review an observation",
        agent: &ok(ValkyrieId::parse("synthetic-agent")),
        contract: &ok(CapabilityContractId::parse("synthetic-contract")),
        version: 1,
    };
    let before = ok(authority.create_mission(&session.secret, &scope, &spec));
    assert_eq!(before.reason, "MISSION_CREATED");
    let sql = "SELECT m.*, e.*, a.* FROM decision_missions m JOIN authority_evaluations e ON e.position=m.created_at
               JOIN decision_attempts a ON a.authority_position=e.position";
    let before_rows = ok(authority.db.execute(sql, &[]));
    ok(authority.tx(admit));
    ok(authority.tx(admit));
    assert_eq!(ok(authority.db.execute(sql, &[])), before_rows);
    assert_eq!(ok(number(&mut authority.db, "PRAGMA user_version")), 5);
    let retry = ok(authority.create_mission(&session.secret, &scope, &spec));
    assert_eq!(retry.reason, "ALREADY_RECORDED");
    assert_eq!(retry.digest, before.digest);
}

#[test]
fn altered_v3_store_remains_at_original_version_after_refused_upgrade() {
    let mut authority = v3_store();
    ok(authority
        .db
        .execute("DROP INDEX decision_attempts_mission", &[]));
    assert!(authority.tx(admit).is_err());
    assert_eq!(ok(number(&mut authority.db, "PRAGMA user_version")), 3);
    assert_eq!(
        ok(number(
            &mut authority.db,
            "SELECT count(*) FROM sqlite_schema WHERE name LIKE 'adjudication_%'"
        )),
        0
    );
}

#[test]
fn arbiter_and_council_reads_do_not_authorize_writes_and_refused_reads_are_audited() {
    let mut authority = v3_store();
    ok(authority.tx(admit));
    let policy = policy_for("arbiter.read");
    let (scope, _) = ok(policy_value(policy.as_bytes()));
    ok(authority.install_policy(None, policy.as_bytes(), &RawDigest::of(policy.as_bytes())));
    let session = ok(authority.issue_session(&ok(OperatorId::parse("auditor")), 3600));
    let id = ok(ProposalId::parse("redacted"));
    let digest = RawDigest::of(b"missing");
    let proposal = PinnedProposal {
        id: &id,
        digest: &digest,
    };
    for command in [
        CouncilCommand::Open(proposal),
        CouncilCommand::Freeze(proposal),
        CouncilCommand::Arbitrate {
            proposal,
            council_digest: None,
        },
    ] {
        let refusal = ok(authority.adjudicate(&session.secret, &scope, command));
        assert_eq!(refusal.reason, "PERMISSION_NOT_GRANTED");
        assert!(refusal.digest.is_none() && refusal.verdict.is_none());
    }
    let mut wrong_scope = scope.clone();
    wrong_scope.workspace = Some(ok(WorkspaceId::parse("elsewhere")));
    let refused = ok(authority.inspect_adjudication(
        &session.secret,
        &wrong_scope,
        proposal,
        RecordKind::Verdict,
        &digest,
    ));
    assert!(matches!(refused.outcome,ReadOutcome::Refused(reason) if reason=="SCOPE_MISMATCH"));
    let refused = ok(authority.inspect_adjudication(
        &session.secret,
        &scope,
        proposal,
        RecordKind::Council,
        &digest,
    ));
    assert!(
        matches!(refused.outcome,ReadOutcome::Refused(reason) if reason=="PERMISSION_NOT_GRANTED")
    );
    ok(authority.revoke_session(&session.session_id));
    let refused = ok(authority.inspect_adjudication(
        &session.secret,
        &scope,
        proposal,
        RecordKind::Verdict,
        &digest,
    ));
    assert!(matches!(refused.outcome,ReadOutcome::Refused(reason) if reason=="SESSION_REVOKED"));
    for (table, count) in [
        ("adjudication_reads", 3),
        ("adjudication_attempts", 3),
        ("authority_evaluations", 6),
        ("adjudication_sessions", 0),
        ("adjudication_verdicts", 0),
    ] {
        assert_eq!(
            ok(number(
                &mut authority.db,
                &format!("SELECT count(*) FROM {table}")
            )),
            count
        );
    }
}

#[test]
fn adjudication_audit_fault_rolls_back_the_operator_decision() {
    let mut authority = v3_store();
    ok(authority.tx(admit));
    let policy = policy_for("hmwh.initiate_review");
    let (scope, _) = ok(policy_value(policy.as_bytes()));
    ok(authority.install_policy(None, policy.as_bytes(), &RawDigest::of(policy.as_bytes())));
    let session = ok(authority.issue_session(&ok(OperatorId::parse("auditor")), 3600));
    let id = ok(ProposalId::parse("absent"));
    let digest = RawDigest::of(b"missing");
    let proposal = PinnedProposal {
        id: &id,
        digest: &digest,
    };
    ok(authority.db.execute("CREATE TEMP TRIGGER reject_audit BEFORE INSERT ON adjudication_attempts BEGIN SELECT RAISE(ABORT, 'late write fault'); END", &[]));
    assert!(authority
        .adjudicate(&session.secret, &scope, CouncilCommand::Open(proposal))
        .is_err());
    assert_eq!(
        ok(number(
            &mut authority.db,
            "SELECT count(*) FROM authority_evaluations"
        )),
        0
    );
    ok(authority.db.execute("DROP TRIGGER temp.reject_audit", &[]));
    let refusal = ok(authority.adjudicate(&session.secret, &scope, CouncilCommand::Open(proposal)));
    assert_eq!(refusal.authority_position, 1);
    assert!(refusal.digest.is_none());
    assert_eq!(
        ok(number(
            &mut authority.db,
            "SELECT count(*) FROM adjudication_attempts"
        )),
        1
    );
}
