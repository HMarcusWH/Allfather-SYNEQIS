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
