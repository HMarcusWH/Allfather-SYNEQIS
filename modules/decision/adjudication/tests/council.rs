//! Exercise the adjudicator against the native proposal store under one writer lock.
use proposals::{
    Citation, EvidenceInput, EvidenceRestriction, MissionSpec, ProposalInput, ProposalProfile,
    RestrictionInput,
};
use syneqis_adjudication::{apply, Assessment, Command, Finding, PinnedProposal, Recommendation};
use syneqis_kernel::{
    CapabilityContractId, MissionId, NativeRef, OperatorId, ProductScope, ProposalId, RawDigest,
    SourceSystemId, TenantId, ValkyrieId, WorkspaceId,
};
use syneqis_proposals as proposals;
use syneqis_storage::{SqlValue, SqliteSession};
use syneqis_wire::{Limits, Outcome};

fn ok<T>(r: Outcome<T>) -> T {
    r.unwrap_or_else(|_| panic!("unexpected local adjudication fault"))
}

struct Fixture {
    db: SqliteSession,
    scope: ProductScope,
    producer: OperatorId,
    mission: MissionId,
    proposal: ProposalId,
    proposal_pin: RawDigest,
    evidence: NativeRef,
    evidence_pin: RawDigest,
}
fn next(db: &mut SqliteSession) -> i64 {
    ok(db.execute("BEGIN IMMEDIATE", &[]));
    let rows = ok(db.execute(
        "INSERT INTO authority_evaluations(position) VALUES(NULL) RETURNING position",
        &[],
    ));
    let [SqlValue::Integer(position)] = rows[0].as_slice() else {
        panic!()
    };
    *position
}
fn admit(
    db: &mut SqliteSession,
    scope: &ProductScope,
    actor: &OperatorId,
    cmd: proposals::Command<'_>,
) -> proposals::Admission {
    let position = next(db);
    let receipt = ok(proposals::apply(db, scope, position, actor, &cmd));
    ok(db.execute("COMMIT", &[]));
    assert!(receipt.digest.is_some(), "refused {}", receipt.reason);
    receipt
}
impl Fixture {
    fn new() -> Self {
        let mut db = ok(SqliteSession::in_memory());
        ok(db.execute(
            "CREATE TABLE authority_evaluations(position INTEGER PRIMARY KEY)",
            &[],
        ));
        for &(_, sql) in proposals::TABLES
            .iter()
            .chain(proposals::INDEXES)
            .chain(syneqis_adjudication::TABLES)
            .chain(syneqis_adjudication::INDEXES)
        {
            ok(db.execute(sql, &[]));
        }
        let scope = ProductScope {
            source_system: ok(SourceSystemId::parse("src")),
            tenant: ok(TenantId::parse("one")),
            workspace: Some(ok(WorkspaceId::parse("lab"))),
        };
        let mission = ok(MissionId::parse("m"));
        let agent = ok(ValkyrieId::parse("producer-agent"));
        let producer = ok(OperatorId::parse("author"));
        let contract = ok(CapabilityContractId::parse("c"));
        let proposal = ok(ProposalId::parse("p"));
        let evidence = ok(scope.record_ref("EVIDENCE", "measurement", "01", &Limits::hard()));
        let payload = b"one measured value";
        let evidence_pin = RawDigest::of(payload);
        let _ = admit(
            &mut db,
            &scope,
            &producer,
            proposals::Command::CreateMission(MissionSpec {
                id: &mission,
                agent: &agent,
                contract: &contract,
                version: 1,
                objective: "read",
            }),
        );
        let _ = admit(
            &mut db,
            &scope,
            &producer,
            proposals::Command::ActivateMission(&mission),
        );
        let _ = admit(
            &mut db,
            &scope,
            &producer,
            proposals::Command::AttachEvidence(EvidenceInput {
                mission: &mission,
                reference: &evidence,
                digest: &evidence_pin,
                payload,
            }),
        );
        let proposal_pin = admit(
            &mut db,
            &scope,
            &producer,
            proposals::Command::SubmitProposal(ProposalInput {
                id: &proposal,
                mission: &mission,
                agent: &agent,
                contract: &contract,
                version: 1,
                profile: ProposalProfile::ResearchNote,
                content: b"readout",
                evidence: &[Citation {
                    reference: &evidence,
                    digest: &evidence_pin,
                }],
            }),
        )
        .digest
        .unwrap();
        Self {
            db,
            scope,
            producer,
            mission,
            proposal,
            proposal_pin,
            evidence,
            evidence_pin,
        }
    }
    fn run<F>(&mut self, actor: &str, command: F) -> Finding
    where
        F: for<'a> FnOnce(PinnedProposal<'a>) -> Command<'a>,
    {
        let p = PinnedProposal {
            id: &self.proposal,
            digest: &self.proposal_pin,
        };
        run(&mut self.db, &self.scope, actor, command(p))
    }
    fn assess(
        &mut self,
        operator: &str,
        agent: &str,
        recommendation: Recommendation,
        rationale: &str,
    ) -> Finding {
        let p = PinnedProposal {
            id: &self.proposal,
            digest: &self.proposal_pin,
        };
        run(
            &mut self.db,
            &self.scope,
            operator,
            Command::Assess(Assessment {
                proposal: p,
                reviewer_agent: &ok(ValkyrieId::parse(agent)),
                reviewer_contract: &ok(CapabilityContractId::parse("critic-contract")),
                version: 1,
                recommendation,
                evidence: Citation {
                    reference: &self.evidence,
                    digest: &self.evidence_pin,
                },
                rationale,
            }),
        )
    }
    fn arbitrate(&mut self, proposal_pin: RawDigest, council: Option<&RawDigest>) -> Finding {
        run(
            &mut self.db,
            &self.scope,
            "arbiter",
            Command::Arbitrate {
                proposal: PinnedProposal {
                    id: &self.proposal,
                    digest: &proposal_pin,
                },
                council_digest: council,
            },
        )
    }
    fn approval(&mut self, verdict: &RawDigest) -> Option<&'static str> {
        ok(syneqis_adjudication::current_approval_basis(
            &mut self.db,
            &self.scope,
            PinnedProposal {
                id: &self.proposal,
                digest: &self.proposal_pin,
            },
            verdict,
        ))
    }
    fn restrict(&mut self, restriction: EvidenceRestriction) {
        let _ = admit(
            &mut self.db,
            &self.scope,
            &self.producer,
            proposals::Command::RestrictEvidence(RestrictionInput {
                mission: &self.mission,
                reference: &self.evidence,
                digest: &self.evidence_pin,
                restriction,
            }),
        );
    }
}
fn run(db: &mut SqliteSession, scope: &ProductScope, operator: &str, cmd: Command<'_>) -> Finding {
    let pos = next(db);
    let receipt = ok(apply(
        db,
        scope,
        pos,
        &ok(OperatorId::parse(operator)),
        &cmd,
    ));
    ok(db.execute("COMMIT", &[]));
    receipt
}

#[test]
fn holds_before_review_then_commits_the_exact_conflicting_recommendations_once() {
    let mut f = Fixture::new();
    let missing = f.arbitrate(f.proposal_pin, None);
    assert_eq!(missing.verdict.as_deref(), Some("HOLD"));
    assert_eq!(
        f.run("chair", |p| Command::Open(p)).reason,
        "COUNCIL_OPENED"
    );
    assert_eq!(
        f.run("chair", |p| Command::Freeze(p)).reason,
        "HMWH_NO_SUBMITTED_ASSESSMENTS"
    );
    assert_eq!(
        f.assess("author", "critic-agent", Recommendation::Block, "concern")
            .reason,
        "HMWH_SELF_REVIEW_MISREPRESENTED_AS_INDEPENDENT"
    );
    assert_eq!(
        f.assess("critic", "producer-agent", Recommendation::Block, "concern")
            .reason,
        "HMWH_SELF_REVIEW_MISREPRESENTED_AS_INDEPENDENT"
    );
    let support = f.assess(
        "reviewer-z",
        "z-agent",
        Recommendation::ProceedToReview,
        "supported",
    );
    let block = f.assess(
        "reviewer-a",
        "a-agent",
        Recommendation::Block,
        "counterexample",
    );
    assert_eq!(
        f.assess(
            "reviewer-a",
            "a-agent",
            Recommendation::Block,
            "counterexample"
        )
        .digest,
        block.digest
    );
    assert_eq!(
        f.assess("reviewer-a", "a-agent", Recommendation::Hold, "different")
            .reason,
        "IDENTITY_CONFLICT"
    );
    assert_eq!(
        f.assess("alias", "a-agent", Recommendation::Hold, "different")
            .reason,
        "REVIEWER_ALREADY_ASSIGNED"
    );
    let frozen = f.run("chair", |p| Command::Freeze(p)).digest.unwrap();
    assert_eq!(f.run("chair", |p| Command::Freeze(p)).digest, Some(frozen));
    assert_eq!(
        f.assess("late", "new-agent", Recommendation::Block, "late")
            .reason,
        "COUNCIL_ALREADY_FROZEN"
    );
    let substituted = RawDigest::of(b"substituted");
    assert_eq!(
        f.arbitrate(substituted, Some(&frozen)).reason,
        "PROPOSAL_PIN_MISMATCH"
    );
    assert_eq!(
        f.arbitrate(f.proposal_pin, Some(&substituted)).reason,
        "COUNCIL_PIN_MISMATCH"
    );
    assert_eq!(
        f.arbitrate(f.proposal_pin, None).reason,
        "COUNCIL_PIN_REQUIRED"
    );
    let verdict = f.arbitrate(f.proposal_pin, Some(&frozen));
    assert_eq!(verdict.verdict.as_deref(), Some("BLOCK"));
    assert_eq!(
        f.arbitrate(f.proposal_pin, Some(&frozen)).digest,
        verdict.digest
    );
    let rows=ok(f.db.execute("SELECT (SELECT count(*) FROM adjudication_verdicts), (SELECT count(*) FROM adjudication_results), (SELECT count(*) FROM adjudication_assessments),json_extract(envelope,'$.assessments[0]'),json_extract(envelope,'$.assessments[1]') FROM adjudication_results",&[]));
    let hex = |d: RawDigest| {
        d.as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    assert_eq!(
        rows[0],
        [
            SqlValue::Integer(2),
            SqlValue::Integer(1),
            SqlValue::Integer(2),
            SqlValue::Text(hex(block.digest.unwrap())),
            SqlValue::Text(hex(support.digest.unwrap()))
        ]
    );
}

#[test]
fn evidence_restriction_changes_the_arbitration_basis_without_replacing_a_prior_verdict() {
    for (restriction, expected) in [
        (EvidenceRestriction::Withheld, "BLOCK"),
        (EvidenceRestriction::Quarantined, "QUARANTINE"),
    ] {
        let mut f = Fixture::new();
        assert_eq!(
            f.run("chair", |p| Command::Open(p)).reason,
            "COUNCIL_OPENED"
        );
        assert_eq!(
            f.assess(
                "critic",
                "critic-agent",
                Recommendation::ProceedToReview,
                "acceptable"
            )
            .reason,
            "ASSESSMENT_RECORDED"
        );
        let frozen = f.run("chair", |p| Command::Freeze(p)).digest.unwrap();
        let original = f.arbitrate(f.proposal_pin, Some(&frozen));
        assert_eq!(original.verdict.as_deref(), Some("REQUIRE_HUMAN_APPROVAL"));
        assert_eq!(f.approval(&original.digest.unwrap()), None);
        f.restrict(restriction);
        assert_eq!(
            f.approval(&original.digest.unwrap()),
            Some("STALE_VERDICT_BASIS")
        );
        let current = f.arbitrate(f.proposal_pin, Some(&frozen));
        assert_eq!(current.verdict.as_deref(), Some(expected));
        assert_ne!(current.digest, original.digest);
        assert_eq!(
            f.arbitrate(f.proposal_pin, Some(&frozen)).digest,
            current.digest
        );
        assert_eq!(
            ok(f.db.execute("SELECT count(*) FROM adjudication_verdicts", &[]))[0],
            [SqlValue::Integer(2)]
        );
    }
}

fn policy_bytes(head: syneqis_adjudication::policy::PolicyHead, rules: &str) -> Vec<u8> {
    let prior = head
        .digest
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    format!(r#"{{"schema":"syneqis-arbiter-rules/v1","source_system":"src","tenant":"one","workspace":"lab","revision":{},"predecessor_sha256":"{}","rules":[{}]}}"#,head.revision+1,prior,rules).into_bytes()
}
fn propose_policy(f: &mut Fixture, raw: &[u8]) -> syneqis_adjudication::policy::PolicyProposal {
    let pos = next(&mut f.db);
    let result = ok(syneqis_adjudication::policy::propose(
        &mut f.db,
        &f.scope,
        pos,
        raw,
        &RawDigest::of(raw),
        None,
    ));
    ok(f.db.execute("COMMIT", &[]));
    result
}
#[test]
fn pinned_policy_activation_uses_predecessors_priority_then_keys_and_cannot_override_seeds() {
    use syneqis_adjudication::policy::{activate, head};
    let mut f = Fixture::new();
    let genesis = ok(head(&mut f.db, &f.scope));
    assert_eq!(genesis.revision, 0);
    let _ = f.run("chair", |p| Command::Open(p));
    let _ = f.assess(
        "critic",
        "critic-agent",
        Recommendation::ProceedToReview,
        "supported",
    );
    let frozen = f.run("chair", |p| Command::Freeze(p)).digest.unwrap();
    let original = f.arbitrate(f.proposal_pin, Some(&frozen));
    assert_eq!(original.verdict.as_deref(), Some("REQUIRE_HUMAN_APPROVAL"));

    let rules = r#"
    {"key":"Z_BLOCK","priority":7,"profile":"ANY","minimum_citations":2,"on_failure":"BLOCK"},
    {"key":"LOW_BLOCK","priority":6,"profile":"ANY","minimum_citations":2,"on_failure":"BLOCK"},
    {"key":"WRONG_PROFILE","priority":9,"profile":"REPLAY_ASSESSMENT","minimum_citations":2,"on_failure":"BLOCK"},
    {"key":"A_HOLD","priority":7,"profile":"RESEARCH_NOTE","minimum_citations":2,"on_failure":"HOLD"}"#;
    let unsupported = policy_bytes(
        genesis,
        &rules.replace("HOLD", "ALLOW_INFORMATIONAL_RELEASE"),
    );
    assert_eq!(
        propose_policy(&mut f, &unsupported).reason,
        "UNSUPPORTED_POLICY_OUTCOME"
    );
    let raw = policy_bytes(genesis, rules);
    let proposed = propose_policy(&mut f, &raw).digest.unwrap();
    assert_eq!(propose_policy(&mut f, &raw).reason, "ALREADY_PROPOSED");
    let competing = propose_policy(&mut f, &policy_bytes(genesis, ""))
        .digest
        .unwrap();
    assert_eq!(
        f.arbitrate(f.proposal_pin, Some(&frozen)).digest,
        original.digest
    );
    let active = ok(activate(&mut f.db, &f.scope, genesis, &proposed));
    assert_eq!(active.revision, 1);
    assert_eq!(
        f.approval(&original.digest.unwrap()),
        Some("STALE_VERDICT_BASIS")
    );
    assert_eq!(
        ok(activate(&mut f.db, &f.scope, genesis, &proposed)),
        active
    );
    assert!(activate(&mut f.db, &f.scope, genesis, &competing).is_err());
    let held = f.arbitrate(f.proposal_pin, Some(&frozen));
    assert_ne!(held.digest, original.digest);
    assert_eq!(held.verdict.as_deref(), Some("HOLD"));
    assert_eq!(
        f.approval(&held.digest.unwrap()),
        Some("VERDICT_NOT_ELIGIBLE")
    );
    let rows=ok(f.db.execute("SELECT json_extract(envelope,'$.selected_rule'),json_extract(envelope,'$.policy_revision'),json_extract(envelope,'$.policy_sha256')=lower(hex(?)) FROM adjudication_verdicts WHERE digest=?",
        &[SqlValue::Blob(active.digest.as_bytes().to_vec()),SqlValue::Blob(held.digest.unwrap().as_bytes().to_vec())]));
    assert_eq!(
        rows[0],
        [
            SqlValue::Text("A_HOLD".into()),
            SqlValue::Integer(1),
            SqlValue::Integer(1)
        ]
    );

    // A second explicit policy may withdraw the hold. The earlier verdict remains immutable.
    let reset = propose_policy(&mut f, &policy_bytes(active, ""))
        .digest
        .unwrap();
    let revision_two = ok(activate(&mut f.db, &f.scope, active, &reset));
    assert_eq!(revision_two.revision, 2);
    assert_eq!(
        f.arbitrate(f.proposal_pin, Some(&frozen))
            .verdict
            .as_deref(),
        Some("REQUIRE_HUMAN_APPROVAL")
    );
    f.restrict(EvidenceRestriction::Withheld);
    let restricted = f.arbitrate(f.proposal_pin, Some(&frozen));
    assert_eq!(restricted.verdict.as_deref(), Some("BLOCK"));
    assert_eq!(ok(f.db.execute("SELECT basis,json_extract(envelope,'$.selected_rule') FROM adjudication_verdicts WHERE digest=?",&[SqlValue::Blob(restricted.digest.unwrap().as_bytes().to_vec())]))[0],
        [SqlValue::Text("ARBITER_EVIDENCE_WITHHELD".into()),SqlValue::Null]);
    assert_eq!(
        ok(f.db.execute("SELECT count(*) FROM adjudication_verdicts", &[]))[0],
        [SqlValue::Integer(4)]
    );
    assert_eq!(
        ok(f.db.execute("SELECT count(*) FROM adjudication_policy_history", &[]))[0],
        [SqlValue::Integer(2)]
    );
}

#[test]
fn mandatory_council_precedes_a_would_be_ordinary_hold() {
    use syneqis_adjudication::policy::{activate, head};
    let mut f = Fixture::new();
    let genesis = ok(head(&mut f.db, &f.scope));
    let raw = policy_bytes(
        genesis,
        r#"{"key":"ALWAYS_HOLD","priority":10,"profile":"ANY","minimum_citations":17,"on_failure":"HOLD"}"#,
    );
    let proposed = propose_policy(&mut f, &raw).digest.unwrap();
    let _ = ok(activate(&mut f.db, &f.scope, genesis, &proposed));
    let missing = f.arbitrate(f.proposal_pin, None);
    let _ = f.run("chair", |p| Command::Open(p));
    let _ = f.assess(
        "critic",
        "critic-agent",
        Recommendation::Block,
        "evidence conflicts",
    );
    let frozen = f.run("chair", |p| Command::Freeze(p)).digest;
    let blocked = f.arbitrate(f.proposal_pin, frozen.as_ref());
    let rows=ok(f.db.execute("SELECT basis,json_extract(envelope,'$.selected_rule') FROM adjudication_verdicts ORDER BY position",&[]));
    assert_eq!(missing.verdict.as_deref(), Some("HOLD"));
    assert_eq!(blocked.verdict.as_deref(), Some("BLOCK"));
    assert_eq!(
        rows,
        vec![
            vec![
                SqlValue::Text("ARBITER_REQUIRED_HMWH_MISSING".into()),
                SqlValue::Null
            ],
            vec![
                SqlValue::Text("ARBITER_HMWH_RECOMMENDED_BLOCK".into()),
                SqlValue::Null
            ]
        ]
    );
}
