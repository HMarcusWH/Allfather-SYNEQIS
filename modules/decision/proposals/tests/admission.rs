//! Domain regressions using an owner transaction and real concurrent SQLite connections.
use std::{
    fs,
    path::PathBuf,
    sync::{Arc, Barrier},
    thread,
};
use syneqis_kernel::{
    CapabilityContractId, MissionId, OperatorId, ProductScope, ProposalId, RawDigest,
    SourceSystemId, TenantId, ValkyrieId, WorkspaceId,
};
use syneqis_proposals::*;
use syneqis_storage::{SqlValue, SqliteSession};
use syneqis_wire::{Limits, Outcome};

fn ok<T>(r: Outcome<T>) -> T {
    r.unwrap_or_else(|_| panic!("unexpected domain/storage fault"))
}

struct Store(PathBuf);
impl Store {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(MissionId::new_v4().unwrap().as_str());
        fs::create_dir(&directory).unwrap();
        let store = Self(directory);
        let mut db = store.open();
        ok(db.execute(
            "CREATE TABLE authority_evaluations(position INTEGER PRIMARY KEY)",
            &[],
        ));
        for &(_, statement) in TABLES.iter().chain(INDEXES) {
            ok(db.execute(statement, &[]));
        }
        store
    }
    fn open(&self) -> SqliteSession {
        ok(SqliteSession::open(&self.0.join("decisions.sqlite")))
    }
}
impl Drop for Store {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
struct Case {
    scope: ProductScope,
    operator: OperatorId,
    mission: MissionId,
    agent: ValkyrieId,
    contract: CapabilityContractId,
    proposal: ProposalId,
}
impl Case {
    fn new() -> Self {
        Self {
            scope: ProductScope {
                source_system: ok(SourceSystemId::parse("native")),
                tenant: ok(TenantId::parse("example")),
                workspace: Some(ok(WorkspaceId::parse("lab"))),
            },
            operator: ok(OperatorId::parse("registrar")),
            mission: ok(MissionId::parse("mission")),
            agent: ok(ValkyrieId::parse("observer")),
            contract: ok(CapabilityContractId::parse("contract")),
            proposal: ok(ProposalId::parse("proposal")),
        }
    }
    fn record(&self, db: &mut SqliteSession, position: i64, command: Command<'_>) -> Admission {
        ok(db.execute("BEGIN IMMEDIATE", &[]));
        ok(db.execute(
            "INSERT INTO authority_evaluations VALUES(?)",
            &[SqlValue::Integer(position)],
        ));
        let receipt = ok(apply(db, &self.scope, position, &self.operator, &command));
        ok(db.execute("COMMIT", &[]));
        receipt
    }
    fn setup(&self, db: &mut SqliteSession) {
        assert_eq!(
            self.record(
                db,
                1,
                Command::CreateMission(MissionSpec {
                    id: &self.mission,
                    objective: "Read the sample",
                    agent: &self.agent,
                    contract: &self.contract,
                    version: 1
                })
            )
            .reason,
            "MISSION_CREATED"
        );
        assert_eq!(
            self.record(db, 2, Command::ActivateMission(&self.mission))
                .reason,
            "MISSION_ACTIVATED"
        );
    }
    fn proposal<'a>(&'a self, citations: &'a [Citation<'a>], content: &'a [u8]) -> Command<'a> {
        Command::SubmitProposal(ProposalInput {
            id: &self.proposal,
            mission: &self.mission,
            agent: &self.agent,
            contract: &self.contract,
            version: 1,
            profile: ProposalProfile::ResearchNote,
            content,
            evidence: citations,
        })
    }
}

#[test]
fn concurrent_distinct_submissions_freeze_one_identity_and_keep_both_attempts() {
    let store = Arc::new(Store::new());
    let case = Case::new();
    let mut db = store.open();
    case.setup(&mut db);
    let payload = b"observed bytes";
    let evidence = ok(case
        .scope
        .record_ref("EVIDENCE", "sample", "01", &Limits::hard()));
    let digest = RawDigest::of(payload);
    assert_eq!(
        case.record(
            &mut db,
            3,
            Command::AttachEvidence(EvidenceInput {
                mission: &case.mission,
                reference: &evidence,
                payload,
                digest: &digest
            })
        )
        .reason,
        "EVIDENCE_ATTACHED"
    );
    let barrier = Arc::new(Barrier::new(2));
    let threads: Vec<_> = [(4, b"first".as_slice()), (5, b"second".as_slice())]
        .into_iter()
        .map(|(position, content)| {
            let store = Arc::clone(&store);
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                let case = Case::new();
                let mut db = store.open();
                let evidence =
                    ok(case
                        .scope
                        .record_ref("EVIDENCE", "sample", "01", &Limits::hard()));
                let citations = [Citation {
                    reference: &evidence,
                    digest: &digest,
                }];
                barrier.wait();
                case.record(&mut db, position, case.proposal(&citations, content))
                    .reason
            })
        })
        .collect();
    let mut results: Vec<_> = threads.into_iter().map(|h| h.join().unwrap()).collect();
    results.sort();
    assert_eq!(results, ["IDENTITY_CONFLICT", "PROPOSAL_SUBMITTED"]);
    assert_eq!(ok(db.execute("SELECT (SELECT count(*) FROM decision_proposals), (SELECT count(*) FROM decision_citations), (SELECT count(*) FROM decision_attempts WHERE proposal_id IS NOT NULL)",&[])),
        vec![vec![SqlValue::Integer(1),SqlValue::Integer(1),SqlValue::Integer(2)]]);
}

#[test]
fn exact_citation_order_and_actor_are_part_of_identity_and_retry_rechecks_restrictions() {
    let store = Store::new();
    let mut db = store.open();
    let mut case = Case::new();
    case.setup(&mut db);
    let first = ok(case
        .scope
        .record_ref("EVIDENCE", "sample", "01", &Limits::hard()));
    let second = ok(case
        .scope
        .record_ref("EVIDENCE", "sample", "02", &Limits::hard()));
    let digest = RawDigest::of(b"synthetic data");
    for (position, reference) in [(3, &first), (4, &second)] {
        assert_eq!(
            case.record(
                &mut db,
                position,
                Command::AttachEvidence(EvidenceInput {
                    mission: &case.mission,
                    reference,
                    digest: &digest,
                    payload: b"synthetic data"
                })
            )
            .reason,
            "EVIDENCE_ATTACHED"
        );
    }
    let a = Citation {
        reference: &first,
        digest: &digest,
    };
    let b = Citation {
        reference: &second,
        digest: &digest,
    };
    let wrong_digest = RawDigest::of(b"wrong");
    let bad = case.record(
        &mut db,
        5,
        case.proposal(
            &[Citation {
                reference: &first,
                digest: &wrong_digest,
            }],
            b"note",
        ),
    );
    assert_eq!(bad.reason, "EVIDENCE_DIGEST_MISMATCH");
    assert!(bad.digest.is_none());
    assert!(bad.proposal_basis.is_none());
    assert_eq!(
        case.record(&mut db, 6, case.proposal(&[a, a], b"note"))
            .reason,
        "DUPLICATE_CITATION"
    );
    let accepted = case.record(&mut db, 7, case.proposal(&[a, b], b"note"));
    assert_eq!(accepted.reason, "PROPOSAL_SUBMITTED");
    let repeated = case.record(&mut db, 8, case.proposal(&[a, b], b"note"));
    assert_eq!(repeated.digest, accepted.digest);
    assert_eq!(repeated.proposal_basis, accepted.proposal_basis);
    let receipt = std::str::from_utf8(accepted.proposal_basis.as_deref().unwrap()).unwrap();
    let pin = RawDigest::of(b"Read the sample");
    let objective = pin.as_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>();
    assert!(receipt.contains(&format!("\"objective_sha256\":\"{objective}\"")));
    assert!(receipt.contains("\"activated_at\":2") && receipt.contains("\"submitted_at\":7"));
    assert_eq!(
        case.record(&mut db, 9, case.proposal(&[b, a], b"note"))
            .reason,
        "IDENTITY_CONFLICT"
    );
    case.operator = ok(OperatorId::parse("second-operator"));
    assert_eq!(
        case.record(&mut db, 10, case.proposal(&[a, b], b"note"))
            .reason,
        "MISSION_OPERATOR_MISMATCH"
    );
    let alternate_id = ok(ProposalId::parse("new-proposal"));
    let original = std::mem::replace(&mut case.proposal, alternate_id);
    assert_eq!(
        case.record(&mut db, 15, case.proposal(&[], b"fresh"))
            .reason,
        "MISSION_OPERATOR_MISMATCH"
    );
    case.proposal = original;
    case.operator = ok(OperatorId::parse("registrar"));
    let restriction = RestrictionInput {
        mission: &case.mission,
        reference: &second,
        digest: &digest,
        restriction: EvidenceRestriction::Quarantined,
    };
    assert_eq!(
        case.record(&mut db, 11, Command::RestrictEvidence(restriction))
            .reason,
        "EVIDENCE_RESTRICTED"
    );
    assert_eq!(
        case.record(&mut db, 12, Command::RestrictEvidence(restriction))
            .reason,
        "ALREADY_RECORDED"
    );
    assert_eq!(
        case.record(
            &mut db,
            13,
            Command::RestrictEvidence(RestrictionInput {
                restriction: EvidenceRestriction::Withheld,
                ..restriction
            })
        )
        .reason,
        "IDENTITY_CONFLICT"
    );
    let retry = case.record(&mut db, 14, case.proposal(&[a, b], b"note"));
    assert_eq!(retry.reason, "EVIDENCE_QUARANTINED");
    assert!(retry.digest.is_none());
    assert_eq!(
        case.record(
            &mut db,
            16,
            Command::RestrictEvidence(RestrictionInput {
                reference: &first,
                restriction: EvidenceRestriction::Withheld,
                ..restriction
            })
        )
        .reason,
        "EVIDENCE_RESTRICTED"
    );
    for (index, (citation, reason)) in [(a, "EVIDENCE_WITHHELD"), (b, "EVIDENCE_QUARANTINED")]
        .into_iter()
        .enumerate()
    {
        let position = 17 + 2 * index as i64;
        let matched = case.record(&mut db, position, case.proposal(&[citation], b"note"));
        let guessed = case.record(
            &mut db,
            position + 1,
            case.proposal(
                &[Citation {
                    digest: &wrong_digest,
                    ..citation
                }],
                b"note",
            ),
        );
        assert_eq!(matched.reason, reason);
        assert_eq!(guessed.reason, reason);
        assert_eq!(matched.digest, None);
        assert_eq!(guessed.digest, None);
        assert!(matched.blocking_reference.is_some());
        assert_eq!(guessed.blocking_reference, matched.blocking_reference);
    }
    assert_eq!(
        ok(db.execute("SELECT count(*) FROM decision_proposals", &[])),
        vec![vec![SqlValue::Integer(1)]]
    );
}
