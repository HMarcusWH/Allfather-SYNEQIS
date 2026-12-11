//! Independent local owner connections and failed-write regression tests for the installed profile.
use super::*;
use crate::adjudication_demo::Reviewed;
use std::path::PathBuf;
use std::sync::Barrier;
use syneqis_kernel::MissionId;
use syneqis_storage::{SqlValue, SqliteSession};

#[path = "approval_basis_tests.rs"]
mod basis;

const DATA: &[u8] = b"Append a single synthetic test record.";

fn ok<T>(result: Outcome<T>) -> T {
    result.unwrap_or_else(|_| panic!("unexpected product fault"))
}

struct Directory(PathBuf);

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Fixture {
    db: LocalAuthority,
    users: Operators,
    scope: ProductScope,
    human: IssuedSession,
    observer: IssuedSession,
    reviewed: Reviewed,
    action_pin: RawDigest,
    request: RawDigest,
    directory: Directory,
}

fn action<'a>(reviewed: &'a Reviewed, digest: &'a RawDigest) -> Action<'a> {
    Action {
        proposal: PinnedProposal {
            id: &reviewed.id,
            digest: &reviewed.proposal_pin,
        },
        verdict: &reviewed.verdict_pin,
        bytes: DATA,
        digest,
    }
}

fn fixture(ttl: u32) -> Fixture {
    fixture_at_policy(ttl, POLICY, POLICY_PIN)
}

fn fixture_at_policy(ttl: u32, policy: &[u8], policy_pin: &str) -> Fixture {
    let directory = Directory(std::env::temp_dir().join(format!(
        "syneqis-local-approval-{}",
        MissionId::new_v4().unwrap().as_str()
    )));
    let (mut db, _) = ok(open_new_at(&directory.0, policy, policy_pin));
    let users = ok(Operators::issue(&mut db));
    let human = ok(db.issue_session(&ok(OperatorId::parse("human")), 300));
    let observer = ok(db.issue_session(&ok(OperatorId::parse("observer")), 300));
    let evidence = b"Recorded synthetic observation";
    let mission = ok(prepare(
        &mut db,
        &users,
        evidence,
        RawDigest::of(evidence),
        false,
    ));
    let reviewed = ok(review(
        &mut db,
        &users,
        &mission,
        ("candidate", DATA, "Request independent human approval."),
        Recommendation::ProceedToReview,
    ));
    let action_pin = RawDigest::of(DATA);
    let req = ok(db.approval(
        &users.producer.secret,
        &mission.scope,
        Command::Request {
            action: action(&reviewed, &action_pin),
            ttl_seconds: ttl,
        },
    ));
    assert_eq!(req.reason, "APPROVAL_REQUESTED");
    Fixture {
        db,
        users,
        scope: mission.scope,
        human,
        observer,
        reviewed,
        action_pin,
        request: req.request_digest.unwrap(),
        directory,
    }
}

impl Fixture {
    fn path(&self) -> PathBuf {
        self.directory.0.join(DATABASE)
    }

    fn grant(&mut self) {
        let approved = ok(self.db.approval(
            &self.human.secret,
            &self.scope,
            Command::Approve {
                action: action(&self.reviewed, &self.action_pin),
                request: &self.request,
            },
        ));
        assert_eq!(approved.reason, "APPROVED");
    }

    fn consume(&mut self) -> Outcome<Finding> {
        self.db.approval(
            &self.users.producer.secret,
            &self.scope,
            Command::Consume {
                action: action(&self.reviewed, &self.action_pin),
                request: &self.request,
            },
        )
    }
}

fn integer(db: &mut SqliteSession, sql: &str) -> i64 {
    match ok(db.execute(sql, &[])).as_slice() {
        [row] => match row.as_slice() {
            [SqlValue::Integer(n)] => *n,
            _ => panic!("expected integer"),
        },
        _ => panic!("expected one row"),
    }
}

fn assert_no_effect(db: &mut SqliteSession) {
    assert_eq!(integer(db, "SELECT count(*) FROM record_effects"), 0);
    assert_eq!(
        integer(
            db,
            "SELECT count(*) FROM record_ledger WHERE event='LOCAL_RECORD_WRITTEN'"
        ),
        0
    );
}

#[test]
fn two_authorized_connections_consume_the_same_request_once() {
    let mut f = fixture(180);
    let mut observer = ok(SqliteSession::open_read_only(&f.path()));
    assert_eq!(ok(f.consume()).reason, "APPROVAL_REQUIRED");
    assert_no_effect(&mut observer);
    f.grant();
    let first = ok(LocalAuthority::open(&f.path()));
    let second = ok(LocalAuthority::open(&f.path()));
    let start = Barrier::new(2);
    let consume = |mut owner: LocalAuthority| {
        start.wait();
        ok(owner.approval(
            &f.users.producer.secret,
            &f.scope,
            Command::Consume {
                action: action(&f.reviewed, &f.action_pin),
                request: &f.request,
            },
        ))
    };
    let (a, b) = std::thread::scope(|threads| {
        let left = threads.spawn(|| consume(first));
        let right = threads.spawn(|| consume(second));
        (
            left.join().expect("first consumer"),
            right.join().expect("second consumer"),
        )
    });
    let mut reasons = [a.reason.as_str(), b.reason.as_str()];
    reasons.sort();
    assert_eq!(reasons, ["ALREADY_RECORDED", "LOCAL_RECORD_WRITTEN"]);
    assert_eq!(a.request_digest, Some(f.request));
    assert_eq!(a.request_digest, b.request_digest);
    assert_eq!(a.effect_digest, Some(f.action_pin));
    assert_eq!(b.effect_digest, a.effect_digest);
    assert_eq!(a.sequence, b.sequence);
    assert_eq!(a.entry_digest, b.entry_digest);
    assert_ne!(a.authority_position, b.authority_position);
    assert_eq!(
        integer(
            &mut observer,
            "SELECT count(*) FROM record_ledger WHERE event='LOCAL_RECORD_WRITTEN'"
        ),
        1
    );
    assert_eq!(integer(&mut observer, "SELECT count(*) FROM record_attempts WHERE command='CONSUME' AND reason IN ('LOCAL_RECORD_WRITTEN','ALREADY_RECORDED')"), 2);
    let payload = ok(observer.execute("SELECT payload,payload_digest FROM record_effects", &[]));
    assert_eq!(
        payload,
        vec![vec![
            SqlValue::Blob(DATA.to_vec()),
            SqlValue::Blob(f.action_pin.as_bytes().to_vec())
        ]]
    );
}

#[test]
fn revoked_signer_session_invalidates_unconsumed_approval() {
    let mut f = fixture(180);
    f.grant();
    ok(f.db.revoke_session(&f.human.session_id));
    assert_eq!(ok(f.consume()).reason, "SIGNER_AUTHORITY_INACTIVE");
    assert_no_effect(&mut ok(SqliteSession::open_read_only(&f.path())));
}

#[test]
fn exact_approval_expires_before_consumption() {
    let mut f = fixture(2);
    f.grant();
    std::thread::sleep(std::time::Duration::from_millis(2100));
    assert_eq!(ok(f.consume()).reason, "APPROVAL_EXPIRED");
    assert_no_effect(&mut ok(SqliteSession::open_read_only(&f.path())));
}

#[test]
fn failed_effect_write_rolls_back_consumption_and_can_be_retried() {
    let mut f = fixture(180);
    f.grant();
    let mut disk = ok(SqliteSession::open(&f.path()));
    ok(disk.execute("CREATE TRIGGER fail_synthetic_effect BEFORE INSERT ON record_effects BEGIN SELECT RAISE(ABORT,'fixture failure'); END",&[]));
    let before = integer(&mut disk, "SELECT count(*) FROM authority_evaluations");
    assert!(matches!(f.consume(), Err(err) if matches!(err.code, FaultCode::Storage)));
    assert_eq!(
        integer(&mut disk, "SELECT count(*) FROM authority_evaluations"),
        before
    );
    assert_eq!(
        integer(
            &mut disk,
            "SELECT count(*) FROM record_attempts WHERE command='CONSUME'"
        ),
        0
    );
    assert_no_effect(&mut disk);
    ok(disk.execute("DROP TRIGGER fail_synthetic_effect", &[]));
    assert_eq!(ok(f.consume()).reason, "LOCAL_RECORD_WRITTEN");
    assert_eq!(integer(&mut disk, "SELECT count(*) FROM record_effects"), 1);
}

#[test]
fn damaged_effect_pin_aborts_history_read_and_idempotent_retry() {
    let mut f = fixture(180);
    f.grant();
    let written = ok(f.consume());
    let mut disk = ok(SqliteSession::open(&f.path()));
    let trigger = ok(disk.execute(
        "SELECT sql FROM sqlite_schema WHERE name='record_effects_no_update'",
        &[],
    ));
    let [SqlValue::Text(original)] = trigger[0].as_slice() else {
        panic!("expected trigger")
    };
    ok(disk.execute("DROP TRIGGER record_effects_no_update", &[]));
    ok(disk.execute("UPDATE record_effects SET payload_digest=zeroblob(32)", &[]));
    ok(disk.execute(original, &[]));
    let before = integer(&mut disk, "SELECT count(*) FROM authority_evaluations");
    let mut observer = ok(LocalAuthority::open(&f.path()));
    let check = observer.verify_decision_history(
        &f.observer.secret,
        &f.scope,
        written.sequence.unwrap(),
        &written.entry_digest.unwrap(),
    );
    assert!(matches!(check, Err(err) if matches!(err.code, FaultCode::Storage)));
    assert_eq!(integer(&mut disk, "SELECT count(*) FROM record_reads"), 0);
    assert!(matches!(f.consume(), Err(err) if matches!(err.code, FaultCode::Storage)));
    assert_eq!(
        integer(&mut disk, "SELECT count(*) FROM authority_evaluations"),
        before
    );
    assert_eq!(integer(&mut disk, "SELECT count(*) FROM record_effects"), 1);
}
