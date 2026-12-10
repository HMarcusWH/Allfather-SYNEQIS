use std::io::Write;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command as Process, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use syneqis_evidence_governance::{recover, Action, Command, Governance, Intake, RecoveryRequest, State, WriteResult};
use syneqis_identity::local::{
    recipient_review::fixture_scope, IssuedSession, LocalAuthority, SessionSecret,
};
use syneqis_kernel::{OperatorId, ProductScope, RawDigest, WorkspaceId};
use syneqis_recipient::{
    governed_review::{intent_id_for, Audience, Disposition},
    RecipientV1, ReleaseVersion,
};
use syneqis_storage::{SqlValue, SqliteSession};
use syneqis_wire::{
    ApiC3938B54D1E7, FaultCode, FromCheckedWire, Limits, Outcome, Receipt, Timestamp, ValidatedText,
    Value, WireRead, WireV1,
};

struct Fixture {
    root: PathBuf,
    authority: PathBuf,
    inbox: PathBuf,
    history: PathBuf,
    scope: ProductScope,
    submitter: IssuedSession,
    reviewer: IssuedSession,
    limited: IssuedSession,
    limited_reviewer: IssuedSession,
    full_v1: Receipt,
    full_v2: Receipt,
    limited_v1: Receipt,
    expires_at: Timestamp,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = loop {
            let path = std::env::temp_dir().join(format!(
                "syneqis-i01-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed),
            ));
            match std::fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => break path,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
                Err(error) => panic!("fixture directory: {error}"),
            }
        };
        let authority = root.join("authority.sqlite3");
        let inbox = root.join("inbox.sqlite3");
        let history = root.join("history.sqlite3");
        let mut service = ok(LocalAuthority::open(&authority));
        let policy = include_bytes!("fixtures/authority.json");
        ok(service.install_policy(None, policy, &RawDigest::of(policy)));
        let mut issue = |actor| ok(service.issue_session(&ok(OperatorId::parse(actor)), 300));
        let (submitter, reviewer, limited, limited_reviewer) = (
            issue("submitter"),
            issue("reviewer"),
            issue("limited-reviewer"),
            issue("limited-second"),
        );
        let parse = |bytes| ok(Receipt::try_from_wire(bytes, &Limits::hard()));
        let full_v1 = parse(include_bytes!("fixtures/full-v1.json"));
        let full_v2 = parse(include_bytes!("fixtures/full-v2.json"));
        let limited_v1 = parse(include_bytes!("fixtures/limited-v1.json"));
        if let Some(admitted) = std::env::var_os("SYNEQIS_I01_TEST_INBOX") {
            std::fs::copy(admitted, &inbox).expect("copy closed synthetic P05 inbox");
        } else {
            drop(ok(RecipientV1::open_n10_audience(&inbox, "review-full")));
            seed_intake(&inbox, Audience::Full, ReleaseVersion::V1, &full_v1, true);
            seed_intake(&inbox, Audience::Full, ReleaseVersion::V2, &full_v2, true);
            seed_intake(&inbox, Audience::Limited, ReleaseVersion::V1, &limited_v1, false);
        }
        Self {
            root,
            authority,
            inbox,
            history,
            scope: ok(fixture_scope()),
            submitter,
            reviewer,
            limited,
            limited_reviewer,
            full_v1,
            full_v2,
            limited_v1,
            expires_at: ok(Timestamp::try_from_text("2099-01-02T00:00:00.000Z")),
        }
    }

    fn open(&self) -> Governance {
        ok(Governance::open(&self.history, &self.authority, &self.inbox))
    }

    fn intake(&self, audience: Audience, version: ReleaseVersion) -> Intake<'_> {
        let receipt = match (audience, version) {
            (Audience::Full, ReleaseVersion::V1) => &self.full_v1,
            (Audience::Full, ReleaseVersion::V2) => &self.full_v2,
            (Audience::Limited, ReleaseVersion::V1) => &self.limited_v1,
            (Audience::Limited, ReleaseVersion::V2) => panic!("unavailable fixture"),
        };
        Intake {
            revision: version,
            receipt,
            expected_receipt: RawDigest::of(receipt.canonical_wire_bytes()),
            expires_at: &self.expires_at,
        }
    }

    fn apply(
        &self,
        gov: &mut Governance,
        session: &IssuedSession,
        audience: Audience,
        command: &Command<'_>,
    ) -> Outcome<WriteResult> {
        gov.apply(&session.secret, &self.scope, audience, command)
    }

    fn revoke(&self, session: &IssuedSession) {
        let mut service = ok(LocalAuthority::open(&self.authority));
        ok(service.revoke_session(&session.session_id));
    }

    fn cli(&self, secret: &SessionSecret, audience: Audience, action: &str, extra: &str) -> (i32, String) {
        let receipt = format!(
            r#"{{"schema":"syneqis-i01-local-request/v1","session":"{}","scope":{{"source_system":"fixture-source","tenant":"tenant-a","workspace":"lab-b"}},"audience":"{}","case_id":"case-a","action":"{action}"{extra}}}"#,
            hex(secret.as_bytes()),
            audience.as_str(),
        );
        let mut child = Process::new(env!("CARGO_BIN_EXE_syneqis-evidence-governance"))
            .args([&self.history, &self.authority, &self.inbox])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("installed entry point");
        child.stdin.take().unwrap().write_all(receipt.as_bytes()).unwrap();
        let reply = child.wait_with_output().unwrap();
        let json = String::from_utf8(reply.stdout).unwrap();
        assert!(!json.contains(hex(secret.as_bytes()).as_str()));
        (reply.status.code().unwrap(), json)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn seed_intake(path: &Path, audience: Audience, version: ReleaseVersion, receipt: &Receipt, full: bool) {
    // Unit seam for the P05 row only. Production I01 opens this store read-only
    // and reconstructs the complete recipient basis with P05.
    let bytes = receipt.canonical_wire_bytes();
    let data = ok(WireV1::parse_strict(bytes, &Limits::hard()));
    let Value::Object(data) = data else { panic!("fixture receipt") };
    let pin = |field: &str| {
        let Value::Object(digest) = &data[field] else { panic!("fixture digest") };
        let Value::Text(value) = &digest["hex"] else { panic!("fixture SHA-256") };
        SqlValue::Text(value.to_owned())
    };
    let key = format!(
        r#"{{"audience":"{}","profile":"syneqis-audience-intake/v1","release_lineage":"n10-t04-release","release_version":"{}","subject":{}}}"#,
        audience.as_str(),
        version.as_str(),
        std::str::from_utf8(version.subject_bytes()).unwrap(),
    );
    let mut db = ok(SqliteSession::open(path));
    ok(db.execute("INSERT INTO intake_intents(intent_id,key_json,envelope_digest,bundle_digest,expected_digest,policy_digest,trust_digest,verifier_release,observed_at,receipt_digest,state) VALUES(?,?,?,?,?,?,?,?,?,?,?)", &[
        SqlValue::Text(ok(intent_id_for(audience,version))),
        SqlValue::Blob(key.into_bytes()),
        SqlValue::Text("11".repeat(32)),
        pin("bundle_digest"),
        pin("expected_set_digest"),
        pin("policy_digest"),
        pin("trust_digest"),
        SqlValue::Text("syneqis-d0-verifier-2.4".to_owned()),
        SqlValue::Text(version.clock().to_owned()),
        SqlValue::Text(hex(RawDigest::of(bytes).as_bytes())),
        SqlValue::Text(if full { "RECEIVED" } else { "PENDING" }.to_owned()),
    ]));
}

fn command<'a>(id: &'a str, predecessor: Option<i64>, action: Action<'a>) -> Command<'a> {
    Command {
        case_id: "case-a",
        command_id: id,
        predecessor,
        reason: "Synthetic evidence governance exercise",
        action,
    }
}

fn hex(bytes: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut output = String::with_capacity(64);
    for byte in bytes {
        write!(output, "{byte:02x}").unwrap();
    }
    output
}

#[track_caller]
fn ok<T>(result: Outcome<T>) -> T {
    result.unwrap_or_else(|fault| panic!("Unexpected fault code {}", fault.code as u8))
}

#[track_caller]
fn refused<T>(result: Outcome<T>, code: FaultCode) {
    match result {
        Err(err) if std::mem::discriminant(&err.code) == std::mem::discriminant(&code) => (),
        Err(err) => panic!("Expected fault code {} rather than {}", code as u8, err.code as u8),
        Ok(_) => panic!("Expected fault code {}", code as u8),
    }
}

#[test]
fn scoped_history_preserves_independent_review_challenge_reopen_and_supersession() {
    let f = Fixture::new();
    let a = Audience::Full;
    let mut gov = f.open();
    let first = command("submit-v1", None, Action::Register(f.intake(a, ReleaseVersion::V1)));
    let opened = ok(f.apply(&mut gov, &f.submitter, a, &first));
    assert!(!opened.replay);
    drop(gov);
    let mut gov = f.open();
    assert_eq!(
        ok(f.apply(&mut gov, &f.submitter, a, &first)),
        WriteResult { position: opened.position, replay: true }
    );
    refused(
        f.apply(&mut gov, &f.submitter, a, &Command {
            reason: "Different reason", ..command("submit-v1", None, Action::Register(f.intake(a, ReleaseVersion::V1)))
        }),
        FaultCode::Conflict,
    );
    refused(
        f.apply(&mut gov, &f.submitter, a, &Command {
            case_id: "duplicate-case", ..command("duplicate", None, Action::Register(f.intake(a, ReleaseVersion::V1)))
        }),
        FaultCode::Conflict,
    );
    let review = command("review-v1", Some(opened.position), Action::Review(Disposition::SupportedScoped));
    refused(f.apply(&mut gov, &f.submitter, a, &review), FaultCode::Scope);
    refused(f.apply(&mut gov, &f.limited, a, &review), FaultCode::Scope);
    let reviewed = ok(f.apply(&mut gov, &f.reviewer, a, &review));
    let stale = command("stale", Some(opened.position), Action::Challenge);
    refused(f.apply(&mut gov, &f.reviewer, a, &stale), FaultCode::Conflict);
    let reopened = ok(f.apply(&mut gov, &f.reviewer, a, &command("reopen", Some(reviewed.position), Action::Reopen)));
    let challenge = ok(f.apply(&mut gov, &f.reviewer, a, &command("challenge", Some(reopened.position), Action::Challenge)));
    let replaced = ok(f.apply(&mut gov, &f.submitter, a, &command(
        "replace-v2", Some(challenge.position), Action::Supersede(f.intake(a, ReleaseVersion::V2)),
    )));
    let withdraw = command("withdraw-v2", Some(replaced.position), Action::Withdraw);
    refused(f.apply(&mut gov, &f.reviewer, a, &withdraw), FaultCode::InvalidTransition);
    let withdrawn = ok(f.apply(&mut gov, &f.submitter, a, &withdraw));
    let events = ok(gov.history(&f.reviewer.secret, &f.scope, a, "case-a", 0, 64));
    let state: Vec<_> = events.iter().map(|event| (event.evidence.revision, event.state, event.disposition)).collect();
    assert_eq!(state, [
        (ReleaseVersion::V1, State::PendingReview, None),
        (ReleaseVersion::V1, State::Reviewed, Some(Disposition::SupportedScoped)),
        (ReleaseVersion::V1, State::PendingReview, None),
        (ReleaseVersion::V1, State::Challenged, None),
        (ReleaseVersion::V2, State::PendingReview, None),
        (ReleaseVersion::V2, State::Withdrawn, None),
    ]);
    assert_eq!(events[0].evidence.exact_receipt, f.full_v1.canonical_wire_bytes());
    assert_eq!(events[4].evidence.exact_receipt, f.full_v2.canonical_wire_bytes());
    assert_eq!(events[1].actor, "reviewer");
    assert_eq!(events[1].audience_authority_position, events[1].authority_position);
    assert_eq!(events[5].position, withdrawn.position);
    assert!(!ok(gov.inspect(&f.reviewer.secret, &f.scope, a, "case-a")).unwrap().expired);
    f.revoke(&f.submitter);
    refused(f.apply(&mut gov, &f.submitter, a, &withdraw), FaultCode::Scope);
}

#[test]
fn expired_and_limited_evidence_cannot_be_reviewed_as_supported() {
    let f = Fixture::new();
    let mut gov = f.open();
    let expired = ok(Timestamp::try_from_text("2000-01-01T00:00:00.000Z"));
    let full = Audience::Full;
    let limited = Audience::Limited;
    let expired_intake = Intake { expires_at: &expired, ..f.intake(full, ReleaseVersion::V1) };
    let opened = ok(f.apply(&mut gov, &f.submitter, full, &command("expired-v1", None, Action::Register(expired_intake))));
    let supporting = command("expired-review", Some(opened.position), Action::Review(Disposition::SupportedScoped));
    refused(f.apply(&mut gov, &f.reviewer, full, &supporting), FaultCode::MissingPrerequisite);
    let view = ok(gov.inspect(&f.reviewer.secret, &f.scope, full, "case-a")).unwrap();
    assert!(view.expired);
    assert_eq!(view.head.state, State::PendingReview);
    let registered = ok(f.apply(&mut gov, &f.limited, limited, &command(
        "limited-v1", None, Action::Register(f.intake(limited, ReleaseVersion::V1)),
    )));
    refused(f.apply(&mut gov, &f.limited_reviewer, limited, &command(
        "limited-support", Some(registered.position), Action::Review(Disposition::SupportedScoped),
    )), FaultCode::MissingPrerequisite);
    ok(f.apply(&mut gov, &f.limited_reviewer, limited, &command(
        "limited-gap", Some(registered.position), Action::Review(Disposition::Gap),
    )));
    let history = ok(gov.history(&f.limited_reviewer.secret, &f.scope, limited, "case-a", 0, 64));
    assert_eq!(history.len(), 2);
    assert_eq!(history[1].disposition, Some(Disposition::Gap));
    assert_eq!(history[1].evidence.exact_receipt, f.limited_v1.canonical_wire_bytes());
    refused(gov.history(&f.limited.secret, &f.scope, full, "case-a", 0, 64), FaultCode::Scope);
    let other = ProductScope { workspace: Some(ok(WorkspaceId::parse("lab-foreign"))), ..f.scope.clone() };
    refused(gov.inspect(&f.reviewer.secret, &other, full, "case-a"), FaultCode::Scope);
}

#[test]
fn executable_uses_session_scope_and_retains_review_history_against_exact_recipient_receipt() {
    let f = Fixture::new();
    let full = Audience::Full;
    let receipt_sha = hex(RawDigest::of(f.full_v1.canonical_wire_bytes()).as_bytes());
    let command = format!(
        r#","command_id":"cli-submit","predecessor":null,"reason":"Received under the tested policy","details":{{"revision":"1","receipt_sha256":"{receipt_sha}","expires_at":"{}","receipt":{}}}"#,
        f.expires_at.as_str(), std::str::from_utf8(f.full_v1.canonical_wire_bytes()).unwrap(),
    );
    let (rc, body) = f.cli(&f.submitter.secret, full, "REGISTER", &command);
    assert_eq!(rc, 0, "{body}");
    assert!(body.contains(r#""event_position":1,"replay":false"#));
    let (rc, body) = f.cli(&f.reviewer.secret, full, "REVIEW",
        r#","command_id":"cli-review","predecessor":1,"reason":"Independent local review","details":"SUPPORTED_SCOPED""#);
    assert_eq!(rc, 0, "{body}");
    assert!(body.contains(r#""event_position":2,"replay":false"#));
    let (rc, body) = f.cli(&f.reviewer.secret, full, "HISTORY", r#","after":1,"limit":1"#);
    assert_eq!(rc, 0, "{body}");
    assert!(body.contains(r#""position":2"#));
    assert!(body.contains(r#""disposition":"SUPPORTED_SCOPED""#));
    assert!(body.contains(&receipt_sha));
    let (rc, body) = f.cli(&f.limited.secret, full, "INSPECT", "");
    assert_eq!(rc, 20, "{body}");
    assert!(body.contains(r#""error":"SCOPE""#));
    let mut inbox = ok(SqliteSession::open_read_only(&f.inbox));
    for statement in [
        "SELECT count(*) FROM acknowledgements",
        "SELECT count(*) FROM review_records",
        "SELECT count(*) FROM reliance_events",
    ] {
        assert_eq!(ok(inbox.execute(statement, &[])), vec![vec![SqlValue::Integer(0)]]);
    }
    let mut history = ok(SqliteSession::open(&f.history));
    assert!(history.execute("UPDATE governance_events SET disposition=NULL WHERE position=2", &[]).is_err());
    assert!(history.execute("DELETE FROM governance_events WHERE position=2", &[]).is_err());
}

#[test]
fn simultaneous_retries_use_the_same_event_and_revocation_cannot_replay_it() {
    let f = Fixture::new();
    let a = Audience::Full;
    f.open();
    let register = command("race", None, Action::Register(f.intake(a, ReleaseVersion::V1)));
    let (first, second) = std::thread::scope(|threads| {
        let one = threads.spawn(|| ok(f.apply(&mut f.open(), &f.submitter, a, &register)));
        let two = threads.spawn(|| ok(f.apply(&mut f.open(), &f.submitter, a, &register)));
        (one.join().unwrap(), two.join().unwrap())
    });
    assert_eq!(first.position, second.position);
    assert_ne!(first.replay, second.replay);
    f.revoke(&f.submitter);
    refused(f.apply(&mut f.open(), &f.submitter, a, &register), FaultCode::Scope);
}

fn pin(path: &Path) -> RawDigest {
    RawDigest::of(&std::fs::read(path).unwrap())
}

fn closed_copy(source: &Path, target: &Path) {
    std::fs::copy(source, target).unwrap();
    let mut store = ok(SqliteSession::open(target));
    assert_eq!(ok(store.execute("PRAGMA journal_mode=DELETE", &[])), vec![vec![SqlValue::Text("delete".to_owned())]]);
}

fn renewed_authority(source: &Path, target: &Path, generation: i64) -> (IssuedSession, IssuedSession) {
    closed_copy(source, target);
    let policy = std::str::from_utf8(include_bytes!("fixtures/authority.json")).unwrap().replace(
        r#""role_permissions":["#,
        r#""role_permissions":[{"permission_key":"evidence.recover","role_id":"full-role"},"#,
    );
    let mut store = ok(LocalAuthority::open(target));
    ok(store.install_policy(Some(generation), policy.as_bytes(), &RawDigest::of(policy.as_bytes())));
    let mut issue = |actor| ok(store.issue_session(&ok(OperatorId::parse(actor)), 300));
    (issue("reviewer"), issue("limited-reviewer"))
}

#[test]
fn portable_custody_preserves_exact_events_and_requires_fresh_scoped_authority() {
    let f = Fixture::new();
    let a = Audience::Full;
    let mut original = f.open();
    let registered = ok(f.apply(&mut original, &f.submitter, a, &command(
        "submit", None, Action::Register(f.intake(a, ReleaseVersion::V1)),
    )));
    let reviewed = ok(f.apply(&mut original, &f.reviewer, a, &command(
        "review", Some(registered.position), Action::Review(Disposition::SupportedScoped),
    )));
    let challenged = ok(f.apply(&mut original, &f.reviewer, a, &command(
        "challenge", Some(reviewed.position), Action::Challenge,
    )));
    drop(original);
    let (_, original_json) = f.cli(&f.reviewer.secret, a, "HISTORY", r#","after":0,"limit":8"#);

    let archive_pin = pin(&f.history);
    let authority = f.root.join("new-authority.sqlite3");
    let inbox = f.root.join("new-inbox.sqlite3");
    let history = f.root.join("recovered.sqlite3");
    closed_copy(&f.inbox, &inbox);
    let (reviewer, limited) = renewed_authority(&f.authority, &authority, 1);
    refused(Governance::open(&f.history, &authority, &inbox), FaultCode::Identity);

    let request = |session| RecoveryRequest {
        scope: &f.scope, secret: session, archive_sha256: archive_pin,
        authority_sha256: pin(&authority), inbox_sha256: pin(&inbox),
    };
    let bad = RawDigest::of(b"substituted pin");
    for substituted in [
        RecoveryRequest { archive_sha256: bad, ..request(&reviewer.secret) },
        RecoveryRequest { authority_sha256: bad, ..request(&reviewer.secret) },
        RecoveryRequest { inbox_sha256: bad, ..request(&reviewer.secret) },
    ] {
        refused(recover(&history, &authority, &inbox, &f.history, &substituted), FaultCode::Identity);
        assert!(!history.exists());
    }
    refused(recover(&history, &authority, &inbox, &f.history, &request(&limited.secret)), FaultCode::Scope);
    let wrong = ProductScope { workspace: Some(ok(WorkspaceId::parse("lab-foreign"))), ..f.scope.clone() };
    refused(recover(&history, &authority, &inbox, &f.history,
        &RecoveryRequest { scope: &wrong, ..request(&reviewer.secret) }), FaultCode::Scope);
    refused(recover(&history, &authority, &inbox, &f.history, &request(&f.reviewer.secret)), FaultCode::Scope);
    assert!(!history.exists());

    let unrelated = Fixture::new();
    let unrelated_authority = f.root.join("unrelated-authority.sqlite3");
    let (unrelated_reviewer, _) = renewed_authority(&unrelated.authority, &unrelated_authority, 1);
    refused(recover(&history, &unrelated_authority, &inbox, &f.history,
        &RecoveryRequest { authority_sha256: pin(&unrelated_authority), ..request(&unrelated_reviewer.secret) }),
        FaultCode::InconsistentCut);
    assert!(!history.exists());

    let exact = request(&reviewer.secret);
    let input = format!(r#"{{"schema":"syneqis-i01-custody-recovery/v1","session":"{}","scope":{{"source_system":"fixture-source","tenant":"tenant-a","workspace":"lab-b"}},"archive_sha256":"{}","authority_sha256":"{}","inbox_sha256":"{}"}}"#,
        hex(reviewer.secret.as_bytes()), hex(exact.archive_sha256.as_bytes()), hex(exact.authority_sha256.as_bytes()),
        hex(exact.inbox_sha256.as_bytes()));
    let mut child = Process::new(env!("CARGO_BIN_EXE_syneqis-evidence-governance"))
        .arg("recover").args([&history, &authority, &inbox, &f.history])
        .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
    let output = child.wait_with_output().unwrap();
    let body = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success(), "{body}");
    assert!(body.contains(r#""custody_transfer":1,"restored_events":3"#));
    assert!(!body.contains(&hex(reviewer.secret.as_bytes())));
    assert_eq!(pin(&f.history), archive_pin);

    let original_rows = |db: &Path| {
        ok(ok(SqliteSession::open_read_only(db)).execute("SELECT * FROM governance_events ORDER BY position", &[]))
    };
    assert_eq!(original_rows(&history), original_rows(&f.history));
    let mut relocated = ok(Governance::open(&history, &authority, &inbox));
    let events = ok(relocated.history(&reviewer.secret, &f.scope, a, "case-a", 0, 8));
    assert_eq!(events.iter().map(|event| event.position).collect::<Vec<_>>(), [1, 2, 3]);
    let followup = ok(relocated.apply(&reviewer.secret, &f.scope, a, &command(
        "fresh-review", Some(challenged.position), Action::Review(Disposition::SupportedScoped),
    )));
    assert_eq!(followup.position, 4);
    drop(relocated);
    assert_eq!(f.cli(&f.reviewer.secret, a, "HISTORY", r#","after":0,"limit":8"#).1, original_json);
    refused(recover(&history, &authority, &inbox, &f.history, &request(&reviewer.secret)), FaultCode::Conflict);

    let second_authority = f.root.join("second-authority.sqlite3");
    let (reviewer, _) = renewed_authority(&authority, &second_authority, 2);
    let second_inbox = f.root.join("second-inbox.sqlite3");
    closed_copy(&inbox, &second_inbox);
    let second_history = f.root.join("second-history.sqlite3");
    let repeated = ok(recover(&second_history, &second_authority, &second_inbox, &history, &RecoveryRequest {
        secret: &reviewer.secret, scope: &f.scope, archive_sha256: pin(&history),
        authority_sha256: pin(&second_authority), inbox_sha256: pin(&second_inbox),
    }));
    assert_eq!((repeated.transfer, repeated.restored_events), (2, 4));
    assert_eq!(original_rows(&second_history), original_rows(&history));
    let mut second = ok(SqliteSession::open(&second_history));
    assert_eq!(ok(second.execute("SELECT sequence,event_count FROM governance_custody ORDER BY sequence", &[])), vec![
        vec![SqlValue::Integer(1), SqlValue::Integer(3)], vec![SqlValue::Integer(2), SqlValue::Integer(4)],
    ]);
    assert!(second.execute("UPDATE governance_custody SET event_count=0 WHERE sequence=1", &[]).is_err());
    assert!(second.execute("DELETE FROM governance_custody WHERE sequence=1", &[]).is_err());
}
