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
        Self::with_policy(include_bytes!("fixtures/authority.json"))
    }

    fn with_policy(policy: &[u8]) -> Self {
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
fn one_history_cut_excludes_concurrent_writes_and_binds_the_case_page() {
    let f = Fixture::new();
    let a = Audience::Full;
    let mut service = f.open();
    let register = command("submit-v1", None, Action::Register(f.intake(a, ReleaseVersion::V1)));
    let opened = ok(f.apply(&mut service, &f.submitter, a, &register));
    let mut other = ok(SqliteSession::open(&f.history));
    ok(other.execute("PRAGMA busy_timeout=1", &[]));
    ok(service.with_history_cut(&f.reviewer.secret, &f.scope, a, |mut cut| {
        let first = cut.head("case-a")?.unwrap();
        assert_eq!(first.position, opened.position);
        assert!(other.execute("BEGIN IMMEDIATE", &[]).is_err());
        let page = cut.page("case-a", 0, 8)?;
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].position, first.position);
        assert_eq!(cut.head("case-a")?.unwrap().position, first.position);
        Ok(())
    }));
    let challenge = command("challenge", Some(opened.position), Action::Challenge);
    ok(f.apply(&mut service, &f.reviewer, a, &challenge));
    let (rc, body) = f.cli(&f.reviewer.secret, a, "CASE_PAGE", r#","after":0,"limit":8"#);
    assert_eq!(rc, 0, "{body}");
    assert_eq!(body.matches(r#""state":"CHALLENGED""#).count(), 2, "{body}");
    assert!(body.contains(r#""state":"PENDING_REVIEW""#), "{body}");
    let (rc, _) = f.cli(&f.limited.secret, a, "CASE_PAGE", r#","after":0,"limit":8"#);
    assert_eq!(rc, 20);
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

fn at<'a>(value: &'a Value, key: &str) -> &'a Value {
    match value {
        Value::Object(fields) => &fields[key],
        _ => panic!("missing {key}"),
    }
}

fn string_at<'a>(value: &'a Value, key: &str) -> &'a str {
    match at(value, key) {
        Value::Text(value) => value,
        _ => panic!("missing string {key}"),
    }
}

fn integer_at(value: &Value, key: &str) -> i64 {
    match at(value, key) {
        Value::Integer(value) => *value,
        _ => panic!("missing integer {key}"),
    }
}

struct WorkFixture<'a> {
    history: &'a Path,
    authority: &'a Path,
    inbox: &'a Path,
    work: PathBuf,
    evidence: String,
}

struct WorkAction<'a> {
    actor: &'a SessionSecret,
    case_id: &'a str,
    command_id: &'a str,
    action: &'a str,
    previous: &'a str,
    details: &'a str,
}

impl WorkFixture<'_> {
    fn request(&self, actor: &SessionSecret, case_id: &str, workspace: &str, operation: &str, details: &str, code: i32) -> Value {
        let json = format!(
            r#"{{"schema":"syneqis-i01-case-work-request/v1","session":"{}","scope":{{"source_system":"fixture-source","tenant":"tenant-a","workspace":"{workspace}"}},"audience":"review-full","case_id":"{case_id}","operation":"{operation}"{details}}}"#,
            hex(actor.as_bytes()),
        );
        let mut child = Process::new(env!("CARGO_BIN_EXE_syneqis-evidence-governance"))
            .arg("cases")
            .args([self.work.as_path(), self.history, self.authority, self.inbox])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("case management companion command");
        child.stdin.take().unwrap().write_all(json.as_bytes()).unwrap();
        let reply = child.wait_with_output().unwrap();
        let json = std::str::from_utf8(&reply.stdout).unwrap();
        assert_eq!(reply.status.code(), Some(code), "{operation} {case_id}: {json}");
        assert!(!json.contains(hex(actor.as_bytes()).as_str()));
        let parsed = ok(WireV1::parse_strict(&reply.stdout, &Limits::hard()));
        let Value::Object(mut fields) = parsed else { panic!("reply envelope") };
        fields.remove("result").expect("reply result")
    }

    fn detail(&self, offered: &WorkAction<'_>) -> String {
        format!(
            r#","command_id":"{}","predecessor":{},"reason":"Independent local case management exercise","evidence":{},"action":"{}","details":{}"#,
            offered.command_id, offered.previous, self.evidence, offered.action, offered.details,
        )
    }

    fn apply(&self, offered: WorkAction<'_>) -> Value {
        self.request(offered.actor, offered.case_id, "lab-b", "APPLY", &self.detail(&offered), 0)
    }

    fn refused(&self, offered: WorkAction<'_>, error: &str) {
        let result = self.request(offered.actor, offered.case_id, "lab-b", "APPLY", &self.detail(&offered), 20);
        assert_eq!(string_at(&result, "error"), error);
    }

    fn inspect(&self, actor: &SessionSecret, case_id: &str) -> Value {
        self.request(actor, case_id, "lab-b", "INSPECT", "", 0)
    }
}

fn event_link(envelope: &Value, with_case: bool) -> String {
    let head = at(envelope, "head");
    let event = at(head, "event");
    let prefix = if with_case { format!(r#""case_id":"{}","#, string_at(event, "case_id")) } else { String::new() };
    format!(
        r#"{{{prefix}"position":{},"event_sha256":"{}"}}"#,
        integer_at(event, "position"), string_at(head, "event_sha256")
    )
}

fn work_state(result: &Value) -> &str {
    string_at(at(at(result, "head"), "event"), "state")
}

fn case_policy() -> String {
    include_str!("fixtures/authority.json")
        .replacen(r#""operators":["#, r#""operators":[{"operator_id":"worker","status":"ACTIVE","tenant_id":"tenant-a"},"#, 1)
        .replacen(r#""workspace_memberships":["#, concat!(
            r#""workspace_memberships":[{"membership_id":"case-worker","principal_id":"worker","#,
            r#""principal_type":"OPERATOR","role_id":"full-role","status":"ACTIVE","tenant_id":"tenant-a","#,
            r#""valid_from":"2000-01-01T00:00:00.000Z","valid_until":"9999-12-31T23:59:59.999Z","workspace_id":"lab-b"},"#,
        ), 1)
        .replacen(r#""role_permissions":["#, concat!(
            r#""role_permissions":[{"permission_key":"evidence.case.manage","role_id":"full-role"},"#,
            r#"{"permission_key":"evidence.case.respond","role_id":"full-role"},"#,
            r#"{"permission_key":"evidence.case.review","role_id":"full-role"},"#,
            r#"{"permission_key":"evidence.recover","role_id":"full-role"},"#,
        ), 1)
}

#[test]
fn installed_case_work_preserves_scoped_finding_incident_and_task_resolution_lineage() {
    let policy = case_policy();
    let f = Fixture::with_policy(policy.as_bytes());
    let worker = {
        let mut service = ok(LocalAuthority::open(&f.authority));
        ok(service.issue_session(&ok(OperatorId::parse("worker")), 300))
    };
    let a = Audience::Full;
    let mut gov = f.open();
    let with_evidence = |pin: &Intake<'_>, position| WorkFixture {
        history: &f.history,
        authority: &f.authority,
        inbox: &f.inbox,
        work: f.root.join("case-work.sqlite3"),
        evidence: format!(
            r#"{{"case_id":"case-a","position":{position},"receipt_sha256":"{}"}}"#,
            hex(pin.expected_receipt.as_bytes()),
        ),
    };
    let v1 = f.intake(a, ReleaseVersion::V1);
    let first = ok(f.apply(&mut gov, &f.submitter, a, &command("submit-first", None, Action::Register(f.intake(a, ReleaseVersion::V1)))));
    let reviewed = ok(f.apply(&mut gov, &f.reviewer, a, &command("review-first", Some(first.position), Action::Review(Disposition::SupportedScoped))));
    let work = with_evidence(&v1, reviewed.position);
    let owner = &f.submitter.secret;
    let reviewer = &f.reviewer.secret;
    let worker = &worker.secret;
    let run = || WorkAction {
        actor: owner, case_id: "run-a", command_id: "record-run-a", action: "RECORD_RUN",
        previous: "null", details: r#"{"run_ref":"audit-a"}"#,
    };
    let opened = work.apply(run());
    assert_eq!(work_state(&opened), "RECORDED");
    let replay = work.apply(run());
    assert!(matches!(at(&replay, "replay"), Value::Bool(true)));
    assert_eq!(event_link(&opened, true), event_link(&replay, true));
    work.refused(WorkAction { details: r#"{"run_ref":"audit-other"}"#, ..run() }, "CONFLICT");
    let other_run = work.apply(WorkAction {
        case_id: "run-b", command_id: "record-run-b", details: r#"{"run_ref":"audit-b"}"#, ..run()
    });
    let missing = format!(r#"{{"run":{},"occurrence":"one","control":"same-control","resource":"server-a","title":"Same title","earlier_finding":null}}"#,
                          event_link(&opened, true).replace("run-a", "unknown"));
    let finding = || WorkAction {
        actor: owner, case_id: "finding-a", command_id: "open-finding-a", action: "OPEN_FINDING",
        previous: "null", details: &missing,
    };
    work.refused(finding(), "MISSING_PREREQUISITE");
    let valid = missing.replace("unknown", "run-a");
    let first_finding = work.apply(WorkAction { details: &valid, ..finding() });
    work.refused(WorkAction { case_id: "duplicate", command_id: "duplicate-occurrence", details: &valid, ..finding() }, "DUPLICATE");
    let related = format!(
        r#"{{"run":{},"occurrence":"one","control":"same-control","resource":"server-b","title":"Same title","earlier_finding":{}}}"#,
        event_link(&other_run, true), event_link(&first_finding, true),
    );
    let second_finding = work.apply(WorkAction {
        case_id: "finding-b", command_id: "open-finding-b", details: &related, ..finding()
    });
    assert_eq!(work_state(&second_finding), "OPEN");
    assert_ne!(event_link(&first_finding, true), event_link(&second_finding, true));

    let incident_ref = format!(
        r#"{{"finding":{},"incident_ref":"incident-synthetic","risk_ref":"risk-synthetic"}}"#,
        event_link(&second_finding, true),
    );
    let incident = work.apply(WorkAction {
        command_id: "open-incident", case_id: "incident-case", action: "OPEN_INCIDENT", details: &incident_ref, ..finding()
    });
    let target = format!(r#"{{"subject":{},"assignee":"worker","recommendation_ref":"owner-recommendation"}}"#, event_link(&incident, true));
    let task = || WorkAction {
        case_id: "task-a", command_id: "assign-task", action: "ASSIGN_TASK", details: &target, ..finding()
    };
    let assigned = work.apply(task());
    let head = event_link(&assigned, false);
    let ack = || WorkAction {
        actor: worker, command_id: "ack-task", action: "ACKNOWLEDGE", previous: &head, details: "null", ..task()
    };
    work.refused(WorkAction { actor: owner, ..ack() }, "SCOPE");
    let acked = work.apply(ack());
    let ack_head = event_link(&acked, false);
    let complete = WorkAction {
        command_id: "complete-task", action: "COMPLETE", previous: &ack_head, details: r#"{"completion_ref":"worker-receipt"}"#,
        ..ack()
    };
    let completed = work.apply(complete);
    assert_eq!(work_state(&completed), "COMPLETED_UNVERIFIED");
    assert_eq!(work_state(&work.inspect(reviewer, "incident-case")), "OPEN");
    let completed_head = event_link(&completed, false);
    let verify = || WorkAction {
        actor: reviewer, command_id: "verify-task", action: "REVIEW", previous: &completed_head,
        details: r#"{"disposition":"SUPPORTED_SCOPED"}"#, ..task()
    };
    work.refused(WorkAction { actor: worker, ..verify() }, "SCOPE");
    work.refused(WorkAction { actor: owner, ..verify() }, "SCOPE");
    work.refused(WorkAction { previous: &ack_head, ..verify() }, "CONFLICT");
    let verified = work.apply(verify());
    assert_eq!(work_state(&verified), "VERIFIED_OUTCOME");
    let event = at(at(&verified, "head"), "event");
    let observed_pin = RawDigest::of(&ok(WireV1::canonical_wire(event, &Limits::hard())));
    assert_eq!(string_at(at(&verified, "head"), "event_sha256"), hex(observed_pin.as_bytes()));

    let v2 = f.intake(a, ReleaseVersion::V2);
    let corrected_source = ok(f.apply(&mut gov, &f.submitter, a, &command(
        "supersede-source", Some(reviewed.position), Action::Supersede(f.intake(a, ReleaseVersion::V2)),
    )));
    let old = work.inspect(reviewer, "task-a");
    assert!(matches!(at(&old, "current_evidence"), Value::Bool(false)));
    let approved_link = event_link(&verified, false);
    let correct = || WorkAction {
        command_id: "correct-task", action: "CORRECT_EVIDENCE", previous: &approved_link, details: "null", ..task()
    };
    work.refused(correct(), "CONFLICT");
    let work = with_evidence(&v2, corrected_source.position);
    let corrected = work.apply(correct());
    assert_eq!(work_state(&corrected), "ASSIGNED");
    let history = work.request(reviewer, "task-a", "lab-b", "HISTORY", r#","after":0,"limit":8"#, 0);
    let Value::Array(events) = at(&history, "events") else { panic!("case history") };
    assert_eq!(events.len(), 5);
    assert_eq!(string_at(at(&events[3], "event"), "state"), "VERIFIED_OUTCOME");
    assert_eq!(integer_at(at(at(&events[4], "event"), "predecessor"), "position"), integer_at(at(&events[3], "event"), "position"));

    let denial = work.request(reviewer, "task-a", "another-room", "INSPECT", "", 20);
    assert_eq!(string_at(&denial, "error"), "SCOPE");
    f.revoke(&f.reviewer);
    let denial = work.request(reviewer, "task-a", "lab-b", "INSPECT", "", 20);
    assert_eq!(string_at(&denial, "error"), "SCOPE");

    let mut db = ok(SqliteSession::open(&work.work));
    assert!(db.execute("UPDATE case_work_event SET actor='substitution' WHERE position=1", &[]).is_err());
    assert!(db.execute("DELETE FROM case_work_event WHERE position=1", &[]).is_err());
}

fn move_i01(
    f: &Fixture, name: &str, generation: i64, old_history: &Path, old_authority: &Path, old_inbox: &Path,
    policy: &[u8],
) -> (PathBuf, PathBuf, PathBuf, PathBuf, IssuedSession) {
    let archive = f.root.join(format!("{name}-archive-i01.sqlite"));
    let history = f.root.join(format!("{name}-history.sqlite"));
    let authority = f.root.join(format!("{name}-authority.sqlite"));
    let inbox = f.root.join(format!("{name}-inbox.sqlite"));
    closed_copy(old_history, &archive);
    closed_copy(old_authority, &authority);
    closed_copy(old_inbox, &inbox);
    let mut store = ok(LocalAuthority::open(&authority));
    ok(store.install_policy(Some(generation), policy, &RawDigest::of(policy)));
    let current = ok(store.issue_session(&ok(OperatorId::parse("submitter")), 300));
    drop(store);
    ok(recover(&history, &authority, &inbox, &archive, &RecoveryRequest {
        secret: &current.secret, scope: &f.scope, archive_sha256: pin(&archive),
        authority_sha256: pin(&authority), inbox_sha256: pin(&inbox),
    }));
    (history, authority, inbox, archive, current)
}

fn recover_work(
    work: &WorkFixture<'_>, archive: &Path, evidence: &Path, secret: &SessionSecret,
    offered_work_digest: RawDigest, code: i32,
) -> Value {
    let credential = hex(secret.as_bytes());
    let json = format!(concat!(
        r#"{{"schema":"syneqis-i01-case-recovery/v1","session":"{credential}","#,
        r#""scope":{{"source_system":"fixture-source","tenant":"tenant-a","workspace":"lab-b"}},"#,
        r#""archive_sha256":"{}","evidence_archive_sha256":"{}","history_sha256":"{}","authority_sha256":"{}","inbox_sha256":"{}"}}"#,
    ), hex(offered_work_digest.as_bytes()), hex(pin(evidence).as_bytes()),
        hex(pin(work.history).as_bytes()), hex(pin(work.authority).as_bytes()), hex(pin(work.inbox).as_bytes()),
        credential = credential);
    let mut child = Process::new(env!("CARGO_BIN_EXE_syneqis-evidence-governance"))
        .arg("recover-cases")
        .args([work.work.as_path(), work.history, work.authority, work.inbox, archive, evidence])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("installed case custody command");
    child.stdin.take().unwrap().write_all(json.as_bytes()).unwrap();
    let reply = child.wait_with_output().unwrap();
    let output = std::str::from_utf8(&reply.stdout).unwrap();
    assert_eq!(reply.status.code(), Some(code), "{output}");
    assert!(!output.contains(&credential));
    let Value::Object(mut parsed) = ok(WireV1::parse_strict(&reply.stdout, &Limits::hard())) else {
        panic!("case recovery result");
    };
    parsed.remove("result").unwrap()
}

#[test]
fn portable_work_requires_exact_i01_custody_and_continues_the_same_case_history() {
    let policy = case_policy();
    let f = Fixture::with_policy(policy.as_bytes());
    let a = Audience::Full;
    let mut gov = f.open();
    let input = f.intake(a, ReleaseVersion::V1);
    let admitted = ok(f.apply(&mut gov, &f.submitter, a,
        &command("submit-case-work", None, Action::Register(f.intake(a, ReleaseVersion::V1)))));
    drop(gov);
    let evidence = format!(r#"{{"case_id":"case-a","position":{},"receipt_sha256":"{}"}}"#,
        admitted.position, hex(input.expected_receipt.as_bytes()));
    let initial = WorkFixture {
        history: &f.history, authority: &f.authority, inbox: &f.inbox,
        work: f.root.join("initial-work.sqlite"), evidence: evidence.clone(),
    };
    let original = initial.apply(WorkAction {
        actor: &f.submitter.secret, case_id: "audit-custody", command_id: "new-audit",
        action: "RECORD_RUN", previous: "null", details: r#"{"run_ref":"audit-v1"}"#,
    });
    let working_archive = f.root.join("old-work.sqlite");
    std::fs::copy(&initial.work, &working_archive).unwrap();
    let work_cut = pin(&working_archive);
    let (history, authority, inbox, evidence_archive, operator) = move_i01(
        &f, "first", 1, &f.history, &f.authority, &f.inbox, policy.as_bytes(),
    );
    let evidence_cut = pin(&evidence_archive);

    let wrong_binding = WorkFixture {
        history: &history, authority: &authority, inbox: &inbox,
        work: working_archive.clone(), evidence: evidence.clone(),
    };
    let refused = wrong_binding.request(&operator.secret, "audit-custody", "lab-b", "INSPECT", "", 20);
    assert_eq!(string_at(&refused, "error"), "IDENTITY");

    let relocated = WorkFixture {
        history: &history, authority: &authority, inbox: &inbox,
        work: f.root.join("relocated-work.sqlite"), evidence: evidence.clone(),
    };
    let incorrect = recover_work(&relocated, &working_archive, &evidence_archive, &operator.secret,
                                 RawDigest::of(b"wrong work archive"), 20);
    assert_eq!(string_at(&incorrect, "error"), "IDENTITY");
    assert!(!relocated.work.exists());
    let other_archive = f.root.join("other-i01.sqlite");
    drop(ok(Governance::open(&other_archive, &f.authority, &f.inbox)));
    let incorrect = recover_work(&relocated, &working_archive, &other_archive, &operator.secret, work_cut, 20);
    assert_eq!(string_at(&incorrect, "error"), "INCONSISTENT_CUT");
    assert!(!relocated.work.exists());
    let revoked = recover_work(&relocated, &working_archive, &evidence_archive, &f.submitter.secret, work_cut, 20);
    assert_eq!(string_at(&revoked, "error"), "SCOPE");
    assert!(!relocated.work.exists());

    let result = recover_work(&relocated, &working_archive, &evidence_archive, &operator.secret, work_cut, 0);
    assert_eq!(integer_at(&result, "restored_events"), 1);
    assert_eq!(integer_at(&result, "custody_transfer"), 1);
    let restored = relocated.inspect(&operator.secret, "audit-custody");
    let canonical = |value| ok(WireV1::canonical_wire(value, &Limits::hard()));
    assert_eq!(canonical(at(&restored, "head")), canonical(at(&original, "head")));
    assert_eq!(pin(&working_archive), work_cut);
    assert_eq!(pin(&evidence_archive), evidence_cut);

    let details = format!(
        r#"{{"run":{},"occurrence":"second-host","control":"synthetic-control","resource":"local","title":"Proceed after certified transfer","earlier_finding":null}}"#,
        event_link(&restored, true),
    );
    let advanced = relocated.apply(WorkAction {
        actor: &operator.secret, case_id: "finding-next", command_id: "post-custody-finding",
        action: "OPEN_FINDING", previous: "null", details: &details,
    });
    assert_eq!(integer_at(at(at(&advanced, "head"), "event"), "position"), 2);
    let archived_again = f.root.join("archived-again-work.sqlite");
    std::fs::copy(&relocated.work, &archived_again).unwrap();
    let cut_again = pin(&archived_again);
    let (history2, authority2, inbox2, evidence2, owner2) = move_i01(
        &f, "second", 2, &history, &authority, &inbox, policy.as_bytes(),
    );
    let next = WorkFixture {
        history: &history2, authority: &authority2, inbox: &inbox2,
        work: f.root.join("twice-relocated-work.sqlite"), evidence,
    };
    let result = recover_work(&next, &archived_again, &evidence2, &owner2.secret, cut_again, 0);
    assert_eq!(integer_at(&result, "custody_transfer"), 2);
    assert_eq!(integer_at(&result, "restored_events"), 2);
    let still_advanced = next.inspect(&owner2.secret, "finding-next");
    assert_eq!(canonical(at(&still_advanced, "head")), canonical(at(&advanced, "head")));
    let mut db = ok(SqliteSession::open(&next.work));
    let transfer_rows = ok(db.execute("SELECT event_count FROM case_work_custody ORDER BY sequence", &[]));
    assert_eq!(transfer_rows, vec![vec![SqlValue::Integer(1)], vec![SqlValue::Integer(2)]]);
    assert!(db.execute("UPDATE case_work_custody SET event_count=0", &[]).is_err());
    assert!(db.execute("DELETE FROM case_work_custody WHERE sequence=1", &[]).is_err());
}
