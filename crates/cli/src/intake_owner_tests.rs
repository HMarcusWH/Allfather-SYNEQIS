//! Exercise the monitoring entry point using consumed plans and separate owner connections.
use super::{approved_recurring_schedule, approved_schedule, open_store, ApprovedSchedule};
use crate::adjudication_demo::{object, prepare, text, Mission, Operators};
use crate::{hex, limits};
use std::path::PathBuf;
use std::sync::Barrier;
use syneqis_identity::local::monitoring::{Command, Finding};
use syneqis_identity::local::registry::AgentState;
use syneqis_identity::local::{Governed, IssuedSession, LocalAuthority};
use syneqis_kernel::{MissionId, OperatorId, ProductScope, RawDigest, ValkyrieId, WorkspaceId};
use syneqis_storage::{SqlValue, SqliteSession};
use syneqis_wire::{ApiC3938B54D1E7, CliReply, FaultCode, Outcome, Value, WireV1};

fn ok<T>(r: Outcome<T>) -> T {
    r.unwrap_or_else(|_| panic!("unexpected product error"))
}
struct Fixture {
    db: LocalAuthority,
    users: Operators,
    mission: Mission,
    plan: ApprovedSchedule,
    path: PathBuf,
    directory: PathBuf,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}
fn fixture() -> Fixture {
    fixture_with_setup(|_, _| {})
}
fn fixture_with_setup(setup: impl FnOnce(&mut LocalAuthority, &std::path::Path)) -> Fixture {
    let directory = std::env::temp_dir().join(format!(
        "syneqis-monitor-owner-{}",
        MissionId::new_v4().unwrap().as_str()
    ));
    let (mut db, path) = ok(open_store(&directory));
    setup(&mut db, &path);
    let users = ok(Operators::issue(&mut db));
    let human = issue(&mut db, "human");
    let data = b"Synthetic retained observation for a scheduled local read.";
    let mission = ok(prepare(&mut db, &users, data, RawDigest::of(data), false));
    let due = ok(db.evaluate(&users.producer.secret, &mission.scope, "evidence.read")).evaluated_at;
    let plan = ok(approved_schedule(
        &mut db,
        &users,
        &human,
        &mission,
        "owner-test",
        &due,
        &users.producer.expires_at,
        None,
    ));
    Fixture {
        db,
        users,
        mission,
        plan,
        path,
        directory,
    }
}
fn issue(db: &mut LocalAuthority, name: &str) -> IssuedSession {
    ok(db.issue_session(&ok(OperatorId::parse(name)), 300))
}
impl Fixture {
    fn register(&mut self) -> Finding {
        ok(self.db.monitor(
            &self.users.producer.secret,
            &self.mission.scope,
            Command::Register {
                request: &self.plan.request,
                action: &self.plan.action,
            },
        ))
    }
    fn tick(&mut self) -> Outcome<Finding> {
        self.db.monitor(
            &self.users.producer.secret,
            &self.mission.scope,
            Command::Tick {
                request: &self.plan.request,
            },
        )
    }
    fn observer(&self) -> SqliteSession {
        ok(SqliteSession::open_read_only(&self.path))
    }
    fn revoke_producer_agent(&mut self) {
        assert!(matches!(
            ok(self.db.transition_agent(
                &self.users.producer.secret,
                &self.mission.scope,
                &ok(ValkyrieId::parse("author-agent")),
                AgentState::Active,
                AgentState::Revoked
            )),
            Governed::Completed(())
        ));
    }
}

fn integer(db: &mut SqliteSession, query: &str) -> i64 {
    match ok(db.execute(query, &[])).as_slice() {
        [row] => match row.as_slice() {
            [SqlValue::Integer(n)] => *n,
            _ => panic!("expected integer"),
        },
        _ => panic!("expected one row"),
    }
}
fn assert_no_capture(f: &Fixture) {
    assert_eq!(
        integer(&mut f.observer(), "SELECT count(*) FROM monitor_captures"),
        0
    );
}

#[test]
fn operator_schedule_checks_closed_pins_and_reopens_the_native_capture() {
    let mut f = fixture();
    let path = f.directory.join("command.json");
    let mut args = vec![
        "--db".to_owned(),
        f.path.to_str().unwrap().to_owned(),
        "--command".to_owned(),
        path.to_str().unwrap().to_owned(),
        "--command-sha256".to_owned(),
        "00".repeat(32),
    ];
    let secret = hex(f.users.producer.secret.as_bytes());
    let scope = |workspace| object([
        ("source_system", text(f.mission.scope.source_system.as_str())),
        ("tenant", text(f.mission.scope.tenant.as_str())),
        ("workspace", text(workspace)),
    ]);
    let command = |workspace, authorization: Option<&str>| {
        let Value::Object(mut fields) = object([
            ("schema", text("syneqis-intake-schedule-command/v1")),
            ("scope", scope(workspace)),
            ("operation", text(if authorization.is_some() { "REGISTER" } else { "TICK" })),
            ("request_sha256", text(&hex(f.plan.request.as_bytes()))),
        ]) else { unreachable!() };
        if let Some(action) = authorization {
            fields.insert("action_sha256".to_owned(), text(action));
        }
        Value::Object(fields)
    };
    let stage = |packet, args: &mut Vec<String>| {
        let bytes = ok(WireV1::canonical_wire(&packet, &limits()));
        args[5] = hex(RawDigest::of(&bytes).as_bytes());
        std::fs::write(&path, bytes).unwrap();
    };
    let run = |args: &[String], credential: &str| crate::intake_schedule::execute(args, credential.as_bytes());
    let observed = |reply: CliReply, code, reason, pin: &str| {
        assert_eq!(reply.exit_code, code);
        let Value::Object(fields) = ok(WireV1::parse_strict(&reply.stdout_json.unwrap(), &limits()))
        else { panic!("expected a structured scheduler finding") };
        assert!(matches!(&fields["reason"], Value::Text(value) if value == reason));
        assert!(matches!(&fields["command_sha256"], Value::Text(value) if value == pin));
        match fields.get("capture_sha256") {
            Some(Value::Text(digest)) => Some(digest.clone()),
            Some(Value::Null) => None,
            _ => panic!("expected a capture digest or null"),
        }
    };
    let workspace = f.mission.scope.workspace.as_ref().unwrap().as_str();
    let action = hex(f.plan.action.as_bytes());

    stage(command(workspace, None), &mut args);
    assert_eq!(observed(ok(run(&args, &secret)), 20, "SCHEDULE_NOT_FOUND", &args[5]), None);
    stage(command("other-workspace", Some(&action)), &mut args);
    assert_eq!(observed(ok(run(&args, &secret)), 20, "SCOPE_MISMATCH", &args[5]), None);
    stage(command(workspace, Some(&"ab".repeat(32))), &mut args);
    assert_eq!(observed(ok(run(&args, &secret)), 20, "ACTION_PIN_MISMATCH", &args[5]), None);
    assert_no_capture(&f);

    let Value::Object(mut unsupported) = command(workspace, Some(&action)) else { unreachable!() };
    unsupported.insert("transport".to_owned(), text("external"));
    stage(Value::Object(unsupported), &mut args);
    assert!(matches!(run(&args, &secret), Err(error) if matches!(error.code, FaultCode::Shape)));

    stage(command(workspace, Some(&action)), &mut args);
    let original_pin = std::mem::replace(&mut args[5], "00".repeat(32));
    assert!(matches!(run(&args, &secret), Err(error) if matches!(error.code, FaultCode::Conflict)));
    args[5] = original_pin;
    assert_eq!(integer(&mut f.observer(), "SELECT count(*) FROM monitor_schedules"), 0);
    assert_eq!(observed(ok(run(&args, &secret)), 0, "SCHEDULE_REGISTERED", &args[5]), None);
    assert_eq!(observed(ok(run(&args, &secret)), 0, "ALREADY_REGISTERED", &args[5]), None);

    stage(command(workspace, None), &mut args);
    let first = observed(ok(run(&args, &secret)), 0, "CAPTURED", &args[5]).unwrap();
    let retry = observed(ok(run(&args, &secret)), 0, "ALREADY_CAPTURED", &args[5]);
    assert_eq!(retry, Some(first));
    ok(f.db.revoke_session(&f.users.producer.session_id));
    assert_eq!(observed(ok(run(&args, &secret)), 20, "SESSION_REVOKED", &args[5]), None);
    assert_eq!(integer(&mut f.observer(), "SELECT count(*) FROM monitor_captures"), 1);
}

#[test]
fn concurrent_due_ticks_commit_one_capture_and_return_one_digest() {
    let mut f = fixture();
    assert_eq!(f.register().reason, "SCHEDULE_REGISTERED");
    let a = ok(LocalAuthority::open(&f.path));
    let b = ok(LocalAuthority::open(&f.path));
    let start = Barrier::new(2);
    let tick = |mut owner: LocalAuthority| {
        start.wait();
        ok(owner.monitor(
            &f.users.producer.secret,
            &f.mission.scope,
            Command::Tick {
                request: &f.plan.request,
            },
        ))
    };
    let (a, b) = std::thread::scope(|tasks| {
        let a = tasks.spawn(|| tick(a));
        let b = tasks.spawn(|| tick(b));
        (a.join().unwrap(), b.join().unwrap())
    });
    let mut reasons = [a.reason.as_str(), b.reason.as_str()];
    reasons.sort();
    assert_eq!(reasons, ["ALREADY_CAPTURED", "CAPTURED"]);
    assert!(a.capture_sha256.is_some());
    assert_eq!(a.capture_sha256, b.capture_sha256);
    assert_ne!(a.authority_position, b.authority_position);
    assert_eq!(
        integer(&mut f.observer(), "SELECT count(*) FROM monitor_captures"),
        1
    );
    assert_eq!(
        integer(
            &mut f.observer(),
            "SELECT count(*) FROM monitor_attempts WHERE command='TICK'"
        ),
        2
    );
}

#[test]
fn native_capture_bytes_are_bound_to_the_authorized_current_occurrence() {
    let mut f = fixture();
    assert_eq!(f.register().reason, "SCHEDULE_REGISTERED");
    let owner = &f.users.producer.secret;
    let scope = &f.mission.scope;
    let tick = || Command::Tick { request: &f.plan.request };
    let foreign = ProductScope {
        workspace: Some(ok(WorkspaceId::parse("another-lab"))),
        ..scope.clone()
    };
    let (refused, bytes) = ok(f.db.monitor_with_capture(owner, &foreign, tick()));
    assert_eq!(refused.reason, "SCOPE_MISMATCH");
    assert!(bytes.is_none());
    assert_no_capture(&f);

    let (capture, bytes) = ok(f.db.monitor_with_capture(owner, scope, tick()));
    let bytes = bytes.unwrap();
    assert_eq!(capture.reason, "CAPTURED");
    assert_eq!(capture.capture_sha256, Some(bytes.capture_sha256));
    assert_eq!(RawDigest::of(&bytes.receipt), bytes.capture_sha256);
    assert_eq!(RawDigest::of(&bytes.payload), f.mission.evidence_pin);

    let mut reopened = ok(LocalAuthority::open(&f.path));
    let (retry, archive) = ok(reopened.monitor_with_capture(owner, scope, tick()));
    let archive = archive.unwrap();
    assert_eq!(retry.reason, "ALREADY_CAPTURED");
    assert_eq!(archive.receipt, bytes.receipt);
    assert_eq!(archive.payload, bytes.payload);

    ok(reopened.revoke_session(&f.users.producer.session_id));
    let (refused, archive) = ok(reopened.monitor_with_capture(owner, scope, tick()));
    assert_ne!(refused.reason, "ALREADY_CAPTURED");
    assert!(archive.is_none());
}

#[test]
fn recurring_ticks_are_scoped_by_occurrence_and_replay_through_restart() {
    let mut f = fixture();
    let human = issue(&mut f.db, "human");
    let plan = ok(approved_recurring_schedule(
        &mut f.db, &f.path, &f.users, &human, &f.mission,
    ));
    let owner = &f.users.producer.secret;
    let scope = &f.mission.scope;
    assert_eq!(
        ok(f.db.monitor(owner, scope, Command::Register {
            request: &plan.request, action: &plan.action,
        })).reason,
        "SCHEDULE_REGISTERED"
    );
    assert_eq!(
        ok(f.db.monitor(owner, scope, Command::Tick { request: &plan.request })).reason,
        "OCCURRENCE_REQUIRED"
    );
    let tick = |occurrence| Command::TickOccurrence { request: &plan.request, occurrence };
    for (occurrence, reason) in [(0, "UNKNOWN_OCCURRENCE"), (1, "OCCURRENCE_EXPIRED"), (3, "NOT_DUE")] {
        let result = ok(f.db.monitor(owner, scope, tick(occurrence)));
        assert_eq!(result.reason, reason);
        assert_eq!(result.capture_sha256, None);
    }
    let wrong = ProductScope {
        workspace: Some(ok(WorkspaceId::parse("another-lab"))),
        ..scope.clone()
    };
    assert_eq!(ok(f.db.monitor(owner, &wrong, tick(2))).reason, "SCOPE_MISMATCH");

    let mut disk = ok(SqliteSession::open(&f.path));
    let counts = |db: &mut SqliteSession| {
        ["authority_evaluations", "capability_checks", "monitor_occurrence_attempts", "monitor_occurrences"]
            .map(|table| integer(db, &format!("SELECT count(*) FROM {table}")))
    };
    let before = counts(&mut disk);
    ok(disk.execute("CREATE TRIGGER stop_occurrence_attempt BEFORE INSERT ON monitor_occurrence_attempts
        WHEN NEW.reason='CAPTURED' BEGIN SELECT RAISE(ABORT,'test occurrence interruption'); END", &[]));
    assert!(matches!(f.db.monitor(owner, scope, tick(2)), Err(err) if matches!(err.code, FaultCode::Storage)));
    assert_eq!(counts(&mut disk), before);
    ok(disk.execute("DROP TRIGGER stop_occurrence_attempt", &[]));

    let first = ok(LocalAuthority::open(&f.path));
    let second = ok(LocalAuthority::open(&f.path));
    let start = Barrier::new(2);
    let capture = |mut reader: LocalAuthority| {
        start.wait();
        ok(reader.monitor(owner, scope, tick(2)))
    };
    let (a, b) = std::thread::scope(|tasks| {
        let a = tasks.spawn(|| capture(first));
        let b = tasks.spawn(|| capture(second));
        (a.join().unwrap(), b.join().unwrap())
    });
    let mut reasons = [a.reason.as_str(), b.reason.as_str()];
    reasons.sort();
    assert_eq!(reasons, ["ALREADY_CAPTURED", "CAPTURED"]);
    assert!(a.capture_sha256.is_some());
    assert_eq!(a.capture_sha256, b.capture_sha256);
    assert_ne!(a.authority_position, b.authority_position);
    assert_eq!(integer(&mut disk, "SELECT count(*) FROM monitor_occurrences WHERE status='CAPTURED'"), 1);
    assert_eq!(integer(&mut disk, "SELECT count(*) FROM monitor_occurrences WHERE status='EXPIRED'"), 1);
    assert_eq!(integer(&mut disk, "SELECT count(*) FROM monitor_captures"), 0);
    let rows = ok(disk.execute(
        "SELECT occurrence,envelope,digest FROM monitor_occurrences WHERE status='CAPTURED'",
        &[],
    ));
    let [SqlValue::Integer(2), SqlValue::Blob(envelope), SqlValue::Blob(receipt)] =
        rows[0].as_slice()
    else {
        panic!("one captured second occurrence is required");
    };
    assert_eq!(receipt.as_slice(), a.capture_sha256.unwrap().as_bytes());
    assert_eq!(RawDigest::of(envelope), a.capture_sha256.unwrap());
    let Value::Object(fields) = ok(WireV1::parse_strict(envelope, &limits())) else {
        panic!("missing canonical occurrence");
    };
    assert!(matches!(fields.get("occurrence"), Some(Value::Integer(2))));
    assert!(matches!(fields.get("scheduled_offset_ms"), Some(Value::Integer(120_000))));
    assert!(matches!(fields.get("request_sha256"),
        Some(Value::Text(request)) if request == &hex(plan.request.as_bytes())));
    assert!(matches!(fields.get("source_sha256"),
        Some(Value::Text(source)) if source == &hex(f.mission.evidence_pin.as_bytes())));

    let mut reopened = ok(LocalAuthority::open(&f.path));
    let retry = ok(reopened.monitor(owner, scope, tick(2)));
    assert_eq!(retry.reason, "ALREADY_CAPTURED");
    assert_eq!(retry.capture_sha256, a.capture_sha256);
    assert_eq!(ok(reopened.monitor(owner, scope, tick(1))).reason, "OCCURRENCE_EXPIRED");
    assert!(matches!(
        ok(reopened.transition_agent(
            owner,
            scope,
            &ok(ValkyrieId::parse("author-agent")),
            AgentState::Active,
            AgentState::Revoked
        )),
        Governed::Completed(())
    ));
    let refused = ok(reopened.monitor(owner, scope, tick(2)));
    assert_eq!(refused.reason, "VALKYRIE_REVOKED");
    assert_eq!(refused.capture_sha256, None);
    assert_eq!(
        integer(&mut disk, "SELECT count(*) FROM monitor_occurrences WHERE status='CAPTURED'"),
        1
    );
}

#[test]
fn failed_capture_rolls_back_owner_m02_m03_and_domain_writes_before_a_safe_retry() {
    let mut f = fixture();
    assert_eq!(f.register().reason, "SCHEDULE_REGISTERED");
    let mut disk = ok(SqliteSession::open(&f.path));
    let counts = |db: &mut SqliteSession| {
        [
            "authority_evaluations",
            "capability_checks",
            "monitor_attempts",
            "monitor_captures",
        ]
        .map(|table| integer(db, &format!("SELECT count(*) FROM {table}")))
    };
    let before = counts(&mut disk);
    ok(disk.execute("CREATE TRIGGER stop_test_attempt BEFORE INSERT ON monitor_attempts WHEN NEW.command='TICK' BEGIN SELECT RAISE(ABORT,'test capture transaction interruption'); END", &[]));
    assert!(matches!(f.tick(),Err(err) if matches!(err.code,FaultCode::Storage)));
    assert_eq!(counts(&mut disk), before);
    ok(disk.execute("DROP TRIGGER stop_test_attempt", &[]));
    let receipt = ok(f.tick());
    assert!(receipt.capture_sha256.is_some());
    assert_eq!(counts(&mut disk), before.map(|x| x + 1));
}

#[test]
fn revoked_producer_contract_blocks_registration_and_new_capture() {
    for before_register in [true, false] {
        let mut f = fixture();
        if !before_register {
            assert_eq!(f.register().reason, "SCHEDULE_REGISTERED");
        }
        f.revoke_producer_agent();
        let refused = if before_register {
            f.register()
        } else {
            ok(f.tick())
        };
        assert_eq!(refused.reason, "VALKYRIE_REVOKED");
        assert_eq!(refused.capture_sha256, None);
        let mut disk = f.observer();
        let joined=ok(disk.execute("SELECT c.reason,m.reason FROM capability_checks c JOIN monitor_attempts m ON m.position=c.authority_position WHERE m.position=?", &[SqlValue::Integer(refused.authority_position)]));
        assert_eq!(
            joined,
            vec![vec![SqlValue::Text("VALKYRIE_REVOKED".to_string()); 2]]
        );
        assert_eq!(
            integer(&mut disk, "SELECT count(*) FROM monitor_schedules"),
            i64::from(!before_register)
        );
        assert_no_capture(&f);
    }
}

#[test]
fn fresh_session_cannot_use_a_schedule_after_consumption_session_is_revoked() {
    let mut f = fixture();
    let registrar = issue(&mut f.db, "producer");
    assert_eq!(
        ok(f.db.monitor(
            &registrar.secret,
            &f.mission.scope,
            Command::Register {
                request: &f.plan.request,
                action: &f.plan.action,
            },
        ))
        .reason,
        "SCHEDULE_REGISTERED"
    );
    ok(f.db.revoke_session(&f.users.producer.session_id));
    let refused = ok(f.db.monitor(
        &registrar.secret,
        &f.mission.scope,
        Command::Tick {
            request: &f.plan.request,
        },
    ));
    assert_eq!(refused.reason, "ORIGIN_SESSION_INACTIVE");
    assert_eq!(refused.capture_sha256, None);
    assert_no_capture(&f);
}

#[test]
fn fresh_m02_generation_with_identical_rights_cannot_run_through_an_old_approval() {
    let mut f = fixture();
    assert_eq!(f.register().reason, "SCHEDULE_REGISTERED");
    let rows = ok(f.observer().execute(
        "SELECT payload FROM authority_policies WHERE generation=1",
        &[],
    ));
    let [SqlValue::Blob(policy)] = rows[0].as_slice() else {
        panic!("missing policy")
    };
    assert_eq!(
        ok(f.db.install_policy(Some(1), policy, &RawDigest::of(policy))),
        2
    );
    assert_eq!(ok(f.tick()).reason, "SESSION_POLICY_SUPERSEDED");
    let current = issue(&mut f.db, "producer");
    let fresh = ok(f.db.monitor(
        &current.secret,
        &f.mission.scope,
        Command::Tick {
            request: &f.plan.request,
        },
    ));
    assert_eq!(fresh.reason, "POLICY_CHANGED");
    assert_eq!(fresh.capture_sha256, None);
    assert_no_capture(&f);
}

#[test]
fn foreign_workspace_is_denied_before_any_schedule_or_source_read() {
    let mut f = fixture();
    let foreign = ProductScope {
        workspace: Some(ok(WorkspaceId::parse("foreign"))),
        ..f.mission.scope.clone()
    };
    let refused = ok(f.db.monitor(
        &f.users.producer.secret,
        &foreign,
        Command::Register {
            request: &f.plan.request,
            action: &f.plan.action,
        },
    ));
    assert_eq!(refused.reason, "SCOPE_MISMATCH");
    let mut disk = f.observer();
    let rows = ok(disk.execute(
        "SELECT count(*) FROM capability_checks WHERE authority_position=?",
        &[SqlValue::Integer(refused.authority_position)],
    ));
    assert_eq!(rows, vec![vec![SqlValue::Integer(0)]]);
    assert_eq!(
        integer(&mut disk, "SELECT count(*) FROM monitor_schedules"),
        0
    );
    assert_no_capture(&f);
}

#[test]
fn a_different_operator_with_the_same_grants_cannot_register_or_tick() {
    let mut f = fixture();
    let outsider = issue(&mut f.db, "observer");
    let register = ok(f.db.monitor(
        &outsider.secret,
        &f.mission.scope,
        Command::Register {
            request: &f.plan.request,
            action: &f.plan.action,
        },
    ));
    assert_eq!(register.reason, "ACTOR_MISMATCH");
    assert_eq!(
        integer(&mut f.observer(), "SELECT count(*) FROM monitor_schedules"),
        0
    );
    assert_eq!(f.register().reason, "SCHEDULE_REGISTERED");
    let human = issue(&mut f.db, "human");
    let unauthorized = ok(f.db.monitor(
        &human.secret,
        &f.mission.scope,
        Command::Tick {
            request: &f.plan.request,
        },
    ));
    assert_eq!(unauthorized.reason, "PERMISSION_NOT_GRANTED");
    assert_eq!(unauthorized.capture_sha256, None);
    let tick = ok(f.db.monitor(
        &outsider.secret,
        &f.mission.scope,
        Command::Tick {
            request: &f.plan.request,
        },
    ));
    assert_eq!(tick.reason, "ACTOR_MISMATCH");
    assert_eq!(tick.capture_sha256, None);
    assert_no_capture(&f);
}

#[test]
fn revoking_the_registration_session_blocks_a_separate_live_consumer_session() {
    let mut f = fixture();
    let registrar = issue(&mut f.db, "producer");
    assert_eq!(
        ok(f.db.monitor(
            &registrar.secret,
            &f.mission.scope,
            Command::Register {
                request: &f.plan.request,
                action: &f.plan.action
            }
        ))
        .reason,
        "SCHEDULE_REGISTERED"
    );
    ok(f.db.revoke_session(&registrar.session_id));
    assert_eq!(ok(f.tick()).reason, "ORIGIN_SESSION_INACTIVE");
    assert_no_capture(&f);
}

#[test]
fn quarantined_original_evidence_blocks_register_and_capture() {
    use syneqis_identity::local::admission::{EvidenceRestriction, RestrictionInput};
    for before_register in [true, false] {
        let mut f = fixture();
        if !before_register {
            assert_eq!(f.register().reason, "SCHEDULE_REGISTERED");
        }
        let restricted = ok(f.db.restrict_evidence(
            &f.users.producer.secret,
            &f.mission.scope,
            &RestrictionInput {
                mission: &f.mission.id,
                reference: &f.mission.reference,
                digest: &f.mission.evidence_pin,
                restriction: EvidenceRestriction::Quarantined,
            },
        ));
        assert!(restricted.digest.is_some());
        let denied = if before_register {
            f.register()
        } else {
            ok(f.tick())
        };
        assert_eq!(denied.reason, "EVIDENCE_QUARANTINED");
        assert_eq!(denied.capture_sha256, None);
        assert_no_capture(&f);
    }
}

fn enable_arbiter_policy(db: &mut LocalAuthority, path: &std::path::Path) {
    let mut reader = ok(SqliteSession::open_read_only(path));
    let rows = ok(reader.execute(
        "SELECT payload FROM authority_policies WHERE generation=1",
        &[],
    ));
    let [SqlValue::Blob(raw)] = rows[0].as_slice() else {
        panic!("missing original M02 configuration")
    };
    let Value::Object(mut doc) = ok(WireV1::parse_strict(raw, &limits())) else {
        panic!("invalid policy")
    };
    let Some(Value::Array(grants)) = doc.get_mut("role_permissions") else {
        panic!("missing grants")
    };
    grants.push(object([
        ("role_id", text("observer")),
        ("permission_key", text("policy_change.propose")),
    ]));
    let updated = ok(WireV1::canonical_wire(&Value::Object(doc), &limits()));
    assert_eq!(
        ok(db.install_policy(Some(1), &updated, &RawDigest::of(&updated))),
        2
    );
}

#[test]
fn current_arbiter_policy_is_rechecked_before_register_and_each_new_capture() {
    for before_register in [true, false] {
        let mut f = fixture_with_setup(enable_arbiter_policy);
        if !before_register {
            assert_eq!(f.register().reason, "SCHEDULE_REGISTERED");
        }
        let actor = issue(&mut f.db, "observer");
        let scope = &f.mission.scope;
        let head = ok(f.db.arbiter_policy_head(scope));
        let rules = ok(WireV1::canonical_wire(
            &object([
                ("schema", text("syneqis-arbiter-rules/v1")),
                ("source_system", text(scope.source_system.as_str())),
                ("tenant", text(scope.tenant.as_str())),
                (
                    "workspace",
                    text(scope.workspace.as_ref().unwrap().as_str()),
                ),
                ("revision", Value::Integer(head.revision + 1)),
                ("predecessor_sha256", text(&hex(head.digest.as_bytes()))),
                ("rules", Value::Array(vec![])),
            ]),
            &limits(),
        ));
        let pin = RawDigest::of(&rules);
        assert_eq!(
            ok(f.db.propose_arbiter_policy(&actor.secret, scope, &rules, &pin)).reason,
            "POLICY_PROPOSED"
        );
        assert_eq!(
            ok(f.db.install_arbiter_policy(scope, head, &pin)).digest,
            pin
        );
        let refused = if before_register {
            f.register()
        } else {
            ok(f.tick())
        };
        assert_eq!(refused.reason, "STALE_VERDICT_BASIS");
        assert_eq!(refused.capture_sha256, None);
        assert_no_capture(&f);
    }
}

#[test]
fn an_approved_future_observation_stays_pending_without_reading_it_into_a_capture() {
    let mut f = fixture();
    let human = issue(&mut f.db, "human");
    let times = ok(f.observer().execute(
        "SELECT strftime('%Y-%m-%dT%H:%M:%fZ','now','+120 seconds')",
        &[],
    ));
    let [SqlValue::Text(due)] = times[0].as_slice() else {
        panic!("missing host time")
    };
    let future = ok(approved_schedule(
        &mut f.db,
        &f.users,
        &human,
        &f.mission,
        "later-inspection",
        due,
        &f.users.producer.expires_at,
        None,
    ));
    for expected in ["SCHEDULE_REGISTERED", "ALREADY_REGISTERED"] {
        assert_eq!(
            ok(f.db.monitor(
                &f.users.producer.secret,
                &f.mission.scope,
                Command::Register {
                    request: &future.request,
                    action: &future.action
                }
            ))
            .reason,
            expected
        );
    }
    let tick = ok(f.db.monitor(
        &f.users.producer.secret,
        &f.mission.scope,
        Command::Tick {
            request: &future.request,
        },
    ));
    assert_eq!(tick.reason, "NOT_DUE");
    assert_eq!(tick.capture_sha256, None);
    let mut disk = f.observer();
    assert_eq!(
        integer(&mut disk, "SELECT count(*) FROM monitor_schedules"),
        1
    );
    assert_eq!(
        integer(&mut disk, "SELECT count(*) FROM monitor_expirations"),
        0
    );
    assert_no_capture(&f);
}
