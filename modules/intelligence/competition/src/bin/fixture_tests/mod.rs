use std::{path::PathBuf, sync::Barrier};

use super::*;
use syneqis_competition::ObservationReceipt;
use syneqis_kernel::MissionId;
use syneqis_storage::{SqlValue, SqliteSession};

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "syneqis-competition-{}", MissionId::new_v4().unwrap().as_str(),
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn ok<T>(result: Outcome<T>) -> T {
    result.unwrap_or_else(|fault| panic!("Unexpected competition fault ({})", fault_tag(&fault.code)))
}

fn recorded(result: Outcome<ObservationResult>) -> ObservationReceipt {
    match ok(result) {
        ObservationResult::Recorded(receipt) => receipt,
        _ => panic!("Expected a new durable observation"),
    }
}

#[test]
fn correction_reopens_the_exact_two_source_briefing_without_duplicate_signal() {
    let dir = TestDir::new();
    let demo = dir.0.join("demo");
    let body = ok(fixture(&demo, "competition-lab"));
    let signal = RawDigest::of(&body);
    let scope = ok(scope("competition-lab"));
    let mut store = ok(CompetitionStore::open(&demo.join("competition.sqlite3"), scope));
    let report = ok(store.briefing(&signal)).unwrap();
    assert_eq!(report.content(), body);
    assert_eq!(ok(report.proposal_id()).as_str(), hex(&signal));
    let [old, new] = report.citations();
    let old = ok(WireV1::parse_strict(old.reference.canonical_wire_bytes(), &Limits::hard()));
    let new = ok(WireV1::parse_strict(new.reference.canonical_wire_bytes(), &Limits::hard()));
    assert!(matches!(old, Value::Object(f) if
        matches!(f.get("version"), Some(Value::Text(v)) if v == "01")));
    assert!(matches!(new, Value::Object(f) if
        matches!(f.get("version"), Some(Value::Text(v)) if v == "02")));
    let Value::Object(briefing) = ok(WireV1::parse_strict(&body, &Limits::hard())) else {
        panic!("Expected a canonical briefing input");
    };
    assert!(matches!(briefing.get("status"), Some(Value::Text(status)) if
        status == "AWAITING_ADJUDICATION"));
    assert!(matches!(briefing.get("correction"), Some(Value::Bool(true))));
    let Some(Value::Array(changes)) = briefing.get("changes") else {
        panic!("Expected one change");
    };
    assert!(matches!(changes.as_slice(), [Value::Object(change)] if
        matches!(change.get("before"), Some(Value::Text(v)) if v == "Standard plan")
        && matches!(change.get("after"), Some(Value::Text(v)) if v == "Pilot plan")));
    let mut disk = ok(SqliteSession::open_read_only(&demo.join("competition.sqlite3")));
    let rows = ok(disk.execute("SELECT count(*),count(signal) FROM competition_observations", &[]));
    assert_eq!(rows, vec![vec![SqlValue::Integer(2), SqlValue::Integer(1)]]);
}

#[test]
fn refuses_substitution_cross_scope_and_wrong_lineage_without_new_signal() {
    let dir = TestDir::new();
    let db = dir.0.join("competition.sqlite3");
    let scope = ok(scope("competition-lab"));
    let mut store = ok(CompetitionStore::open(&db, scope.clone()));
    let before = ok(capture(&scope, "01", 10, "Standard plan", None));
    let initial = recorded(store.observe(before.input(), None));
    let wrong = RawDigest::of(b"wrong predecessor");
    let bad_lineage = ok(capture(&scope, "03", 40, "Pilot plan", Some(&wrong)));
    assert!(matches!(store.observe(bad_lineage.input(), Some(&initial.capture)),
        Err(fault) if matches!(fault.code, FaultCode::InvalidTransition)));
    let after = ok(capture(&scope, "02", 30, "Pilot plan", Some(&before.request)));
    assert!(matches!(store.observe(after.input(), Some(&wrong)),
        Err(fault) if matches!(fault.code, FaultCode::Conflict)));
    let changed = CaptureInput { payload: b"substituted bytes", ..after.input() };
    assert!(matches!(store.observe(changed, Some(&initial.capture)),
        Err(fault) if matches!(fault.code, FaultCode::Conflict)));
    let changed = CaptureInput { expected_capture: &wrong, ..after.input() };
    assert!(matches!(store.observe(changed, Some(&initial.capture)),
        Err(fault) if matches!(fault.code, FaultCode::Conflict)));
    let Value::Object(mut payload) = ok(WireV1::parse_strict(&after.payload, &Limits::hard())) else {
        panic!("Expected an observation fixture");
    };
    payload.insert("complete".into(), Value::Bool(false));
    let payload = ok(WireV1::canonical_wire(&Value::Object(payload), &Limits::hard()));
    let Value::Object(mut receipt) = ok(WireV1::parse_strict(&after.bytes, &Limits::hard())) else {
        panic!("Expected an N09 fixture");
    };
    receipt.insert("source_sha256".into(), text(&hex(&RawDigest::of(&payload))));
    let receipt = ok(WireV1::canonical_wire(&Value::Object(receipt), &Limits::hard()));
    let expected_capture = RawDigest::of(&receipt);
    let partial = CaptureInput { receipt: &receipt, expected_capture: &expected_capture, payload: &payload };
    assert!(matches!(store.observe(partial, Some(&initial.capture)),
        Err(fault) if matches!(fault.code, FaultCode::MissingPrerequisite)));
    let foreign = ProductScope {
        workspace: Some(ok(WorkspaceId::parse("foreign-lab"))), ..scope
    };
    assert!(matches!(CompetitionStore::open(&db, foreign.clone()),
        Err(fault) if matches!(fault.code, FaultCode::Scope)));
    let foreign = ok(capture(&foreign, "02", 30, "Pilot plan", Some(&before.request)));
    assert!(matches!(store.observe(foreign.input(), Some(&initial.capture)),
        Err(fault) if matches!(fault.code, FaultCode::Scope)));
    let mut disk = ok(SqliteSession::open_read_only(&db));
    let rows = ok(disk.execute("SELECT count(*),count(signal) FROM competition_observations", &[]));
    assert_eq!(rows, vec![vec![SqlValue::Integer(1), SqlValue::Integer(0)]]);
}

#[test]
fn repeated_recurring_source_and_new_unchanged_revision_do_not_emit_signals() {
    let dir = TestDir::new();
    let db = dir.0.join("competition.sqlite3");
    let scope = ok(scope("competition-lab"));
    let mut store = ok(CompetitionStore::open(&db, scope.clone()));
    let one = ok(capture(&scope, "01", 10, "Standard plan", None));
    let initial = recorded(store.observe(one.input(), None));
    let Value::Object(mut v2) = ok(WireV1::parse_strict(&one.bytes, &Limits::hard())) else {
        panic!("Expected a fixture receipt");
    };
    v2.remove("due_at");
    v2.remove("supersedes_request_sha256");
    let time = text("2026-12-10T18:00:00.000Z");
    v2.extend([
        ("schema".into(), text("syneqis-synthetic-intake-capture/v2")),
        ("first_due_at".into(), time),
        ("first_expires_at".into(), text("2026-12-10T18:01:00.000Z")),
        ("position".into(), Value::Integer(100)),
        ("occurrence".into(), Value::Integer(1)),
        ("scheduled_offset_ms".into(), Value::Integer(0)),
    ]);
    let receipt = ok(WireV1::canonical_wire(&Value::Object(v2), &Limits::hard()));
    let pin = RawDigest::of(&receipt);
    let repeat = CaptureInput { receipt: &receipt, expected_capture: &pin, payload: &one.payload };
    assert_eq!(ok(store.observe(repeat, Some(&initial.capture))),
        ObservationResult::RepeatedSource(initial));
    let two = ok(capture(&scope, "02", 30, "Standard plan", None));
    let unchanged = recorded(store.observe(two.input(), Some(&initial.capture)));
    assert_eq!(unchanged.signal, None);
    let mut disk = ok(SqliteSession::open_read_only(&db));
    let rows = ok(disk.execute("SELECT count(*),count(signal) FROM competition_observations", &[]));
    assert_eq!(rows, vec![vec![SqlValue::Integer(2), SqlValue::Integer(0)]]);
}

#[test]
fn concurrent_successors_share_one_transactional_stream_head() {
    let dir = TestDir::new();
    let db = dir.0.join("competition.sqlite3");
    let scope = ok(scope("competition-lab"));
    let mut left = ok(CompetitionStore::open(&db, scope.clone()));
    let mut right = ok(CompetitionStore::open(&db, scope.clone()));
    let baseline = ok(capture(&scope, "01", 10, "Standard plan", None));
    let first = ok(capture(&scope, "02", 30, "Left plan", None));
    let rival = ok(capture(&scope, "03", 40, "Right plan", None));
    let before = recorded(left.observe(baseline.input(), None));
    let start = Barrier::new(2);
    let (a, b) = std::thread::scope(|threads| {
        let a = threads.spawn(|| {
            start.wait();
            left.observe(first.input(), Some(&before.capture))
        });
        let b = threads.spawn(|| {
            start.wait();
            right.observe(rival.input(), Some(&before.capture))
        });
        (a.join().unwrap(), b.join().unwrap())
    });
    for (success, refused) in [(&a, &b), (&b, &a)].into_iter().filter(|(a, _)| a.is_ok()) {
        assert!(matches!(success, Ok(ObservationResult::Recorded(row)) if row.signal.is_some()));
        assert!(matches!(refused, Err(fault) if matches!(fault.code, FaultCode::Conflict)));
    }
    assert!(a.is_ok() || b.is_ok());
    let mut disk = ok(SqliteSession::open(&db));
    let rows = ok(disk.execute("SELECT count(*),count(signal) FROM competition_observations", &[]));
    assert_eq!(rows, vec![vec![SqlValue::Integer(2), SqlValue::Integer(1)]]);
    assert!(disk.execute("DELETE FROM competition_observations", &[]).is_err());
}

fn with_terms(mut event: Capture, uncertain: bool, expires: &str) -> Capture {
    let Value::Object(mut payload) = ok(WireV1::parse_strict(&event.payload, &Limits::hard()))
        else { panic!("observation"); };
    payload.insert("schema".into(), text("syneqis-competition-observation/v2"));
    let names = if uncertain { vec![text("offering")] } else { Vec::new() };
    payload.insert("terms".into(), Value::Object(BTreeMap::from([
        ("permission_sha256".into(), text(&hex(&RawDigest::of(b"synthetic permission")))),
        ("purpose".into(), text("LOCAL_COMPETITION_REVIEW")),
        ("valid_from".into(), text("2026-01-01T00:00:00.000Z")),
        ("effective_at".into(), text("2026-01-15T00:00:00.000Z")),
        ("expires_at".into(), text(expires)),
        ("uncertain".into(), Value::Array(names)),
    ])));
    event.payload = ok(WireV1::canonical_wire(&Value::Object(payload), &Limits::hard()));
    let Value::Object(mut receipt) = ok(WireV1::parse_strict(&event.bytes, &Limits::hard()))
        else { panic!("capture"); };
    receipt.insert("source_sha256".into(), text(&hex(&RawDigest::of(&event.payload))));
    event.bytes = ok(WireV1::canonical_wire(&Value::Object(receipt), &Limits::hard()));
    event.digest = RawDigest::of(&event.bytes);
    event
}

#[test]
fn permission_uncertainty_and_later_corrections_preserve_the_original_briefing() {
    let dir = TestDir::new();
    let db = dir.0.join("competition.sqlite3");
    let scope = ok(scope("competition-lab"));
    let mut store = ok(CompetitionStore::open(&db, scope.clone()));
    let now = "2026-12-10T18:00:00.000Z";
    let expires = "2026-12-12T18:00:00.000Z";
    let expired = with_terms(ok(capture(&scope, "00", 1, "Standard plan", None)), false, now);
    assert!(store.observe(expired.input(), None).is_err());
    let a = with_terms(ok(capture(&scope, "01", 10, "Standard plan", None)), true, expires);
    let b = with_terms(ok(capture(&scope, "02", 20, "Standard plan", Some(&a.request))), false, expires);
    let c = with_terms(ok(capture(&scope, "03", 30, "Corrected", Some(&b.request))), false, expires);
    recorded(store.observe(a.input(), None));
    let signal = recorded(store.observe(b.input(), Some(&a.digest))).signal.unwrap();
    let (original, state) = ok(store.briefing_at(&signal, now)).unwrap();
    assert_eq!(state, Some("CURRENT_LOCAL_REVIEW_ONLY"));
    let details = std::str::from_utf8(original.content()).unwrap();
    assert!(details.contains("\"before_uncertain\":true") && details.contains("\"after_uncertain\":false"));
    assert!(details.contains("\"purpose\":\"LOCAL_COMPETITION_REVIEW\""));
    let v1 = ok(capture(&scope, "03", 30, "Attempt downgrade", Some(&b.request)));
    assert!(store.observe(v1.input(), Some(&b.digest)).is_err());
    let next = recorded(store.observe(c.input(), Some(&b.digest))).signal.unwrap();
    assert_ne!(signal, next);
    let mut reader = ok(CompetitionStore::open_read_only(&db, scope));
    let (historical, state) = ok(reader.briefing_at(&signal, now)).unwrap();
    assert_eq!(state, Some("SUPERSEDED_REVIEW_REQUIRED"));
    assert_eq!(historical.content(), original.content());
    assert_eq!(ok(reader.briefing_at(&next, expires)).unwrap().1, Some("HISTORICAL_ONLY_EXPIRED"));
}

#[test]
fn recurring_receipt_validates_the_shifted_half_open_window_across_midnight() {
    let scope = ok(scope("competition-lab"));
    let source = ok(capture(&scope, "01", 10, "Standard plan", None));
    let Value::Object(mut fields) = ok(WireV1::parse_strict(&source.bytes, &Limits::hard())) else {
        panic!("expected a fixture receipt");
    };
    fields.remove("due_at");
    fields.remove("supersedes_request_sha256");
    fields.extend([
        ("schema".into(), text("syneqis-synthetic-intake-capture/v2")),
        ("first_due_at".into(), text("2028-02-29T23:59:30.000Z")),
        ("first_expires_at".into(), text("2028-02-29T23:59:40.000Z")),
        ("occurrence".into(), Value::Integer(2)),
        ("scheduled_offset_ms".into(), Value::Integer(30_000)),
    ]);
    let mut receipt = Value::Object(fields);
    for (instant, valid) in [
        ("2028-02-29T23:59:59.999Z", false), ("2028-03-01T00:00:00.000Z", true),
        ("2028-03-01T00:00:09.999Z", true), ("2028-03-01T00:00:10.000Z", false),
    ] {
        let dir = TestDir::new();
        let path = dir.0.join("competition.sqlite3");
        let mut store = ok(CompetitionStore::open(&path, scope.clone()));
        let Value::Object(fields) = &mut receipt else { unreachable!() };
        fields.insert("captured_at".into(), text(instant));
        let raw = ok(WireV1::canonical_wire(&receipt, &Limits::hard()));
        let input = CaptureInput { receipt: &raw, expected_capture: &RawDigest::of(&raw),
                                   payload: &source.payload };
        assert_eq!(store.observe(input, None).is_ok(), valid);
        let mut disk = ok(SqliteSession::open_read_only(&path));
        assert_eq!(ok(disk.execute("SELECT count(*) FROM competition_observations", &[])),
                   vec![vec![SqlValue::Integer(i64::from(valid))]]);
    }
}
