use syneqis_history::{as_text, canonical, digest_value, object, text, Capture, Head, Window};
use syneqis_kernel::{OperatorId, ProductScope, RawDigest, SourceSystemId, TenantId, Timestamp, ValidatedText, WorkspaceId};
use syneqis_outreach::Request;
use syneqis_storage::records::{ImportRecord, RecordStore};
use syneqis_wire::{Limits, Outcome, Value, WireRead};

fn accepted<T>(outcome: Outcome<T>) -> T {
    outcome.ok().expect("accepted synthetic consent cut")
}

#[test]
fn withdrawal_at_current_evaluation_is_effective_and_historical_end_stays_exclusive() {
    const BEFORE: &str = "2026-01-02T00:00:00.000Z";
    const AS_OF: &str = "2026-01-02T00:00:00.001Z";
    const SUBJECT: &str = "synthetic-company";
    let id = OperatorId::new_v4().expect("fixture id");
    let path = std::env::temp_dir().join(format!("syneqis-consent-boundary-{}.sqlite", id.as_str()));
    let bounds = Limits::hard();
    let scope = ProductScope {
        source_system: accepted(SourceSystemId::parse("fixtures")),
        tenant: accepted(TenantId::parse("tenant-a")),
        workspace: Some(accepted(WorkspaceId::parse("lab-a"))),
    };
    let grant = object([
        ("schema", text("syneqis-local-consent/v1")), ("purpose", text("LOCAL_OUTREACH_DRAFT")),
        ("expires_at", text("2026-02-01T00:00:00.000Z")),
    ]);
    let observation = |effective_at, supersedes, value| accepted(canonical(&object([
        ("schema", text("syneqis-history-observation/v1")), ("effective_at", text(effective_at)),
        ("supersedes", supersedes), ("eligible", Value::Bool(!matches!(&value, Value::Null))), ("value", value),
    ])));
    let granted = observation(BEFORE, Value::Null, grant);
    let withdrawn = observation(AS_OF, object([
        ("position", Value::Integer(1)), ("payload_sha256", digest_value(RawDigest::of(&granted))),
    ]), Value::Null);
    let reference = |version| accepted(scope.record_ref("EVIDENCE", SUBJECT, version, &bounds));
    let v1 = reference("01");
    let v2 = reference("02");
    let mut store = accepted(RecordStore::open(&path));
    accepted(store.import(&[
        ImportRecord { reference: v1.canonical_wire_bytes(), payload: &granted },
        ImportRecord { reference: v2.canonical_wire_bytes(), payload: &withdrawn },
    ], &bounds));
    let capture = accepted(Capture::read(&mut store, scope.clone(), 2));
    let cut = capture.digest();
    let historical = accepted(capture.reconstruct(cut, accepted(Window::parse(BEFORE, AS_OF))));
    assert!(matches!(historical.head(SUBJECT), Some(Head::Current(..))));

    let content = br#"{"schema":"syneqis-outreach-content/v1","title":"Local fixture","body":"Review evidence."}"#;
    let raw = accepted(canonical(&object([
        ("schema", text("syneqis-outreach-request/v1")), ("subject", text(SUBJECT)),
        ("scope", object([("source_system", text("fixtures")), ("tenant", text("tenant-a")), ("workspace", text("lab-a"))])),
        ("consent_through", Value::Integer(2)), ("consent_cut_sha256", digest_value(cut)),
        ("content_sha256", digest_value(RawDigest::of(content))),
    ])));
    let request = accepted(Request::parse(&raw, RawDigest::of(&raw)));
    for (time, reason, draft) in [(BEFORE, "LOCAL_REVIEW_REQUIRED", true), (AS_OF, "CONSENT_WITHDRAWN", false)] {
        let report = accepted(request.prepare(&mut store, content, &accepted(Timestamp::try_from_text(time))));
        let Value::Object(data) = report else { panic!("expected a draft observation") };
        assert_eq!(accepted(as_text(&data, "reason")), reason);
        assert_eq!(matches!(data.get("draft"), Some(Value::Object(_))), draft);
    }
    drop(store);
    std::fs::remove_file(path).expect("remove consent fixture");
}

#[test]
fn bound_preview_retains_disputed_corrections_and_stops_at_withdrawal() {
    const WHEN: &str = "2026-01-03T00:00:00.000Z";
    let id = OperatorId::new_v4().unwrap();
    let path = std::env::temp_dir().join(format!("syneqis-outreach-feedback-{}.sqlite", id.as_str()));
    let mut store = accepted(RecordStore::open(&path));
    let scope = ProductScope {
        source_system: accepted(SourceSystemId::parse("fixtures")),
        tenant: accepted(TenantId::parse("tenant-a")),
        workspace: Some(accepted(WorkspaceId::parse("lab-a"))),
    };
    let content = br#"{"schema":"syneqis-outreach-content/v1","title":"Test","body":"Local fixture"}"#;
    let release = |audience: &str| object([
        ("audience", text(audience)), ("version", text("02")),
        ("sha256", digest_value(RawDigest::of(b"local-release"))),
        ("outcome_subject", text("outcome-02")),
    ]);
    let value = |prior: Option<(i64, RawDigest)>, body: Value| {
        let supersedes = prior.map_or(Value::Null, |(position, payload)| object([
            ("position", Value::Integer(position)), ("payload_sha256", digest_value(payload)),
        ]));
        accepted(canonical(&object([
            ("schema", text("syneqis-history-observation/v1")), ("effective_at", text(WHEN)),
            ("supersedes", supersedes), ("eligible", Value::Bool(!matches!(&body, Value::Null))),
            ("value", body),
        ])))
    };
    let insert = |store: &mut RecordStore, subject, version, raw: &[u8]| {
        let id = accepted(scope.record_ref("EVIDENCE", subject, version, &Limits::hard()));
        accepted(store.import(&[ImportRecord { reference: id.canonical_wire_bytes(), payload: raw }], &Limits::hard()))
    };
    let grant = value(None, object([
        ("schema", text("syneqis-local-consent/v2")), ("purpose", text("LOCAL_OUTREACH_DRAFT")),
        ("expires_at", text("2026-02-01T00:00:00.000Z")), ("release", release("review")),
        ("content_sha256", digest_value(RawDigest::of(content))),
    ]));
    let consent = RawDigest::of(&grant);
    insert(&mut store, "subject", "01", &grant);
    let read = |store: &mut RecordStore, through, audience| {
        let cut = accepted(Capture::read(store, scope.clone(), through)).digest();
        let raw = accepted(canonical(&object([
            ("schema", text("syneqis-outreach-request/v2")), ("subject", text("subject")),
            ("scope", object([("source_system", text("fixtures")), ("tenant", text("tenant-a")), ("workspace", text("lab-a"))])),
            ("consent_through", Value::Integer(through)), ("consent_cut_sha256", digest_value(cut)),
            ("content_sha256", digest_value(RawDigest::of(content))), ("release", release(audience)),
        ])));
        let request = accepted(Request::parse(&raw, RawDigest::of(&raw)));
        let reply = accepted(request.prepare(store, content, &accepted(Timestamp::try_from_text(WHEN))));
        let Value::Object(report) = reply else { panic!("expected report"); };
        let status = match &report["outcome"] {
            Value::Object(fields) => accepted(as_text(fields, "status")),
            _ => "WITHHELD",
        };
        (accepted(as_text(&report, "reason")).to_owned(), status.to_owned(),
         matches!(report["draft"], Value::Object(_)))
    };
    assert_eq!(read(&mut store, 1, "other"), ("CONSENT_RELEASE_MISMATCH".into(), "WITHHELD".into(), false));
    assert_eq!(read(&mut store, 1, "review"), ("LOCAL_REVIEW_REQUIRED".into(), "UNOBSERVED".into(), true));
    let event = |status| object([
        ("schema", text("syneqis-outreach-observation/v1")), ("subject", text("subject")),
        ("release", release("review")), ("content_sha256", digest_value(RawDigest::of(content))),
        ("consent_sha256", digest_value(consent)), ("observed_at", text(WHEN)), ("status", text(status)),
    ]);
    let original = value(None, event("MET"));
    insert(&mut store, "outcome-02", "01", &original);
    assert_eq!(read(&mut store, 2, "review").1, "MET");
    let changed = value(Some((2, RawDigest::of(&original))), event("DISPUTED"));
    insert(&mut store, "outcome-02", "02", &changed);
    assert_eq!(insert(&mut store, "outcome-02", "02", &changed).existing, 1);
    assert_eq!(read(&mut store, 3, "review").1, "DISPUTED");
    let withdrawn = value(Some((1, consent)), Value::Null);
    insert(&mut store, "subject", "02", &withdrawn);
    assert_eq!(read(&mut store, 4, "review"), ("CONSENT_WITHDRAWN".into(), "WITHHELD".into(), false));
    drop(store);
    std::fs::remove_file(path).unwrap();
}
