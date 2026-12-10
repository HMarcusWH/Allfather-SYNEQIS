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
