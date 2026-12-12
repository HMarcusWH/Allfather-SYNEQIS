use std::path::PathBuf;
use std::process::Command;

use syneqis_history::{as_text, canonical, digest_value, object, text, Capture, Snapshot, Window};
use syneqis_kernel::{OperatorId, ProductScope, RawDigest, SourceSystemId, TenantId, WireRead, WorkspaceId};
use syneqis_storage::records::{ImportRecord, RecordStore};
use syneqis_wire::{ApiC3938B54D1E7, FaultCode, Limits, Outcome, Value, WireV1};

const START: &str = "2026-01-01T00:00:00.000Z";
const END: &str = "2026-02-01T00:00:00.000Z";

fn ok<T>(result: Outcome<T>) -> T {
    result.unwrap_or_else(|_| panic!("history fixture operation failed"))
}

fn scope(tenant: &str) -> ProductScope {
    ProductScope {
        source_system: ok(SourceSystemId::parse("records")),
        tenant: ok(TenantId::parse(tenant)),
        workspace: Some(ok(WorkspaceId::parse("local"))),
    }
}

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let id = OperatorId::new_v4().expect("test identity");
        let path = std::env::temp_dir().join(format!("syneqis-twins-{}", id.as_str()));
        std::fs::create_dir(&path).expect("fixture directory");
        Self(path)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Row {
    reference: Vec<u8>,
    payload: Vec<u8>,
}

fn row(
    scope: &ProductScope,
    subject: &str,
    version: &str,
    time: &str,
    previous: Option<(i64, &Row)>,
    state: Option<Value>,
) -> Row {
    let reference = ok(scope.record_ref("EVIDENCE", subject, version, &Limits::hard()));
    let supersedes = previous.map(|(position, row)| {
        object([
            ("position", Value::Integer(position)),
            ("payload_sha256", digest_value(RawDigest::of(&row.payload))),
        ])
    }).unwrap_or(Value::Null);
    let payload = ok(canonical(&object([
        ("schema", text("syneqis-history-observation/v1")),
        ("effective_at", text(time)),
        ("supersedes", supersedes),
        ("eligible", Value::Bool(state.is_some())),
        ("value", state.unwrap_or(Value::Null)),
    ])));
    Row { reference: reference.canonical_wire_bytes().to_vec(), payload }
}

fn organization(key: &str, label: &str) -> Value {
    object([
        ("type", text("organization")),
        ("identity_key", text(key)),
        ("label", text(label)),
    ])
}

fn relationship(from: &str, to: &str) -> Value {
    object([
        ("type", text("relationship")),
        ("from", text(from)),
        ("to", text(to)),
        ("predicate", text("supplies")),
    ])
}

fn import(store: &mut RecordStore, rows: &[&Row]) {
    let records: Vec<_> = rows.iter().map(|row| ImportRecord {
        reference: &row.reference,
        payload: &row.payload,
    }).collect();
    assert_eq!(ok(store.import(&records, &Limits::hard())).inserted, rows.len());
}

fn snapshot(cut: Capture, expected: RawDigest) -> Snapshot {
    ok(cut.reconstruct(expected, ok(Window::parse(START, END))))
}

fn field<'a>(value: &'a Value, key: &str) -> &'a Value {
    let Value::Object(fields) = value else { panic!("expected report object"); };
    fields.get(key).expect(key)
}

fn list<'a>(report: &'a Value, key: &str) -> &'a [Value] {
    let Value::Array(values) = field(field(report, "report"), key) else {
        panic!("missing array {key}");
    };
    values
}

fn named<'a>(entry: &'a Value, key: &str) -> &'a str {
    let Value::Object(data) = entry else { panic!("expected report entry"); };
    ok(as_text(data, key))
}

#[test]
fn late_corrections_preserve_the_old_cut_and_restore_both_models() {
    let base = Directory::new();
    let path = base.0.join("original.sqlite");
    let mut store = ok(RecordStore::open(&path));
    let scope = scope("tenant-a");
    let a = row(&scope, "a", "1", START, None, Some(organization("org-a", "Original")));
    let b = row(&scope, "b", "1", START, None, Some(organization("org-b", "Supplier")));
    let edge = row(&scope, "a-b", "1", START, None, Some(relationship("a", "b")));
    import(&mut store, &[&a, &b, &edge]);

    let before = ok(Capture::read(&mut store, scope.clone(), 3));
    let original_pin = before.digest();
    let before = snapshot(before, original_pin);
    let original = ok(syneqis_twins::project(&before));
    let original_history = ok(canonical(&ok(before.rollup())));
    assert_eq!(list(&original, "relationships").len(), 1);
    assert_eq!(named(&list(&original, "entities")[0], "label"), "Original");

    let correction = row(&scope, "a", "2", START, Some((1, &a)),
                         Some(organization("org-a", "Corrected")));
    let withdrawal = row(&scope, "a-b", "2", START, Some((3, &edge)), None);
    let future = row(&scope, "b", "2", END, Some((2, &b)),
                     Some(organization("org-b", "Future")));
    import(&mut store, &[&correction, &withdrawal, &future]);
    let cut = ok(Capture::read(&mut store, scope.clone(), 6));
    let current_pin = cut.digest();
    let current = snapshot(cut, current_pin);
    let view = ok(syneqis_twins::project(&current));
    let current_history = ok(canonical(&ok(current.rollup())));
    let entities = list(&view, "entities");
    assert_eq!(named(&entities[0], "label"), "Corrected");
    assert_eq!(named(&entities[1], "label"), "Supplier");
    let Value::Array(a_versions) = field(&entities[0], "versions") else { panic!("versions"); };
    assert_eq!(a_versions.iter().map(|version| named(version, "version")).collect::<Vec<_>>(), ["1", "2"]);
    assert!(list(&view, "relationships").is_empty());
    assert_eq!(named(&list(&view, "held")[0], "reason"), "INELIGIBLE");

    let full_store = ok(store.checkpoint(&Limits::hard()));
    let mut restored = ok(RecordStore::open(&base.0.join("restored.sqlite")));
    assert_eq!(ok(restored.restore_checkpoint(&full_store, &full_store.digest())).inserted, 6);
    for (count, pin, expected_history, expected_twin) in [
        (3, original_pin, original_history, &original), (6, current_pin, current_history, &view),
    ] {
        let replay = snapshot(ok(Capture::read(&mut restored, scope.clone(), count)), pin);
        assert_eq!(ok(canonical(&ok(replay.rollup()))), expected_history);
        assert_eq!(ok(canonical(&ok(syneqis_twins::project(&replay)))), ok(canonical(expected_twin)));
    }

    let Value::Text(current_pin_text) = digest_value(current_pin) else { panic!("pin"); };
    let output = Command::new(env!("CARGO_BIN_EXE_syneqis-history"))
        .args(["twins", path.to_str().expect("test path"), "records", "tenant-a", "local", "6",
               &current_pin_text, START, END])
        .output().expect("installed entry point");
    assert!(output.status.success());
    assert_eq!(ok(canonical(&ok(WireV1::parse_strict(&output.stdout, &Limits::hard())))), ok(canonical(&view)));
}

#[test]
fn branches_duplicate_identity_and_foreign_records_never_become_current_facts() {
    let base = Directory::new();
    let tenant = scope("tenant-a");
    let mut store = ok(RecordStore::open(&base.0.join("data.sqlite")));
    let a = row(&tenant, "a", "1", START, None, Some(organization("org-a", "First")));
    let fork = row(&tenant, "a", "2", START, None, Some(organization("org-a", "Competing")));
    let b = row(&tenant, "b", "1", START, None, Some(organization("org-b", "One")));
    let c = row(&tenant, "c", "1", START, None, Some(organization("org-b", "Two")));
    let edge = row(&tenant, "a-b", "1", START, None, Some(relationship("a", "b")));
    import(&mut store, &[&a, &fork, &b, &c, &edge]);
    let foreign = row(&scope("tenant-b"), "x", "1", START, None, Some(organization("org-x", "Foreign")));
    import(&mut store, &[&foreign]);
    let cut = ok(Capture::read(&mut store, tenant.clone(), 5));
    let pin = cut.digest();
    let projected = ok(syneqis_twins::project(&snapshot(cut, pin)));
    assert!(list(&projected, "entities").is_empty());
    assert!(list(&projected, "relationships").is_empty());
    let holds: Vec<_> = list(&projected, "held").iter().map(|item| named(item, "reason")).collect();
    assert_eq!(holds, ["AMBIGUOUS_HEAD_HOLD", "AMBIGUOUS_IDENTITY_KEY", "AMBIGUOUS_IDENTITY_KEY", "ENDPOINT_UNRESOLVED"]);
    assert!(matches!(Capture::read(&mut store, tenant, 6), Err(error) if matches!(error.code, FaultCode::Scope)));
}

#[test]
fn duplicate_edges_remain_visible_without_admitting_either() {
    let base = Directory::new();
    let tenant = scope("tenant-a");
    let mut store = ok(RecordStore::open(&base.0.join("data.sqlite")));
    let a = row(&tenant, "a", "1", START, None, Some(organization("org-a", "Buyer")));
    let b = row(&tenant, "b", "1", START, None, Some(organization("org-b", "Supplier")));
    let first = row(&tenant, "first", "1", START, None, Some(relationship("b", "a")));
    let second = row(&tenant, "second", "1", START, None, Some(relationship("b", "a")));
    import(&mut store, &[&a, &b, &first, &second]);
    let cut = ok(Capture::read(&mut store, tenant, 4));
    let pin = cut.digest();
    let result = ok(syneqis_twins::project(&snapshot(cut, pin)));
    assert_eq!(list(&result, "entities").len(), 2);
    assert!(list(&result, "relationships").is_empty());
    assert_eq!(list(&result, "held").len(), 2);
    assert!(list(&result, "held").iter().all(|edge| named(edge, "reason") == "AMBIGUOUS_RELATIONSHIP_KEY"));
}

#[test]
fn detached_commitment_and_exact_predecessor_cannot_be_substituted() {
    let base = Directory::new();
    let tenant = scope("tenant-a");
    let mut store = ok(RecordStore::open(&base.0.join("data.sqlite")));
    let a = row(&tenant, "a", "1", START, None, Some(organization("org-a", "First")));
    let invalid = row(&tenant, "b", "1", START, Some((1, &a)), Some(organization("org-b", "Foreign predecessor")));
    import(&mut store, &[&a, &invalid]);
    let cut = ok(Capture::read(&mut store, tenant.clone(), 2));
    assert!(matches!(cut.reconstruct(RawDigest::of(b"changed"), ok(Window::parse(START, END))),
                     Err(error) if matches!(error.code, FaultCode::Identity)));
    let cut = ok(Capture::read(&mut store, tenant, 2));
    let pin = cut.digest();
    assert!(matches!(cut.reconstruct(pin, ok(Window::parse(START, END))),
                     Err(error) if matches!(error.code, FaultCode::InvalidTransition)));
}

#[test]
fn same_display_name_requires_disambiguation_at_the_selected_cut() {
    let dir = Directory::new();
    let tenant = scope("tenant-a");
    let mut store = ok(RecordStore::open(&dir.0.join("data.sqlite")));
    let first = row(&tenant, "a", "1", START, None, Some(organization("org-a", "Twin")));
    let second = row(&tenant, "b", "1", START, None, Some(organization("org-b", "Twin")));
    let future = row(&tenant, "c", "1", END, None, Some(organization("org-b", "Other")));
    import(&mut store, &[&first, &second, &future]);
    let read = |store: &mut RecordStore, count| {
        let cut = ok(Capture::read(store, tenant.clone(), count));
        let pin = cut.digest();
        snapshot(cut, pin)
    };
    let resolve = |snap: &Snapshot, key| ok(syneqis_twins::resolve(snap, "Twin", key));
    let before = resolve(&read(&mut store, 1), None);
    assert_eq!(named(field(&before, "report"), "status"), "RESOLVED");
    let view = read(&mut store, 3);
    let ambiguous = resolve(&view, None);
    assert_eq!(named(field(&ambiguous, "report"), "status"), "AMBIGUOUS");
    assert_eq!(list(&ambiguous, "candidates").len(), 2);
    let exact = resolve(&view, Some("org-b"));
    assert_eq!(named(field(&exact, "report"), "status"), "RESOLVED");
    assert_eq!(named(&list(&exact, "candidates")[0], "subject"), "b");
    assert_eq!(named(field(&resolve(&view, Some("missing")), "report"), "status"), "UNOBSERVED");

    // A competing key can affect the next knowledge cut, never the older view.
    let collision = row(&tenant, "d", "1", START, None, Some(organization("org-b", "Alias")));
    import(&mut store, &[&collision]);
    assert_eq!(named(field(&resolve(&read(&mut store, 4), Some("org-b")), "report"), "status"), "AMBIGUOUS");
    assert_eq!(ok(canonical(&resolve(&read(&mut store, 3), Some("org-b")))), ok(canonical(&exact)));
}
