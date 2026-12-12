use std::io::Write;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command as Process, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use syneqis_assessment::{Assessment, FrozenInput};
use syneqis_evidence_governance::{Action, Command, Governance, Intake};
use syneqis_identity::local::{recipient_review::fixture_scope, LocalAuthority, SessionSecret};
use syneqis_kernel::{OperatorId, RawDigest};
use syneqis_recipient::{
    governed_review::{intent_id_for, Audience, Disposition},
    RecipientV1, ReleaseVersion,
};
use syneqis_storage::{records::RecordStore, SqlValue, SqliteSession};
use syneqis_wire::{
    ApiC3938B54D1E7, FaultCode, FromCheckedWire, Limits, Outcome, Receipt, Timestamp,
    ValidatedText, Value, WireRead, WireV1,
};

struct Work(PathBuf);
impl Work {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "syneqis-assessment-{}-{}",
            std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
}
impl Drop for Work {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const SCOPE: &str = r#"{"source_system":"fixture-source","tenant":"tenant-a","workspace":"lab-b"}"#;
const START: &str = "2000-01-01T00:00:00.000Z";
const PREDICATE: &str = "n10-t04-required-events:v1";
const DEFINITIONS: &[u8] = include_bytes!("../../evidence_governance/tests/fixtures/authority.json");
const FULL_RECEIPT: &[u8] = include_bytes!("../../evidence_governance/tests/fixtures/full-v1.json");

#[test]
fn freezes_coverage_assessment_reconciles_grain_and_replays_original_after_challenge() {
    let dir = Work::new();
    let authority_path = dir.0.join("authority.sqlite3");
    let inbox = dir.0.join("inbox.sqlite3");
    let history = dir.0.join("governance.sqlite3");
    let store_path = dir.0.join("assessments.sqlite3");
    let mut authority = ok(LocalAuthority::open(&authority_path));
    ok(authority.install_policy(None, DEFINITIONS, &RawDigest::of(DEFINITIONS)));
    let submitter = ok(authority.issue_session(&ok(OperatorId::parse("submitter")), 300));
    let reviewer = ok(authority.issue_session(&ok(OperatorId::parse("reviewer")), 300));
    let limited = ok(authority.issue_session(&ok(OperatorId::parse("limited-reviewer")), 300));

    let expected = ok(Receipt::try_from_wire(FULL_RECEIPT, &Limits::hard()));
    let receipt_pin = RawDigest::of(FULL_RECEIPT);
    if let Some(admitted) = std::env::var_os("SYNEQIS_I01_TEST_INBOX") {
        std::fs::copy(admitted, &inbox).unwrap();
    } else {
        seed_intake(&inbox, &expected, receipt_pin);
    }

    let scope = ok(fixture_scope());
    let audience = Audience::Full;
    let expires_at = ok(Timestamp::try_from_text("2099-12-31T00:00:00.000Z"));
    let mut gov = ok(Governance::open(&history, &authority_path, &inbox));
    let submit = ok(gov.apply(&submitter.secret, &scope, audience, &Command {
        case_id: "case-A", command_id: "original", predecessor: None, reason: "Frozen local receipt",
        action: Action::Register(Intake {
            revision: ReleaseVersion::V1, receipt: &expected, expected_receipt: receipt_pin, expires_at: &expires_at,
        }),
    }));
    let review = ok(gov.apply(&reviewer.secret, &scope, audience, &Command {
        case_id: "case-A", command_id: "review", predecessor: Some(submit.position), reason: "Independent local review",
        action: Action::Review(Disposition::SupportedScoped),
    }));
    let reviewed = ok(gov.history(&reviewer.secret, &scope, audience, "case-A", review.position - 1, 1));
    let cutoff = later_than(&mut gov, &reviewer.secret, &reviewed[0].evaluated_at);

    let pop = population("1", &cutoff, review.position, receipt_pin, PREDICATE);
    let reports = reports("1", &cutoff, &pop);
    let mut assessment = ok(Assessment::open(&authority_path, &history, &inbox));
    let receipt = ok(assessment.compute(&reviewer.secret, frozen(&pop), frozen(&reports)));
    let mut store = ok(RecordStore::open(&store_path));
    ok(receipt.retain(&mut store));
    ok(receipt.retain(&mut store));
    let parsed = parse(receipt.as_bytes());
    assert_value(&parsed["metric"], Value::Object(parse(br#"{"applicable":2,"assessed":1,"excluded":1,"profile":"local-supported-weight/v1","supported":1,"supported_share":{"denominator":5,"numerator":2},"unresolved":1}"#)));
    let Value::Array(reconciliation) = &parsed["reconciliation"] else { panic!("no reconciliation") };
    let match_row = field(&reconciliation[0], "comparison");
    assert_value(field(match_row, "status"), Value::Text("MATCH".into()));
    assert_value(field(&reconciliation[1], "expected_count"), Value::Integer(2));
    assert_value(field(&reconciliation[2], "expected_count"), Value::Integer(3));
    let discrepancies = field(&reconciliation[2], "comparison");
    assert_value(field(discrepancies, "duplicate_rows"), Value::Integer(1));
    assert_value(field(discrepancies, "missing_members"), Value::Array(vec![
        Value::Object(parse(br#"{"control":"control-2","finding":"finding-A"}"#)),
        Value::Object(parse(br#"{"control":"control-1","finding":"finding-B"}"#)),
    ]));
    assert_value(field(&reconciliation[3], "expected_count"), Value::Null);
    assert_value(field(field(&reconciliation[3], "comparison"), "status"), Value::Text("INCOMPARABLE".into()));
    assert_value(&parsed["native_assessment"], Value::Text("NOT_ASSESSED".into()));

    for renamed in [pop.replace("control-1", "B006"), pop.replace("fixture-edition-1", "unrelated")] {
        refused(assessment.compute(&reviewer.secret, frozen(&renamed), frozen(&reports)), FaultCode::Identity);
    }
    let challenged = ok(gov.apply(&submitter.secret, &scope, audience, &Command {
        case_id: "case-A", command_id: "challenge", predecessor: Some(review.position),
        reason: "Hold the later review basis", action: Action::Challenge,
    }));
    let changed = ok(gov.history(&reviewer.secret, &scope, audience, "case-A", challenged.position - 1, 1));
    let newer = later_than(&mut gov, &reviewer.secret, &changed[0].evaluated_at);
    let rechecked = ok(assessment.compute(&reviewer.secret, frozen(&pop), frozen(&reports)));
    assert_eq!(rechecked.as_bytes(), receipt.as_bytes());
    ok(rechecked.verify(&mut ok(RecordStore::open_existing(&store_path)), receipt.sha256()));
    refused(
        assessment.compute(&limited.secret, frozen(&pop), frozen(&reports)),
        FaultCode::Scope,
    );
    let stale = population("2", &newer, review.position, receipt_pin, PREDICATE);
    refused(assessment.compute(&reviewer.secret, frozen(&stale), frozen(&reports)), FaultCode::InconsistentCut);
    let foreign = population("2", &newer, challenged.position, receipt_pin, "different-predicate");
    refused(assessment.compute(&reviewer.secret, frozen(&foreign), frozen(&reports)), FaultCode::Identity);
    let changed = population("2", &newer, challenged.position, receipt_pin, PREDICATE);
    let new_receipt = ok(assessment.compute(&reviewer.secret, frozen(&changed), frozen(&reports)));
    let changed_result = parse(new_receipt.as_bytes());
    assert_value(field(&changed_result["metric"], "supported"), Value::Integer(0));
    let Value::Array(rows) = &changed_result["controls"] else { panic!("no controls") };
    assert_value(field(&rows[0], "status"), Value::Text("CHALLENGED".into()));
    let empty = format!(r#"{{
        "schema":"syneqis-assessment-population/v1","assessment":"synthetic-A","revision":"3",
        "catalogue_edition":"fixture-edition-1","scope":{SCOPE},"audience":"review-full",
        "window_start":"{START}","window_end":"{newer}","controls":[],"findings":[]
    }}"#);
    let no_exports = r#"{"schema":"syneqis-assessment-reports/v1","exports":[]}"#;
    let empty_receipt = ok(assessment.compute(&reviewer.secret, frozen(&empty), frozen(no_exports)));
    let empty_result = parse(empty_receipt.as_bytes());
    assert_value(field(&empty_result["metric"], "supported_share"), Value::Null);
    assert_value(field(&empty_result["metric"], "applicable"), Value::Integer(0));
    let wrong = RawDigest::of(b"wrong");
    refused(assessment.compute(&reviewer.secret, FrozenInput { bytes: pop.as_bytes(), sha256: wrong }, frozen(&reports)), FaultCode::Identity);

    let conflicting = reports.replace("\"name\":\"dashboard\"", "\"name\":\"dashboard-revised\"");
    let conflicting = ok(assessment.compute(&reviewer.secret, frozen(&pop), frozen(&conflicting)));
    refused(conflicting.retain(&mut store), FaultCode::Conflict);
    drop(store);

    let pop_file = dir.0.join("population.json");
    let report_file = dir.0.join("reports.json");
    std::fs::write(&pop_file, pop.as_bytes()).unwrap();
    std::fs::write(&report_file, reports.as_bytes()).unwrap();
    let mut command = Process::new(env!("CARGO_BIN_EXE_syneqis-assessment"))
        .arg("verify")
        .args([&store_path, &authority_path, &history, &inbox, &pop_file])
        .arg(hex(RawDigest::of(pop.as_bytes()).as_bytes()))
        .arg(&report_file)
        .arg(hex(RawDigest::of(reports.as_bytes()).as_bytes()))
        .arg(hex(receipt.sha256().as_bytes()))
        .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    command.stdin.take().unwrap().write_all(hex(reviewer.secret.as_bytes()).as_bytes()).unwrap();
    let output = command.wait_with_output().unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout.strip_suffix(b"\n").unwrap(), receipt.as_bytes());
}

fn population(revision: &str, end: &str, position: i64, pin: RawDigest, predicate: &str) -> String {
    format!(r#"{{
        "schema":"syneqis-assessment-population/v1","assessment":"synthetic-A","revision":"{revision}",
        "catalogue_edition":"fixture-edition-1","scope":{SCOPE},"audience":"review-full",
        "window_start":"{START}","window_end":"{end}",
        "controls":[
            {{"control":"control-1","predicate":"{predicate}","weight":2,"applicable":true,"review":{{"case":"case-A","position":{position},"receipt_sha256":"{}"}}}},
            {{"control":"control-2","predicate":"fixture-missing","weight":3,"applicable":true,"review":null}},
            {{"control":"control-3","predicate":"fixture-excluded","weight":5,"applicable":false,"review":null}}],
        "findings":[{{"finding":"finding-A","controls":["control-1","control-2"]}},{{"finding":"finding-B","controls":["control-1"]}}]
    }}"#, hex(pin.as_bytes()))
}

fn reports(revision: &str, end: &str, pop: &str) -> String {
    let digest = hex(RawDigest::of(pop.as_bytes()).as_bytes());
    let report = |name, grain, count, members, pin: &str| format!(r#"{{
        "name":"{name}","grain":"{grain}","count":{count},"members":{members},"population_sha256":"{pin}",
        "assessment":"synthetic-A","revision":"{revision}","catalogue_edition":"fixture-edition-1",
        "scope":{SCOPE},"audience":"review-full","window_start":"{START}","window_end":"{end}"
    }}"#);
    format!(r#"{{"schema":"syneqis-assessment-reports/v1","exports":[{},{},{},{}]}}"#,
        report("dashboard", "ASSESSED_CONTROL", 1, r#"["control-1"]"#, &digest),
        report("certificate", "FINDING", 2, "null", &digest),
        report("framework", "FINDING_MEMBERSHIP", 2,
            r#"[{"finding":"finding-A","control":"control-1"},{"finding":"finding-A","control":"control-1"}]"#, &digest),
        report("different-cut", "FINDING", 0, "null", &"11".repeat(32)),
    )
}

fn later_than(gov: &mut Governance, secret: &SessionSecret, observed_at: &str) -> String {
    let scope = ok(fixture_scope());
    for _ in 0..10 {
        let result = ok(gov.inspect(secret, &scope, Audience::Full, "case-A")).unwrap();
        if result.evaluated_at.as_str() > observed_at {
            return result.evaluated_at.as_str().to_owned();
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    panic!("authority clock did not advance");
}

fn seed_intake(path: &Path, receipt: &Receipt, pin: RawDigest) {
    drop(ok(RecipientV1::open_n10_audience(path, "review-full")));
    let data = parse(receipt.canonical_wire_bytes());
    let digest = |field: &str| {
        let Value::Text(value) = self::field(&data[field], "hex") else { panic!("digest") };
        SqlValue::Text(value.to_owned())
    };
    let version = ReleaseVersion::V1;
    let key = format!(r#"{{"audience":"review-full","profile":"syneqis-audience-intake/v1","release_lineage":"n10-t04-release","release_version":"1","subject":{}}}"#,
        std::str::from_utf8(version.subject_bytes()).unwrap());
    let mut database = ok(SqliteSession::open(path));
    ok(database.execute(
        "INSERT INTO intake_intents(intent_id,key_json,envelope_digest,bundle_digest,expected_digest,policy_digest,trust_digest,verifier_release,observed_at,receipt_digest,state) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        &[
            SqlValue::Text(ok(intent_id_for(Audience::Full, version))),
            SqlValue::Blob(key.into_bytes()),
            SqlValue::Text("11".repeat(32)),
            digest("bundle_digest"), digest("expected_set_digest"), digest("policy_digest"), digest("trust_digest"),
            SqlValue::Text("syneqis-d0-verifier-2.4".into()),
            SqlValue::Text(version.clock().into()),
            SqlValue::Text(hex(pin.as_bytes())),
            SqlValue::Text("RECEIVED".into()),
        ],
    ));
}

fn frozen(value: &str) -> FrozenInput<'_> {
    FrozenInput { bytes: value.as_bytes(), sha256: RawDigest::of(value.as_bytes()) }
}

fn parse(raw: &[u8]) -> std::collections::BTreeMap<String, Value> {
    let Value::Object(fields) = ok(WireV1::parse_strict(raw, &Limits::hard())) else { panic!("object") };
    fields
}

fn field<'a>(value: &'a Value, key: &str) -> &'a Value {
    let Value::Object(fields) = value else { panic!("field {key}") };
    &fields[key]
}

fn hex(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|value| format!("{value:02x}")).collect()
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

#[track_caller]
fn assert_value(observed: &Value, expected: Value) {
    let limits = Limits::hard();
    let observed = ok(WireV1::canonical_wire(observed, &limits));
    let expected = ok(WireV1::canonical_wire(&expected, &limits));
    assert_eq!(String::from_utf8_lossy(&observed), String::from_utf8_lossy(&expected));
}

#[test]
fn ordinary_domain_cli_replays_each_safe_profile_and_its_refusal_cases() {
    let dir = Work::new();
    let authority = dir.0.join("authority.sqlite3");
    let inbox = dir.0.join("inbox.sqlite3");
    let history = dir.0.join("history.sqlite3");
    let storage = dir.0.join("assessment.sqlite3");
    let population = dir.0.join("population.json");
    let scope = ok(fixture_scope());
    let receipt_pin = RawDigest::of(FULL_RECEIPT);
    let receipt = ok(Receipt::try_from_wire(FULL_RECEIPT, &Limits::hard()));
    if let Some(admitted) = std::env::var_os("SYNEQIS_I01_TEST_INBOX") {
        std::fs::copy(admitted, &inbox).unwrap();
    } else {
        seed_intake(&inbox, &receipt, receipt_pin);
    }
    let mut service = ok(LocalAuthority::open(&authority));
    ok(service.install_policy(None, DEFINITIONS, &RawDigest::of(DEFINITIONS)));
    let submitter = ok(service.issue_session(&ok(OperatorId::parse("submitter")), 300));
    let reviewer = ok(service.issue_session(&ok(OperatorId::parse("reviewer")), 300));
    let limited = ok(service.issue_session(&ok(OperatorId::parse("limited-reviewer")), 300));
    let mut gov = ok(Governance::open(&history, &authority, &inbox));
    let expiry = ok(Timestamp::try_from_text("2099-12-31T00:00:00.000Z"));
    let case_id = "case-A";
    let submitted = ok(gov.apply(&submitter.secret, &scope, Audience::Full, &Command {
        case_id, command_id: "domain-submit", predecessor: None,
        reason: "Local source cut", action: Action::Register(Intake {
            revision: ReleaseVersion::V1, receipt: &receipt, expected_receipt: receipt_pin, expires_at: &expiry,
        }),
    }));
    let reviewed = ok(gov.apply(&reviewer.secret, &scope, Audience::Full, &Command {
        case_id, command_id: "domain-review", predecessor: Some(submitted.position),
        reason: "Independent fixture review", action: Action::Review(Disposition::SupportedScoped),
    }));
    let latest = ok(gov.history(&reviewer.secret, &scope, Audience::Full, case_id, reviewed.position - 1, 1));
    let cutoff = later_than(&mut gov, &reviewer.secret, &latest[0].evaluated_at);

    let request = |ip, end: &str, members: &str| format!(r#"{{
        "schema":"syneqis-assessment-domain-population/v1","assessment":"frozen-lab","revision":"1",
        "catalogue_edition":"synthetic-edition","integration":"{ip}","scope":{SCOPE},"audience":"review-full",
        "window_start":"{START}","window_end":"{end}","members":[{members}]
    }}"#);
    let member = |subject: &str, facts: &str, roles: &[&str]| {
        let reviewed: Vec<_> = roles.iter().map(|role| format!(r#"{{
            "role":"{role}","case":"{case_id}","position":{},"predicate":"{PREDICATE}","receipt_sha256":"{}"
        }}"#, reviewed.position, hex(receipt_pin.as_bytes()))).collect();
        format!(r#"{{"subject":"{subject}","facts":{facts},"evidence":[{}]}}"#, reviewed.join(","))
    };
    let cli = |verb: &str, raw: &str, secret: &SessionSecret, expected: Option<&str>, pin_override: Option<&str>| {
        std::fs::write(&population, raw).unwrap();
        let pin = hex(RawDigest::of(raw.as_bytes()).as_bytes());
        let mut command = Process::new(env!("CARGO_BIN_EXE_syneqis-assessment"));
        command.arg(verb).args([&storage, &authority, &history, &inbox, &population]).arg(pin_override.unwrap_or(&pin));
        if let Some(expected) = expected {
            command.arg(expected);
        }
        let mut command = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        command.stdin.take().unwrap().write_all(hex(secret.as_bytes()).as_bytes()).unwrap();
        command.wait_with_output().unwrap()
    };

    let posture = r#"{"baseline":{"source":{"id":"signal","version":"1"},"recorded_at":"2001-01-01T00:00:00.000Z","value":4},"current":{"source":{"id":"signal","version":"2"},"recorded_at":"2002-01-01T00:00:00.000Z","value":4},"expected":"STABLE"}"#;
    let risk = r#"{"template":{"id":"outage","version":"1"},"assumptions":{"id":"lab-assumptions","version":"2"},"formula":"local-risk-grid/v1","inherent":{"likelihood":3,"impact":4},"residual":{"likelihood":1,"impact":4},"displayed_inherent":12,"displayed_residual":4}"#;
    let rule = r#"{"obligation":{"id":"lab-retention","version":"1"},"rule":{"revision":{"id":"upper-bound","version":"1"},"operator":"AT_MOST","bound":2},"input_basis":{"id":"synthetic-case","version":"1"},"input":2,"expected":true}"#;
    let exception = r#"{"policy":{"id":"policy","version":"1"},"requested_scope":{"id":"lab","version":"1"},"reviewed_scope":{"id":"lab","version":"1"},"expires_at":"2099-01-01T00:00:00.000Z","declared_disposition":"APPROVED","justification":"Bounded synthetic deviation"}"#;
    let personnel = r#"{"origin":"SYNTHETIC","group":{"id":"lab-cohort","version":"1"},"required_training":{"assignment":{"id":"assignment","version":"2"},"course":{"id":"course","version":"3"}},"observed_training":{"assignment":{"id":"assignment","version":"2"},"course":{"id":"course","version":"3"}},"expires_at":"2099-01-01T00:00:00.000Z","candidates":[{"synthetic_subject":"synthetic-01","status":"ACTIVE"}]}"#;
    let document = r#"{"requirement":{"id":"retention","version":"1"},"required_artifact":{"id":"plan","version":"2"},"observed_artifact":{"id":"plan","version":"2"},"declared_state":"FULFILLED","snoozed_until":null}"#;
    let vendor = r#"{"service":{"id":"service","version":"1"},"expected_supplier":{"id":"supplier","version":"1"},"dependency":{"id":"dependency","version":"1"},"edge_state":"CURRENT","supplier_candidates":[{"id":"supplier","version":"1"}]}"#;
    let lifecycle = r#"{"supplier":{"id":"supplier","version":"1"},"review_due_at":"2005-01-01T00:00:00.000Z","review":{"revision":{"id":"scheduled-review","version":"1"},"scheduled_for":"2005-01-01T00:00:00.000Z","completed_at":"2004-01-01T00:00:00.000Z"},"contract":{"revision":{"id":"contract","version":"2"},"expires_at":"2099-01-01T00:00:00.000Z"},"questionnaire":{"id":"questionnaire","version":"1"},"declared_risk":"MITIGATED","declared_lifecycle":"APPROVED"}"#;
    let change = r#"{"origin":"SYNTHETIC","source_confidence":"CONFIRMED","baseline":{"source":{"id":"supplier-fixture","version":"1"},"supplier":{"id":"supplier","version":"1"},"observed_at":"2001-01-01T00:00:00.000Z","observation":"version-1"},"current":{"source":{"id":"supplier-fixture","version":"2"},"supplier":{"id":"supplier","version":"1"},"observed_at":"2002-01-01T00:00:00.000Z","observation":"version-2"}}"#;

    let profiles: [(&str, &str, &[&str], &str, Vec<(String, &str)>); 9] = [
        ("IP-004", posture, &["baseline", "current"], "STABLE", vec![
            (posture.replace(r#""recorded_at":"2002-01-01T00:00:00.000Z","value":4"#, r#""recorded_at":"2002-01-01T00:00:00.000Z","value":6"#), "DRIFT"),
        ]),
        ("IP-019", risk, &["assumptions", "treatment"], "SCORES_MATCH", vec![
            (risk.replace(r#""residual":{"likelihood":1,"impact":4}"#, r#""residual":null"#), "MISSING_RESIDUAL"),
            (risk.replace(r#""displayed_residual":4"#, r#""displayed_residual":7"#), "SCORE_MISMATCH"),
        ]),
        ("IP-023", rule, &["rule", "expectation"], "PROPERTY_MATCHES", vec![
            (rule.replace(r#""input":2"#, r#""input":3"#), "PROPERTY_FAILED"),
            (rule.replace("AT_MOST", "OTHER_PROPERTY"), "UNSUPPORTED_RULE"),
        ]),
        ("IP-025", exception, &["compensating-control", "risk", "disposition"], "DECLARED_DISPOSITION_LINKED", vec![
            (exception.replace(r#""justification":"Bounded synthetic deviation""#, r#""justification":null"#), "MISSING_JUSTIFICATION"),
            (exception.replace("APPROVED", "REJECTED"), "DECLARED_REJECTED"),
            (exception.replace("2099-", "2000-"), "EXPIRED"),
            (exception.replace(r#""reviewed_scope":{"id":"lab","version":"1"}"#, r#""reviewed_scope":{"id":"foreign","version":"1"}"#), "SCOPE_CHANGED"),
        ]),
        ("IP-027", personnel, &["assignment"], "APPLICABILITY_LINKED", vec![
            (personnel.replace("ACTIVE", "REMOVED"), "REMOVED_SUBJECT"),
            (personnel.replace(r#"[{"synthetic_subject":"synthetic-01","status":"ACTIVE"}]"#, "[]"), "EMPTY_SCOPE"),
            (personnel.replace(r#"[{"synthetic_subject":"synthetic-01","status":"ACTIVE"}]"#, r#"[{"synthetic_subject":"synthetic-01","status":"ACTIVE"},{"synthetic_subject":"synthetic-02","status":"ACTIVE"}]"#), "AMBIGUOUS_IDENTITY"),
        ]),
        ("IP-028", document, &["artifact"], "DECLARED_FULFILLMENT_LINKED", vec![
            (document.replace(r#""observed_artifact":{"id":"plan","version":"2"}"#, r#""observed_artifact":{"id":"plan","version":"1"}"#), "ARTIFACT_REVISION_MISMATCH"),
            (document.replace("FULFILLED", "LINKED"), "DECLARED_LINK_CHECKED"),
            (document.replace("FULFILLED", "SNOOZED").replace(r#""snoozed_until":null"#, r#""snoozed_until":"2099-01-01T00:00:00.000Z""#), "DECLARED_SNOOZED"),
        ]),
        ("IP-029", vendor, &["dependency"], "DEPENDENCY_LINKED", vec![
            (vendor.replace(r#""service":{"id":"service""#, r#""service":{"id":"other-service""#), "DEPENDENCY_LINKED"),
            (vendor.replace("CURRENT", "SUPERSEDED"), "SUPERSEDED_DEPENDENCY"),
            (vendor.replace("CURRENT", "UNKNOWN"), "DEPENDENCY_UNOBSERVED"),
            (vendor.replace(r#"[{"id":"supplier","version":"1"}]"#, r#"[{"id":"supplier","version":"1"},{"id":"other-supplier","version":"1"}]"#), "AMBIGUOUS_SUPPLIER"),
        ]),
        ("IP-030", lifecycle, &["review", "contract", "risk"], "DECLARATIONS_LINKED", vec![
            (lifecycle.replace("2099-", "2009-").replace("APPROVED", "ACTIVE"), "CONTRACT_EXPIRED"),
            (lifecycle.replace(r#""review":{"revision":{"id":"scheduled-review","version":"1"},"scheduled_for":"2005-01-01T00:00:00.000Z","completed_at":"2004-01-01T00:00:00.000Z"}"#, r#""review":null"#), "REVIEW_DUE"),
        ]),
        ("IP-031", change, &["baseline", "current"], "CHANGE_REVIEW_PROPOSED", vec![
            (change.replace("CONFIRMED", "UNCERTAIN"), "SOURCE_UNCERTAIN"),
            (change.replace("version-2", "version-1"), "STABLE"),
        ]),
    ];

    let mut archived = None;
    for (ip, supported, roles, state, controls) in profiles {
        let mut cases = vec![member("case-0", supported, roles)];
        cases.extend(controls.iter().enumerate().map(|(index, (facts, _))| member(&format!("case-{}", index + 1), facts, roles)));
        let raw = request(ip, &cutoff, &cases.join(","));
        let position = |output: &std::process::Output| assert!(output.status.success(), "{ip}: {}", String::from_utf8_lossy(&output.stderr));
        let result = cli("compute-domain", &raw, &reviewer.secret, None, None);
        position(&result);
        let bytes = result.stdout.strip_suffix(b"\n").unwrap();
        let parsed = parse(bytes);
        let Value::Array(rows) = &parsed["members"] else { panic!("expected member rows") };
        assert_eq!(rows.len(), controls.len() + 1);
        assert_value(field(&rows[0], "state"), Value::Text(state.into()));
        for (row, (_, expected)) in rows[1..].iter().zip(&controls) {
            assert_value(field(row, "state"), Value::Text((*expected).into()));
        }
        assert_value(&parsed["native_assessment"], Value::Text("NOT_ASSESSED".into()));
        let pin = hex(RawDigest::of(bytes).as_bytes());
        let repeated = cli("verify-domain", &raw, &reviewer.secret, Some(&pin), None);
        position(&repeated);
        assert_eq!(result.stdout, repeated.stdout);
        if ip == "IP-019" {
            let action = cli("domain-action", &raw, &reviewer.secret, Some(&pin), None);
            position(&action);
            assert_value(&parse(&action.stdout)["assessment_sha256"], Value::Text(pin.clone()));
            assert_eq!(cli("compute-domain", &raw, &limited.secret, None, None).stderr, b"SCOPE\n");
            assert_eq!(cli("compute-domain", &raw, &reviewer.secret, None, Some(&"0".repeat(64))).stderr, b"IDENTITY\n");
            let changed_basis = raw.replace("synthetic-edition", "changed-edition");
            assert_eq!(cli("compute-domain", &changed_basis, &reviewer.secret, None, None).stderr, b"CONFLICT\n");
            let invalid_link = raw.replace(PREDICATE, "substituted-predicate");
            assert_eq!(cli("compute-domain", &invalid_link, &reviewer.secret, None, None).stderr, b"IDENTITY\n");
            archived = Some((raw, pin, result.stdout));
        }
    }
    let empty = cli("compute-domain", &request("IP-027", &cutoff, "").replace(r#""revision":"1""#, r#""revision":"2""#),
                    &reviewer.secret, None, None);
    assert!(empty.status.success(), "{}", String::from_utf8_lossy(&empty.stderr));
    assert_value(&parse(&empty.stdout)["population_count"], Value::Integer(0));
    let challenge = ok(gov.apply(&submitter.secret, &scope, Audience::Full, &Command {
        case_id, command_id: "domain-challenge", predecessor: Some(reviewed.position), reason: "Later changed cut",
        action: Action::Challenge,
    }));
    let latest = ok(gov.history(&reviewer.secret, &scope, Audience::Full, case_id, challenge.position - 1, 1));
    let changed_cut = later_than(&mut gov, &reviewer.secret, &latest[0].evaluated_at);
    let (original, pin, output) = archived.unwrap();
    let verified = cli("verify-domain", &original, &reviewer.secret, Some(&pin), None);
    assert!(verified.status.success());
    assert_eq!(verified.stdout, output);
    let stale = original.replace(&cutoff, &changed_cut);
    assert_eq!(cli("compute-domain", &stale, &reviewer.secret, None, None).stderr, b"INCONSISTENT_CUT\n");

    let mut assessment = ok(Assessment::open(&authority, &history, &inbox));
    let mut prior_writer = ok(SqliteSession::open(&history));
    ok(prior_writer.execute("BEGIN IMMEDIATE", &[]));
    let mut observer = ok(SqliteSession::open_read_only(&authority));
    let count = "SELECT count(*) FROM authority_evaluations";
    let before = ok(observer.execute(count, &[]));
    let (started, waiting) = std::sync::mpsc::channel();
    let (done, completed) = std::sync::mpsc::channel();
    let session = SessionSecret::from_bytes(*reviewer.secret.as_bytes());
    let worker = std::thread::spawn(move || {
        started.send(()).unwrap();
        let result = ok(assessment.compute_domain(&session, frozen(&original)));
        done.send(result.sha256()).unwrap();
    });
    waiting.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
    assert!(matches!(completed.recv_timeout(std::time::Duration::from_millis(300)),
                     Err(std::sync::mpsc::RecvTimeoutError::Timeout)));
    assert_eq!(ok(observer.execute(count, &[])), before);
    ok(prior_writer.execute("COMMIT", &[]));
    assert_eq!(completed.recv_timeout(std::time::Duration::from_secs(5)).unwrap(), ok(RawDigest::from_hex(&pin)));
    worker.join().unwrap();
}
