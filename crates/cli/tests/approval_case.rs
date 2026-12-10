use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use syneqis_identity::local::LocalAuthority;
use syneqis_kernel::OperatorId;
use syneqis_wire::{ApiC3938B54D1E7, Limits, Outcome, Value, WireV1};

const CLI: &str = env!("CARGO_BIN_EXE_syneqis-cli");

struct Fixture {
    directory: PathBuf,
    database: PathBuf,
    case: BTreeMap<String, Value>,
}

impl Fixture {
    fn new() -> Self {
        let clock = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let directory = std::env::temp_dir().join(format!("syneqis-approval-{}-{clock}", std::process::id()));
        let mut output = body(
            Command::new(CLI).arg("approval-pending-demo").arg("--out").arg(&directory).output().unwrap(),
            0,
        );
        let mut cases = object(output.remove("cases").unwrap());
        let case = object(cases.remove("pending-a").unwrap());
        let database = directory.join(string(&case, "database"));
        Self { directory, database, case }
    }

    fn session(&self, actor: &str) -> String {
        let mut store = checked(LocalAuthority::open(&self.database));
        let session = checked(store.issue_session(&checked(OperatorId::parse(actor)), 300));
        session.secret.as_bytes().iter().map(|b| format!("{b:02x}")).collect()
    }

    fn request(&self, session: &str, operation: &str) -> BTreeMap<String, Value> {
        let mut input = BTreeMap::new();
        for field in ["proposal_id", "proposal_sha256", "verdict_sha256", "action_sha256", "request_sha256"] {
            input.insert(field.to_owned(), text(string(&self.case, field)));
        }
        let Value::Object(scope) = &self.case["scope"] else { panic!("scope") };
        input.insert("scope".into(), Value::Object(
            ["source_system", "tenant", "workspace"].into_iter().map(|k| (k.to_owned(), text(string(scope, k)))).collect()
        ));
        input.insert("schema".into(), text("syneqis-approval-case/v1"));
        input.insert("session".into(), text(session));
        input.insert("operation".into(), text(operation));
        input
    }

    fn call(&self, input: BTreeMap<String, Value>, code: i32) -> BTreeMap<String, Value> {
        let mut child = Command::new(CLI)
            .arg("approval-case").arg("--db").arg(&self.database)
            .arg("--action").arg(self.directory.join(string(&self.case, "action")))
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
            .spawn().unwrap();
        let payload = checked(WireV1::canonical_wire(&Value::Object(input), &Limits::hard()));
        child.stdin.take().unwrap().write_all(&payload).unwrap();
        body(child.wait_with_output().unwrap(), code)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

fn object(value: Value) -> BTreeMap<String, Value> {
    let Value::Object(map) = value else { panic!("object") };
    map
}

fn text(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn checked<T>(result: Outcome<T>) -> T {
    result.unwrap_or_else(|_| panic!("native setup or wire operation failed"))
}

fn string<'a>(map: &'a BTreeMap<String, Value>, key: &str) -> &'a str {
    let Value::Text(s) = &map[key] else { panic!("string {key}") };
    s
}

fn body(output: Output, code: i32) -> BTreeMap<String, Value> {
    assert_eq!(
        output.status.code(), Some(code),
        "stdout={} stderr={}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr)
    );
    object(checked(WireV1::parse_strict(&output.stdout, &Limits::hard())))
}

#[test]
fn endpoint_requires_an_independent_current_actor_and_exact_native_pins() {
    let fixture = Fixture::new();
    let human = fixture.session("human");
    let requester = fixture.session("producer");
    let independent = fixture.call(fixture.request(&requester, "INSPECT"), 20);
    assert_eq!(string(&independent, "reason"), "APPROVER_NOT_INDEPENDENT");
    let mut wrong_scope = fixture.request(&human, "INSPECT");
    let Some(Value::Object(scope)) = wrong_scope.get_mut("scope") else { panic!("scope") };
    scope.insert("workspace".into(), text("wrong-lab"));
    let refusal = fixture.call(wrong_scope, 20);
    assert!(matches!(refusal["case"], Value::Null));

    let mut wrong_action = fixture.request(&human, "INSPECT");
    wrong_action.insert("action_sha256".into(), text(&"00".repeat(32)));
    assert_eq!(string(&fixture.call(wrong_action, 20), "reason"), "ACTION_PIN_MISMATCH");
    let mut wrong_request = fixture.request(&human, "INSPECT");
    wrong_request.insert("request_sha256".into(), text(&"00".repeat(32)));
    assert_eq!(string(&fixture.call(wrong_request, 20), "reason"), "APPROVAL_REQUEST_PIN_MISMATCH");

    let mut observed = fixture.call(fixture.request(&human, "INSPECT"), 0);
    assert_eq!(string(&observed, "reason"), "OBSERVED");
    let pending = object(observed.remove("case").unwrap());
    assert_eq!(string(&pending, "state"), "APPROVAL_REQUESTED");
    let basis = string(&pending, "request_entry_sha256");

    let decide = |operation: &str, pin: &str, exit| {
        let mut packet = fixture.request(&human, operation);
        packet.insert("request_entry_sha256".into(), text(pin));
        fixture.call(packet, exit)
    };
    assert_eq!(string(&decide("APPROVE", &"ff".repeat(32), 20), "reason"), "APPROVAL_REQUEST_ENTRY_PIN_MISMATCH");
    let mut approved = decide("APPROVE", basis, 0);
    assert_eq!(string(&approved, "reason"), "APPROVED");
    let mut recorded = object(approved.remove("case").unwrap());
    let receipt_pin = string(&recorded, "entry_sha256").to_owned();
    let entry = object(recorded.remove("entry").unwrap());
    assert_eq!(string(&entry, "actor"), "human");
    assert_eq!(string(&entry, "request_sha256"), string(&fixture.case, "request_sha256"));
    assert!(matches!(entry["effect_sha256"], Value::Null));

    let mut retry = decide("APPROVE", basis, 0);
    assert_eq!(string(&retry, "reason"), "ALREADY_RECORDED");
    assert_eq!(string(&object(retry.remove("case").unwrap()), "entry_sha256"), receipt_pin);
    assert_eq!(string(&decide("DENY", basis, 20), "reason"), "APPROVAL_CASE_MOVED");
}
