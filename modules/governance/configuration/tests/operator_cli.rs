use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use syneqis_identity::local::LocalAuthority;
use syneqis_kernel::{OperatorId, RawDigest};

const STAGE: &str = r#"{
    "schema":"syneqis-configuration-command/v1", "operation":"stage",
    "scope":{"source_system":"demo","tenant":"north","workspace":"lab"},
    "details":{"slot":"briefing","version":"v1","modality":"services",
    "content":{"configuration":"{}","prompt":["Assess ","the evidence."],"provider":"{\"backend\":\"fixture\",\"model\":\"local\"}","schema":"{}"},
    "pins":{"configuration":"CONFIG","prompt":"PROMPT","provider":"PROVIDER","schema":"CONFIG"}}
}"#;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn pin(content: &[u8]) -> String { hex(RawDigest::of(content).as_bytes()) }

fn command(db: &Path, input: &Path, digest: &str, token: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_syneqis-configuration"))
        .arg("execute").arg(db).arg(input).arg(digest).arg("--session-stdin")
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
        .spawn().expect("installed command");
    child.stdin.take().expect("credential pipe").write_all(token.as_bytes()).expect("write fixture token");
    child.wait_with_output().expect("command result")
}

#[test]
fn owner_stages_pinned_command_and_credential_or_digest_substitution_refuses() {
    let id = OperatorId::new_v4().expect("test identity");
    let root = std::env::temp_dir().join(format!("syneqis-configuration-{}", id.as_str()));
    std::fs::create_dir(&root).expect("fixture directory");
    let db = root.join("authority.sqlite3");
    let input = root.join("command.json");
    let stage = STAGE.replace("CONFIG", &pin(b"{}"))
        .replace("PROMPT", &pin(b"Assess the evidence."))
        .replace("PROVIDER", &pin(br#"{"backend":"fixture","model":"local"}"#));
    std::fs::write(&input, &stage).expect("command file");
    let expected = pin(stage.as_bytes());
    let mut authority = LocalAuthority::open(&db).unwrap_or_else(|_| panic!("open authority"));
    let policy = include_str!("../../../authority/identity/tests/fixtures/evidence_read.json")
        .replace("syneqis-m02-evidence-read/v1", "syneqis-m02-local-policy/v1")
        .replace("  \"observed_at\": \"2030-01-01T12:00:00.000Z\",\n", "")
        .replace("2030-01-01T12:00:00.000Z", "2000-01-01T00:00:00.000Z")
        .replace("2030-01-01T13:00:00.000Z", "9999-12-31T23:59:59.999Z")
        .replace("evidence.read", "adaptation.stage");
    authority.install_policy(None, policy.as_bytes(), &RawDigest::of(policy.as_bytes()))
        .unwrap_or_else(|_| panic!("install policy"));
    let operator = OperatorId::parse("auditor").unwrap_or_else(|_| panic!("test operator"));
    let issued = authority.issue_session(&operator, 300).unwrap_or_else(|_| panic!("owner session"));
    drop(authority);

    let unauthenticated = command(&db, &input, &expected, &"00".repeat(32));
    assert_eq!(unauthenticated.status.code(), Some(10));
    assert!(String::from_utf8_lossy(&unauthenticated.stdout).contains("AUTHENTICATION_FAILED"));
    let token = hex(issued.secret.as_bytes());
    let changed = command(&db, &input, &"ab".repeat(32), &token);
    assert_eq!(changed.status.code(), Some(20));
    assert!(changed.stdout.is_empty());
    let allowed = command(&db, &input, &expected, &(token.clone() + "\n"));
    assert!(allowed.status.success());
    assert!(String::from_utf8_lossy(&allowed.stdout).contains("\"reason\":\"STAGED\""));
    let retry = command(&db, &input, &expected, &token);
    assert!(retry.status.success());
    assert!(String::from_utf8_lossy(&retry.stdout).contains("ALREADY_STAGED"));
    assert!(!String::from_utf8_lossy(&allowed.stdout).contains(&token));
    std::fs::remove_dir_all(root).expect("fixture cleanup");
}
