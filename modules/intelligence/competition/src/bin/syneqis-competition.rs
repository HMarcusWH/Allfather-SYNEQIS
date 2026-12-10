//! A bounded local N12 fixture through the product store and briefing input.
use std::{collections::BTreeMap, io::Read, path::Path, process::Command};

use syneqis_competition::{hex, observation_bytes, CaptureInput, CompetitionStore, ObservationResult};
use syneqis_kernel::{ProductScope, RawDigest, SourceSystemId, TenantId, WireRead, WorkspaceId};
use syneqis_wire::{ApiC3938B54D1E7, Fault, FaultCode, Limits, Outcome, Value, WireV1};

fn fault(code: FaultCode) -> Fault {
    Fault { code, locus: None }
}

fn text(value: &str) -> Value {
    Value::Text(value.to_owned())
}

fn scope(workspace: &str) -> Outcome<ProductScope> {
    Ok(ProductScope {
        source_system: SourceSystemId::parse("demo")?,
        tenant: TenantId::parse("synthetic")?,
        workspace: Some(WorkspaceId::parse(workspace)?),
    })
}

struct Capture {
    bytes: Vec<u8>,
    digest: RawDigest,
    request: RawDigest,
    payload: Vec<u8>,
}

impl Capture {
    fn input(&self) -> CaptureInput<'_> {
        CaptureInput { receipt: &self.bytes, expected_capture: &self.digest, payload: &self.payload }
    }
}

fn capture(
    scope: &ProductScope,
    version: &str,
    source_position: i64,
    offering: &str,
    previous: Option<&RawDigest>,
) -> Outcome<Capture> {
    let payload = observation_bytes(
        "example-competitor",
        &BTreeMap::from([("offering".into(), offering.into())]),
    )?;
    let source = scope.record_ref("EVIDENCE", "comparison-feed", version, &Limits::hard())?;
    let request = RawDigest::of(format!("competition fixture request {version}").as_bytes());
    let capture_at = "2026-12-10T18:00:00.000Z";
    let fields = [
        ("schema", text("syneqis-synthetic-intake-capture/v1")),
        ("route", text("M15_SYNTHETIC_EVIDENCE")),
        ("source_system", text(scope.source_system.as_str())),
        ("tenant", text(scope.tenant.as_str())),
        ("workspace", text(scope.workspace.as_ref().ok_or_else(|| fault(FaultCode::Scope))?.as_str())),
        ("request_sha256", text(&hex(&request))),
        ("action_sha256", text(&hex(&RawDigest::of(format!("approved fixture {version}").as_bytes())))),
        ("owner", text("local-observer")),
        ("position", Value::Integer(source_position + 5)),
        ("source_position", Value::Integer(source_position)),
        ("source", WireV1::parse_strict(source.canonical_wire_bytes(), &Limits::hard())?),
        ("source_sha256", text(&hex(&RawDigest::of(&payload)))),
        ("captured_at", text(capture_at)),
        ("due_at", text(capture_at)),
        ("supersedes_request_sha256", previous.map_or(Value::Null, |pin| text(&hex(pin)))),
    ].into_iter().map(|(key, value)| (key.to_owned(), value)).collect();
    let bytes = WireV1::canonical_wire(&Value::Object(fields), &Limits::hard())?;
    Ok(Capture { digest: RawDigest::of(&bytes), bytes, request, payload })
}

fn fixture(directory: &Path, workspace: &str) -> Outcome<Vec<u8>> {
    let scoped = scope(workspace)?;
    std::fs::create_dir(directory).map_err(|_| fault(FaultCode::Io))?;
    let before = capture(&scoped, "01", 10, "Standard plan", None)?;
    let after = capture(&scoped, "02", 30, "Pilot plan", Some(&before.request))?;
    accept_pair(directory, scoped, before.input(), after.input())
}

fn accept_pair(
    directory: &Path,
    scoped: ProductScope,
    before: CaptureInput<'_>,
    after: CaptureInput<'_>,
) -> Outcome<Vec<u8>> {
    let path = directory.join("competition.sqlite3");
    let mut store = CompetitionStore::open(&path, scoped.clone())?;
    let ObservationResult::Recorded(initial) = store.observe(before, None)? else {
        return Err(fault(FaultCode::InvalidTransition));
    };
    if initial.signal.is_some() {
        return Err(fault(FaultCode::InvalidTransition));
    }
    let ObservationResult::Recorded(changed) = store.observe(after, Some(&initial.capture))?
    else {
        return Err(fault(FaultCode::InvalidTransition));
    };
    let signal = changed.signal.ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
    drop(store);
    let mut store = CompetitionStore::open(&path, scoped)?;
    if store.observe(after, Some(&initial.capture))? != ObservationResult::Replayed(changed) {
        return Err(fault(FaultCode::Conflict));
    }
    let briefing = store.briefing(&signal)?.ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
    Ok(briefing.content().to_vec())
}

fn pinned_capture(
    directory: &Path,
    name: &str,
    report: &BTreeMap<String, Value>,
    submitted_source: Vec<u8>,
) -> Outcome<Capture> {
    let Some(Value::Object(record)) = report.get(name) else {
        return Err(fault(FaultCode::Shape));
    };
    let (Some(Value::Text(capture_pin)), Some(Value::Text(payload_pin))) =
        (record.get("capture_sha256"), record.get("source_sha256"))
    else {
        return Err(fault(FaultCode::Shape));
    };
    let digest = RawDigest::from_hex(capture_pin)?;
    let bytes = read_bounded(&directory.join(format!("{name}-receipt.json")))?;
    let payload = read_bounded(&directory.join(format!("{name}-source.bin")))?;
    if payload != submitted_source || RawDigest::of(&payload) != RawDigest::from_hex(payload_pin)?
        || RawDigest::of(&bytes) != digest
    {
        return Err(fault(FaultCode::Conflict));
    }
    let Value::Object(receipt) = WireV1::parse_strict(&bytes, &Limits::hard())? else {
        return Err(fault(FaultCode::Shape));
    };
    let Some(Value::Text(request)) = receipt.get("request_sha256") else {
        return Err(fault(FaultCode::Shape));
    };
    Ok(Capture { bytes, payload, digest, request: RawDigest::from_hex(request)? })
}

fn read_bounded(path: &Path) -> Outcome<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(16_385).read_to_end(&mut bytes))
        .map_err(|_| fault(FaultCode::Io))?;
    if bytes.len() > 16_384 {
        return Err(fault(FaultCode::Limit));
    }
    Ok(bytes)
}

fn native_fixture(directory: &Path) -> Outcome<Vec<u8>> {
    let binary = std::env::current_exe().map_err(|_| fault(FaultCode::Io))?
        .with_file_name("syneqis-cli");
    let scoped = scope("council-lab")?;
    std::fs::create_dir(directory).map_err(|_| fault(FaultCode::Io))?;
    let original = observation_bytes(
        "example-competitor", &BTreeMap::from([("offering".into(), "Standard plan".into())]),
    )?;
    let corrected = observation_bytes(
        "example-competitor", &BTreeMap::from([("offering".into(), "Pilot plan".into())]),
    )?;
    let original_path = directory.join("original.json");
    let corrected_path = directory.join("corrected.json");
    std::fs::write(&original_path, &original).map_err(|_| fault(FaultCode::Io))?;
    std::fs::write(&corrected_path, &corrected).map_err(|_| fault(FaultCode::Io))?;
    let captures = directory.join("native-captures");
    let result = Command::new(binary).env_clear()
        .args(["intake-demo", "--native-capture-pair"])
        .arg(&corrected_path).arg(hex(&RawDigest::of(&corrected)))
        .arg("--out").arg(&captures)
        .arg("--evidence").arg(&original_path)
        .arg("--evidence-sha256").arg(hex(&RawDigest::of(&original)))
        .output().map_err(|_| fault(FaultCode::Io))?;
    if !result.status.success() || result.stdout.len() > 16_384 {
        return Err(fault(FaultCode::MissingPrerequisite));
    }
    let body = result.stdout.strip_suffix(b"\n").unwrap_or(&result.stdout);
    let Value::Object(report) = WireV1::parse_strict(body, &Limits::hard())? else {
        return Err(fault(FaultCode::Shape));
    };
    if !matches!(report.get("mode"), Some(Value::Text(mode)) if mode == "LOCAL_NATIVE_CAPTURE_PAIR") {
        return Err(fault(FaultCode::Shape));
    }
    let before = pinned_capture(&captures, "before", &report, original)?;
    let after = pinned_capture(&captures, "after", &report, corrected)?;
    accept_pair(directory, scoped, before.input(), after.input())
}

fn main() {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    let selected = match args.as_slice() {
        [flag, directory] if flag == "--out" => Some((directory, Some("competition-lab"))),
        [flag, directory, mode] if flag == "--out" && mode == "--native" => Some((directory, None)),
        [flag, directory, scope_flag, workspace] if flag == "--out" && scope_flag == "--workspace" =>
            workspace.to_str().map(|name| (directory, Some(name))),
        _ => None,
    };
    if let Some((directory, workspace)) = selected {
        let directory = Path::new(directory);
        let result = match workspace {
            Some(workspace) => fixture(directory, workspace),
            None => native_fixture(directory),
        };
        match result {
            Ok(bytes) => {
                use std::io::Write;
                let mut output = std::io::stdout().lock();
                if output.write_all(&bytes).and_then(|_| output.write_all(b"\n")).is_ok() {
                    return;
                }
            }
            Err(fault) => eprintln!("Competition fixture failed ({})", fault_tag(&fault.code)),
        }
        std::process::exit(1);
    }
    eprintln!("Usage: syneqis-competition --out NEW_DIRECTORY [--native | --workspace ID]");
    std::process::exit(2);
}

fn fault_tag(code: &FaultCode) -> &'static str {
    match code {
        FaultCode::Io => "IO",
        FaultCode::Conflict => "CONFLICT",
        FaultCode::MissingPrerequisite => "MISSING_PREREQUISITE",
        _ => "INVALID",
    }
}

#[cfg(test)]
#[path = "fixture_tests/mod.rs"]
mod tests;
