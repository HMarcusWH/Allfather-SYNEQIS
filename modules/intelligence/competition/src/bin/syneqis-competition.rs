//! A bounded local N12 fixture through the product store and briefing input.
use std::{collections::BTreeMap, path::Path};

use syneqis_competition::{hex, observation_bytes, CaptureInput, CompetitionStore, ObservationResult};
use syneqis_kernel::{ProductScope, RawDigest, SourceSystemId, TenantId, WireRead, WorkspaceId};
use syneqis_wire::{ApiC3938B54D1E7, Fault, FaultCode, Limits, Outcome, Value, WireV1};

fn fault(code: FaultCode) -> Fault {
    Fault { code, locus: None }
}

fn text(value: &str) -> Value {
    Value::Text(value.to_owned())
}

fn scope() -> Outcome<ProductScope> {
    Ok(ProductScope {
        source_system: SourceSystemId::parse("demo")?,
        tenant: TenantId::parse("synthetic")?,
        workspace: Some(WorkspaceId::parse("competition-lab")?),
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

fn fixture(directory: &Path) -> Outcome<Vec<u8>> {
    std::fs::create_dir(directory).map_err(|_| fault(FaultCode::Io))?;
    let scoped = scope()?;
    let path = directory.join("competition.sqlite3");
    let before = capture(&scoped, "01", 10, "Standard plan", None)?;
    let after = capture(&scoped, "02", 30, "Pilot plan", Some(&before.request))?;
    let mut store = CompetitionStore::open(&path, scoped.clone())?;
    let ObservationResult::Recorded(initial) = store.observe(before.input(), None)? else {
        return Err(fault(FaultCode::InvalidTransition));
    };
    if initial.signal.is_some() {
        return Err(fault(FaultCode::InvalidTransition));
    }
    let ObservationResult::Recorded(changed) = store.observe(after.input(), Some(&initial.capture))?
    else {
        return Err(fault(FaultCode::InvalidTransition));
    };
    let signal = changed.signal.ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
    drop(store);
    let mut store = CompetitionStore::open(&path, scoped)?;
    if store.observe(after.input(), Some(&initial.capture))? != ObservationResult::Replayed(changed) {
        return Err(fault(FaultCode::Conflict));
    }
    let briefing = store.briefing(&signal)?.ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
    Ok(briefing.content().to_vec())
}

fn main() {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    if let [flag, directory] = args.as_slice() {
        if flag == "--out" {
            match fixture(Path::new(directory)) {
                Ok(bytes) => {
                    use std::io::Write;
                    if std::io::stdout().write_all(&bytes).is_ok() {
                        println!();
                        return;
                    }
                }
                Err(fault) => eprintln!("Competition fixture failed ({})", fault_tag(&fault.code)),
            }
            std::process::exit(1);
        }
    }
    eprintln!("Usage: syneqis-competition --out NEW_DIRECTORY");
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
