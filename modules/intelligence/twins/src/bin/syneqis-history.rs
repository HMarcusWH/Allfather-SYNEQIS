use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use syneqis_history::{canonical, fault, Capture, Window};
use syneqis_kernel::{ProductScope, RawDigest, SourceSystemId, TenantId, WorkspaceId};
use syneqis_storage::records::RecordStore;
use syneqis_wire::{FaultCode, Outcome, Value};

const USAGE: &str = "syneqis-history checkpoint DATABASE SOURCE TENANT WORKSPACE THROUGH\n\
                     syneqis-history rollup DATABASE SOURCE TENANT WORKSPACE THROUGH PREFIX_SHA256 START_UTC END_UTC\n\
                     syneqis-history twins DATABASE SOURCE TENANT WORKSPACE THROUGH PREFIX_SHA256 START_UTC END_UTC\n\
                     syneqis-history resolve DATABASE SOURCE TENANT WORKSPACE THROUGH PREFIX_SHA256 START_UTC END_UTC LABEL [KEY]";

fn capture(db: &str, source: &str, tenant: &str, workspace: &str, through: &str) -> Outcome<Capture> {
    let scope = ProductScope {
        source_system: SourceSystemId::parse(source)?,
        tenant: TenantId::parse(tenant)?,
        workspace: Some(WorkspaceId::parse(workspace)?),
    };
    let through = through.parse().map_err(|_| fault(FaultCode::BadArguments))?;
    let mut store = RecordStore::open_existing(Path::new(db))?;
    Capture::read(&mut store, scope, through)
}

fn run(args: &[String]) -> Outcome<Value> {
    match args {
        [command, db, source, tenant, workspace, through] if command == "checkpoint" => {
            capture(db, source, tenant, workspace, through)?.checkpoint()
        }
        [command, db, source, tenant, workspace, through, expected, start, end]
            if command == "rollup" || command == "twins" =>
        {
            let expected = RawDigest::from_hex(expected)?;
            let window = Window::parse(start, end)?;
            let snapshot = capture(db, source, tenant, workspace, through)?.reconstruct(expected, window)?;
            if command == "rollup" { snapshot.rollup() } else { syneqis_twins::project(&snapshot) }
        }
        [command, db, source, tenant, workspace, through, expected, start, end, label, keys @ ..]
            if command == "resolve" && keys.len() <= 1 =>
        {
            let expected = RawDigest::from_hex(expected)?;
            let window = Window::parse(start, end)?;
            let snapshot = capture(db, source, tenant, workspace, through)?.reconstruct(expected, window)?;
            syneqis_twins::resolve(&snapshot, label, keys.first().map(String::as_str))
        }
        _ => Err(fault(FaultCode::BadArguments)),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if matches!(args.as_slice(), [flag] if flag == "--help") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    match run(&args).and_then(|report| canonical(&report)) {
        Ok(bytes) => {
            let mut out = io::stdout().lock();
            if out.write_all(&bytes).and_then(|_| out.write_all(b"\n")).is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(error) => {
            let reason = match error.code {
                FaultCode::BadArguments => "invalid arguments or window",
                FaultCode::Scope => "scope mismatch",
                FaultCode::Identity => "prefix digest mismatch",
                FaultCode::Limit => "history bound exceeded",
                FaultCode::MissingPrerequisite => "record store or prefix missing",
                FaultCode::InvalidTransition => "invalid revision predecessor",
                _ => "invalid input or inaccessible record store",
            };
            eprintln!("History refused ({reason}).");
            ExitCode::FAILURE
        }
    }
}
