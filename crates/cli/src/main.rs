use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use syneqis_cli::{Api4B5C3ADE17C6, Api4D94DFD25FAA, ApiA10697DE959B, ApiA35A356E7C04};
use syneqis_wire::{ApiB4CD883AE10B, ApiC3938B54D1E7, CliReply, Digest, DigestProfile, Fault, FaultCode, Limits, Outcome, Value, WireV1};

mod export;
mod fixture;
mod review;
mod recipient_review_demo;
mod recipient_correction_demo;
mod recipient_version_demo;
mod recipient_reliance_demo;
mod records;
mod qualification;
mod outreach;
mod access;
mod authority_local;
mod capability_demo;
mod demo_authority;
mod mission_demo;
mod adjudication_demo;
mod adaptation_demo;
mod approval_demo;
mod approval_case;
mod operator_decision;
mod intake_demo;
mod intake_schedule;
mod observe_competition;
mod release_demo;

pub struct CliV1;

pub(crate) fn fault(code: FaultCode) -> Fault {
    Fault { code, locus: None }
}

pub(crate) fn limits() -> Limits {
    Limits::hard()
}

pub(crate) fn flag_values<'a>(args: &'a [String], names: &[&str]) -> Outcome<BTreeMap<&'a str, &'a str>> {
    let mut pairs = args.chunks_exact(2);
    let mut values = BTreeMap::new();
    for pair in pairs.by_ref() {
        let flag = pair[0].as_str();
        let value = pair[1].as_str();
        if !names.contains(&flag) || value.is_empty()
            || (value == "-" && flag != "--trust") || values.insert(flag, value).is_some()
        {
            return Err(fault(FaultCode::BadArguments));
        }
    }
    if !pairs.remainder().is_empty() || values.len() != names.len() {
        return Err(fault(FaultCode::BadArguments));
    }
    Ok(values)
}

pub(crate) fn hex(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(64);
    for &byte in bytes {
        encoded.push(HEX[usize::from(byte >> 4)] as char);
        encoded.push(HEX[usize::from(byte & 15)] as char);
    }
    encoded
}

pub(crate) fn digest_value(digest: &Digest) -> Value {
    let profile = match digest.profile {
        DigestProfile::Wire => "syneqis-wire-v1",
        DigestProfile::Raw => "sha256-raw-v1",
        DigestProfile::NativeCanonical => "b02-native-v1",
        DigestProfile::NativeChain => "b02-chain-v1",
        DigestProfile::JournalOperator => "b02-journal-v1",
        DigestProfile::JournalService => "b02-journal-v2",
        DigestProfile::LedgerGenesis => "b02-m10-genesis-v1",
        DigestProfile::LedgerPayload => "b02-m10-payload-v1",
        DigestProfile::LedgerChain => "b02-m10-chain-v1",
    };
    Value::Object(BTreeMap::from([
        ("algorithm".to_owned(), Value::Text("sha256".to_owned())),
        ("profile".to_owned(), Value::Text(profile.to_owned())),
        ("hex".to_owned(), Value::Text(hex(&digest.sha256))),
    ]))
}

pub(crate) fn success(value: Value) -> Outcome<CliReply> {
    let bytes = WireV1::canonical_wire(&value, &limits())?;
    if bytes.len() as u64 >= limits().object_bytes {
        return Err(fault(FaultCode::Limit));
    }
    Ok(CliReply { exit_code: 0, stdout_json: Some(bytes), diagnostic_code: None })
}

pub(crate) fn reply(result: Outcome<CliReply>) -> Outcome<CliReply> {
    let error = match result {
        Ok(reply) => return Ok(reply),
        Err(error) => error,
    };
    let (exit_code, name) = match error.code {
        FaultCode::Encoding => (20, "ENCODING"),
        FaultCode::Duplicate => (20, "DUPLICATE"),
        FaultCode::OutOfRange => (20, "OUT_OF_RANGE"),
        FaultCode::Limit => (20, "LIMIT"),
        FaultCode::Unsupported => (20, "UNSUPPORTED"),
        FaultCode::Shape => (20, "SHAPE"),
        FaultCode::Scope => (20, "SCOPE"),
        FaultCode::Identity => (20, "IDENTITY"),
        FaultCode::Conflict => (20, "CONFLICT"),
        FaultCode::InvalidTransition => (20, "INVALID_TRANSITION"),
        FaultCode::Storage => (30, "STORAGE"),
        FaultCode::Io => (30, "IO"),
        FaultCode::Busy => (30, "BUSY"),
        FaultCode::MissingPrerequisite => (20, "MISSING_PREREQUISITE"),
        FaultCode::InvalidPath => (20, "INVALID_PATH"),
        FaultCode::InconsistentCut => (20, "INCONSISTENT_CUT"),
        FaultCode::BadArguments => (64, "BAD_ARGUMENTS"),
    };
    Ok(CliReply { exit_code, stdout_json: None, diagnostic_code: Some(WireV1::parse_id(name)?) })
}

fn path_fact(path: &Path) -> Outcome<(PathBuf, Option<(u64, u64)>, bool)> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || (!metadata.is_file() && !metadata.is_dir()) {
                return Err(fault(FaultCode::InvalidPath));
            }
            let canonical = fs::canonicalize(path).map_err(|_| fault(FaultCode::Io))?;
            Ok((canonical, Some((metadata.dev(), metadata.ino())), metadata.is_dir()))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let name = path.file_name().ok_or_else(|| fault(FaultCode::InvalidPath))?;
            let parent = path.parent().filter(|value| !value.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
            let canonical = fs::canonicalize(parent).map_err(|_| fault(FaultCode::Io))?.join(name);
            Ok((canonical, None, false))
        }
        Err(_) => Err(fault(FaultCode::Io)),
    }
}

fn database_sidecars(path: &Path) -> [PathBuf; 3] {
    ["-wal", "-shm", "-journal"].map(|suffix| {
        let mut name = path.as_os_str().to_os_string();
        name.push(suffix);
        PathBuf::from(name)
    })
}

pub(crate) fn distinct_paths(paths: &[&Path]) -> Outcome<()> {
    let mut seen: Vec<(PathBuf, Option<(u64, u64)>, bool)> = Vec::new();
    for path in paths {
        let (resolved, identity, directory) = path_fact(path)?;
        if seen.iter().any(|(prior, prior_identity, prior_dir)| {
            *prior == resolved || (identity.is_some() && *prior_identity == identity)
                || (*prior_dir && resolved.starts_with(prior)) || (directory && prior.starts_with(&resolved))
        }) {
            return Err(fault(FaultCode::InvalidPath));
        }
        seen.push((resolved, identity, directory));
    }
    Ok(())
}

pub(crate) fn read_input(path: &Path, cap: u64) -> Outcome<Vec<u8>> {
    const O_NOFOLLOW: i32 = 0o400000;
    const O_NONBLOCK: i32 = 0o4000;
    let original = fs::symlink_metadata(path).map_err(|_| fault(FaultCode::Io))?;
    if !original.is_file() || original.file_type().is_symlink() {
        return Err(fault(FaultCode::InvalidPath));
    }
    let max = cap.min(limits().object_bytes);
    if original.len() > max {
        return Err(fault(FaultCode::Limit));
    }
    let mut input = OpenOptions::new().read(true).custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path).map_err(|_| fault(FaultCode::Io))?;
    let opened = input.metadata().map_err(|_| fault(FaultCode::Io))?;
    if !opened.is_file() || (opened.dev(), opened.ino()) != (original.dev(), original.ino()) {
        return Err(fault(FaultCode::InvalidPath));
    }
    let mut bytes = Vec::new();
    (&mut input).take(max + 1).read_to_end(&mut bytes).map_err(|_| fault(FaultCode::Io))?;
    if bytes.len() as u64 > max {
        return Err(fault(FaultCode::Limit));
    }
    let closed = input.metadata().map_err(|_| fault(FaultCode::Io))?;
    if (opened.len(), opened.mtime(), opened.mtime_nsec(), opened.ctime(), opened.ctime_nsec())
        != (closed.len(), closed.mtime(), closed.mtime_nsec(), closed.ctime(), closed.ctime_nsec())
        || closed.len() != bytes.len() as u64
    {
        return Err(fault(FaultCode::InconsistentCut));
    }
    Ok(bytes)
}

impl ApiA35A356E7C04 for CliV1 {
    fn run(argv: &[String]) -> Outcome<CliReply> {
        let result = match argv.split_first().map(|(verb, args)| (verb.as_str(), args)) {
            Some(("intake-demo", args)) => intake_demo::run(args),
            Some(("intake-schedule", args)) => intake_schedule::run(args),
            Some(("observe-competition", args)) => observe_competition::run(args),
            Some(("release-demo", args)) => release_demo::run(args),
            Some(("release-version-demo", args)) => release_demo::run_versioned(args),
            Some(("briefing-release-demo", args)) => release_demo::run_briefing(args),
            Some(("approval-demo", args)) => approval_demo::run(args),
            Some(("approval-case", args)) => approval_case::run(args),
            Some(("approval-queue", args)) => approval_case::queue(args),
            Some(("operator-decision", args)) => operator_decision::run(args),
            Some(("approval-pending-demo", args)) => approval_demo::pending(args),
            Some(("adjudication-demo", args)) => adjudication_demo::run(args),
            Some(("adaptation-demo", args)) => adaptation_demo::run(args),
            Some(("mission-demo", args)) => mission_demo::run(args),
            Some(("capability-demo", args)) => capability_demo::run(args),
            Some(("inspect-access", args)) => access::inspect(args),
            Some(("authority-local", args)) => authority_local::run(args),
            Some(("record-import", args)) => records::import(args),
            Some(("record-inspect", args)) => records::inspect(args),
            Some(("record-inspect-batch", args)) => records::inspect_batch(args),
            Some(("record-checkpoint", args)) => records::checkpoint(args),
            Some(("record-restore", args)) => records::restore(args),
            Some(("qualify-prospect", args)) => qualification::qualify(args),
            Some(("prepare-outreach", args)) => outreach::prepare(args),
            Some(("fixture-prepare", args)) => fixture::prepare(args),
            Some(("fixture", args)) => Self::run_fixture(args),
            Some(("fixture-correct-t04", args)) => fixture::correct_t04(args),
            Some(("export", args)) => Self::run_export(args),
            Some(("review", args)) => Self::run_review(args),
            Some(("n10-intake", args)) => review::n10_intake(args),
            Some(("n10-intake-v2", args)) => review::n10_intake_v2(args),
            Some(("n10-local-ack", args)) => review::n10_local_ack(args),
            Some(("n10-local-ack-v2", args)) => review::n10_local_ack_v2(args),
            Some(("n10-handoff-status", args)) => review::n10_handoff_status(args),
            Some(("n10-review-demo", args)) => recipient_review_demo::run(args),
            Some(("n10-correction-demo", args)) => recipient_correction_demo::run(args),
            Some(("n10-versioned-recipient-demo", args)) => recipient_version_demo::run(args),
            Some(("n10-reliance-inspect", args)) => recipient_reliance_demo::inspect(args),
            Some(("n10-reliance-demo", args)) => recipient_reliance_demo::run(args),
            _ => Err(fault(FaultCode::BadArguments)),
        };
        reply(result)
    }
}

fn main() -> ExitCode {
    let args = std::env::args_os().skip(1).map(|arg| arg.into_string()).collect::<Result<Vec<_>, _>>();
    let result = match args {
        Ok(args) => CliV1::run(&args),
        Err(_) => reply(Err(fault(FaultCode::BadArguments))),
    };
    let Ok(result) = result else {
        let _ = io::stderr().write_all(b"IO\n");
        return ExitCode::from(30);
    };
    if let Some(output) = result.stdout_json {
        let mut stdout = io::stdout().lock();
        if stdout.write_all(&output).and_then(|_| stdout.write_all(b"\n")).is_err() {
            let _ = io::stderr().write_all(b"IO\n");
            return ExitCode::from(30);
        }
    }
    if let Some(code) = result.diagnostic_code {
        let mut stderr = io::stderr().lock();
        let _ = stderr.write_all(code.as_str().as_bytes()).and_then(|_| stderr.write_all(b"\n"));
    }
    ExitCode::from(result.exit_code)
}
