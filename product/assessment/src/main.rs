#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::ExitCode;

use syneqis_assessment::{Assessment, FrozenInput};
use syneqis_identity::local::SessionSecret;
use syneqis_kernel::RawDigest;
use syneqis_storage::records::RecordStore;
use syneqis_wire::{Fault, FaultCode, Limits, Outcome};

fn main() -> ExitCode {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    let result = match args.split_first() {
        Some((command, inputs)) if command == "compute" => run(inputs, false),
        Some((command, inputs)) if command == "verify" => run(inputs, true),
        Some((command, inputs)) if command == "compute-domain" => run_domain(inputs, DomainOp::Compute),
        Some((command, inputs)) if command == "verify-domain" => run_domain(inputs, DomainOp::Verify),
        Some((command, inputs)) if command == "domain-action" => run_domain(inputs, DomainOp::Action),
        Some((command, inputs)) if command == "observe-domain-decision" => run_domain(inputs, DomainOp::Observe),
        _ => Err(fault(FaultCode::BadArguments)),
    };
    match result {
        Ok(bytes) => {
            if io::stdout().write_all(&bytes).is_err() || io::stdout().write_all(b"\n").is_err() {
                ExitCode::from(20)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(error) => {
            eprintln!("{}", fault_name(error.code));
            ExitCode::from(20)
        }
    }
}

fn run(inputs: &[std::ffi::OsString], verify: bool) -> Outcome<Vec<u8>> {
    let expected = if verify {
        Some(read_pin(inputs.last().ok_or_else(|| fault(FaultCode::BadArguments))?)?)
    } else {
        None
    };
    let mandatory = if verify {
        &inputs[..inputs.len() - 1]
    } else {
        inputs
    };
    let [assessment, authority, governance, inbox, population, population_pin, report, report_pin] =
        mandatory
    else {
        return Err(fault(FaultCode::BadArguments));
    };
    let secret = read_secret()?;
    let pop = load(Path::new(population))?;
    let reports = load(Path::new(report))?;
    let receipt = Assessment::open(Path::new(authority), Path::new(governance), Path::new(inbox))?
        .compute(
            &secret,
            FrozenInput { bytes: &pop, sha256: read_pin(population_pin)? },
            FrozenInput { bytes: &reports, sha256: read_pin(report_pin)? },
        )?;
    match expected {
        Some(pin) => {
            let mut store = RecordStore::open_existing(Path::new(assessment))?;
            receipt.verify(&mut store, pin)?;
        }
        None => {
            let mut store = RecordStore::open(Path::new(assessment))?;
            receipt.retain(&mut store)?;
        }
    }
    Ok(receipt.as_bytes().to_vec())
}

enum DomainOp {
    Compute,
    Verify,
    Action,
    Observe,
}

fn run_domain(inputs: &[std::ffi::OsString], mode: DomainOp) -> Outcome<Vec<u8>> {
    let [assessment, authority, governance, inbox, population, population_pin, arguments @ ..] = inputs else {
        return Err(fault(FaultCode::BadArguments));
    };
    let (expected, replay) = match (&mode, arguments) {
        (DomainOp::Compute, []) => (None, None),
        (DomainOp::Verify | DomainOp::Action, [expected]) => (Some(read_pin(expected)?), None),
        (DomainOp::Observe, [expected, sequence, tip]) => {
            let sequence = sequence.to_str().and_then(|value| value.parse::<i64>().ok())
                .filter(|value| *value > 0).ok_or_else(|| fault(FaultCode::BadArguments))?;
            (Some(read_pin(expected)?), Some((sequence, read_pin(tip)?)))
        }
        _ => return Err(fault(FaultCode::BadArguments)),
    };
    let secret = read_secret()?;
    let raw = load(Path::new(population))?;
    let mut source = Assessment::open(Path::new(authority), Path::new(governance), Path::new(inbox))?;
    let receipt = source.compute_domain(&secret, FrozenInput { bytes: &raw, sha256: read_pin(population_pin)? })?;
    let assessment = Path::new(assessment);
    if let Some(expected) = expected {
        let mut store = RecordStore::open_existing(assessment)?;
        if let Some((sequence, tip)) = replay {
            return source.observe_domain_decision(&secret, &receipt, &mut store, expected, sequence, &tip);
        }
        receipt.verify(&mut store, expected)?;
        if matches!(mode, DomainOp::Action) {
            return receipt.decision_action();
        }
    } else {
        receipt.retain(&mut RecordStore::open(assessment)?)?;
    }
    Ok(receipt.as_bytes().to_vec())
}

fn read_pin(value: &OsStr) -> Outcome<RawDigest> {
    RawDigest::from_hex(value.to_str().ok_or_else(|| fault(FaultCode::Encoding))?)
}

fn read_secret() -> Outcome<SessionSecret> {
    let mut secret = String::new();
    io::stdin().take(66)
        .read_to_string(&mut secret).map_err(|_| fault(FaultCode::Io))?;
    let text = secret.strip_suffix('\n').unwrap_or(&secret);
    Ok(SessionSecret::from_bytes(*RawDigest::from_hex(text)?.as_bytes()))
}

fn load(path: &Path) -> Outcome<Vec<u8>> {
    let limit = Limits::hard().object_bytes;
    let mut data = Vec::new();
    File::open(path).map_err(|_| fault(FaultCode::Io))?
        .take(limit + 1).read_to_end(&mut data).map_err(|_| fault(FaultCode::Io))?;
    if data.len() as u64 > limit {
        return Err(fault(FaultCode::Limit));
    }
    Ok(data)
}

fn fault(code: FaultCode) -> Fault {
    Fault { code, locus: None }
}

fn fault_name(code: FaultCode) -> &'static str {
    match code {
        FaultCode::Encoding => "ENCODING",
        FaultCode::Duplicate => "DUPLICATE",
        FaultCode::OutOfRange => "OUT_OF_RANGE",
        FaultCode::Limit => "LIMIT",
        FaultCode::Unsupported => "UNSUPPORTED",
        FaultCode::Shape => "SHAPE",
        FaultCode::Scope => "SCOPE",
        FaultCode::Identity => "IDENTITY",
        FaultCode::Conflict => "CONFLICT",
        FaultCode::InvalidTransition => "INVALID_TRANSITION",
        FaultCode::Storage => "STORAGE",
        FaultCode::Io => "IO",
        FaultCode::Busy => "BUSY",
        FaultCode::MissingPrerequisite => "MISSING_PREREQUISITE",
        FaultCode::InvalidPath => "INVALID_PATH",
        FaultCode::InconsistentCut => "INCONSISTENT_CUT",
        FaultCode::BadArguments => "BAD_ARGUMENTS",
    }
}
