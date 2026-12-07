//! Linux offline comparison of immutable research documents. This binary reads local files only.
#![forbid(unsafe_code)]
use std::{
    collections::BTreeMap,
    env,
    fs::{self, File, OpenOptions},
    io::Read,
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    process::ExitCode,
};
use syneqis_research_contracts::{compare, Error, Hash, Status, Submission, TrustPins};
use syneqis_wire::Limits;

const USAGE: &str = "usage: syneqis-research-check BUNDLE_DIRECTORY CATALOGUE_WIRE_SHA256 CHECKER_REPORT_RAW_SHA256";
const LIMITS: Limits = Limits::hard();
const NONBLOCK: i32 = 0o4000;
const DIRECTORY: i32 = 0o200000;
const NOFOLLOW: i32 = 0o400000;

type Result<T> = std::result::Result<T, &'static str>;

fn hex(s: &str) -> Result<Hash> {
    if s.len() != 64 || !s.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f')) {
        return Err("INVALID_DIGEST");
    }
    let mut h = [0; 32];
    for (i, b) in h.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| "INVALID_DIGEST")?;
    }
    Ok(h)
}
fn lower_hex(v: Hash) -> String {
    v.iter().map(|b| format!("{b:02x}")).collect()
}
fn directory(path: &Path) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(DIRECTORY | NOFOLLOW | NONBLOCK)
        .open(path)
        .map_err(|_| "INVALID_DIRECTORY")
}
fn held_path(dir: &File) -> PathBuf {
    Path::new("/proc/self/fd").join(dir.as_raw_fd().to_string())
}

fn read_member(dir: &File, name: &str, remaining: &mut u64) -> Result<Vec<u8>> {
    let path = held_path(dir).join(name);
    if !fs::symlink_metadata(&path)
        .map_err(|_| "MISSING_FILE")?
        .is_file()
    {
        return Err("INVALID_FILE");
    }
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(NOFOLLOW | NONBLOCK)
        .open(path)
        .map_err(|_| "INVALID_FILE")?;
    let meta = f.metadata().map_err(|_| "READ_ERROR")?;
    if !meta.is_file() || meta.nlink() != 1 {
        return Err("INVALID_FILE");
    }
    let cap = LIMITS.object_bytes.min(*remaining);
    if meta.len() > cap {
        return Err("LIMIT");
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    (&mut f)
        .take(meta.len() + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "READ_ERROR")?;
    let after = f.metadata().map_err(|_| "READ_ERROR")?;
    let stamp = |s: &fs::Metadata| {
        (
            s.len(),
            s.ctime(),
            s.ctime_nsec(),
            s.mtime(),
            s.mtime_nsec(),
            s.nlink(),
        )
    };
    if stamp(&meta) != stamp(&after) || meta.len() != bytes.len() as u64 {
        return Err("CHANGED_FILE");
    }
    *remaining -= meta.len();
    Ok(bytes)
}
fn diagnostic(e: Error) -> &'static str {
    match e {
        Error::Wire => "INVALID_WIRE",
        Error::Shape => "INVALID_SHAPE",
        Error::Limit => "LIMIT",
        Error::OutputBudget => "OUTPUT_BUDGET_EXCEEDED",
        Error::Binding => "BINDING_MISMATCH",
        Error::MissingBytes => "MISSING_PAYLOAD",
        Error::Catalogue => "CATALOGUE_MISMATCH",
        Error::Checker => "CHECKER_MISMATCH",
        Error::Residual => "RESIDUAL_MISMATCH",
        Error::UnsupportedSchema => "UNSUPPORTED_SCHEMA",
        Error::InputSchema => "INVALID_INPUT",
    }
}
fn run() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let root = args.next().ok_or(USAGE)?;
    let catalogue = args.next().ok_or(USAGE)?;
    let report = args.next().ok_or(USAGE)?;
    if args.next().is_some() {
        return Err(USAGE);
    }
    let pins = TrustPins {
        catalogue_wire: hex(catalogue.to_str().ok_or("INVALID_DIGEST")?)?,
        report_raw: hex(report.to_str().ok_or("INVALID_DIGEST")?)?,
    };
    let root = directory(Path::new(&root))?;
    let mut remaining = LIMITS.bundle_bytes;
    let request = read_member(&root, "request.json", &mut remaining)?;
    let catalogue = read_member(&root, "catalogue.json", &mut remaining)?;
    let result = read_member(&root, "result.json", &mut remaining)?;
    let report = read_member(&root, "report.json", &mut remaining)?;
    let receipt = read_member(&root, "receipt.json", &mut remaining)?;
    let dir = directory(&held_path(&root).join("payloads"))?;
    let mut payloads = BTreeMap::new();
    for entry in fs::read_dir(held_path(&dir)).map_err(|_| "READ_ERROR")? {
        if payloads.len() >= LIMITS.members as usize {
            return Err("LIMIT");
        }
        let name = entry.map_err(|_| "READ_ERROR")?.file_name();
        let name = name.to_str().ok_or("INVALID_DIGEST")?;
        let digest = hex(name)?;
        let bytes = read_member(&dir, name, &mut remaining)?;
        if payloads.insert(digest, bytes).is_some() {
            return Err("DUPLICATE_PAYLOAD");
        }
    }
    let submission = Submission {
        request: &request,
        catalogue: &catalogue,
        result: &result,
        report: &report,
        receipt: &receipt,
        payloads: &payloads,
    };
    let c = compare(&submission, &pins, &LIMITS).map_err(diagnostic)?;
    let status = match c.status {
        Status::CheckedScoped => "CHECKED_SCOPED",
        Status::Invalid => "INVALID",
        Status::Exhausted => "EXHAUSTED",
        Status::Incomplete => "INCOMPLETE",
        Status::Unverified => "UNVERIFIED",
    };
    let residuals = c
        .residuals
        .iter()
        .map(|r| format!("\"{}\"", lower_hex(r.row_wire)))
        .collect::<Vec<_>>()
        .join(",");
    println!("{{\"catalogue_wire\":\"{}\",\"report_raw\":\"{}\",\"request_wire\":\"{}\",\"residuals_wire\":[{}],\"result_wire\":\"{}\",\"status\":\"{}\"}}", lower_hex(c.catalogue_wire),lower_hex(c.report_raw),lower_hex(c.request_wire),residuals,lower_hex(c.result_wire),status);
    Ok(())
}
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(1)
        }
    }
}
