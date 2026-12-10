use std::fs::{File, OpenOptions};
use std::io::{self, IsTerminal, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::ExitCode;

use syneqis_configuration::{read_session, verify_recovery, Request};
use syneqis_identity::local::LocalAuthority;
use syneqis_kernel::RawDigest;
use syneqis_wire::{ApiC3938B54D1E7, Fault, FaultCode, Limits, Outcome, Value, WireV1};

const USAGE: &str = "syneqis-configuration preview COMMAND_JSON COMMAND_SHA256\n\
syneqis-configuration execute AUTHORITY_DB COMMAND_JSON COMMAND_SHA256 --session-stdin\n\
syneqis-configuration verify-recovery-copy AUTHORITY_DB CHECKPOINT_JSON CHECKPOINT_SHA256";

fn fault(code: FaultCode) -> Fault {
    Fault { code, locus: None }
}

fn open_request(path: &Path) -> Outcome<File> {
    // O_NONBLOCK and O_NOFOLLOW keep a misdirected local input from blocking
    // on a special file or silently reading through a symlink.
    const NONBLOCK_NOFOLLOW: i32 = 0o4000 | 0o400000;
    let file = OpenOptions::new().read(true).custom_flags(NONBLOCK_NOFOLLOW).open(path)
        .map_err(|_| fault(FaultCode::InvalidPath))?;
    if !file.metadata().map_err(|_| fault(FaultCode::Io))?.is_file() {
        return Err(fault(FaultCode::InvalidPath));
    }
    Ok(file)
}

fn read_document(path: &str) -> Outcome<Vec<u8>> {
    let mut bytes = Vec::new();
    open_request(Path::new(path))?.take(Limits::hard().object_bytes + 1)
        .read_to_end(&mut bytes).map_err(|_| fault(FaultCode::Io))?;
    Ok(bytes)
}

fn request(path: &str, digest: &str) -> Outcome<Request> {
    Request::parse(&read_document(path)?, RawDigest::from_hex(digest)?)
}

fn run(args: &[String]) -> Outcome<(Value, u8)> {
    match args {
        [command, path, digest] if command == "preview" => Ok((request(path, digest)?.preview()?, 0)),
        [command, database, path, digest] if command == "verify-recovery-copy" => {
            let checked = verify_recovery(Path::new(database), &read_document(path)?, RawDigest::from_hex(digest)?)?;
            Ok((checked, 0))
        }
        [command, database, path, digest, session] if command == "execute" && session == "--session-stdin" => {
            let request = request(path, digest)?;
            if request.is_preview() {
                return Err(fault(FaultCode::BadArguments));
            }
            let stdin = io::stdin();
            if stdin.is_terminal() {
                return Err(fault(FaultCode::BadArguments));
            }
            let secret = read_session(stdin.lock())?;
            let database = Path::new(database);
            open_request(database)?;
            let reply = request.execute(&mut LocalAuthority::open(database)?, &secret)?;
            let exit = if reply.recorded() { 0 } else { 10 };
            Ok((reply.response()?, exit))
        }
        _ => Err(fault(FaultCode::BadArguments)),
    }
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if matches!(args.as_slice(), [flag] if flag == "--help") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    match run(&args).and_then(|(reply, code)| Ok((WireV1::canonical_wire(&reply, &Limits::hard())?, code))) {
        Ok((bytes, code)) => {
            let mut out = io::stdout().lock();
            if out.write_all(&bytes).and_then(|_| out.write_all(b"\n")).is_ok() {
                ExitCode::from(code)
            } else {
                ExitCode::from(20)
            }
        }
        Err(_) => {
            eprintln!("Configuration command refused. Check the command, detached pins and host inputs.");
            ExitCode::from(20)
        }
    }
}
