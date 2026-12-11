use std::io::{self, Write};
use std::process::ExitCode;
use syneqis_verifier::{Api73E38FA00F15, VerifierV1};

fn main() -> ExitCode {
    let args = std::env::args_os().skip(1).map(|arg| arg.into_string()).collect::<Result<Vec<_>, _>>();
    let Ok(args) = args else {
        let _ = io::stdout().write_all(b"{\"code\":\"USAGE\",\"stage\":\"ARGS\"}\n");
        return ExitCode::from(64);
    };
    match VerifierV1::run_verify(&args) {
        Ok(reply) => {
            if let Some(output) = reply.stdout_json {
                if io::stdout().write_all(&output).is_err() {
                    return ExitCode::from(30);
                }
            }
            ExitCode::from(reply.exit_code)
        }
        Err(_) => {
            let _ = io::stdout().write_all(b"{\"code\":\"LOCAL_IO\",\"stage\":\"IO\"}\n");
            ExitCode::from(30)
        }
    }
}
