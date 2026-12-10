//! Host-operated commands for preapproved local evidence captures.
use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::Path;

use syneqis_identity::local::monitoring::Command;
use syneqis_identity::local::{LocalAuthority, SessionSecret};
use syneqis_kernel::{ProductScope, RawDigest, SourceSystemId, TenantId, WorkspaceId};
use syneqis_wire::{ApiC3938B54D1E7, CliReply, FaultCode, Outcome, Value, WireV1};

use super::adjudication_demo::{object, text};
use super::{database_sidecars, distinct_paths, fault, flag_values, hex, limits, read_input, success};

pub(super) fn run(args: &[String]) -> Outcome<CliReply> {
    if matches!(args, [flag] if flag == "--help") {
        return success(object([
            ("usage", text("syneqis-cli intake-schedule --db DB --command FILE --command-sha256 HEX")),
            ("session", text("Read the current operator session as lowercase hex from stdin.")),
            ("schema", text("syneqis-intake-schedule-command/v1")),
            ("operations", Value::Array([
                "REGISTER", "TICK", "TICK_OCCURRENCE", "TICK_BOUNDED_READ",
            ].into_iter().map(text).collect())),
        ]));
    }
    execute(args, io::stdin().lock())
}

pub(super) fn execute(args: &[String], session_input: impl Read) -> Outcome<CliReply> {
    let flags = flag_values(args, &["--db", "--command", "--command-sha256"])?;
    let db = Path::new(flags["--db"]);
    let file = Path::new(flags["--command"]);
    let [wal, shm, journal] = database_sidecars(db);
    distinct_paths(&[db, file, &wal, &shm, &journal])?;
    if !db.is_file() || db.metadata().map_err(|_| fault(FaultCode::Io))?.len() == 0 {
        return Err(fault(FaultCode::InvalidPath));
    }

    let pin = RawDigest::from_hex(flags["--command-sha256"])?;
    let bytes = read_input(file, 8_192)?;
    if RawDigest::of(&bytes) != pin {
        return Err(fault(FaultCode::Conflict));
    }
    let Value::Object(input) = WireV1::parse_strict(&bytes, &limits())? else {
        return Err(fault(FaultCode::Shape));
    };
    if string(&input, "schema")? != "syneqis-intake-schedule-command/v1" {
        return Err(fault(FaultCode::Unsupported));
    }
    let scope = match input.get("scope") {
        Some(Value::Object(scope)) if scope.len() == 3 => ProductScope {
            source_system: SourceSystemId::parse(string(scope, "source_system")?)?,
            tenant: TenantId::parse(string(scope, "tenant")?)?,
            workspace: Some(WorkspaceId::parse(string(scope, "workspace")?)?),
        },
        _ => return Err(fault(FaultCode::Shape)),
    };
    let request = RawDigest::from_hex(string(&input, "request_sha256")?)?;
    let operation = string(&input, "operation")?;
    let action;
    let command = match operation {
        "REGISTER" if input.len() == 5 => {
            action = RawDigest::from_hex(string(&input, "action_sha256")?)?;
            Command::Register { request: &request, action: &action }
        }
        "TICK" | "TICK_BOUNDED_READ" if input.len() == 4 => Command::Tick { request: &request },
        "TICK_OCCURRENCE" if input.len() == 5 => {
            let Some(Value::Integer(number)) = input.get("occurrence") else {
                return Err(fault(FaultCode::Shape));
            };
            let occurrence = u32::try_from(*number).map_err(|_| fault(FaultCode::OutOfRange))?;
            Command::TickOccurrence { request: &request, occurrence }
        }
        _ => return Err(fault(FaultCode::Shape)),
    };

    let mut secret = Vec::new();
    session_input.take(66).read_to_end(&mut secret).map_err(|_| fault(FaultCode::Io))?;
    let secret = std::str::from_utf8(&secret).map_err(|_| fault(FaultCode::Encoding))?;
    let secret = RawDigest::from_hex(secret.strip_suffix('\n').unwrap_or(secret))?;
    let session = SessionSecret::from_bytes(*secret.as_bytes());
    let bounded_read = operation == "TICK_BOUNDED_READ";
    let mut authority = LocalAuthority::open(db)?;
    let (finding, capture) = if bounded_read {
        authority.monitor_with_capture(&session, &scope, command)?
    } else {
        (authority.monitor(&session, &scope, command)?, None)
    };

    let accepted = matches!(finding.reason.as_str(), "SCHEDULE_REGISTERED" | "ALREADY_REGISTERED"
        | "CAPTURED" | "ALREADY_CAPTURED" | "NOT_DUE" | "SCHEDULE_EXPIRED" | "OCCURRENCE_EXPIRED");
    let Value::Object(mut result) = object([
        ("schema", text("syneqis-intake-schedule-result/v1")),
        ("operation", text(operation)),
        ("command_sha256", text(&hex(pin.as_bytes()))),
        ("request_sha256", text(&hex(request.as_bytes()))),
        ("authority_position", Value::Integer(finding.authority_position)),
        ("reason", Value::Text(finding.reason)),
        ("capture_sha256", finding.capture_sha256.map(|digest| text(&hex(digest.as_bytes()))).unwrap_or(Value::Null)),
    ]) else { unreachable!("result is an object") };
    if bounded_read {
        let observation = capture.map(|item| object([
            ("payload_sha256", text(&hex(RawDigest::of(&item.payload).as_bytes()))),
            ("payload_bytes", Value::Integer(item.payload.len() as i64)),
            ("receipt_sha256", text(&hex(RawDigest::of(&item.receipt).as_bytes()))),
        ])).unwrap_or(Value::Null);
        result.insert("read_observation".to_owned(), observation);
    }
    let mut reply = success(Value::Object(result))?;
    if !accepted {
        reply.exit_code = 20;
    }
    Ok(reply)
}

fn string<'a>(fields: &'a BTreeMap<String, Value>, key: &str) -> Outcome<&'a str> {
    match fields.get(key) {
        Some(Value::Text(s)) => Ok(s),
        _ => Err(fault(FaultCode::Shape)),
    }
}
