//! Operator access to the authorized local capture and competition stores.

use std::collections::BTreeMap;
use std::path::Path;

use syneqis_competition::{CaptureInput, CompetitionStore, ObservationResult};
use syneqis_identity::local::monitoring::Command;
use syneqis_identity::local::{LocalAuthority, SessionSecret};
use syneqis_kernel::{ProductScope, RawDigest, SourceSystemId, TenantId, WorkspaceId};
use syneqis_wire::{ApiC3938B54D1E7, CliReply, FaultCode, Outcome, Value, WireV1};

use super::adjudication_demo::{object, text};
use super::authority_local::read_session;
use super::{database_sidecars, distinct_paths, fault, flag_values, hex, limits, read_input, success};

pub(super) fn run(args: &[String]) -> Outcome<CliReply> {
    if matches!(args, [flag] if flag == "--help") {
        return success(object([
            ("usage", text("syneqis-cli observe-competition --authority-db DB --competition-db DB --command FILE --command-sha256 HEX")),
            ("session", text("Read the current operator session as lowercase hex from stdin.")),
            ("schema", text("syneqis-competition-command/v1")),
            ("recurring_schema", text("syneqis-competition-command/v2")),
            ("operations", Value::Array(["CAPTURE", "READ_BRIEFING", "CAPTURE_OCCURRENCE"].into_iter().map(text).collect())),
        ]));
    }
    execute(args, &read_session()?)
}

pub(super) fn execute(args: &[String], session: &SessionSecret) -> Outcome<CliReply> {
    let flags = flag_values(args, &["--authority-db", "--competition-db", "--command", "--command-sha256"])?;
    let authority = Path::new(flags["--authority-db"]);
    let competition = Path::new(flags["--competition-db"]);
    let file = Path::new(flags["--command"]);
    let [authority_wal, authority_shm, authority_journal] = database_sidecars(authority);
    let [competition_wal, competition_shm, competition_journal] = database_sidecars(competition);
    distinct_paths(&[authority, competition, file, &authority_wal, &authority_shm, &authority_journal,
        &competition_wal, &competition_shm, &competition_journal])?;
    if !authority.is_file() || authority.metadata().map_err(|_| fault(FaultCode::Io))?.len() == 0 {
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
    let recurring = match string(&input, "schema")? {
        "syneqis-competition-command/v1" => false,
        "syneqis-competition-command/v2" => true,
        _ => return Err(fault(FaultCode::Unsupported)),
    };
    let Some(Value::Object(scope)) = input.get("scope") else {
        return Err(fault(FaultCode::Shape));
    };
    if scope.len() != 3 {
        return Err(fault(FaultCode::Shape));
    }
    let scope = ProductScope {
        source_system: SourceSystemId::parse(string(scope, "source_system")?)?,
        tenant: TenantId::parse(string(scope, "tenant")?)?,
        workspace: Some(WorkspaceId::parse(string(scope, "workspace")?)?),
    };
    match string(&input, "operation")? {
        op if (op == "CAPTURE" && !recurring && input.len() == 5)
            || (op == "CAPTURE_OCCURRENCE" && recurring && input.len() == 6) => {
            let occurrence = if recurring {
                let Some(Value::Integer(number)) = input.get("occurrence") else {
                    return Err(fault(FaultCode::Shape));
                };
                Some(u32::try_from(*number).map_err(|_| fault(FaultCode::OutOfRange))?)
            } else { None };
            let request = RawDigest::from_hex(string(&input, "request_sha256")?)?;
            let previous = match input.get("expected_predecessor_sha256") {
                Some(Value::Null) => None,
                Some(Value::Text(value)) => Some(RawDigest::from_hex(value)?),
                _ => return Err(fault(FaultCode::Shape)),
            };
            capture(authority, competition, &scope, session, &pin, &request, previous.as_ref(), occurrence)
        }
        "READ_BRIEFING" if !recurring && input.len() == 4 => {
            let signal = RawDigest::from_hex(string(&input, "signal_sha256")?)?;
            briefing(authority, competition, &scope, session, &pin, &signal)
        }
        _ => Err(fault(FaultCode::Shape)),
    }
}

fn capture(
    authority: &Path, competition: &Path, scope: &ProductScope, session: &SessionSecret,
    command: &RawDigest, request: &RawDigest, predecessor: Option<&RawDigest>, occurrence: Option<u32>,
) -> Outcome<CliReply> {
    let (op, tick) = match occurrence {
        Some(occurrence) => ("CAPTURE_OCCURRENCE", Command::TickOccurrence { request, occurrence }),
        None => ("CAPTURE", Command::Tick { request }),
    };
    let (finding, capture) = LocalAuthority::open(authority)?
        .monitor_with_capture(session, scope, tick)?;
    let Some(capture) = capture else {
        return result(op, command, finding.authority_position, &finding.reason, false,
            [("request_sha256", digest(request))]);
    };
    if finding.capture_sha256 != Some(capture.capture_sha256)
        || !matches!(finding.reason.as_str(), "CAPTURED" | "ALREADY_CAPTURED")
    {
        return Err(fault(FaultCode::Storage));
    }
    let observed = CompetitionStore::open(competition, scope.clone())?.observe(CaptureInput {
        receipt: &capture.receipt,
        expected_capture: &capture.capture_sha256,
        payload: &capture.payload,
    }, predecessor)?;
    let (reason, receipt) = match observed {
        ObservationResult::Recorded(receipt) => ("OBSERVATION_RECORDED", receipt),
        ObservationResult::Replayed(receipt) => ("OBSERVATION_REPLAYED", receipt),
        ObservationResult::RepeatedSource(receipt) => ("SOURCE_ALREADY_OBSERVED", receipt),
    };
    let details = [
        ("request_sha256", digest(request)),
        ("capture_reason", text(&finding.reason)),
        ("capture_sha256", digest(&capture.capture_sha256)),
        ("stored_capture_sha256", digest(&receipt.capture)),
        ("predecessor_sha256", receipt.predecessor.as_ref().map(digest).unwrap_or(Value::Null)),
        ("signal_sha256", receipt.signal.as_ref().map(digest).unwrap_or(Value::Null)),
    ];
    if let Some(index) = occurrence {
        let mut fields = Vec::from(details);
        fields.push(("occurrence", Value::Integer(i64::from(index))));
        return result(op, command, finding.authority_position, reason, true, fields);
    }
    result(op, command, finding.authority_position, reason, true, details)
}

fn briefing(
    authority: &Path, competition: &Path, scope: &ProductScope, session: &SessionSecret,
    command: &RawDigest, signal: &RawDigest,
) -> Outcome<CliReply> {
    let finding = LocalAuthority::open(authority)?.evaluate(session, scope, "evidence.read")?;
    if !finding.may_request() {
        return result("READ_BRIEFING", command, finding.position, &finding.reason, false, []);
    }
    let report = CompetitionStore::open_read_only(competition, scope.clone())?.briefing_at(signal, &finding.evaluated_at)?;
    let Some((report, status)) = report else {
        return result("READ_BRIEFING", command, finding.position, "SIGNAL_NOT_FOUND", false, []);
    };
    if let Some(status) = status {
        return result("READ_BRIEFING", command, finding.position, "BRIEFING_OBSERVED", true, [
            ("signal_sha256", digest(signal)),
            ("briefing", WireV1::parse_strict(report.content(), &limits())?),
            ("use_status", text(status)),
            ("evaluated_at", text(&finding.evaluated_at)),
        ]);
    }
    result("READ_BRIEFING", command, finding.position, "BRIEFING_OBSERVED", true, [
        ("signal_sha256", digest(signal)),
        ("briefing", WireV1::parse_strict(report.content(), &limits())?),
    ])
}

fn result<'a>(
    operation: &str, command: &RawDigest, position: i64, reason: &str, accepted: bool,
    details: impl IntoIterator<Item = (&'a str, Value)>,
) -> Outcome<CliReply> {
    let fields = [
        ("schema", text(if operation == "CAPTURE_OCCURRENCE" {
            "syneqis-competition-command-result/v2"
        } else {
            "syneqis-competition-command-result/v1"
        })),
        ("operation", text(operation)),
        ("command_sha256", digest(command)),
        ("authority_position", Value::Integer(position)),
        ("reason", text(reason)),
    ];
    let mut reply = success(Value::Object(fields.into_iter().chain(details)
        .map(|(key, value)| (key.to_owned(), value)).collect()))?;
    if !accepted {
        reply.exit_code = 20;
    }
    Ok(reply)
}

fn string<'a>(fields: &'a BTreeMap<String, Value>, key: &str) -> Outcome<&'a str> {
    match fields.get(key) {
        Some(Value::Text(value)) => Ok(value),
        _ => Err(fault(FaultCode::Shape)),
    }
}

fn digest(value: &RawDigest) -> Value {
    text(&hex(value.as_bytes()))
}
