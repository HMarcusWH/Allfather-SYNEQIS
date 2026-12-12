use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::ExitCode;

use syneqis_evidence_governance::{recover, Action, Command, Event, Governance, Intake, RecoveryRequest, State};
use syneqis_identity::local::SessionSecret;
use syneqis_kernel::{ProductScope, RawDigest, SourceSystemId, TenantId, WorkspaceId};
use syneqis_recipient::{
    governed_review::{Audience, Disposition},
    ReleaseVersion,
};
use syneqis_wire::{
    ApiC3938B54D1E7, Fault, FaultCode, FromCheckedWire, Limits, Outcome, Receipt, Timestamp,
    ValidatedText, Value, WireV1,
};

const REQUEST_SCHEMA: &str = "syneqis-i01-local-request/v1";
const REPLY_SCHEMA: &str = "syneqis-i01-local-reply/v1";
const INPUT_BYTES: u64 = 65_536;
type Fields = BTreeMap<String, Value>;

mod cases_cli;

fn main() -> ExitCode {
    let arguments = std::env::args_os().skip(1).collect::<Vec<_>>();
    let reply = match arguments.as_slice() {
        [history, authority, inbox] => run(Path::new(history), Path::new(authority), Path::new(inbox)),
        [operation, history, authority, inbox, archive] if operation == "recover" => {
            run_recovery(Path::new(history), Path::new(authority), Path::new(inbox), Path::new(archive))
        }
        [operation, work, history, authority, inbox] if operation == "cases" => {
            cases_cli::run(Path::new(work), Path::new(history), Path::new(authority), Path::new(inbox))
        }
        [operation, work, history, authority, inbox, archive, evidence_archive] if operation == "recover-cases" => {
            cases_cli::recover(Path::new(work), Path::new(history), Path::new(authority), Path::new(inbox),
                Path::new(archive), Path::new(evidence_archive))
        }
        _ => {
            eprintln!("Usage: syneqis-evidence-governance HISTORY_DB AUTHORITY_DB INBOX_DB < REQUEST.json");
            eprintln!("       syneqis-evidence-governance recover NEW_HISTORY_DB AUTHORITY_DB INBOX_DB ARCHIVED_HISTORY < RECOVERY.json");
            eprintln!("       syneqis-evidence-governance cases WORK_DB HISTORY_DB AUTHORITY_DB INBOX_DB < CASE_REQUEST.json");
            eprintln!("       syneqis-evidence-governance recover-cases NEW_WORK_DB HISTORY_DB AUTHORITY_DB INBOX_DB ARCHIVED_WORK ARCHIVED_I01 < CASE_RECOVERY.json");
            return ExitCode::from(2);
        }
    };
    let (result, code) = match reply {
        Ok(value) => (value, 0),
        Err(error) => (object([("error", text(fault_name(error.code)))]), 20),
    };
    let packet = object([("schema", text(REPLY_SCHEMA)), ("result", result)]);
    match WireV1::canonical_wire(&packet, &Limits::hard()) {
        Ok(mut bytes) => {
            bytes.push(b'\n');
            if io::stdout().write_all(&bytes).is_err() {
                return ExitCode::from(20);
            }
            ExitCode::from(code)
        }
        Err(_) => ExitCode::from(20),
    }
}

fn read_request() -> Outcome<Value> {
    let mut bytes = Vec::new();
    io::stdin()
        .take(INPUT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| error(FaultCode::Io))?;
    if bytes.len() as u64 > INPUT_BYTES {
        return Err(error(FaultCode::Limit));
    }
    WireV1::parse_strict(&bytes, &Limits::hard())
}

fn run_recovery(history: &Path, authority: &Path, inbox: &Path, archive: &Path) -> Outcome<Value> {
    let payload = read_request()?;
    let fields = fields(&payload)?;
    exact_count(fields, 6)?;
    if string(fields, "schema")? != "syneqis-i01-custody-recovery/v1" {
        return Err(error(FaultCode::Unsupported));
    }
    let digest = |field| RawDigest::from_hex(string(fields, field)?);
    let secret = SessionSecret::from_bytes(*digest("session")?.as_bytes());
    let scope = scope(value(fields, "scope")?)?;
    let result = recover(history, authority, inbox, archive, &RecoveryRequest {
        secret: &secret, scope: &scope, archive_sha256: digest("archive_sha256")?,
        authority_sha256: digest("authority_sha256")?, inbox_sha256: digest("inbox_sha256")?,
    })?;
    Ok(object([
        ("restored_events", Value::Integer(result.restored_events)),
        ("custody_transfer", Value::Integer(result.transfer)),
        ("authority_position", Value::Integer(result.authority_position)),
    ]))
}

fn run(history: &Path, authority: &Path, inbox: &Path) -> Outcome<Value> {
    let payload = read_request()?;
    let fields = fields(&payload)?;
    if string(fields, "schema")? != REQUEST_SCHEMA {
        return Err(error(FaultCode::Unsupported));
    }
    let action_name = string(fields, "action")?;
    let audience = Audience::parse(string(fields, "audience")?)?;
    let secret = SessionSecret::from_bytes(*RawDigest::from_hex(string(fields, "session")?)?.as_bytes());
    let scope = scope(value(fields, "scope")?)?;
    let mut service = Governance::open(history, authority, inbox)?;
    if action_name == "DISCOVER" {
        exact_count(fields, 7)?;
        let after = match value(fields, "after")? {
            Value::Null => None,
            Value::Text(value) => Some(value.as_str()),
            _ => return Err(error(FaultCode::Shape)),
        };
        let limit = u32::try_from(integer(value(fields, "limit")?)?).map_err(|_| error(FaultCode::Limit))?;
        let page = service.discover(&secret, &scope, audience, after, limit)?;
        let cases = page.heads.into_iter().map(|(case, head)| {
            let expired = head.expired_at(&page.evaluated_at);
            object([
                ("case_id", text(&case)), ("position", Value::Integer(head.position)),
                ("state", text(state(&head))), ("revision", text(head.evidence.revision.as_str())),
                ("receipt_sha256", text(&hex(head.evidence.receipt_digest))),
                ("evidence_status", text(&head.evidence.evidence_status)),
                ("expired", Value::Bool(expired)),
            ])
        }).collect();
        return Ok(object([("cases", Value::Array(cases)),
                          ("after", page.after.map(Value::Text).unwrap_or(Value::Null))]));
    }
    let case = string(fields, "case_id")?;
    match action_name {
        "INSPECT" => {
            exact_count(fields, 6)?;
            match service.inspect(&secret, &scope, audience, case)? {
                None => Ok(object([("head", Value::Null)])),
                Some(view) => Ok(object([
                    ("head", event(view.head)?),
                    ("evaluated_at", text(view.evaluated_at.as_str())),
                    ("expired", Value::Bool(view.expired)),
                ])),
            }
        }
        "CASE_PAGE" => {
            exact_count(fields, 8)?;
            let after = integer(value(fields, "after")?)?;
            let limit = u32::try_from(integer(value(fields, "limit")?)?).map_err(|_| error(FaultCode::Limit))?;
            service.with_history_cut(&secret, &scope, audience, |mut history| {
                let head = history.head(case)?;
                let page = history.page(case, after, limit)?;
                let expired = head.as_ref().map(|event| Value::Bool(event.expired_at(history.evaluated_at())));
                let (read, allowed) = history.authority();
                Ok(object([
                    ("head", head.map(event).transpose()?.unwrap_or(Value::Null)),
                    ("evaluated_at", text(history.evaluated_at().as_str())),
                    ("authority_position", Value::Integer(read.position)),
                    ("audience_authority_position", Value::Integer(allowed.position)),
                    ("policy_sha256", text(&hex(read.policy_digest))),
                    ("expired", expired.unwrap_or(Value::Null)),
                    ("events", Value::Array(page.into_iter().map(event).collect::<Outcome<Vec<_>>>()?)),
                ]))
            })
        }
        "HISTORY" => {
            exact_count(fields, 8)?;
            let after = integer(value(fields, "after")?)?;
            let limit = integer(value(fields, "limit")?)?;
            let limit = u32::try_from(limit).map_err(|_| error(FaultCode::Limit))?;
            let observed = service.history(&secret, &scope, audience, case, after, limit)?;
            Ok(object([(
                "events",
                Value::Array(observed.into_iter().map(event).collect::<Outcome<Vec<_>>>()?),
            )]))
        }
        _ => {
            exact_count(fields, 10)?;
            let details = value(fields, "details")?;
            let receipt;
            let expires_at;
            let action = match action_name {
                "REGISTER" | "SUPERSEDE" => {
                    let info = self::fields(details)?;
                    exact_count(info, 4)?;
                    let revision = match string(info, "revision")? {
                        "1" => ReleaseVersion::V1,
                        "2" => ReleaseVersion::V2,
                        _ => return Err(error(FaultCode::Unsupported)),
                    };
                    let encoded = WireV1::canonical_wire(value(info, "receipt")?, &Limits::hard())?;
                    receipt = Receipt::try_from_wire(&encoded, &Limits::hard())?;
                    expires_at = Timestamp::try_from_text(string(info, "expires_at")?)?;
                    let intake = Intake {
                        revision,
                        receipt: &receipt,
                        expected_receipt: RawDigest::from_hex(string(info, "receipt_sha256")?)?,
                        expires_at: &expires_at,
                    };
                    if action_name == "REGISTER" {
                        Action::Register(intake)
                    } else {
                        Action::Supersede(intake)
                    }
                }
                "REVIEW" => match details {
                    Value::Text(value) => Action::Review(Disposition::parse(value)?),
                    _ => return Err(error(FaultCode::Shape)),
                },
                "CHALLENGE" if matches!(details, Value::Null) => Action::Challenge,
                "REOPEN" if matches!(details, Value::Null) => Action::Reopen,
                "WITHDRAW" if matches!(details, Value::Null) => Action::Withdraw,
                _ => return Err(error(FaultCode::BadArguments)),
            };
            let predecessor = match value(fields, "predecessor")? {
                Value::Null => None,
                value => Some(integer(value)?),
            };
            let result = service.apply(
                &secret,
                &scope,
                audience,
                &Command {
                    case_id: case,
                    command_id: string(fields, "command_id")?,
                    predecessor,
                    reason: string(fields, "reason")?,
                    action,
                },
            )?;
            Ok(object([
                ("event_position", Value::Integer(result.position)),
                ("replay", Value::Bool(result.replay)),
            ]))
        }
    }
}

fn scope(value: &Value) -> Outcome<ProductScope> {
    let fields = fields(value)?;
    exact_count(fields, 3)?;
    let workspace = match self::value(fields, "workspace")? {
        Value::Text(workspace) => Some(WorkspaceId::parse(workspace)?),
        Value::Null => None,
        _ => return Err(error(FaultCode::Shape)),
    };
    Ok(ProductScope {
        source_system: SourceSystemId::parse(string(fields, "source_system")?)?,
        tenant: TenantId::parse(string(fields, "tenant")?)?,
        workspace,
    })
}

fn state(event: &Event) -> &'static str {
    match event.state {
        State::PendingReview => "PENDING_REVIEW",
        State::Challenged => "CHALLENGED",
        State::Reviewed => "REVIEWED",
        State::Withdrawn => "WITHDRAWN",
    }
}

fn event(event: Event) -> Outcome<Value> {
    let state = state(&event);
    let evidence = event.evidence;
    let subject = WireV1::parse_strict(&evidence.subject, &Limits::hard())?;
    let receipt = WireV1::parse_strict(&evidence.exact_receipt, &Limits::hard())?;
    Ok(object([
        ("position", Value::Integer(event.position)),
        ("predecessor", event.predecessor.map(Value::Integer).unwrap_or(Value::Null)),
        ("command_id", text(&event.command_id)),
        ("action", text(&event.action)),
        ("reason", text(&event.reason)),
        ("actor", text(&event.actor)),
        ("evaluated_at", text(&event.evaluated_at)),
        ("authority_position", Value::Integer(event.authority_position)),
        ("audience_authority_position", Value::Integer(event.audience_authority_position)),
        ("policy_generation", Value::Integer(event.policy_generation)),
        ("policy_sha256", text(&hex(event.policy_digest))),
        ("state", text(state)),
        ("disposition", event.disposition.map(|value| text(value.as_str())).unwrap_or(Value::Null)),
        ("evidence", object([
            ("subject", subject),
            ("revision", text(evidence.revision.as_str())),
            ("intent_id", text(&evidence.intent_id)),
            ("binding_id", text(&evidence.binding_id)),
            ("receipt", receipt),
            ("receipt_sha256", text(&hex(evidence.receipt_digest))),
            ("evidence_status", text(&evidence.evidence_status)),
            ("intake_state", text(&evidence.intake_state)),
            ("expires_at", text(&evidence.expires_at)),
            ("submitter", text(&evidence.submitter)),
        ])),
    ]))
}

fn fields(value: &Value) -> Outcome<&Fields> {
    if let Value::Object(values) = value {
        Ok(values)
    } else {
        Err(error(FaultCode::Shape))
    }
}

fn value<'a>(fields: &'a Fields, key: &str) -> Outcome<&'a Value> {
    fields.get(key).ok_or_else(|| error(FaultCode::Shape))
}

fn string<'a>(fields: &'a Fields, key: &str) -> Outcome<&'a str> {
    if let Value::Text(string) = value(fields, key)? {
        Ok(string)
    } else {
        Err(error(FaultCode::Shape))
    }
}

fn integer(value: &Value) -> Outcome<i64> {
    if let Value::Integer(value) = value {
        Ok(*value)
    } else {
        Err(error(FaultCode::Shape))
    }
}

fn exact_count(fields: &Fields, count: usize) -> Outcome<()> {
    if fields.len() != count {
        return Err(error(FaultCode::Shape));
    }
    Ok(())
}

fn text(value: &str) -> Value {
    Value::Text(value.to_owned())
}

fn object<const N: usize>(entries: [(&str, Value); N]) -> Value {
    Value::Object(entries.into_iter().map(|(key, value)| (key.to_owned(), value)).collect())
}

fn hex(digest: RawDigest) -> String {
    use std::fmt::Write as _;
    let mut output = String::with_capacity(64);
    for byte in digest.as_bytes() {
        write!(output, "{byte:02x}").expect("writing to a String cannot fail");
    }
    output
}

fn error(code: FaultCode) -> Fault {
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
