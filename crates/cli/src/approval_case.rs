//! Operator-held sessions authorize exact local synthetic approval decisions.
use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::Path;
use syneqis_identity::local::approval::{
    Action, ApprovalCase, CaseOperation, PinnedProposal, MAX_ACTION_BYTES,
    QueueItem, QueueQuery,
};
use syneqis_identity::local::{LocalAuthority, SessionSecret};
use syneqis_kernel::{ProductScope, ProposalId, RawDigest, SourceSystemId, TenantId, WorkspaceId};
use syneqis_wire::{ApiC3938B54D1E7, CliReply, FaultCode, Outcome, Value, WireV1};

use super::adjudication_demo::{object, text};
use super::{database_sidecars, distinct_paths, fault, flag_values, hex, limits, read_input, success};

pub(super) fn run(args: &[String]) -> Outcome<CliReply> {
    if matches!(args, [flag] if flag == "--help") {
        return success(object([
            ("usage", text("syneqis-cli approval-case --db DB --action FILE")),
            ("input", text("Read syneqis-approval-case/v1 JSON, including the operator session, from stdin.")),
            ("operations", Value::Array(["INSPECT", "APPROVE", "DENY"].into_iter().map(text).collect())),
        ]));
    }
    execute(args, io::stdin().lock())
}

pub(super) fn queue(args: &[String]) -> Outcome<CliReply> {
    if matches!(args, [flag] if flag == "--help") {
        return success(object([
            ("usage", text("syneqis-cli approval-queue --db DB")),
            ("input", text("Read syneqis-approval-queue/v1 JSON with scope and current operator session from stdin.")),
            ("operations", Value::Array(["LIST", "CASE"].into_iter().map(text).collect())),
        ]));
    }
    let args = flag_values(args, &["--db"])?;
    let db = Path::new(args["--db"]);
    let [wal, shm, journal] = database_sidecars(db);
    distinct_paths(&[db, &wal, &shm, &journal])?;
    if !db.is_file() { return Err(fault(FaultCode::InvalidPath)); }
    let input = read_packet(io::stdin().lock(), "syneqis-approval-queue/v1")?;
    let scope = scope(&input)?;
    let session = SessionSecret::from_bytes(*digest(&input, "session")?.as_bytes());
    let operation = string(&input, "operation")?;
    let requested = match operation {
        "LIST" if input.len() == 6 => None,
        "CASE" if input.len() == 5 => Some(digest(&input, "request_sha256")?),
        _ => return Err(fault(FaultCode::Shape)),
    };
    let query = if let Some(request) = &requested { QueueQuery::Case(request) } else {
        let integer = |key| match input.get(key) {
            Some(Value::Integer(number)) => Ok(*number),
            _ => Err(fault(FaultCode::Shape)),
        };
        QueueQuery::Pending { after: integer("after")?, limit: u32::try_from(integer("limit")?).map_err(|_| fault(FaultCode::OutOfRange))? }
    };
    let (auth, result) = LocalAuthority::open(db)?.approval_queue(&session, &scope, query)?;
    let (status, cases, after) = match result {
        Some(page) if requested.is_some() && page.cases.is_empty() => ("CASE_NOT_FOUND", vec![], Value::Null),
        Some(page) => ("OBSERVED", page.cases.into_iter().map(queue_item).collect::<Outcome<Vec<_>>>()?,
                       page.after.map(Value::Integer).unwrap_or(Value::Null)),
        None => (auth.reason.as_str(), vec![], Value::Null),
    };
    let mut reply = success(object([
        ("schema", text("syneqis-approval-queue-result/v1")), ("operation", text(operation)),
        ("reason", text(status)), ("authority_position", Value::Integer(auth.position)),
        ("cases", Value::Array(cases)), ("after", after),
    ]))?;
    if status != "OBSERVED" { reply.exit_code = 20; }
    Ok(reply)
}

fn queue_item(item: QueueItem) -> Outcome<Value> {
    let exact = item.exact_action.map(|bytes| {
        use std::fmt::Write;
        Value::Array(bytes.chunks(4_096).map(|chunk| {
            let mut output = String::with_capacity(chunk.len() * 2);
            for byte in chunk { write!(output, "{byte:02x}").expect("string write"); }
            Value::Text(output)
        }).collect())
    });
    Ok(object([
        ("proposal_id", text(item.proposal_id.as_str())), ("proposal_sha256", text(&hex(item.proposal.as_bytes()))),
        ("verdict_sha256", text(&hex(item.verdict.as_bytes()))), ("action_sha256", text(&hex(item.action.as_bytes()))),
        ("request_sha256", text(&hex(item.request.as_bytes()))), ("case", case_json(item.case)?),
        ("evidence", item.evidence), ("action_hex_chunks", exact.unwrap_or(Value::Null)),
    ]))
}

fn read_packet(input: impl Read, schema: &str) -> Outcome<BTreeMap<String, Value>> {
    const CAP: usize = 16_384;
    let mut raw = Vec::new();
    input.take((CAP + 1) as u64).read_to_end(&mut raw).map_err(|_| fault(FaultCode::Io))?;
    if raw.len() > CAP { return Err(fault(FaultCode::Limit)); }
    let Value::Object(input) = WireV1::parse_strict(&raw, &limits())? else { return Err(fault(FaultCode::Shape)); };
    if string(&input, "schema")? != schema { return Err(fault(FaultCode::Unsupported)); }
    Ok(input)
}

fn scope(input: &BTreeMap<String, Value>) -> Outcome<ProductScope> {
    match input.get("scope") {
        Some(Value::Object(scope)) if scope.len() == 3 => Ok(ProductScope {
            source_system: SourceSystemId::parse(string(scope, "source_system")?)?,
            tenant: TenantId::parse(string(scope, "tenant")?)?,
            workspace: Some(WorkspaceId::parse(string(scope, "workspace")?)?),
        }),
        _ => Err(fault(FaultCode::Shape)),
    }
}

fn execute(args: &[String], input: impl Read) -> Outcome<CliReply> {
    let args = flag_values(args, &["--db", "--action"])?;
    let db = Path::new(args["--db"]);
    let action_path = Path::new(args["--action"]);
    let [wal, shm, journal] = database_sidecars(db);
    distinct_paths(&[db, action_path, &wal, &shm, &journal])?;
    if !db.is_file() {
        return Err(fault(FaultCode::InvalidPath));
    }
    let input = read_packet(input, "syneqis-approval-case/v1")?;
    let operation = string(&input, "operation")?;
    let request_entry_pin = match operation {
        "INSPECT" if input.len() == 9 => None,
        "APPROVE" | "DENY" if input.len() == 10 => Some(digest(&input, "request_entry_sha256")?),
        _ => return Err(fault(FaultCode::Shape)),
    };
    let choice = match (operation, &request_entry_pin) {
        ("INSPECT", None) => CaseOperation::Inspect,
        ("APPROVE", Some(request_entry)) => CaseOperation::Approve { request_entry },
        ("DENY", Some(request_entry)) => CaseOperation::Deny { request_entry },
        _ => return Err(fault(FaultCode::Shape)),
    };
    let scope = scope(&input)?;
    let secret = SessionSecret::from_bytes(*digest(&input, "session")?.as_bytes());
    let proposal_id = ProposalId::parse(string(&input, "proposal_id")?)?;
    let proposal_pin = digest(&input, "proposal_sha256")?;
    let verdict = digest(&input, "verdict_sha256")?;
    let action_pin = digest(&input, "action_sha256")?;
    let request = digest(&input, "request_sha256")?;
    let bytes = read_input(action_path, MAX_ACTION_BYTES as u64)?;
    let action = Action {
        proposal: PinnedProposal { id: &proposal_id, digest: &proposal_pin },
        verdict: &verdict,
        digest: &action_pin,
        bytes: &bytes,
    };
    let finding = LocalAuthority::open(db)?.approval_case(&secret, &scope, action, &request, choice)?;
    let observed = finding.case.is_some();
    let mut reply = success(object([
        ("schema", text("syneqis-approval-case-result/v1")),
        ("operation", text(operation)),
        ("reason", Value::Text(finding.reason)),
        ("authority_position", Value::Integer(finding.authority_position)),
        ("case", finding.case.map(case_json).transpose()?.unwrap_or(Value::Null)),
    ]))?;
    if !observed {
        reply.exit_code = 20;
    }
    Ok(reply)
}

fn case_json(case: ApprovalCase) -> Outcome<Value> {
    Ok(object([
        ("state", Value::Text(case.state)),
        ("request_entry_sha256", text(&hex(case.request_entry_digest.as_bytes()))),
        ("entry_sha256", text(&hex(case.entry_digest.as_bytes()))),
        ("entry", WireV1::parse_strict(&case.entry, &limits())?),
        ("sequence", Value::Integer(case.sequence)),
        ("expires_at", Value::Text(case.expires_at)),
        ("expired", Value::Bool(case.expired)),
    ]))
}

fn string<'a>(fields: &'a BTreeMap<String, Value>, key: &str) -> Outcome<&'a str> {
    match fields.get(key) {
        Some(Value::Text(s)) => Ok(s),
        _ => Err(fault(FaultCode::Shape)),
    }
}

fn digest(fields: &BTreeMap<String, Value>, key: &str) -> Outcome<RawDigest> {
    RawDigest::from_hex(string(fields, key)?)
}
