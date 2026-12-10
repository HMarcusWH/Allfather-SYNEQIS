//! Operator-held sessions authorize exact local synthetic approval decisions.
use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::Path;
use syneqis_identity::local::approval::{
    Action, ApprovalCase, CaseOperation, PinnedProposal, MAX_ACTION_BYTES,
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

fn execute(args: &[String], input: impl Read) -> Outcome<CliReply> {
    let args = flag_values(args, &["--db", "--action"])?;
    let db = Path::new(args["--db"]);
    let action_path = Path::new(args["--action"]);
    let [wal, shm, journal] = database_sidecars(db);
    distinct_paths(&[db, action_path, &wal, &shm, &journal])?;
    if !db.is_file() {
        return Err(fault(FaultCode::InvalidPath));
    }
    const CAP: usize = 16_384;
    let mut raw = Vec::new();
    input.take((CAP + 1) as u64).read_to_end(&mut raw).map_err(|_| fault(FaultCode::Io))?;
    if raw.len() > CAP {
        return Err(fault(FaultCode::Limit));
    }
    let Value::Object(input) = WireV1::parse_strict(&raw, &limits())? else {
        return Err(fault(FaultCode::Shape));
    };
    if string(&input, "schema")? != "syneqis-approval-case/v1" {
        return Err(fault(FaultCode::Unsupported));
    }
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
    let scope = match input.get("scope") {
        Some(Value::Object(scope)) if scope.len() == 3 => ProductScope {
            source_system: SourceSystemId::parse(string(scope, "source_system")?)?,
            tenant: TenantId::parse(string(scope, "tenant")?)?,
            workspace: Some(WorkspaceId::parse(string(scope, "workspace")?)?),
        },
        _ => return Err(fault(FaultCode::Shape)),
    };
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
