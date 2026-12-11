use std::path::Path;

use syneqis_evidence_governance::{recover_cases, CaseRecoveryRequest, CaseWork};
use syneqis_identity::local::SessionSecret;
use syneqis_kernel::RawDigest;
use syneqis_recipient::governed_review::Audience;
use syneqis_wire::{FaultCode, Outcome, Value};

use super::{error, fields, object, read_request, scope, string, value};

pub(super) fn run(work: &Path, history: &Path, authority: &Path, inbox: &Path) -> Outcome<Value> {
    let request = read_request()?;
    let request = fields(&request)?;
    if string(request, "schema")? != "syneqis-i01-case-work-request/v1" {
        return Err(error(FaultCode::Unsupported));
    }
    let operation = string(request, "operation")?;
    let scope = scope(value(request, "scope")?)?;
    let audience = Audience::parse(string(request, "audience")?)?;
    let secret = SessionSecret::from_bytes(*RawDigest::from_hex(string(request, "session")?)?.as_bytes());
    CaseWork::open(work, history, authority, inbox)?.execute(&secret, &scope, audience, operation, request)
}

pub(super) fn recover(
    work: &Path, history: &Path, authority: &Path, inbox: &Path, archive: &Path,
    evidence_archive: &Path,
) -> Outcome<Value> {
    let request = read_request()?;
    let request = fields(&request)?;
    if request.len() != 8 {
        return Err(error(FaultCode::Shape));
    }
    if string(request, "schema")? != "syneqis-i01-case-recovery/v1" {
        return Err(error(FaultCode::Unsupported));
    }
    let digest = |field| RawDigest::from_hex(string(request, field)?);
    let scope = scope(value(request, "scope")?)?;
    let secret = SessionSecret::from_bytes(*digest("session")?.as_bytes());
    let result = recover_cases(work, history, authority, inbox, archive, evidence_archive, &CaseRecoveryRequest {
        secret: &secret, scope: &scope, archive_sha256: digest("archive_sha256")?,
        evidence_archive_sha256: digest("evidence_archive_sha256")?, history_sha256: digest("history_sha256")?,
        authority_sha256: digest("authority_sha256")?, inbox_sha256: digest("inbox_sha256")?,
    })?;
    Ok(object([
        ("restored_events", Value::Integer(result.restored_events)),
        ("custody_transfer", Value::Integer(result.transfer)),
        ("authority_position", Value::Integer(result.authority_position)),
    ]))
}
