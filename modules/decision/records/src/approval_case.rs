use super::*;

#[derive(Debug)]
pub struct ApprovalCase {
    pub request_entry_digest: RawDigest,
    pub entry_digest: RawDigest,
    pub entry: Vec<u8>,
    pub sequence: i64,
    pub state: String,
    pub expires_at: String,
    pub expired: bool,
}

/// An independently verified exact request and its latest request-specific ledger entry.
/// The caller evaluates current approval authority within the same transaction.
pub fn inspect_case(
    db: &mut SqliteSession,
    scope: &ProductScope,
    actor: &OperatorId,
    now: &str,
    pos: i64,
    action: Action<'_>,
    request: &RawDigest,
) -> Outcome<Result<ApprovalCase, String>> {
    Command::Approve { action, request }.validate()?;
    if let Err(reason) = checked_proposal(db, scope, action)? {
        return Ok(Err(reason));
    }
    let record = match fetch_request(db, scope, action)? {
        Err(reason) => return Ok(Err(reason.to_owned())),
        Ok(None) => return Ok(Err("APPROVAL_REQUEST_NOT_FOUND".to_owned())),
        Ok(Some(record)) if record.pin != *request => {
            return Ok(Err("APPROVAL_REQUEST_PIN_MISMATCH".to_owned()));
        }
        Ok(Some(record)) => record,
    };
    let context = Context { scope, actor, now, pos };
    if !independent(db, &context, action, &record)? {
        return Ok(Err("APPROVER_NOT_INDEPENDENT".to_owned()));
    }
    let initial = ledger::existing(db, pos, request, "APPROVAL_REQUESTED", None)?;
    let opened = initial.sequence.ok_or_else(storage)?;
    let request_entry_digest = initial.entry_digest.ok_or_else(storage)?;
    let rows = db.execute(
        "SELECT seq,event FROM record_ledger WHERE request_digest=? ORDER BY seq DESC LIMIT 1",
        &[pin(request)],
    )?;
    let Some([SqlValue::Integer(sequence), SqlValue::Text(state)]) =
        rows.first().map(Vec::as_slice)
    else {
        return Err(storage());
    };
    if *sequence < opened || (*sequence == opened) != (state == "APPROVAL_REQUESTED") {
        return Err(storage());
    }
    let latest = ledger::existing(db, pos, request, state, None)?;
    if latest.sequence != Some(*sequence) {
        return Err(storage());
    }
    let entry_digest = latest.entry_digest.ok_or_else(storage)?;
    let (_, entry) = ledger::verify_prefix(db, scope, *sequence, &entry_digest)?;
    let entry = entry.ok_or_else(storage)?;
    let envelope = decode(&entry)?;
    if get(&envelope, "event")? != state || get(&envelope, "request_sha256")? != hex(request) {
        return Err(storage());
    }
    Ok(Ok(ApprovalCase {
        request_entry_digest,
        entry_digest,
        entry,
        sequence: *sequence,
        state: state.clone(),
        expired: now >= record.expiry.as_str(),
        expires_at: record.expiry,
    }))
}
