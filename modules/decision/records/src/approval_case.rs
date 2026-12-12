use super::*;
use syneqis_kernel::ProposalId;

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

pub enum QueueQuery<'a> {
    Pending { after: i64, limit: u32 },
    Case(&'a RawDigest),
}

pub struct QueueItem {
    pub proposal_id: ProposalId,
    pub proposal: RawDigest,
    pub verdict: RawDigest,
    pub action: RawDigest,
    pub request: RawDigest,
    pub case: ApprovalCase,
    pub evidence: Value,
    pub exact_action: Option<Vec<u8>>,
}

pub struct QueuePage {
    pub cases: Vec<QueueItem>,
    pub after: Option<i64>,
}

/// Discover scoped pending cases or read a selected exact case after the caller
/// has recorded a current approval evaluation in the same writer transaction.
pub fn discover_cases(
    db: &mut SqliteSession,
    scope: &ProductScope,
    actor: &OperatorId,
    now: &str,
    pos: i64,
    query: QueueQuery<'_>,
) -> Outcome<QueuePage> {
    let workspace = scope.workspace.as_ref().ok_or_else(|| fault(FaultCode::Scope))?;
    let mut args = vec![t(scope.source_system.as_str()), t(scope.tenant.as_str()), t(workspace.as_str()), n(MAX_ACTION_BYTES as i64)];
    let columns = "SELECT l.seq, r.proposal_id, lower(hex(r.proposal_digest)), lower(hex(r.verdict_digest)),
            lower(hex(r.action_digest)), lower(hex(r.request_digest)), CASE WHEN length(r.action)<=?4 THEN r.action END
        FROM record_requests r
        JOIN decision_proposals p USING(proposal_id)
        JOIN decision_missions m ON m.mission_id=p.mission_id
        JOIN record_ledger l ON l.request_digest=r.request_digest AND l.event='APPROVAL_REQUESTED'
        WHERE m.source_system=?1 AND m.tenant=?2 AND m.workspace=?3";
    let (filter, maximum, exact) = match query {
        QueueQuery::Pending { after, limit } if after >= 0 && (1..=8).contains(&limit) => {
            args.extend([n(after), t(now), t(actor.as_str()), n(i64::from(limit) + 1)]);
            ("AND l.seq>?5 AND r.expires_at>?6 AND r.actor<>?7
              AND NOT EXISTS (SELECT 1 FROM record_decisions d WHERE d.request_digest=r.request_digest)
              AND p.actor<>?7
              AND NOT EXISTS (SELECT 1 FROM adjudication_assessments WHERE proposal_id=r.proposal_id AND actor=?7)
              AND NOT EXISTS (SELECT 1 FROM adjudication_results WHERE proposal_id=r.proposal_id AND actor=?7)
              AND NOT EXISTS (SELECT 1 FROM adjudication_verdicts WHERE proposal_id=r.proposal_id AND digest=r.verdict_digest AND actor=?7)
              AND NOT EXISTS (SELECT 1 FROM adjudication_sessions WHERE proposal_id=r.proposal_id AND actor=?7)
              ORDER BY l.seq LIMIT ?8", limit as usize, false)
        }
        QueueQuery::Pending { .. } => return Err(fault(FaultCode::BadArguments)),
        QueueQuery::Case(request) => {
            args.push(pin(request));
            ("AND r.request_digest=?5 LIMIT 1", 1, true)
        }
    };
    let rows = db.execute(&format!("{columns} {filter}"), &args)?;
    let mut after = None;
    let more = rows.len() > maximum;
    let mut cases = Vec::new();
    let mut prefix = ledger::Prefix::new();
    for row in rows.into_iter().take(maximum) {
        let [SqlValue::Integer(seq), SqlValue::Text(proposal_id), SqlValue::Text(proposal),
            SqlValue::Text(verdict), SqlValue::Text(action), SqlValue::Text(request), SqlValue::Blob(bytes)] =
            <[SqlValue; 7]>::try_from(row).map_err(|_| storage())?
        else { return Err(storage()); };
        if seq <= 0 { return Err(storage()); }
        after = Some(seq);
        let proposal_id = ProposalId::parse(&proposal_id)?;
        let proposal = RawDigest::from_hex(&proposal)?;
        let verdict = RawDigest::from_hex(&verdict)?;
        let action = RawDigest::from_hex(&action)?;
        let request = RawDigest::from_hex(&request)?;
        let artifact = Action {
            proposal: PinnedProposal { id: &proposal_id, digest: &proposal },
            verdict: &verdict,
            bytes: &bytes,
            digest: &action,
        };
        let (case, mut envelope) = match inspect_exact(db, scope, actor, now, pos, artifact, &request, &mut prefix)? {
            Ok(case) => case,
            Err(reason) if reason == "APPROVER_NOT_INDEPENDENT" => continue,
            Err(_) => return Err(storage()),
        };
        if !exact && (case.state != "APPROVAL_REQUESTED" || case.expired || case.sequence != seq) {
            return Err(fault(FaultCode::InconsistentCut));
        }
        let evidence = if exact {
            match envelope.remove("citations") {
                Some(citations @ Value::Array(_)) => citations,
                _ => return Err(storage()),
            }
        } else { Value::Null };
        cases.push(QueueItem { proposal_id, proposal, verdict, action, request, case, evidence,
                               exact_action: exact.then_some(bytes) });
    }
    Ok(QueuePage { cases, after: if more { after } else { None } })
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
    Ok(inspect_exact(db, scope, actor, now, pos, action, request, &mut ledger::Prefix::new())?.map(|(case, _)| case))
}

fn inspect_exact(
    db: &mut SqliteSession,
    scope: &ProductScope,
    actor: &OperatorId,
    now: &str,
    pos: i64,
    action: Action<'_>,
    request: &RawDigest,
    prefix: &mut ledger::Prefix,
) -> Outcome<Result<(ApprovalCase, BTreeMap<String, Value>), String>> {
    Command::Approve { action, request }.validate()?;
    let proposal = match checked_proposal(db, scope, action)? {
        Ok(proposal) => proposal,
        Err(reason) => return Ok(Err(reason)),
    };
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
    let entry = prefix.through(db, scope, *sequence, &entry_digest)?;
    let envelope = decode(&entry)?;
    if get(&envelope, "event")? != state || get(&envelope, "request_sha256")? != hex(request) {
        return Err(storage());
    }
    Ok(Ok((ApprovalCase {
        request_entry_digest,
        entry_digest,
        entry,
        sequence: *sequence,
        state: state.clone(),
        expired: now >= record.expiry.as_str(),
        expires_at: record.expiry,
    }, proposal)))
}
