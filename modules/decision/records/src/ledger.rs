use super::*;

const GENESIS: &[u8] = b"syneqis-synthetic-decision-ledger/v1/genesis";
const ENTRY_LIMIT: i64 = 16_384;
#[derive(Debug)]
pub struct History {
    pub authority_position: i64,
    pub reason: String,
    pub entry: Option<Vec<u8>>,
}

pub(super) fn existing(
    db: &mut SqliteSession,
    pos: i64,
    request: &RawDigest,
    event: &str,
    effect: Option<RawDigest>,
) -> Outcome<Finding> {
    let rows = db.execute(
        "SELECT seq,digest,CASE WHEN length(envelope)<=?3 THEN envelope END FROM record_ledger WHERE request_digest=?1 AND event=?2",
        &[pin(request), t(event), n(ENTRY_LIMIT)],
    )?;
    let Some([SqlValue::Integer(seq), SqlValue::Blob(digest), SqlValue::Blob(envelope)]) =
        rows.first().map(Vec::as_slice)
    else {
        return Err(storage());
    };
    let actual = RawDigest::of(envelope);
    if actual.as_bytes().as_slice() != digest {
        return Err(storage());
    }
    Ok(Finding {
        authority_position: pos,
        reason: "ALREADY_RECORDED".to_owned(),
        request_digest: Some(*request),
        sequence: Some(*seq),
        entry_digest: Some(actual),
        effect_digest: effect,
    })
}
pub(super) fn append(
    db: &mut SqliteSession,
    c: &Context<'_>,
    request: &RawDigest,
    event: &str,
    effect: Option<RawDigest>,
) -> Outcome<Finding> {
    let rows=db.execute("SELECT seq,digest,CASE WHEN length(envelope)<=? THEN envelope END FROM record_ledger ORDER BY seq DESC LIMIT 1",&[n(ENTRY_LIMIT)])?;
    let (seq, previous) = match rows.first().map(Vec::as_slice) {
        None => (1, RawDigest::of(GENESIS)),
        Some([SqlValue::Integer(seq), SqlValue::Blob(pin), SqlValue::Blob(bytes)]) => {
            let hash = RawDigest::of(bytes);
            if hash.as_bytes().as_slice() != pin {
                return Err(storage());
            }
            (seq.checked_add(1).ok_or_else(storage)?, hash)
        }
        _ => return Err(storage()),
    };
    let mut f = scope_fields(c.scope)?;
    f.extend(fields([
        ("schema", text("syneqis-synthetic-decision-entry/v1")),
        ("seq", Value::Integer(seq)),
        ("predecessor", text(&hex(&previous))),
        ("authority_position", Value::Integer(c.pos)),
        ("actor", text(c.actor.as_str())),
        ("evaluated_at", text(c.now)),
        ("event", text(event)),
        ("request_sha256", text(&hex(request))),
        (
            "effect_sha256",
            effect
                .as_ref()
                .map(|d| text(&hex(d)))
                .unwrap_or(Value::Null),
        ),
    ]));
    let bytes = canonical(f)?;
    let digest = RawDigest::of(&bytes);
    db.execute("INSERT INTO record_ledger(seq,position,request_digest,event,predecessor,envelope,digest) VALUES(?,?,?,?,?,?,?)",
        &[n(seq),n(c.pos),pin(request),t(event),pin(&previous),b(&bytes),pin(&digest)])?;
    Ok(Finding {
        authority_position: c.pos,
        reason: event.to_owned(),
        request_digest: Some(*request),
        sequence: Some(seq),
        entry_digest: Some(digest),
        effect_digest: effect,
    })
}
pub fn verify(
    db: &mut SqliteSession,
    scope: &ProductScope,
    pos: i64,
    seq: i64,
    tip: &RawDigest,
    operator_denial: Option<&str>,
) -> Outcome<History> {
    let (reason, entry) = match operator_denial {
        Some(reason) => (reason, None),
        None => verify_prefix(db, scope, seq, tip)?,
    };
    db.execute(
        "INSERT INTO record_reads(position,expected_seq,expected_tip,reason) VALUES(?,?,?,?)",
        &[n(pos), n(seq), pin(tip), t(reason)],
    )?;
    Ok(History {
        authority_position: pos,
        reason: reason.to_owned(),
        entry,
    })
}

/// Reuse the normal ledger verifier on a detached, owner-held recovery copy.
pub fn verify_recovery_tip(db: &mut SqliteSession, scope: &ProductScope, sequence: i64, tip: &RawDigest) -> Outcome<()> {
    if !(1..=2_048).contains(&sequence) { return Err(fault(FaultCode::Limit)); }
    let rows = db.execute("SELECT MAX(seq) FROM record_ledger", &[])?;
    if rows.first().map(Vec::as_slice) != Some(&[n(sequence)]) { return Err(fault(FaultCode::Conflict)); }
    if verify_prefix(db, scope, sequence, tip)?.0 != "VERIFIED" { return Err(fault(FaultCode::Conflict)); }
    Ok(())
}
pub(super) fn verify_prefix(
    db: &mut SqliteSession,
    scope: &ProductScope,
    end: i64,
    tip: &RawDigest,
) -> Outcome<(&'static str, Option<Vec<u8>>)> {
    let pins = db.execute("SELECT digest FROM record_ledger WHERE seq=?", &[n(end)])?;
    match pins.first().map(Vec::as_slice) {
        None => return Ok(("HISTORY_NOT_FOUND", None)),
        Some([SqlValue::Blob(pin)]) if pin.as_slice() != tip.as_bytes() => {
            return Ok(("HISTORY_PIN_MISMATCH", None))
        }
        Some([SqlValue::Blob(_)]) => (),
        _ => return Err(storage()),
    }
    let mut previous = RawDigest::of(GENESIS);
    let mut last = 0;
    while last < end {
        // Fetch one entry at a time to bound the memory footprint irrespective of payload sizes.
        let rows=db.execute("SELECT l.seq,l.position,l.event,l.request_digest,l.predecessor,l.digest,
            CASE WHEN length(l.envelope)<=?2 THEN l.envelope END,a.actor,a.evaluated_at,
            CASE WHEN length(r.envelope)<=?2 THEN r.envelope END,r.action_digest,r.proposal_id,r.proposal_digest,r.verdict_digest,r.actor,r.ttl,r.expires_at,
            CASE WHEN length(r.action)<=?3 THEN r.action END,
            CASE WHEN l.event='LOCAL_RECORD_WRITTEN' AND length(e.payload)<=?3 THEN e.payload END,
            CASE l.event WHEN 'APPROVAL_REQUESTED' THEN r.position WHEN 'APPROVED' THEN d.position
              WHEN 'DENIED' THEN d.position WHEN 'APPROVAL_REVOKED' THEN v.position WHEN 'LOCAL_RECORD_WRITTEN' THEN e.position END,
            d.decision,d.actor,a.permission,CASE WHEN l.event='LOCAL_RECORD_WRITTEN' THEN e.payload_digest END
            FROM record_ledger l JOIN authority_evaluations a ON a.position=l.position
            JOIN record_requests r ON r.request_digest=l.request_digest
            LEFT JOIN record_decisions d ON d.request_digest=l.request_digest
            LEFT JOIN record_revocations v ON v.request_digest=l.request_digest
            LEFT JOIN record_effects e ON e.request_digest=l.request_digest
            WHERE l.seq=?1 AND a.reason='GRANTED' AND a.source_system=?4 AND a.tenant=?5 AND a.workspace=?6",
            &[n(last+1),n(ENTRY_LIMIT),n(MAX_PROPOSAL_BYTES as i64),t(scope.source_system.as_str()),t(scope.tenant.as_str()),t(scope.workspace.as_ref().ok_or_else(storage)?.as_str())])?;
        let Some(
            [SqlValue::Integer(seq), SqlValue::Integer(origin), SqlValue::Text(event), SqlValue::Blob(request), SqlValue::Blob(prev), SqlValue::Blob(digest), SqlValue::Blob(bytes), SqlValue::Text(actor), SqlValue::Text(at), SqlValue::Blob(request_bytes), SqlValue::Blob(action_digest), SqlValue::Text(proposal_id), SqlValue::Blob(proposal_pin), SqlValue::Blob(verdict_pin), SqlValue::Text(opener), SqlValue::Integer(ttl), SqlValue::Text(expiry), SqlValue::Blob(action), effect, SqlValue::Integer(source_position), decision, signer, SqlValue::Text(permission), effect_digest],
        ) = rows.first().map(Vec::as_slice)
        else {
            return Err(storage());
        };
        let actual = RawDigest::of(bytes);
        let request_hash = RawDigest::of(request_bytes);
        let action_hash = RawDigest::of(action);
        if *seq != last + 1
            || *origin != *source_position
            || prev.as_slice() != previous.as_bytes()
            || digest.as_slice() != actual.as_bytes()
            || request.as_slice() != request_hash.as_bytes()
            || action_digest.as_slice() != action_hash.as_bytes()
        {
            return Err(storage());
        }
        let entry = decode(bytes)?;
        let intent = decode(request_bytes)?;
        for encoded in [&entry, &intent] {
            for (name, val) in [
                ("source_system", scope.source_system.as_str()),
                ("tenant", scope.tenant.as_str()),
                (
                    "workspace",
                    scope.workspace.as_ref().ok_or_else(storage)?.as_str(),
                ),
            ] {
                if get(encoded, name)? != val {
                    return Err(storage());
                }
            }
        }
        if get(&entry, "schema")? != "syneqis-synthetic-decision-entry/v1"
            || get(&entry, "predecessor")? != hex(&previous)
            || get(&entry, "request_sha256")? != hex(&request_hash)
            || get(&entry, "actor")? != actor
            || get(&entry, "event")? != event
            || get(&entry, "evaluated_at")? != at
            || !matches!(entry.get("authority_position"),Some(Value::Integer(x)) if x==origin)
            || !matches!(entry.get("seq"),Some(Value::Integer(x)) if x==seq)
        {
            return Err(storage());
        }
        if get(&intent, "schema")? != "syneqis-approval-request/v1"
            || get(&intent, "operation")? != "APPEND_SYNTHETIC_RECORD"
            || get(&intent, "action_sha256")? != hex(&action_hash)
            || get(&intent, "proposal")? != proposal_id
            || RawDigest::from_hex(get(&intent, "proposal_sha256")?)?
                .as_bytes()
                .as_slice()
                != proposal_pin
            || RawDigest::from_hex(get(&intent, "verdict_sha256")?)?
                .as_bytes()
                .as_slice()
                != verdict_pin
            || get(&intent, "requested_by")? != opener
            || get(&intent, "expires_at")? != expiry
            || !matches!(intent.get("ttl_seconds"),Some(Value::Integer(x)) if x==ttl)
            || !matches!(intent.get("action_bytes"),Some(Value::Integer(x)) if *x==action.len() as i64)
        {
            return Err(storage());
        }
        let expected_permission = match event.as_str() {
            "APPROVAL_REQUESTED" if opener == actor => "approval.request_local_record",
            "APPROVED" | "DENIED" if matches!(signer, SqlValue::Text(name) if name == actor) => {
                "approval.decide_exact_artifact"
            }
            "APPROVAL_REVOKED" if matches!(signer, SqlValue::Text(name) if name == actor) => {
                "approval.revoke_local_record"
            }
            "LOCAL_RECORD_WRITTEN" if opener == actor => "approval.consume_local_record",
            _ => return Err(storage()),
        };
        if permission != expected_permission {
            return Err(storage());
        }
        if matches!(event.as_str(), "APPROVED" | "DENIED")
            && !matches!(decision,SqlValue::Text(d) if d==event)
        {
            return Err(storage());
        }
        match (
            event.as_str(),
            effect,
            effect_digest,
            entry.get("effect_sha256"),
        ) {
            (
                "LOCAL_RECORD_WRITTEN",
                SqlValue::Blob(payload),
                SqlValue::Blob(stored),
                Some(Value::Text(pin)),
            ) if *pin == hex(&action_hash) => {
                syneqis_execution::verify_payload(payload, stored, action, &action_hash)?;
            }
            (other, SqlValue::Null, SqlValue::Null, Some(Value::Null))
                if other != "LOCAL_RECORD_WRITTEN" =>
            {
                ()
            }
            _ => return Err(storage()),
        }
        if *seq == end {
            if actual != *tip {
                return Err(storage());
            }
            return Ok(("VERIFIED", Some(bytes.clone())));
        }
        previous = actual;
        last = *seq;
    }
    Err(storage())
}
