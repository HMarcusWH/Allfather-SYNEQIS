//! Locate the exact local execution that admitted the schedule. There is no external input channel.
use super::*;
use syneqis_kernel::ProposalId;
use syneqis_proposals::inspect::{self, ReadOutcome};

pub(crate) struct Origin {
    pub descriptor: Schedule,
    pub action: RawDigest,
    pub proposal: Fields,
    id: ProposalId,
    proposal_digest: RawDigest,
    verdict: RawDigest,
}

impl Origin {
    pub fn current_basis(
        &self,
        db: &mut SqliteSession,
        scope: &ProductScope,
    ) -> Outcome<Option<&'static str>> {
        let pinned = syneqis_adjudication::PinnedProposal {
            id: &self.id,
            digest: &self.proposal_digest,
        };
        syneqis_adjudication::current_approval_basis(db, scope, pinned, &self.verdict)
    }
}

pub(crate) fn session_at(
    db: &mut SqliteSession,
    scope: &ProductScope,
    actor: &OperatorId,
    position: i64,
    permission: &str,
) -> Outcome<Host> {
    let rows = db.execute("SELECT evaluated_at,generation,policy_digest,session_id FROM authority_evaluations
        WHERE position=? AND actor=? AND source_system=? AND tenant=? AND workspace=? AND permission=? AND reason='GRANTED'",
        &[n(position),t(actor.as_str()),t(scope.source_system.as_str()),t(scope.tenant.as_str()),
          t(workspace(scope)?),t(permission)])?;
    let [SqlValue::Text(now), SqlValue::Integer(gen), SqlValue::Blob(hash), SqlValue::Text(session)] =
        only(&rows)?
    else {
        return Err(storage());
    };
    Ok(Host {
        now: now.clone(),
        generation: *gen,
        policy: digest(hash)?,
        session: session.clone(),
    })
}

pub(crate) fn continuity(
    db: &mut SqliteSession,
    actor: &OperatorId,
    current: &Host,
    prior: &Host,
) -> Outcome<Option<&'static str>> {
    if current.generation != prior.generation || current.policy != prior.policy {
        return Ok(Some("POLICY_CHANGED"));
    }
    let rows = db.execute("SELECT 1 FROM authority_sessions s WHERE s.session_id=? AND s.actor=? AND s.generation=?
        AND s.issued_at<=? AND s.expires_at>? AND NOT EXISTS(SELECT 1 FROM authority_revocations r WHERE r.session_id=s.session_id)",
        &[t(&prior.session),t(actor.as_str()),n(current.generation),t(&current.now),t(&current.now)])?;
    Ok(rows.is_empty().then_some("ORIGIN_SESSION_INACTIVE"))
}

fn cited(envelope: &[u8], actor: &OperatorId, spec: &Schedule) -> Outcome<bool> {
    let f = object(envelope)?;
    let Some(Value::Array(items)) = f.get("citations") else {
        return Err(storage());
    };
    if string(&f, "actor")? != actor.as_str() || items.len() > syneqis_proposals::MAX_CITATIONS {
        return Err(storage());
    }
    let mut found = false;
    for item in items {
        let Value::Object(c) = item else {
            return Err(storage());
        };
        let key = WireV1::canonical_wire(c.get("reference").ok_or_else(storage)?, &Limits::hard())?;
        if key == spec.source.canonical_wire_bytes()
            && string(c, "payload_sha256")? == hex(&spec.source_digest)
        {
            if found {
                return Err(storage());
            }
            found = true;
        }
    }
    Ok(found)
}

pub(crate) fn consumed(
    db: &mut SqliteSession,
    scope: &ProductScope,
    actor: &OperatorId,
    current: &Host,
    request: &RawDigest,
    expected_action: &RawDigest,
) -> Outcome<Result<Origin, String>> {
    let rows = db.execute("SELECT r.proposal_id,r.proposal_digest,r.actor,r.action_digest,length(r.action),
        CASE WHEN length(r.action)<=?5 THEN r.action END,CASE WHEN length(r.envelope)<=16384 THEN r.envelope END,
        r.verdict_digest,r.ttl,r.expires_at,r.position,d.actor,d.position,e.position,
        l.seq,l.predecessor,l.digest,CASE WHEN length(l.envelope)<=16384 THEN l.envelope END
        FROM record_requests r JOIN record_decisions d USING(request_digest) JOIN record_effects e USING(request_digest)
        JOIN record_ledger l ON l.position=e.position AND l.request_digest=r.request_digest
        JOIN authority_evaluations a ON a.position=e.position
        WHERE r.request_digest=?1 AND a.source_system=?2 AND a.tenant=?3 AND a.workspace=?4
        AND d.decision='APPROVED' AND l.event='LOCAL_RECORD_WRITTEN' AND NOT EXISTS
        (SELECT 1 FROM record_revocations v WHERE v.request_digest=r.request_digest)",
        &[pin(request),t(scope.source_system.as_str()),t(scope.tenant.as_str()),t(workspace(scope)?),n(descriptor::LIMIT)])?;
    if rows.is_empty() {
        return Ok(Err("ACTION_NOT_CONSUMED".into()));
    }
    let [SqlValue::Text(pid), SqlValue::Blob(proposal), SqlValue::Text(owner), SqlValue::Blob(action_hash), SqlValue::Integer(len), body, SqlValue::Blob(request_bytes), SqlValue::Blob(verdict), SqlValue::Integer(ttl), SqlValue::Text(expiry), SqlValue::Integer(opened), SqlValue::Text(signer), SqlValue::Integer(signed), SqlValue::Integer(used), SqlValue::Integer(seq), SqlValue::Blob(pred), SqlValue::Blob(entry_hash), SqlValue::Blob(entry)] =
        only(&rows)?
    else {
        return Err(storage());
    };
    if owner != actor.as_str() {
        return Ok(Err("ACTOR_MISMATCH".into()));
    }
    let action = digest(action_hash)?;
    if action != *expected_action {
        return Ok(Err("ACTION_PIN_MISMATCH".into()));
    }
    if *len > descriptor::LIMIT {
        return Ok(Err("UNSUPPORTED_SCHEDULE".into()));
    }
    let SqlValue::Blob(body) = body else {
        return Err(storage());
    };
    if signer == owner
        || !(opened < signed && signed < used)
        || body.len() as i64 != *len
        || RawDigest::of(body) != action
        || RawDigest::of(request_bytes) != *request
        || RawDigest::of(entry) != digest(entry_hash)?
    {
        return Err(storage());
    }
    let human = OperatorId::parse(signer)?;
    let approval = session_at(db, scope, &human, *signed, "approval.decide_exact_artifact")?;
    let signer_rows = db.execute(
        "SELECT seq,predecessor,digest,CASE WHEN length(envelope)<=16384 THEN envelope END
        FROM record_ledger WHERE position=? AND request_digest=? AND event='APPROVED'",
        &[n(*signed), pin(request)],
    )?;
    let [SqlValue::Integer(approval_seq), SqlValue::Blob(prior_hash), SqlValue::Blob(approval_hash), SqlValue::Blob(approval_body)] =
        only(&signer_rows)?
    else {
        return Err(storage());
    };
    let mut af = scoped(scope)?;
    af.extend(Fields::from([
        ("schema".into(), v("syneqis-synthetic-decision-entry/v1")),
        ("seq".into(), Value::Integer(*approval_seq)),
        ("predecessor".into(), hex_value(&digest(prior_hash)?)),
        ("evaluated_at".into(), v(&approval.now)),
        ("event".into(), v("APPROVED")),
        ("actor".into(), v(signer)),
        ("authority_position".into(), Value::Integer(*signed)),
        ("request_sha256".into(), hex_value(request)),
        ("effect_sha256".into(), Value::Null),
    ]));
    if approval_seq >= seq
        || encode(af)? != *approval_body
        || RawDigest::of(approval_body) != digest(approval_hash)?
    {
        return Err(storage());
    }
    let approved = session_at(db, scope, actor, *used, "approval.consume_local_record")?;
    if let Some(why) = continuity(db, actor, current, &approved)? {
        return Ok(Err(why.into()));
    }
    // The original signer is checked at the time of consumption by N06. A subsequently
    // issued session cannot replace the original owner's consumed-session provenance.
    let proposal = digest(proposal)?;
    let mut rf = scoped(scope)?;
    rf.extend(Fields::from([
        ("schema".into(), v("syneqis-approval-request/v1")),
        ("proposal".into(), v(pid)),
        ("proposal_sha256".into(), hex_value(&proposal)),
        ("verdict_sha256".into(), hex_value(&digest(verdict)?)),
        ("operation".into(), v("APPEND_SYNTHETIC_RECORD")),
        ("action_sha256".into(), hex_value(&action)),
        ("action_bytes".into(), Value::Integer(*len)),
        ("requested_by".into(), v(owner)),
        ("expires_at".into(), v(expiry)),
        ("ttl_seconds".into(), Value::Integer(*ttl)),
    ]));
    let mut ef = scoped(scope)?;
    ef.extend(Fields::from([
        ("schema".into(), v("syneqis-synthetic-decision-entry/v1")),
        ("seq".into(), Value::Integer(*seq)),
        ("predecessor".into(), hex_value(&digest(pred)?)),
        ("evaluated_at".into(), v(&approved.now)),
        ("event".into(), v("LOCAL_RECORD_WRITTEN")),
        ("actor".into(), v(owner)),
        ("authority_position".into(), Value::Integer(*used)),
        ("request_sha256".into(), hex_value(request)),
        ("effect_sha256".into(), hex_value(&action)),
    ]));
    if encode(rf)? != *request_bytes
        || encode(ef)? != *entry
        || !syneqis_execution::has_exact_effect(db, request, body, &action)?
    {
        return Err(storage());
    }
    let Ok(spec) = descriptor::parse(scope, body) else {
        return Ok(Err("UNSUPPORTED_SCHEDULE".into()));
    };
    let id = ProposalId::parse(pid)?;
    let ReadOutcome::Found {
        payload,
        envelope: Some(envelope),
        ..
    } = inspect::proposal(db, scope, &id, &proposal)?
    else {
        return Err(storage());
    };
    if payload != *body {
        return Err(storage());
    }
    if !cited(&envelope, actor, &spec)? {
        return Ok(Err("SOURCE_NOT_APPROVED".into()));
    }
    Ok(Ok(Origin {
        descriptor: spec,
        action,
        proposal: object(&envelope)?,
        id,
        proposal_digest: proposal,
        verdict: digest(verdict)?,
    }))
}
