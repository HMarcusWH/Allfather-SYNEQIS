use super::*;

const GENESIS: &[u8] = b"syneqis-synthetic-decision-ledger/v1/genesis";
const ENTRY_LIMIT: i64 = 16_384;
pub(super) const MAX_SEQUENCE: i64 = 4096;
const SEGMENT_SIZE: i64 = 256;
const SEGMENT_GENESIS: &[u8] = b"syneqis-decision-segments/v1/genesis";

// The last verified entry already commits its whole prefix. A separate
// domain binds the segment boundaries and the previous segment's root
// without changing the historical entry bytes or the SQLite schema.
fn segment_digest(
    parent: RawDigest,
    first: i64,
    last: i64,
    predecessor: RawDigest,
    tip: RawDigest,
) -> RawDigest {
    let mut bytes = b"syneqis-decision-segment/v1\0".to_vec();
    bytes.extend(parent.as_bytes());
    bytes.extend(first.to_be_bytes());
    bytes.extend(last.to_be_bytes());
    bytes.extend(predecessor.as_bytes());
    bytes.extend(tip.as_bytes());
    RawDigest::of(&bytes)
}

// The request and decision rows are already staged under the authority
// writer lock. Reserve room for each outstanding approval and terminal
// transition. Denials and revocations can still close existing cases.
fn check_capacity(db: &mut SqliteSession, seq: i64, event: &str, now: &str) -> Outcome<()> {
    if seq > MAX_SEQUENCE {
        return Err(fault(FaultCode::Limit));
    }
    if matches!(event, "APPROVAL_REQUESTED" | "APPROVED") {
        let rows = db.execute(
            "SELECT coalesce(sum(CASE
                 WHEN d.request_digest IS NULL AND r.expires_at>? THEN 2
                 WHEN d.decision='APPROVED' AND v.request_digest IS NULL AND e.request_digest IS NULL THEN 1
                 ELSE 0 END),0)
             FROM record_requests r
             LEFT JOIN record_decisions d USING(request_digest)
             LEFT JOIN record_revocations v USING(request_digest)
             LEFT JOIN record_effects e USING(request_digest)",
            &[t(now)],
        )?;
        let [SqlValue::Integer(reserved)] = rows.first().ok_or_else(storage)?.as_slice() else {
            return Err(storage());
        };
        if *reserved > MAX_SEQUENCE - seq {
            return Err(fault(FaultCode::Limit));
        }
    }
    Ok(())
}

#[derive(Debug)]
pub struct History {
    pub authority_position: i64,
    pub reason: String,
    pub entry: Option<Vec<u8>>,
    /// Ordered commitments through the requested entry, including a partial
    /// final segment. Empty when verification was refused.
    pub segments: Vec<RawDigest>,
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
    check_capacity(db, seq, event, c.now)?;
    // Before extending a completed segment, verify the existing cut in
    // this same transaction. A damaged segment must never acquire a child.
    if seq > 1 && (seq - 1) % SEGMENT_SIZE == 0 {
        let mut prefix = Prefix::new();
        prefix.through(db, c.scope, seq - 1, &previous)?;
        if c.pos <= prefix.position {
            return Err(storage());
        }
    }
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
    let (reason, entry, segments) = match operator_denial {
        Some(reason) => (reason, None, Vec::new()),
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
        segments,
    })
}

/// Reuse the normal ledger verifier on a detached, owner-held recovery copy.
pub fn verify_recovery_tip(
    db: &mut SqliteSession,
    scope: &ProductScope,
    sequence: i64,
    tip: &RawDigest,
) -> Outcome<()> {
    recovery_cut(db, scope, sequence, tip).map(|_| ())
}

/// Verify the exact terminal checkpoint and every externally retained
/// segment commitment, including order and the possibly partial tail.
pub fn verify_recovery_segments(
    db: &mut SqliteSession,
    scope: &ProductScope,
    sequence: i64,
    tip: &RawDigest,
    segments: &[RawDigest],
) -> Outcome<()> {
    if recovery_cut(db, scope, sequence, tip)? != segments {
        return Err(fault(FaultCode::Conflict));
    }
    Ok(())
}

fn recovery_cut(
    db: &mut SqliteSession,
    scope: &ProductScope,
    sequence: i64,
    tip: &RawDigest,
) -> Outcome<Vec<RawDigest>> {
    if !(1..=MAX_SEQUENCE).contains(&sequence) {
        return Err(fault(FaultCode::Limit));
    }
    let rows = db.execute("SELECT MAX(seq) FROM record_ledger", &[])?;
    if rows.first().map(Vec::as_slice) != Some(&[n(sequence)]) {
        return Err(fault(FaultCode::Conflict));
    }
    let (reason, _, segments) = verify_prefix(db, scope, sequence, tip)?;
    if reason != "VERIFIED" {
        return Err(fault(FaultCode::Conflict));
    }
    Ok(segments)
}
pub(super) fn verify_prefix(
    db: &mut SqliteSession,
    scope: &ProductScope,
    end: i64,
    tip: &RawDigest,
) -> Outcome<(&'static str, Option<Vec<u8>>, Vec<RawDigest>)> {
    if end > MAX_SEQUENCE {
        return Err(fault(FaultCode::Limit));
    }
    let pins = db.execute("SELECT digest FROM record_ledger WHERE seq=?", &[n(end)])?;
    match pins.first().map(Vec::as_slice) {
        None => return Ok(("HISTORY_NOT_FOUND", None, Vec::new())),
        Some([SqlValue::Blob(pin)]) if pin.as_slice() != tip.as_bytes() => {
            return Ok(("HISTORY_PIN_MISMATCH", None, Vec::new()))
        }
        Some([SqlValue::Blob(_)]) => (),
        _ => return Err(storage()),
    }
    let mut prefix = Prefix::new();
    let bytes = prefix.through(db, scope, end, tip)?;
    if end % SEGMENT_SIZE != 0 {
        prefix.seal();
    }
    Ok(("VERIFIED", Some(bytes), prefix.segments))
}

// Private, transaction-local cursor. A pending queue is ordered by its
// latest entry (the opening request). Each new case extends the previous
// verified prefix, with a separate digest check at every selected endpoint.
pub(super) struct Prefix {
    last: i64,
    position: i64,
    previous: RawDigest,
    segment_predecessor: RawDigest,
    segments: Vec<RawDigest>,
    #[cfg(test)]
    pages: usize,
}

impl Prefix {
    pub(super) fn new() -> Self {
        Self {
            last: 0,
            position: 0,
            previous: RawDigest::of(GENESIS),
            segment_predecessor: RawDigest::of(GENESIS),
            segments: Vec::new(),
            #[cfg(test)]
            pages: 0,
        }
    }

    fn seal(&mut self) {
        let parent = self
            .segments
            .last()
            .copied()
            .unwrap_or_else(|| RawDigest::of(SEGMENT_GENESIS));
        let first = self.segments.len() as i64 * SEGMENT_SIZE + 1;
        self.segments.push(segment_digest(
            parent,
            first,
            self.last,
            self.segment_predecessor,
            self.previous,
        ));
        self.segment_predecessor = self.previous;
    }

    pub(super) fn through(
        &mut self,
        db: &mut SqliteSession,
        scope: &ProductScope,
        end: i64,
        tip: &RawDigest,
    ) -> Outcome<Vec<u8>> {
        if end > MAX_SEQUENCE {
            return Err(fault(FaultCode::Limit));
        }
        while self.last < end {
            // At most 32 joined records per worker reply, each with at
            // most two 64 KiB payloads and two 16 KiB envelopes.
            let page_end = end.min(self.last.saturating_add(32));
            #[cfg(test)]
            {
                self.pages += 1;
            }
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
            WHERE l.seq BETWEEN ?1 AND ?7 AND a.reason='GRANTED' AND a.source_system=?4 AND a.tenant=?5 AND a.workspace=?6 ORDER BY l.seq",
            &[n(self.last+1),n(ENTRY_LIMIT),n(MAX_PROPOSAL_BYTES as i64),t(scope.source_system.as_str()),t(scope.tenant.as_str()),t(scope.workspace.as_ref().ok_or_else(storage)?.as_str()),n(page_end)])?;
            if rows.len() as i64 != page_end - self.last {
                return Err(storage());
            }
            for row in rows {
                let (digest, bytes, position) =
                    verify_entry(&row, scope, self.last + 1, &self.previous)?;
                if position <= self.position {
                    return Err(storage());
                }
                self.position = position;
                self.last += 1;
                self.previous = digest;
                if self.last % SEGMENT_SIZE == 0 {
                    self.seal();
                }
                if self.last == end {
                    if digest != *tip {
                        return Err(storage());
                    }
                    return Ok(bytes.to_vec());
                }
            }
        }
        Err(storage())
    }
}

fn verify_entry<'a>(
    row: &'a [SqlValue],
    scope: &ProductScope,
    expected_sequence: i64,
    previous: &RawDigest,
) -> Outcome<(RawDigest, &'a [u8], i64)> {
    let [SqlValue::Integer(seq), SqlValue::Integer(origin), SqlValue::Text(event), SqlValue::Blob(request), SqlValue::Blob(prev), SqlValue::Blob(digest), SqlValue::Blob(bytes), SqlValue::Text(actor), SqlValue::Text(at), SqlValue::Blob(request_bytes), SqlValue::Blob(action_digest), SqlValue::Text(proposal_id), SqlValue::Blob(proposal_pin), SqlValue::Blob(verdict_pin), SqlValue::Text(opener), SqlValue::Integer(ttl), SqlValue::Text(expiry), SqlValue::Blob(action), effect, SqlValue::Integer(source_position), decision, signer, SqlValue::Text(permission), effect_digest] =
        row
    else {
        return Err(storage());
    };
    let actual = RawDigest::of(bytes);
    let request_hash = RawDigest::of(request_bytes);
    let action_hash = RawDigest::of(action);
    if *seq != expected_sequence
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
        || get(&entry, "predecessor")? != hex(previous)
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
    Ok((actual, bytes, *origin))
}

#[cfg(test)]
mod tests {
    use super::*;
    use syneqis_kernel::{ProposalId, SourceSystemId, TenantId, WorkspaceId};

    const NOW: &str = "2030-01-01T00:00:00.000Z";

    fn ok<T>(value: Outcome<T>) -> T {
        value.unwrap_or_else(|_| panic!("unexpected failure on synthetic operation"))
    }

    fn fixture(size: i64) -> (SqliteSession, ProductScope, Vec<RawDigest>) {
        let mut db = ok(SqliteSession::in_memory());
        ok(db.execute("BEGIN IMMEDIATE", &[]));
        ok(db.execute(
            "CREATE TABLE authority_evaluations(
            position INTEGER PRIMARY KEY, actor TEXT, evaluated_at TEXT, permission TEXT,
            reason TEXT, source_system TEXT, tenant TEXT, workspace TEXT) STRICT",
            &[],
        ));
        ok(db.execute(
            "CREATE TABLE decision_proposals(proposal_id TEXT PRIMARY KEY) STRICT",
            &[],
        ));
        for (_, schema) in TABLES {
            ok(db.execute(schema, &[]));
        }
        let scope = ProductScope {
            source_system: ok(SourceSystemId::parse("local")),
            tenant: ok(TenantId::parse("tenant")),
            workspace: Some(ok(WorkspaceId::parse("workspace"))),
        };
        let actor = ok(OperatorId::parse("writer"));
        let mut tips = Vec::new();
        for pos in 1..=size {
            let id = ok(ProposalId::parse(&format!("proposal-{pos}")));
            let digest = RawDigest::of(id.as_str().as_bytes());
            let action = Action {
                proposal: PinnedProposal {
                    id: &id,
                    digest: &digest,
                },
                verdict: &digest,
                bytes: b"local action",
                digest: &RawDigest::of(b"local action"),
            };
            let ctx = Context {
                scope: &scope,
                actor: &actor,
                now: NOW,
                pos,
            };
            ok(db.execute(
                "INSERT INTO authority_evaluations VALUES(?,'writer',?,
                'approval.request_local_record','GRANTED','local','tenant','workspace')",
                &[n(pos), t(NOW)],
            ));
            ok(db.execute(
                "INSERT INTO decision_proposals VALUES(?)",
                &[t(id.as_str())],
            ));
            let receipt = ok(open(&mut db, &ctx, action, 60, None));
            let (Some(seq), Some(pin)) = (receipt.sequence, receipt.entry_digest) else {
                panic!("expected opening entry");
            };
            assert_eq!(seq, pos);
            tips.push(pin);
        }
        (db, scope, tips)
    }

    #[test]
    fn one_prefix_for_eight_targets_and_detect_page_boundary_damage() {
        let (mut db, scope, tips) = fixture(40);
        let mut prefix = Prefix::new();
        for seq in 33..=40 {
            let tip = &tips[seq as usize - 1];
            let entry = ok(prefix.through(&mut db, &scope, seq, tip));
            assert_eq!(RawDigest::of(&entry), *tip);
            let (reason, observed, _) = ok(verify_prefix(&mut db, &scope, seq, tip));
            assert_eq!((reason, observed), ("VERIFIED", Some(entry)));
        }
        // Two worker replies through 33, plus one per additional target.
        assert_eq!(prefix.pages, 9);
        assert!(Prefix::new()
            .through(&mut db, &scope, 40, &tips[38])
            .is_err());
        for seq in [1, 32, 33, 40] {
            ok(db.execute("SAVEPOINT damage", &[]));
            ok(db.execute(
                "UPDATE record_ledger SET predecessor=zeroblob(32) WHERE seq=?",
                &[n(seq)],
            ));
            assert!(verify_prefix(&mut db, &scope, 40, &tips[39]).is_err());
            ok(db.execute("ROLLBACK TO damage", &[]));
            ok(db.execute("RELEASE damage", &[]));
        }
        ok(db.execute("ROLLBACK", &[]));
    }

    #[test]
    fn linked_segment_cuts_recover_only_with_the_original_order_and_tail() {
        let (mut db, scope, tips) = fixture(257);
        let mut cuts = Vec::new();
        for end in 255..=257 {
            let tip = tips[end as usize - 1];
            let (_, _, roots) = ok(verify_prefix(&mut db, &scope, end, &tip));
            cuts.push(roots);
        }
        assert_eq!(cuts[0].len(), 1);
        assert_ne!(cuts[0], cuts[1]);
        assert_eq!(cuts[1].as_slice(), &cuts[2][..1]);
        assert_eq!(cuts[2].len(), 2);
        let final_tip = &tips[256];
        ok(verify_recovery_segments(
            &mut db, &scope, 257, final_tip, &cuts[2],
        ));
        assert!(verify_recovery_segments(&mut db, &scope, 257, final_tip, &cuts[1]).is_err());
        let mut reordered = cuts[2].clone();
        reordered.reverse();
        assert!(verify_recovery_segments(&mut db, &scope, 257, final_tip, &reordered).is_err());
        for seq in [256, 257] {
            ok(db.execute("SAVEPOINT damage", &[]));
            ok(db.execute(
                "UPDATE record_ledger SET predecessor=zeroblob(32) WHERE seq=?",
                &[n(seq)],
            ));
            assert!(verify_recovery_segments(&mut db, &scope, 257, final_tip, &cuts[2]).is_err());
            ok(db.execute("ROLLBACK TO damage", &[]));
            ok(db.execute("RELEASE damage", &[]));
        }
        ok(db.execute("ROLLBACK", &[]));
        assert_eq!(
            hex(&segment_digest(
                RawDigest::of(SEGMENT_GENESIS),
                1,
                256,
                RawDigest::of(GENESIS),
                RawDigest::of(b"example")
            )),
            "9a7bbe1d38ad19549c05636d19d254ebe4897bdf4af2fe17d6f213713f90c70e"
        );
    }

    #[test]
    fn capacity_includes_pending_decisions_and_does_not_consume_a_replay_slot() {
        let (mut db, _, _) = fixture(1);
        ok(check_capacity(&mut db, 4094, "APPROVAL_REQUESTED", NOW));
        assert!(matches!(
            check_capacity(&mut db, 4095, "APPROVAL_REQUESTED", NOW),
            Err(Fault {
                code: FaultCode::Limit,
                ..
            })
        ));
        ok(db.execute("INSERT INTO authority_evaluations(position) VALUES(2)", &[]));
        ok(db.execute("INSERT INTO record_decisions SELECT request_digest,'other',2,'APPROVED' FROM record_requests", &[]));
        ok(check_capacity(&mut db, 4095, "APPROVED", NOW));
        assert!(check_capacity(&mut db, 4096, "APPROVED", NOW).is_err());
        for event in ["DENIED", "APPROVAL_REVOKED", "LOCAL_RECORD_WRITTEN"] {
            ok(check_capacity(&mut db, 4096, event, NOW));
            assert!(matches!(
                check_capacity(&mut db, 4097, event, NOW),
                Err(Fault {
                    code: FaultCode::Limit,
                    ..
                })
            ));
        }
        ok(db.execute("ROLLBACK", &[]));
    }
}
