//! Local synthetic record approval. The authority owner authenticates each command
//! and holds the same SQLite writer transaction through its domain and ledger writes.
#![forbid(unsafe_code)]
mod ledger;
mod schema;
mod approval_case;
pub use approval_case::{discover_cases, inspect_case, ApprovalCase, QueueItem, QueuePage, QueueQuery};
pub use ledger::{verify, verify_recovery_segments, verify_recovery_tip, History};
pub use schema::TABLES;
use std::collections::BTreeMap;
use std::fmt::Write;
use syneqis_adjudication::current_approval_basis;
pub use syneqis_adjudication::PinnedProposal;
use syneqis_kernel::{OperatorId, ProductScope, RawDigest};
use syneqis_proposals::{inspect, MAX_PROPOSAL_BYTES};
use syneqis_storage::{SqlValue, SqliteSession};
use syneqis_wire::{ApiC3938B54D1E7, Fault, FaultCode, Limits, Outcome, Value, WireV1};
pub use syneqis_proposals::MAX_PROPOSAL_BYTES as MAX_ACTION_BYTES;

#[derive(Clone, Copy)]
pub struct Action<'a> {
    pub proposal: PinnedProposal<'a>,
    pub verdict: &'a RawDigest,
    pub bytes: &'a [u8],
    pub digest: &'a RawDigest,
}
#[derive(Clone, Copy)]
pub enum Command<'a> {
    Request {
        action: Action<'a>,
        ttl_seconds: u32,
    },
    Approve {
        action: Action<'a>,
        request: &'a RawDigest,
    },
    Deny {
        action: Action<'a>,
        request: &'a RawDigest,
    },
    Revoke {
        action: Action<'a>,
        request: &'a RawDigest,
    },
    Consume {
        action: Action<'a>,
        request: &'a RawDigest,
    },
}
impl<'a> Command<'a> {
    pub fn validate(&self) -> Outcome<()> {
        let bytes = self.action().bytes;
        if bytes.len() > MAX_PROPOSAL_BYTES {
            return Err(fault(FaultCode::Limit));
        }
        if bytes.is_empty()
            || matches!(self,Self::Request{ttl_seconds,..} if !(1..=3600).contains(ttl_seconds))
        {
            return Err(fault(FaultCode::BadArguments));
        }
        Ok(())
    }
    fn action(&self) -> Action<'a> {
        match self {
            Self::Request { action, .. }
            | Self::Approve { action, .. }
            | Self::Deny { action, .. }
            | Self::Revoke { action, .. }
            | Self::Consume { action, .. } => *action,
        }
    }
    fn request(&self) -> Option<&RawDigest> {
        match self {
            Self::Request { .. } => None,
            Self::Approve { request, .. }
            | Self::Deny { request, .. }
            | Self::Revoke { request, .. }
            | Self::Consume { request, .. } => Some(*request),
        }
    }
    fn label(&self) -> &'static str {
        match self {
            Self::Request { .. } => "REQUEST",
            Self::Approve { .. } => "APPROVE",
            Self::Deny { .. } => "DENY",
            Self::Revoke { .. } => "REVOKE",
            Self::Consume { .. } => "CONSUME",
        }
    }
}
#[derive(Debug)]
#[must_use]
pub struct Finding {
    pub authority_position: i64,
    pub reason: String,
    pub request_digest: Option<RawDigest>,
    pub entry_digest: Option<RawDigest>,
    pub sequence: Option<i64>,
    pub effect_digest: Option<RawDigest>,
}
impl Finding {
    fn refused(pos: i64, reason: &str) -> Self {
        Self {
            authority_position: pos,
            reason: reason.to_owned(),
            request_digest: None,
            entry_digest: None,
            sequence: None,
            effect_digest: None,
        }
    }
}
fn fault(code: FaultCode) -> Fault {
    Fault { code, locus: None }
}
fn storage() -> Fault {
    fault(FaultCode::Storage)
}
fn t(s: &str) -> SqlValue {
    SqlValue::Text(s.to_owned())
}
fn b(s: &[u8]) -> SqlValue {
    SqlValue::Blob(s.to_owned())
}
fn n(x: i64) -> SqlValue {
    SqlValue::Integer(x)
}
fn pin(d: &RawDigest) -> SqlValue {
    b(d.as_bytes())
}
fn text(s: &str) -> Value {
    Value::Text(s.to_owned())
}
fn hex(d: &RawDigest) -> String {
    let mut s = String::with_capacity(64);
    for c in d.as_bytes() {
        write!(&mut s, "{c:02x}").expect("string")
    }
    s
}
fn fields<'a, const N: usize>(items: [(&'a str, Value); N]) -> BTreeMap<String, Value> {
    items.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()
}
fn canonical(fields: BTreeMap<String, Value>) -> Outcome<Vec<u8>> {
    WireV1::canonical_wire(&Value::Object(fields), &Limits::hard())
}
fn decode(bytes: &[u8]) -> Outcome<BTreeMap<String, Value>> {
    match WireV1::parse_strict(bytes, &Limits::hard())? {
        Value::Object(m) => Ok(m),
        _ => Err(storage()),
    }
}
fn get<'a>(fields: &'a BTreeMap<String, Value>, k: &str) -> Outcome<&'a str> {
    match fields.get(k) {
        Some(Value::Text(s)) => Ok(s),
        _ => Err(storage()),
    }
}
fn scope_fields(scope: &ProductScope) -> Outcome<BTreeMap<String, Value>> {
    Ok(fields([
        ("source_system", text(scope.source_system.as_str())),
        ("tenant", text(scope.tenant.as_str())),
        (
            "workspace",
            text(scope.workspace.as_ref().ok_or_else(storage)?.as_str()),
        ),
    ]))
}

pub fn record_attempt(
    db: &mut SqliteSession,
    cmd: &Command<'_>,
    finding: Finding,
) -> Outcome<Finding> {
    let a = cmd.action();
    db.execute("INSERT INTO record_attempts(position,command,proposal_id,proposal_digest,verdict_digest,action_digest,presented_digest,request_digest,ttl,reason,entry_seq) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        &[n(finding.authority_position),t(cmd.label()),t(a.proposal.id.as_str()),pin(a.proposal.digest),pin(a.verdict),pin(a.digest),pin(&RawDigest::of(a.bytes)),
          cmd.request().map(pin).unwrap_or(SqlValue::Null),match cmd {Command::Request{ttl_seconds,..}=>n(*ttl_seconds as i64),_=>SqlValue::Null},t(&finding.reason),finding.sequence.map(n).unwrap_or(SqlValue::Null)])?;
    Ok(finding)
}
pub fn refuse(
    db: &mut SqliteSession,
    pos: i64,
    cmd: &Command<'_>,
    reason: &str,
) -> Outcome<Finding> {
    record_attempt(db, cmd, Finding::refused(pos, reason))
}

struct Request {
    actor: String,
    expiry: String,
    ttl: i64,
    pin: RawDigest,
}
fn request_envelope(
    scope: &ProductScope,
    a: Action<'_>,
    opener: &str,
    expires: &str,
    ttl: i64,
) -> Outcome<Vec<u8>> {
    let mut f = scope_fields(scope)?;
    f.extend(fields([
        ("schema", text("syneqis-approval-request/v1")),
        ("proposal", text(a.proposal.id.as_str())),
        ("proposal_sha256", text(&hex(a.proposal.digest))),
        ("verdict_sha256", text(&hex(a.verdict))),
        ("operation", text("APPEND_SYNTHETIC_RECORD")),
        ("action_sha256", text(&hex(a.digest))),
        ("action_bytes", Value::Integer(a.bytes.len() as i64)),
        ("requested_by", text(opener)),
        ("expires_at", text(expires)),
        ("ttl_seconds", Value::Integer(ttl)),
    ]));
    canonical(f)
}
fn fetch_request(
    db: &mut SqliteSession,
    scope: &ProductScope,
    a: Action<'_>,
) -> Outcome<Result<Option<Request>, &'static str>> {
    let rows=db.execute("SELECT actor,expires_at,ttl,request_digest,proposal_digest,verdict_digest,action_digest,
       CASE WHEN length(action)<=?2 THEN action END,CASE WHEN length(envelope)<=16384 THEN envelope END
       FROM record_requests WHERE proposal_id=?1",&[t(a.proposal.id.as_str()),n(MAX_PROPOSAL_BYTES as i64)])?;
    let Some(row) = rows.first() else {
        return Ok(Ok(None));
    };
    let [SqlValue::Text(actor), SqlValue::Text(expiry), SqlValue::Integer(ttl), SqlValue::Blob(r), SqlValue::Blob(p), SqlValue::Blob(v), SqlValue::Blob(h), SqlValue::Blob(body), SqlValue::Blob(envelope)] =
        row.as_slice()
    else {
        return Err(storage());
    };
    if p.as_slice() != a.proposal.digest.as_bytes()
        || v.as_slice() != a.verdict.as_bytes()
        || h.as_slice() != a.digest.as_bytes()
    {
        return Ok(Err("ARTIFACT_MISMATCH"));
    }
    let expected = request_envelope(scope, a, actor, expiry, *ttl)?;
    let request_pin = RawDigest::of(envelope);
    if expected != *envelope || r.as_slice() != request_pin.as_bytes() || a.bytes != body.as_slice()
    {
        return Err(storage());
    }
    Ok(Ok(Some(Request {
        actor: actor.clone(),
        expiry: expiry.clone(),
        ttl: *ttl,
        pin: request_pin,
    })))
}
struct Context<'a> {
    scope: &'a ProductScope,
    actor: &'a OperatorId,
    now: &'a str,
    pos: i64,
}
fn checked_proposal(
    db: &mut SqliteSession,
    scope: &ProductScope,
    a: Action<'_>,
) -> Outcome<Result<BTreeMap<String, Value>, String>> {
    if RawDigest::of(a.bytes) != *a.digest {
        return Ok(Err("ACTION_PIN_MISMATCH".to_owned()));
    }
    match inspect::proposal(db, scope, a.proposal.id, a.proposal.digest)? {
        inspect::ReadOutcome::Found { payload, envelope: Some(envelope), .. }
            if payload == a.bytes => Ok(Ok(decode(&envelope)?)),
        inspect::ReadOutcome::Found { envelope: None, .. } => Err(storage()),
        inspect::ReadOutcome::Found { .. } => Ok(Err("ACTION_NOT_PROPOSED".to_owned())),
        inspect::ReadOutcome::Refused(reason) => Ok(Err(reason)),
    }
}

pub fn apply(
    db: &mut SqliteSession,
    scope: &ProductScope,
    actor: &OperatorId,
    now: &str,
    pos: i64,
    cmd: &Command<'_>,
    producer_current: impl FnOnce(
        &mut SqliteSession,
        &BTreeMap<String, Value>,
    ) -> Outcome<Option<&'static str>>,
    signer_current: impl FnOnce(&mut SqliteSession, i64) -> Outcome<bool>,
) -> Outcome<Finding> {
    cmd.validate()?;
    let c = Context {
        scope,
        actor,
        now,
        pos,
    };
    let a = cmd.action();
    let original = match checked_proposal(db, scope, a)? {
        Ok(original) => original,
        Err(reason) => return refuse(db, pos, cmd, &reason),
    };
    if matches!(cmd, Command::Request { .. }) && get(&original, "actor")? != actor.as_str() {
        return refuse(db, pos, cmd, "REQUESTER_NOT_PROPOSAL_AUTHOR");
    }
    let request = match fetch_request(db, scope, a)? {
        Ok(r) => r,
        Err(reason) => return refuse(db, pos, cmd, reason),
    };
    if let Some(expected) = cmd.request() {
        match &request {
            None => return refuse(db, pos, cmd, "APPROVAL_REQUEST_NOT_FOUND"),
            Some(r) if r.pin != *expected => {
                return refuse(db, pos, cmd, "APPROVAL_REQUEST_PIN_MISMATCH")
            }
            _ => (),
        }
    }
    // A deny or revocation is protective even when evidence or the operative policy has changed.
    if !matches!(cmd, Command::Revoke { .. } | Command::Deny { .. }) {
        if let Some(reason) = producer_current(db, &original)? {
            return refuse(db, pos, cmd, reason);
        }
        if let Some(reason) = current_approval_basis(db, scope, a.proposal, a.verdict)? {
            return refuse(db, pos, cmd, reason);
        }
    }
    let result = match cmd {
        Command::Request { ttl_seconds, .. } => open(db, &c, a, *ttl_seconds, request)?,
        _ => transition(db, &c, a, cmd, request.ok_or_else(storage)?, signer_current)?,
    };
    record_attempt(db, cmd, result)
}

fn open(
    db: &mut SqliteSession,
    c: &Context<'_>,
    a: Action<'_>,
    ttl: u32,
    existing: Option<Request>,
) -> Outcome<Finding> {
    if let Some(r) = existing {
        if r.actor != c.actor.as_str() || r.ttl != ttl as i64 {
            return Ok(Finding::refused(c.pos, "REQUEST_CONFLICT"));
        }
        return ledger::existing(db, c.pos, &r.pin, "APPROVAL_REQUESTED", None);
    }
    let times = db.execute(
        "SELECT strftime('%Y-%m-%dT%H:%M:%fZ',?,?)",
        &[t(c.now), t(&format!("+{ttl} seconds"))],
    )?;
    let [SqlValue::Text(expiry)] = times[0].as_slice() else {
        return Err(storage());
    };
    let envelope = request_envelope(c.scope, a, c.actor.as_str(), expiry, ttl as i64)?;
    let digest = RawDigest::of(&envelope);
    db.execute("INSERT INTO record_requests(proposal_id,request_digest,proposal_digest,verdict_digest,action_digest,action,actor,position,expires_at,ttl,envelope) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        &[t(a.proposal.id.as_str()),pin(&digest),pin(a.proposal.digest),pin(a.verdict),pin(a.digest),b(a.bytes),t(c.actor.as_str()),n(c.pos),t(expiry),n(ttl as i64),b(&envelope)])?;
    ledger::append(db, c, &digest, "APPROVAL_REQUESTED", None)
}
fn independent(
    db: &mut SqliteSession,
    c: &Context<'_>,
    a: Action<'_>,
    r: &Request,
) -> Outcome<bool> {
    if r.actor == c.actor.as_str() {
        return Ok(false);
    }
    let rows=db.execute("SELECT EXISTS(SELECT 1 FROM decision_proposals WHERE proposal_id=?1 AND actor=?2
        UNION ALL SELECT 1 FROM adjudication_assessments WHERE proposal_id=?1 AND actor=?2
        UNION ALL SELECT 1 FROM adjudication_results WHERE proposal_id=?1 AND actor=?2
        UNION ALL SELECT 1 FROM adjudication_verdicts WHERE proposal_id=?1 AND digest=?3 AND actor=?2
        UNION ALL SELECT 1 FROM adjudication_sessions WHERE proposal_id=?1 AND actor=?2)",
        &[t(a.proposal.id.as_str()),t(c.actor.as_str()),pin(a.verdict)])?;
    Ok(matches!(rows[0].as_slice(), [SqlValue::Integer(0)]))
}
fn transition(
    db: &mut SqliteSession,
    c: &Context<'_>,
    a: Action<'_>,
    cmd: &Command<'_>,
    r: Request,
    signer_current: impl FnOnce(&mut SqliteSession, i64) -> Outcome<bool>,
) -> Outcome<Finding> {
    let no = |reason| Ok(Finding::refused(c.pos, reason));
    let rows = db.execute(
        "SELECT actor,decision,position FROM record_decisions WHERE request_digest=?",
        &[pin(&r.pin)],
    )?;
    let decision = match rows.first().map(Vec::as_slice) {
        None => None,
        Some([SqlValue::Text(signer), SqlValue::Text(value), SqlValue::Integer(pos)]) => {
            Some((signer.as_str(), value.as_str(), *pos))
        }
        _ => return Err(storage()),
    };
    let used = syneqis_execution::has_exact_effect(db, &r.pin, a.bytes, a.digest)?;
    let revoked = !db
        .execute(
            "SELECT 1 FROM record_revocations WHERE request_digest=?",
            &[pin(&r.pin)],
        )?
        .is_empty();
    if let Command::Revoke { .. } = cmd {
        if !matches!(decision,Some((signer,"APPROVED",_)) if signer==c.actor.as_str()) {
            return no("NOT_APPROVAL_SIGNER");
        }
        if used {
            return no("APPROVAL_ALREADY_CONSUMED");
        }
        if revoked {
            return ledger::existing(db, c.pos, &r.pin, "APPROVAL_REVOKED", None);
        }
        db.execute(
            "INSERT INTO record_revocations(request_digest,position) VALUES(?,?)",
            &[pin(&r.pin), n(c.pos)],
        )?;
        return ledger::append(db, c, &r.pin, "APPROVAL_REVOKED", None);
    }
    if revoked {
        return no("APPROVAL_REVOKED");
    }
    if c.now >= r.expiry.as_str() {
        return no("APPROVAL_EXPIRED");
    }
    match cmd {
        Command::Approve { .. } | Command::Deny { .. } => {
            let value = if matches!(cmd, Command::Approve { .. }) {
                "APPROVED"
            } else {
                "DENIED"
            };
            if !independent(db, c, a, &r)? {
                return no("APPROVER_NOT_INDEPENDENT");
            }
            if let Some((signer, prior, _)) = decision {
                if signer != c.actor.as_str() || prior != value {
                    return no("DECISION_ALREADY_RECORDED");
                }
                return ledger::existing(db, c.pos, &r.pin, value, None);
            }
            db.execute("INSERT INTO record_decisions(request_digest,actor,position,decision) VALUES(?,?,?,?)",&[pin(&r.pin),t(c.actor.as_str()),n(c.pos),t(value)])?;
            ledger::append(db, c, &r.pin, value, None)
        }
        Command::Consume { .. } => {
            if c.actor.as_str() != r.actor {
                return no("REQUESTER_MISMATCH");
            }
            let Some((_, decision, position)) = decision else {
                return no("APPROVAL_REQUIRED");
            };
            if decision != "APPROVED" {
                return no("APPROVAL_DENIED");
            }
            if !signer_current(db, position)? {
                return no("SIGNER_AUTHORITY_INACTIVE");
            }
            if used {
                return ledger::existing(db, c.pos, &r.pin, "LOCAL_RECORD_WRITTEN", Some(*a.digest));
            }
            let receipt = ledger::append(db, c, &r.pin, "LOCAL_RECORD_WRITTEN", Some(*a.digest))?;
            syneqis_execution::append_from_receipt(
                db,
                receipt.sequence.ok_or_else(storage)?,
                receipt.entry_digest.as_ref().ok_or_else(storage)?,
                c.pos,
                &r.pin,
                a.digest,
            )?;
            Ok(receipt)
        }
        _ => Err(storage()),
    }
}


/// Read-only origin for an already consumed exact local action. This is data,
/// not a transferable capability. The authority owner must check current session,
/// signer and producer in the same writer transaction as the downstream command.
pub struct ConsumedOrigin {
    pub effect_position: i64,
    pub signer_position: i64,
    pub proposal: BTreeMap<String, Value>,
}
pub fn recheck_consumed(
    db: &mut SqliteSession,
    scope: &ProductScope,
    actor: &OperatorId,
    now: &str,
    action: Action<'_>,
    request: &RawDigest,
) -> Outcome<Result<ConsumedOrigin, String>> {
    let no = |why: &str| Ok(Err(why.to_owned()));
    Command::Consume { action, request }.validate()?;
    if RawDigest::of(action.bytes) != *action.digest { return no("ACTION_PIN_MISMATCH"); }
    let proposal = match inspect::proposal(db, scope, action.proposal.id, action.proposal.digest)? {
        inspect::ReadOutcome::Found { payload, envelope: Some(envelope), .. } if payload == action.bytes => decode(&envelope)?,
        inspect::ReadOutcome::Found { .. } => return no("ACTION_NOT_PROPOSED"),
        inspect::ReadOutcome::Refused(reason) => return no(&reason),
    };
    if get(&proposal,"actor")? != actor.as_str() { return no("REQUESTER_MISMATCH"); }
    let r = match fetch_request(db,scope,action)? {
        Ok(Some(r)) => r,
        Ok(None) => return no("APPROVAL_REQUEST_NOT_FOUND"),
        Err(reason) => return no(reason),
    };
    if r.pin != *request { return no("APPROVAL_REQUEST_PIN_MISMATCH"); }
    if r.actor != actor.as_str() { return no("REQUESTER_MISMATCH"); }
    if now >= r.expiry.as_str() { return no("APPROVAL_EXPIRED"); }
    if !db.execute("SELECT 1 FROM record_revocations WHERE request_digest=?",&[pin(request)])?.is_empty() {
        return no("APPROVAL_REVOKED");
    }
    let rows = db.execute("SELECT r.position,d.position,e.position,l.seq,l.digest,d.actor
        FROM record_requests r JOIN record_decisions d USING(request_digest)
        JOIN record_effects e USING(request_digest)
        JOIN record_ledger l ON l.request_digest=r.request_digest AND l.position=e.position
        WHERE r.request_digest=? AND d.decision='APPROVED' AND l.event='LOCAL_RECORD_WRITTEN'",&[pin(request)])?;
    if rows.is_empty() { return no("ACTION_NOT_CONSUMED"); }
    let [row] = rows.as_slice() else { return Err(storage()); };
    let [SqlValue::Integer(opened),SqlValue::Integer(signed),SqlValue::Integer(used),
        SqlValue::Integer(seq),SqlValue::Blob(tip),SqlValue::Text(signer)] = row.as_slice()
        else { return Err(storage()); };
    if *seq > ledger::MAX_SEQUENCE {
        return Err(fault(FaultCode::Limit));
    }
    if !(opened < signed && signed < used) || signer == actor.as_str() || *seq <= 0 {
        return Err(storage());
    }
    let mut tip_hex = String::new();
    if tip.len()!=32 { return Err(storage()); }
    for byte in tip { write!(&mut tip_hex,"{byte:02x}").expect("String"); }
    let tip = RawDigest::from_hex(&tip_hex)?;
    if !syneqis_execution::has_exact_effect(db,request,action.bytes,action.digest)? ||
        ledger::verify_prefix(db,scope,*seq,&tip)?.0!="VERIFIED" {
        return Err(storage());
    }
    let human=OperatorId::parse(signer)?;
    if !independent(db,&Context{scope,actor:&human,now,pos:*signed},action,&r)? {
        return Err(storage());
    }
    if let Some(reason)=current_approval_basis(db,scope,action.proposal,action.verdict)? {
        return no(reason);
    }
    Ok(Ok(ConsumedOrigin { effect_position:*used,signer_position:*signed,proposal }))
}
