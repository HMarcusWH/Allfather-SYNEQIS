//! Scoped pre-approved, local synthetic observations under exact consumed requests.
#![forbid(unsafe_code)]
mod descriptor;
mod origin;
mod recurring;
mod schema;
pub use descriptor::{descriptor, recurring_descriptor, Recurrence};
use descriptor::Schedule;
pub use schema::{RECURRING_TABLES, TABLES};
use std::collections::BTreeMap;
use std::fmt::Write;
use syneqis_kernel::{NativeRef, OperatorId, ProductScope, RawDigest, WireRead};
use syneqis_proposals::inspect::{self, ReadOutcome};
use syneqis_storage::{SqlValue, SqliteSession};
use syneqis_wire::{ApiC3938B54D1E7, Fault, FaultCode, Limits, Outcome, Value, WireV1};

pub enum Command<'a> {
    Register {
        request: &'a RawDigest,
        action: &'a RawDigest,
    },
    Tick {
        request: &'a RawDigest,
    },
    TickOccurrence {
        request: &'a RawDigest,
        occurrence: u32,
    },
}
impl Command<'_> {
    fn request(&self) -> &RawDigest {
        match self {
            Self::Register { request, .. } | Self::Tick { request }
            | Self::TickOccurrence { request, .. } => request,
        }
    }
    fn label(&self) -> &'static str {
        match self {
            Self::Register { .. } => "REGISTER",
            Self::Tick { .. } => "TICK",
            Self::TickOccurrence { .. } => "TICK_OCCURRENCE",
        }
    }
    pub fn permission(&self) -> &'static str {
        match self {
            Self::Register { .. } => "intake.register_local_schedule",
            Self::Tick { .. } | Self::TickOccurrence { .. } => "evidence.read",
        }
    }
}
#[derive(Debug)]
#[must_use]
pub struct Finding {
    pub authority_position: i64,
    pub reason: String,
    pub capture_sha256: Option<RawDigest>,
}

/// Exact bytes selected by a successful, currently authorized capture operation.
pub struct CaptureBytes {
    pub receipt: Vec<u8>,
    pub payload: Vec<u8>,
    pub capture_sha256: RawDigest,
}

/// Read back a receipt already checked by `apply` in the same writer transaction.
pub fn checked_capture(
    db: &mut SqliteSession,
    scope: &ProductScope,
    owner: &OperatorId,
    command: &Command<'_>,
    finding: &Finding,
) -> Outcome<Option<CaptureBytes>> {
    let Some(capture_sha256) = finding.capture_sha256 else {
        return Ok(None);
    };
    let (sql, occurrence) = match command {
        Command::Tick { .. } => (
            "SELECT c.envelope,c.payload,c.payload_digest
             FROM monitor_captures c JOIN monitor_schedules s USING(request_digest)
             WHERE s.request_digest=?1 AND s.owner=?2 AND s.source_system=?3
             AND s.tenant=?4 AND s.workspace=?5 AND c.digest=?6",
            None,
        ),
        Command::TickOccurrence { occurrence, .. } => (
            "SELECT c.envelope,c.payload,c.payload_digest
             FROM monitor_occurrences c JOIN monitor_schedules s USING(request_digest)
             WHERE s.request_digest=?1 AND s.owner=?2 AND s.source_system=?3
             AND s.tenant=?4 AND s.workspace=?5 AND c.digest=?6 AND c.occurrence=?7",
            Some(*occurrence),
        ),
        Command::Register { .. } => return Err(storage()),
    };
    let mut params = vec![
        pin(command.request()),
        t(owner.as_str()),
        t(scope.source_system.as_str()),
        t(scope.tenant.as_str()),
        t(workspace(scope)?),
        pin(&capture_sha256),
    ];
    if let Some(occurrence) = occurrence {
        params.push(n(i64::from(occurrence)));
    }
    let rows = db.execute(sql, &params)?;
    let [SqlValue::Blob(receipt), SqlValue::Blob(payload), SqlValue::Blob(source_digest)] =
        only(&rows)?
    else {
        return Err(storage());
    };
    if (receipt.len() > 16384 || payload.len() > syneqis_proposals::MAX_EVIDENCE_BYTES)
        || RawDigest::of(receipt) != capture_sha256
        || RawDigest::of(payload).as_bytes() != source_digest.as_slice()
    {
        return Err(storage());
    }
    Ok(Some(CaptureBytes {
        receipt: receipt.clone(),
        payload: payload.clone(),
        capture_sha256,
    }))
}
struct Host {
    now: String,
    generation: i64,
    policy: RawDigest,
    session: String,
}
type Fields = BTreeMap<String, Value>;
fn bad() -> Fault {
    Fault {
        code: FaultCode::Shape,
        locus: None,
    }
}
fn storage() -> Fault {
    Fault {
        code: FaultCode::Storage,
        locus: None,
    }
}
fn only(rows: &[Vec<SqlValue>]) -> Outcome<&[SqlValue]> {
    match rows {
        [row] => Ok(row),
        _ => Err(storage()),
    }
}
fn t(x: &str) -> SqlValue {
    SqlValue::Text(x.into())
}
fn n(x: i64) -> SqlValue {
    SqlValue::Integer(x)
}
fn b(x: &[u8]) -> SqlValue {
    SqlValue::Blob(x.into())
}
fn pin(x: &RawDigest) -> SqlValue {
    b(x.as_bytes())
}
fn v(x: &str) -> Value {
    Value::Text(x.into())
}
fn hex(x: &RawDigest) -> String {
    let mut s = String::with_capacity(64);
    for byte in x.as_bytes() {
        write!(&mut s, "{byte:02x}").expect("writing to String");
    }
    s
}
fn hex_value(x: &RawDigest) -> Value {
    v(&hex(x))
}
fn digest(bytes: &[u8]) -> Outcome<RawDigest> {
    if bytes.len() != 32 {
        return Err(storage());
    }
    let mut s = String::with_capacity(64);
    for x in bytes {
        write!(&mut s, "{x:02x}").expect("writing to String");
    }
    RawDigest::from_hex(&s)
}
fn workspace(scope: &ProductScope) -> Outcome<&str> {
    scope.workspace.as_ref().map(|w| w.as_str()).ok_or_else(bad)
}
fn scoped(scope: &ProductScope) -> Outcome<Fields> {
    Ok(Fields::from([
        ("source_system".into(), v(scope.source_system.as_str())),
        ("tenant".into(), v(scope.tenant.as_str())),
        ("workspace".into(), v(workspace(scope)?)),
    ]))
}
fn encode(f: Fields) -> Outcome<Vec<u8>> {
    WireV1::canonical_wire(&Value::Object(f), &Limits::hard())
}
fn object(bytes: &[u8]) -> Outcome<Fields> {
    match WireV1::parse_strict(bytes, &Limits::hard())? {
        Value::Object(f) => Ok(f),
        _ => Err(bad()),
    }
}
fn string<'a>(f: &'a Fields, key: &str) -> Outcome<&'a str> {
    match f.get(key) {
        Some(Value::Text(s)) => Ok(s),
        _ => Err(bad()),
    }
}
fn result(
    db: &mut SqliteSession,
    position: i64,
    cmd: &Command<'_>,
    reason: &str,
    capture: Option<RawDigest>,
) -> Outcome<Finding> {
    let captured = capture.as_ref().map(pin).unwrap_or(SqlValue::Null);
    if let Command::TickOccurrence { occurrence, .. } = cmd {
        db.execute(
            "INSERT INTO monitor_occurrence_attempts(position,request_digest,occurrence,reason,capture_digest)
            VALUES(?,?,?,?,?)",
            &[n(position), pin(cmd.request()), n(i64::from(*occurrence)), t(reason), captured],
        )?;
    } else {
        let action = match cmd {
            Command::Register { action, .. } => pin(action),
            _ => SqlValue::Null,
        };
        db.execute("INSERT INTO monitor_attempts(position,command,request_digest,action_digest,reason,capture_digest) VALUES(?,?,?,?,?,?)",
            &[n(position),t(cmd.label()),pin(cmd.request()),action,t(reason),captured])?;
    }
    Ok(Finding {
        authority_position: position,
        reason: reason.into(),
        capture_sha256: capture,
    })
}
pub fn refuse(
    db: &mut SqliteSession,
    position: i64,
    cmd: &Command<'_>,
    reason: &str,
) -> Outcome<Finding> {
    result(db, position, cmd, reason, None)
}

struct Registered {
    position: i64,
    action: RawDigest,
    owner: String,
    reference: Vec<u8>,
    source: RawDigest,
    due: String,
    expiry: String,
    predecessor: Option<RawDigest>,
}
fn registered(
    db: &mut SqliteSession,
    scope: &ProductScope,
    request: &RawDigest,
) -> Outcome<Option<Registered>> {
    let rows=db.execute("SELECT registered_at,action_digest,owner,source_reference,source_digest,due_at,expires_at,supersedes
        FROM monitor_schedules WHERE request_digest=? AND source_system=? AND tenant=? AND workspace=?",
        &[pin(request),t(scope.source_system.as_str()),t(scope.tenant.as_str()),t(workspace(scope)?)])?;
    if rows.is_empty() {
        return Ok(None);
    }
    let [SqlValue::Integer(pos), SqlValue::Blob(action), SqlValue::Text(owner), SqlValue::Blob(reference), SqlValue::Blob(source), SqlValue::Text(due), SqlValue::Text(expiry), prev] =
        only(&rows)?
    else {
        return Err(storage());
    };
    Ok(Some(Registered {
        position: *pos,
        action: digest(action)?,
        owner: owner.clone(),
        reference: reference.clone(),
        source: digest(source)?,
        due: due.clone(),
        expiry: expiry.clone(),
        predecessor: match prev {
            SqlValue::Blob(h) => Some(digest(h)?),
            SqlValue::Null => None,
            _ => return Err(storage()),
        },
    }))
}

fn correction(
    db: &mut SqliteSession,
    scope: &ProductScope,
    actor: &OperatorId,
    s: &Schedule,
    source_position: i64,
) -> Outcome<Option<&'static str>> {
    let Some(parent) = s.predecessor else {
        return Ok(None);
    };
    let rows=db.execute("SELECT p.source_reference,c.source_position, EXISTS(SELECT 1 FROM monitor_captures WHERE supersedes=?1)
        FROM monitor_schedules p JOIN monitor_captures c USING(request_digest)
        WHERE p.request_digest=?1 AND p.source_system=?2 AND p.tenant=?3 AND p.workspace=?4 AND p.owner=?5",
        &[pin(&parent),t(scope.source_system.as_str()),t(scope.tenant.as_str()),t(workspace(scope)?),t(actor.as_str())])?;
    if rows.is_empty() {
        return Ok(Some("CORRECTION_ORIGIN_NOT_FOUND"));
    }
    let [SqlValue::Blob(reference), SqlValue::Integer(previous_position), SqlValue::Integer(taken)] =
        only(&rows)?
    else {
        return Err(storage());
    };
    if *taken != 0 {
        return Ok(Some("CORRECTION_ALREADY_CAPTURED"));
    }
    if source_position <= *previous_position || !descriptor::new_revision(reference, &s.source)? {
        return Ok(Some("CORRECTION_SOURCE_MISMATCH"));
    }
    Ok(None)
}

struct Capture<'a> {
    scope: &'a ProductScope,
    actor: &'a OperatorId,
    request: &'a RawDigest,
    source_position: i64,
    origin: &'a origin::Origin,
}
impl Capture<'_> {
    fn fields(&self, position: i64, now: &str) -> Outcome<Fields> {
        let s = &self.origin.descriptor;
        let mut f = scoped(self.scope)?;
        f.extend(Fields::from([
            ("schema".into(), v("syneqis-synthetic-intake-capture/v1")),
            ("route".into(), v(descriptor::ROUTE)),
            ("request_sha256".into(), hex_value(self.request)),
            ("action_sha256".into(), hex_value(&self.origin.action)),
            ("owner".into(), v(self.actor.as_str())),
            ("position".into(), Value::Integer(position)),
            (
                "source_position".into(),
                Value::Integer(self.source_position),
            ),
            ("source".into(), descriptor::ref_value(&s.source)?),
            ("source_sha256".into(), hex_value(&s.source_digest)),
            ("captured_at".into(), v(now)),
            ("due_at".into(), v(&s.due)),
            (
                "supersedes_request_sha256".into(),
                s.predecessor.as_ref().map(hex_value).unwrap_or(Value::Null),
            ),
        ]));
        Ok(f)
    }
    fn envelope(&self, position: i64, now: &str) -> Outcome<Vec<u8>> {
        encode(self.fields(position, now)?)
    }
    fn previous(&self, db: &mut SqliteSession, payload: &[u8]) -> Outcome<Option<RawDigest>> {
        let rows=db.execute("SELECT position,source_position,CASE WHEN length(payload)=?2 THEN payload END,payload_digest,
            CASE WHEN length(envelope)<=16384 THEN envelope END,digest,supersedes FROM monitor_captures WHERE request_digest=?1",
            &[pin(self.request),n(payload.len() as i64)])?;
        if rows.is_empty() {
            return Ok(None);
        }
        let [SqlValue::Integer(pos), SqlValue::Integer(src), SqlValue::Blob(stored), SqlValue::Blob(payload_pin), SqlValue::Blob(env), SqlValue::Blob(hash), parent] =
            only(&rows)?
        else {
            return Err(storage());
        };
        let original = origin::session_at(db, self.scope, self.actor, *pos, "evidence.read")?;
        let digest = digest(hash)?;
        if stored.as_slice() != payload
            || *parent
                != self
                    .origin
                    .descriptor
                    .predecessor
                    .as_ref()
                    .map(pin)
                    .unwrap_or(SqlValue::Null)
            || *src != self.source_position
            || payload_pin.as_slice() != self.origin.descriptor.source_digest.as_bytes()
            || self.envelope(*pos, &original.now)? != *env
            || RawDigest::of(env) != digest
        {
            return Err(storage());
        }
        Ok(Some(digest))
    }
}

fn terminal_expiry(
    db: &mut SqliteSession,
    request: &RawDigest,
    position: i64,
    now: &str,
    expiry: &str,
) -> Outcome<bool> {
    if !db
        .execute(
            "SELECT position FROM monitor_expirations WHERE request_digest=?",
            &[pin(request)],
        )?
        .is_empty()
    {
        return Ok(true);
    }
    if now < expiry {
        return Ok(false);
    }
    db.execute(
        "INSERT INTO monitor_expirations(request_digest,position) VALUES(?,?)",
        &[pin(request), n(position)],
    )?;
    Ok(true)
}

/// The caller holds a writer transaction from current authenticated evaluation through the attempt and capture.
pub fn apply(
    db: &mut SqliteSession,
    scope: &ProductScope,
    position: i64,
    actor: &OperatorId,
    cmd: &Command<'_>,
    producer_current: impl FnOnce(
        &mut SqliteSession,
        &BTreeMap<String, Value>,
    ) -> Outcome<Option<&'static str>>,
) -> Outcome<Finding> {
    let req = cmd.request();
    let host = origin::session_at(db, scope, actor, position, cmd.permission())?;
    let prior = registered(db, scope, req)?;
    if let Some(reg) = &prior {
        if reg.owner != actor.as_str() {
            return refuse(db, position, cmd, "ACTOR_MISMATCH");
        }
        if let Command::Register { action, .. } = cmd {
            if **action != reg.action {
                return refuse(db, position, cmd, "ACTION_PIN_MISMATCH");
            }
        }
        let admitted = origin::session_at(
            db,
            scope,
            actor,
            reg.position,
            "intake.register_local_schedule",
        )?;
        if let Some(reason) = origin::continuity(db, actor, &host, &admitted)? {
            return refuse(db, position, cmd, reason);
        }
    }
    let action = match cmd {
        Command::Register { action, .. } => **action,
        Command::Tick { .. } | Command::TickOccurrence { .. } => match &prior {
            Some(r) => r.action,
            None => return refuse(db, position, cmd, "SCHEDULE_NOT_FOUND"),
        },
    };
    let origin = match origin::consumed(db, scope, actor, &host, req, &action)? {
        Ok(o) => o,
        Err(r) => return refuse(db, position, cmd, &r),
    };
    if let Some(reason) = producer_current(db, &origin.proposal)? {
        return refuse(db, position, cmd, reason);
    }
    let s = &origin.descriptor;
    match (cmd, s.recurrence) {
        (Command::Tick { .. }, Some(_)) => return refuse(db, position, cmd, "OCCURRENCE_REQUIRED"),
        (Command::TickOccurrence { .. }, None) => {
            return refuse(db, position, cmd, "ONE_SHOT_SCHEDULE")
        }
        (Command::TickOccurrence { occurrence, .. }, Some(recurrence))
            if recurrence.offset(*occurrence).is_none() =>
        {
            return refuse(db, position, cmd, "UNKNOWN_OCCURRENCE");
        }
        _ => {}
    }
    if let Some(reg) = &prior {
        if reg.reference != s.source.canonical_wire_bytes()
            || reg.source != s.source_digest
            || reg.due != s.due
            || reg.expiry != s.expiry
            || reg.predecessor != s.predecessor
        {
            return Err(storage());
        }
    }
    let (payload, source_position) =
        match inspect::evidence(db, scope, &s.source, &s.source_digest)? {
            ReadOutcome::Found {
                payload,
                original_position,
                ..
            } => (payload, original_position),
            ReadOutcome::Refused(reason) => return refuse(db, position, cmd, &reason),
        };
    if let Command::Register { .. } = cmd {
        if prior.is_some() {
            return result(db, position, cmd, "ALREADY_REGISTERED", None);
        }
        if s.expires(&host.now)? {
            return refuse(db, position, cmd, "SCHEDULE_EXPIRED");
        }
        if let Some(reason) = origin.current_basis(db, scope)? {
            return refuse(db, position, cmd, reason);
        }
        if let Some(why) = correction(db, scope, actor, s, source_position)? {
            return refuse(db, position, cmd, why);
        }
        db.execute("INSERT INTO monitor_schedules(request_digest,registered_at,owner,source_system,tenant,workspace,
            action_digest,source_reference,source_digest,due_at,expires_at,supersedes) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            &[pin(req),n(position),t(actor.as_str()),t(scope.source_system.as_str()),t(scope.tenant.as_str()),t(workspace(scope)?),
              pin(&action),b(s.source.canonical_wire_bytes()),pin(&s.source_digest),t(&s.due),t(&s.expiry),
              s.predecessor.as_ref().map(pin).unwrap_or(SqlValue::Null)])?;
        return result(db, position, cmd, "SCHEDULE_REGISTERED", None);
    }
    let capture = Capture {
        scope,
        actor,
        request: req,
        source_position,
        origin: &origin,
    };
    if let Command::TickOccurrence { occurrence, .. } = cmd {
        return recurring::tick(db, &capture, cmd, *occurrence, position, &host.now, &payload);
    }
    if let Some(pin) = capture.previous(db, &payload)? {
        return result(db, position, cmd, "ALREADY_CAPTURED", Some(pin));
    }
    if terminal_expiry(db, req, position, &host.now, &s.expiry)? {
        return refuse(db, position, cmd, "SCHEDULE_EXPIRED");
    }
    if host.now < s.due {
        return refuse(db, position, cmd, "NOT_DUE");
    }
    if let Some(reason) = origin.current_basis(db, scope)? {
        return refuse(db, position, cmd, reason);
    }
    if let Some(why) = correction(db, scope, actor, s, source_position)? {
        return refuse(db, position, cmd, why);
    }
    let envelope = capture.envelope(position, &host.now)?;
    let hash = RawDigest::of(&envelope);
    db.execute("INSERT INTO monitor_captures(request_digest,position,source_position,payload,payload_digest,envelope,digest,supersedes)
        VALUES(?,?,?,?,?,?,?,?)", &[pin(req),n(position),n(source_position),b(&payload),pin(&s.source_digest),b(&envelope),pin(&hash),s.predecessor.as_ref().map(pin).unwrap_or(SqlValue::Null)])?;
    result(db, position, cmd, "CAPTURED", Some(hash))
}

#[cfg(test)]
mod tests;
