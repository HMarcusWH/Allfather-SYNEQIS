//! Mission, evidence and proposal admission inside the local authority's transaction.
//! The public host authenticates an operator, checks the current agent contract for
//! submission, and owns commit/rollback. These routines are for its trusted DB handle.
#![forbid(unsafe_code)]

pub mod inspect;
mod model;
mod schema;
pub use model::*;
pub use schema::{INDEXES, TABLES};

use std::collections::BTreeSet;
use syneqis_kernel::{MissionId, NativeRef, OperatorId, ProductScope, RawDigest, WireRead};
use syneqis_storage::{SqlValue, SqliteSession};
use syneqis_wire::{ApiC3938B54D1E7, Fault, FaultCode, Limits, Outcome, Value, WireV1};

/// Digest identifies the admitted intent on both first submission and exact retry.
/// A refusal involving a particular item names the first blocking citation in
/// the caller's declared order. An earlier accepted proposal remains immutable.
#[must_use = "inspect the admission outcome before continuing"]
#[derive(Debug, Eq, PartialEq)]
pub struct Admission {
    pub authority_position: i64,
    pub reason: String,
    pub digest: Option<RawDigest>,
    pub blocking_reference: Option<Vec<u8>>,
    /// Canonical detached commitment for an admitted proposal. The owner
    /// retains these bytes separately from the mutable authority database.
    pub proposal_basis: Option<Vec<u8>>,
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
fn b(v: &[u8]) -> SqlValue {
    SqlValue::Blob(v.to_vec())
}
fn n(v: i64) -> SqlValue {
    SqlValue::Integer(v)
}
fn nullable(value: Option<&str>) -> SqlValue {
    value.map(t).unwrap_or(SqlValue::Null)
}

struct Decision {
    reason: &'static str,
    accepted: bool,
    blocking: Option<Vec<u8>>,
}
impl Decision {
    fn accepted(reason: &'static str) -> Self {
        Self {
            reason,
            accepted: true,
            blocking: None,
        }
    }
    fn refused(reason: &'static str) -> Self {
        Self {
            reason,
            accepted: false,
            blocking: None,
        }
    }
    fn blocked(reason: &'static str, reference: &NativeRef) -> Self {
        Self {
            reason,
            accepted: false,
            blocking: Some(reference.canonical_wire_bytes().to_owned()),
        }
    }
}

struct Intent<'a> {
    position: i64,
    scope: &'a ProductScope,
    actor: &'a OperatorId,
    bytes: &'a [u8],
    digest: RawDigest,
}

/// Select the original use position for an existing submission under the
/// same mission and actor. Only byte-identical retries can reuse its digest.
pub fn submission_position(
    db: &mut SqliteSession,
    actor: &OperatorId,
    proposal: &ProposalInput<'_>,
    position: i64,
) -> Outcome<i64> {
    let rows = db.execute(
        "SELECT submitted_at FROM decision_proposals WHERE proposal_id=? AND mission_id=? AND actor=?",
        &[t(proposal.id.as_str()), t(proposal.mission.as_str()), t(actor.as_str())],
    )?;
    match rows.first().map(Vec::as_slice) {
        None => Ok(position),
        Some([SqlValue::Integer(at)]) if *at > 0 && *at < position => Ok(*at),
        _ => Err(storage()),
    }
}

/// Execute after the operation's current M02/M03 checks under the same writer lock.
/// IDs are caller-stable, opaque IDs. Reusing one with a different scope, actor,
/// assignment, content or citation basis never changes the accepted record.
pub fn apply(
    db: &mut SqliteSession,
    scope: &ProductScope,
    position: i64,
    actor: &OperatorId,
    command: &Command<'_>,
) -> Outcome<Admission> {
    let use_position = match command {
        Command::SubmitConfigured(p, _) => submission_position(db, actor, p, position)?,
        _ => position,
    };
    let bytes = command.intent(scope, Some(actor), use_position)?;
    let hash = RawDigest::of(&bytes);
    let intent = Intent {
        position,
        scope,
        actor,
        bytes: &bytes,
        digest: hash,
    };
    let outcome = match command {
        Command::CreateMission(m) => create(db, &intent, m)?,
        Command::ActivateMission(id) => activate(db, &intent, id)?,
        Command::AttachEvidence(e) => attach(db, &intent, e)?,
        Command::RestrictEvidence(e) => restrict(db, &intent, e)?,
        Command::SubmitProposal(p) | Command::SubmitConfigured(p, _) => submit(db, &intent, p)?,
    };
    let receipt = Admission {
        authority_position: position,
        reason: outcome.reason.to_owned(),
        digest: outcome.accepted.then_some(hash),
        blocking_reference: outcome.blocking,
        proposal_basis: match command {
            Command::SubmitProposal(p) | Command::SubmitConfigured(p, _) if outcome.accepted => {
                Some(proposal_basis(db, &intent, p)?)
            }
            _ => None,
        },
    };
    store_receipt(db, Some(actor), command, &bytes, &hash, &receipt)?;
    Ok(receipt)
}

/// Retain an authentication/contract refusal without reading mission or evidence
/// state. Raw caller-supplied text and binary content do not enter this table.
pub fn record_refusal(
    db: &mut SqliteSession,
    scope: &ProductScope,
    position: i64,
    actor: Option<&OperatorId>,
    command: &Command<'_>,
    reason: &str,
) -> Outcome<Admission> {
    let bytes = command.intent(scope, actor, position)?;
    let receipt = Admission {
        authority_position: position,
        reason: reason.to_owned(),
        digest: None,
        blocking_reference: None,
        proposal_basis: None,
    };
    store_receipt(db, actor, command, &bytes, &RawDigest::of(&bytes), &receipt)?;
    Ok(receipt)
}

fn store_receipt(
    db: &mut SqliteSession,
    actor: Option<&OperatorId>,
    command: &Command<'_>,
    request: &[u8],
    pin: &RawDigest,
    result: &Admission,
) -> Outcome<()> {
    db.execute("INSERT INTO decision_attempts(authority_position,command,mission_id,proposal_id,actor,request,request_digest,reason,record_digest,blocking_reference) VALUES(?,?,?,?,?,?,?,?,?,?)",
        &[n(result.authority_position),t(command.label()),t(command.mission().as_str()),nullable(command.proposal_id().map(|id|id.as_str())),
          nullable(actor.map(OperatorId::as_str)),b(request),b(pin.as_bytes()),t(&result.reason),
          result.digest.as_ref().map(|v|b(v.as_bytes())).unwrap_or(SqlValue::Null),
          result.blocking_reference.as_deref().map(b).unwrap_or(SqlValue::Null)])?;
    Ok(())
}

fn existing(
    db: &mut SqliteSession,
    sql: &str,
    id: SqlValue,
    intent: &Intent<'_>,
) -> Outcome<Option<Decision>> {
    let rows = db.execute(sql, &[id, b(intent.bytes), b(intent.digest.as_bytes())])?;
    match rows.as_slice() {
        [] => Ok(None),
        [row] => match row.as_slice() {
            [SqlValue::Integer(1)] => Ok(Some(Decision::accepted("ALREADY_RECORDED"))),
            [SqlValue::Integer(0)] => Ok(Some(Decision::refused("IDENTITY_CONFLICT"))),
            _ => Err(storage()),
        },
        _ => Err(storage()),
    }
}

fn create(
    db: &mut SqliteSession,
    intent: &Intent<'_>,
    mission: &MissionSpec<'_>,
) -> Outcome<Decision> {
    let Some(workspace) = &intent.scope.workspace else {
        return Ok(Decision::refused("MISSION_SCOPE_MISMATCH"));
    };
    if let Some(result) = existing(
        db,
        "SELECT intent=?2 AND intent_digest=?3 FROM decision_missions WHERE mission_id=?1",
        t(mission.id.as_str()),
        intent,
    )? {
        return Ok(result);
    }
    db.execute("INSERT INTO decision_missions(mission_id,created_at,creator,source_system,tenant,workspace,objective,agent_id,contract_id,contract_version,intent,intent_digest) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        &[t(mission.id.as_str()),n(intent.position),t(intent.actor.as_str()),t(intent.scope.source_system.as_str()),t(intent.scope.tenant.as_str()),t(workspace.as_str()),
        t(mission.objective),t(mission.agent.as_str()),t(mission.contract.as_str()),n(mission.version),b(intent.bytes),b(intent.digest.as_bytes())])?;
    Ok(Decision::accepted("MISSION_CREATED"))
}

struct Mission {
    creator: String,
    agent: String,
    contract: String,
    version: i64,
    active: bool,
}
fn mission(
    db: &mut SqliteSession,
    scope: &ProductScope,
    id: &MissionId,
    require_active: bool,
) -> Outcome<Result<Mission, Decision>> {
    let rows=db.execute("SELECT m.source_system,m.tenant,m.workspace,m.creator,m.agent_id,m.contract_id,m.contract_version,
        EXISTS(SELECT 1 FROM decision_activations WHERE mission_id=m.mission_id) FROM decision_missions m WHERE m.mission_id=?1", &[t(id.as_str())])?;
    match rows.first().map(Vec::as_slice) {
        None => Ok(Err(Decision::refused("MISSION_NOT_FOUND"))),
        Some(
            [SqlValue::Text(source), SqlValue::Text(tenant), SqlValue::Text(workspace), SqlValue::Text(creator), SqlValue::Text(agent), SqlValue::Text(contract), SqlValue::Integer(version), SqlValue::Integer(active)],
        ) => {
            if source != scope.source_system.as_str()
                || tenant != scope.tenant.as_str()
                || scope
                    .workspace
                    .as_ref()
                    .is_none_or(|w| w.as_str() != workspace)
            {
                return Ok(Err(Decision::refused("MISSION_SCOPE_MISMATCH")));
            }
            if require_active && *active == 0 {
                return Ok(Err(Decision::refused("MISSION_NOT_ACTIVE")));
            }
            Ok(Ok(Mission {
                creator: creator.clone(),
                agent: agent.clone(),
                contract: contract.clone(),
                version: *version,
                active: *active == 1,
            }))
        }
        _ => Err(storage()),
    }
}

fn activate(db: &mut SqliteSession, intent: &Intent<'_>, id: &MissionId) -> Outcome<Decision> {
    let state = match mission(db, intent.scope, id, false)? {
        Ok(m) => m,
        Err(deny) => return Ok(deny),
    };
    if state.active {
        return existing(
            db,
            "SELECT intent=?2 AND intent_digest=?3 FROM decision_activations WHERE mission_id=?1",
            t(id.as_str()),
            intent,
        )?
        .ok_or_else(storage);
    }
    db.execute("INSERT INTO decision_activations(mission_id,activated_at,actor,intent,intent_digest) VALUES(?,?,?,?,?)",
        &[t(id.as_str()),n(intent.position),t(intent.actor.as_str()),b(intent.bytes),b(intent.digest.as_bytes())])?;
    Ok(Decision::accepted("MISSION_ACTIVATED"))
}

fn evidence_scope(scope: &ProductScope, reference: &NativeRef) -> Outcome<bool> {
    let limits = Limits::hard();
    let Value::Object(v) = WireV1::parse_strict(reference.canonical_wire_bytes(), &limits)? else {
        return Err(storage());
    };
    let (Some(Value::Text(id)), Some(Value::Text(version))) =
        (v.get("native_id"), v.get("version"))
    else {
        return Err(storage());
    };
    Ok(scope
        .record_ref("EVIDENCE", id, version, &limits)?
        .same_identity(reference))
}

fn attach(db: &mut SqliteSession, intent: &Intent<'_>, e: &EvidenceInput<'_>) -> Outcome<Decision> {
    if let Err(deny) = mission(db, intent.scope, e.mission, true)? {
        return Ok(deny);
    }
    if !evidence_scope(intent.scope, e.reference)? {
        return Ok(Decision::blocked("EVIDENCE_SCOPE_MISMATCH", e.reference));
    }
    if RawDigest::of(e.payload) != *e.digest {
        return Ok(Decision::blocked("EVIDENCE_DIGEST_MISMATCH", e.reference));
    }
    let key = e.reference.canonical_wire_bytes();
    if let Some(result) = existing(
        db,
        "SELECT intent=?2 AND intent_digest=?3 FROM decision_evidence WHERE reference=?1",
        b(key),
        intent,
    )? {
        return Ok(result);
    }
    db.execute("INSERT INTO decision_evidence(reference,mission_id,attached_at,actor,payload,payload_digest,intent,intent_digest) VALUES(?,?,?,?,?,?,?,?)",
        &[b(key),t(e.mission.as_str()),n(intent.position),t(intent.actor.as_str()),b(e.payload),b(e.digest.as_bytes()),b(intent.bytes),b(intent.digest.as_bytes())])?;
    Ok(Decision::accepted("EVIDENCE_ATTACHED"))
}

/// Inspect evidence only after matching its mission. A proposal cannot inspect
/// restricted bytes or discover whether its supplied digest matches them.
fn evidence_ready(
    db: &mut SqliteSession,
    id: &MissionId,
    scope: &ProductScope,
    c: Citation<'_>,
    check_restriction: bool,
) -> Outcome<Option<Decision>> {
    if !evidence_scope(scope, c.reference)? {
        return Ok(Some(Decision::blocked(
            "EVIDENCE_SCOPE_MISMATCH",
            c.reference,
        )));
    }
    let rows=db.execute("SELECT e.mission_id,e.payload_digest,
        CASE WHEN e.mission_id=?2 AND (?4=0 OR r.reference IS NULL) AND length(e.payload)<=?3 THEN e.payload END,r.restriction
        FROM decision_evidence e LEFT JOIN decision_restrictions r ON r.reference=e.reference WHERE e.reference=?1",
        &[b(c.reference.canonical_wire_bytes()),t(id.as_str()),n(MAX_EVIDENCE_BYTES as i64),n(i64::from(check_restriction))])?;
    let Some(row) = rows.first() else {
        return Ok(Some(Decision::blocked("EVIDENCE_NOT_FOUND", c.reference)));
    };
    let [SqlValue::Text(mission), SqlValue::Blob(pin), payload, status] = row.as_slice() else {
        return Err(storage());
    };
    if mission != id.as_str() {
        return Ok(Some(Decision::blocked(
            "EVIDENCE_SCOPE_MISMATCH",
            c.reference,
        )));
    }
    if check_restriction {
        match status {
            SqlValue::Null => (),
            SqlValue::Text(s) if s == "WITHHELD" => {
                return Ok(Some(Decision::blocked("EVIDENCE_WITHHELD", c.reference)));
            }
            SqlValue::Text(s) if s == "QUARANTINED" => {
                return Ok(Some(Decision::blocked("EVIDENCE_QUARANTINED", c.reference)));
            }
            _ => return Err(storage()),
        }
    }
    let SqlValue::Blob(payload) = payload else {
        return Err(storage());
    };
    let digest = RawDigest::of(payload);
    if digest.as_bytes().as_slice() != pin.as_slice() {
        return Err(storage());
    }
    if digest != *c.digest {
        return Ok(Some(Decision::blocked(
            "EVIDENCE_DIGEST_MISMATCH",
            c.reference,
        )));
    }
    Ok(None)
}

fn restrict(
    db: &mut SqliteSession,
    intent: &Intent<'_>,
    e: &RestrictionInput<'_>,
) -> Outcome<Decision> {
    if let Err(deny) = mission(db, intent.scope, e.mission, true)? {
        return Ok(deny);
    }
    if let Some(deny) = evidence_ready(
        db,
        e.mission,
        intent.scope,
        Citation {
            reference: e.reference,
            digest: e.digest,
        },
        false,
    )? {
        return Ok(deny);
    }
    let key = e.reference.canonical_wire_bytes();
    if let Some(result) = existing(
        db,
        "SELECT intent=?2 AND intent_digest=?3 FROM decision_restrictions WHERE reference=?1",
        b(key),
        intent,
    )? {
        return Ok(result);
    }
    db.execute("INSERT INTO decision_restrictions(reference,mission_id,payload_digest,restriction,restricted_at,actor,intent,intent_digest) VALUES(?,?,?,?,?,?,?,?)",
        &[b(key),t(e.mission.as_str()),b(e.digest.as_bytes()),t(e.restriction.label()),n(intent.position),t(intent.actor.as_str()),b(intent.bytes),b(intent.digest.as_bytes())])?;
    Ok(Decision::accepted("EVIDENCE_RESTRICTED"))
}

/// Check the author's active mission and exact assignment before the authority
/// consults the live agent registry. Both checks share the caller's transaction.
pub fn submission_scope_refusal(
    db: &mut SqliteSession,
    scope: &ProductScope,
    actor: &OperatorId,
    p: &ProposalInput<'_>,
) -> Outcome<Option<&'static str>> {
    let assignment = match mission(db, scope, p.mission, true)? {
        Ok(m) => m,
        Err(deny) => return Ok(Some(deny.reason)),
    };
    if assignment.creator != actor.as_str() {
        return Ok(Some("MISSION_OPERATOR_MISMATCH"));
    }
    if assignment.agent != p.agent.as_str()
        || assignment.contract != p.contract.as_str()
        || assignment.version != p.version
    {
        return Ok(Some("MISSION_ASSIGNMENT_MISMATCH"));
    }
    Ok(None)
}

fn submit(db: &mut SqliteSession, intent: &Intent<'_>, p: &ProposalInput<'_>) -> Outcome<Decision> {
    if let Some(reason) = submission_scope_refusal(db, intent.scope, intent.actor, p)? {
        return Ok(Decision::refused(reason));
    }
    if p.evidence.is_empty() {
        return Ok(Decision::refused("EVIDENCE_REQUIRED"));
    }
    let mut distinct = BTreeSet::new();
    for &citation in p.evidence {
        if !distinct.insert(citation.reference.canonical_wire_bytes()) {
            return Ok(Decision::blocked("DUPLICATE_CITATION", citation.reference));
        }
        if let Some(deny) = evidence_ready(db, p.mission, intent.scope, citation, true)? {
            return Ok(deny);
        }
    }
    if let Some(result) = existing(
        db,
        "SELECT envelope=?2 AND submission_digest=?3 FROM decision_proposals WHERE proposal_id=?1",
        t(p.id.as_str()),
        intent,
    )? {
        return Ok(result);
    }
    db.execute("INSERT INTO decision_proposals(proposal_id,mission_id,submitted_at,actor,content,envelope,submission_digest) VALUES(?,?,?,?,?,?,?)",
        &[t(p.id.as_str()),t(p.mission.as_str()),n(intent.position),t(intent.actor.as_str()),b(p.content),b(intent.bytes),b(intent.digest.as_bytes())])?;
    for (ordinal, citation) in p.evidence.iter().enumerate() {
        db.execute("INSERT INTO decision_citations(proposal_id,mission_id,ordinal,reference,payload_digest) VALUES(?,?,?,?,?)",
            &[t(p.id.as_str()),t(p.mission.as_str()),n(ordinal as i64),b(citation.reference.canonical_wire_bytes()),b(citation.digest.as_bytes())])?;
    }
    Ok(Decision::accepted("PROPOSAL_SUBMITTED"))
}

/// Reconstruct both commands from the admitted assignment while still holding
/// the same writer lock. Bind the original positions even on an exact retry.
fn proposal_basis(db: &mut SqliteSession, intent: &Intent<'_>, p: &ProposalInput<'_>) -> Outcome<Vec<u8>> {
    use SqlValue::{Blob, Integer, Text};
    let rows = db.execute(
        "SELECT m.created_at,a.activated_at,p.submitted_at,a.actor,
            CASE WHEN length(CAST(m.objective AS BLOB))<=4096 THEN m.objective END,
            CASE WHEN length(m.intent)<=16384 THEN m.intent END,m.intent_digest,
            CASE WHEN length(a.intent)<=16384 THEN a.intent END,a.intent_digest
         FROM decision_proposals p
         JOIN decision_missions m ON m.mission_id=p.mission_id
         JOIN decision_activations a ON a.mission_id=m.mission_id
         WHERE p.proposal_id=? AND p.mission_id=? AND p.submission_digest=?
         AND p.actor=m.creator AND p.actor=?",
        &[t(p.id.as_str()),t(p.mission.as_str()),b(intent.digest.as_bytes()),t(intent.actor.as_str())],
    )?;
    let [row] = rows.as_slice() else { return Err(storage()); };
    let [Integer(created), Integer(activated), Integer(submitted), Text(activator),
        Text(objective), Blob(creation), Blob(creation_hash), Blob(activation), Blob(activation_hash)]
        = row.as_slice() else { return Err(storage()); };
    let mission = Command::CreateMission(MissionSpec {
        id: p.mission, objective, agent: p.agent, contract: p.contract, version: p.version,
    });
    let activate = Command::ActivateMission(p.mission);
    let creation_pin = RawDigest::of(creation);
    let activation_pin = RawDigest::of(activation);
    if *created <= 0 || created >= activated || activated >= submitted
        || creation_pin.as_bytes().as_slice() != creation_hash
        || activation_pin.as_bytes().as_slice() != activation_hash
        || mission.intent(intent.scope, Some(intent.actor), *created)? != *creation
        || activate.intent(intent.scope, Some(&OperatorId::parse(activator)?), *activated)? != *activation
    {
        return Err(storage());
    }
    let workspace = intent.scope.workspace.as_ref().ok_or_else(storage)?;
    let fields = [
        ("schema", text("syneqis-proposal-basis/v1")),
        ("source_system", text(intent.scope.source_system.as_str())),
        ("tenant", text(intent.scope.tenant.as_str())),
        ("workspace", text(workspace.as_str())),
        ("mission", text(p.mission.as_str())),
        ("proposal", text(p.id.as_str())),
        ("proposal_sha256", hex(&intent.digest)),
        ("created_at", Value::Integer(*created)),
        ("activated_at", Value::Integer(*activated)),
        ("submitted_at", Value::Integer(*submitted)),
        ("objective_sha256", hex(&RawDigest::of(objective.as_bytes()))),
        ("creation_sha256", hex(&creation_pin)),
        ("activation_sha256", hex(&activation_pin)),
    ];
    WireV1::canonical_wire(&Value::Object(fields.into_iter().map(|(k, v)| (k.into(), v)).collect()), &Limits::hard())
}
