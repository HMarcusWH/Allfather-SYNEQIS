//! Native synthetic council review and arbitration. The trusted host holds the
//! authority writer transaction and supplies its authenticated actor and position.
#![forbid(unsafe_code)]
mod basis;
mod model;
pub mod policy;
mod schema;
use basis::Proposal;
use model::*;
pub use model::{
    Assessment, Command, Finding, PinnedProposal, Recommendation, MAX_ASSESSMENTS,
    MAX_RATIONALE_BYTES,
};
pub use schema::{INDEXES, TABLES};
use syneqis_kernel::{OperatorId, ProductScope, RawDigest, WireRead};
use syneqis_storage::{SqlValue, SqliteSession};
use syneqis_wire::{ApiC3938B54D1E7, Limits, Outcome, Value, WireV1};

const POLICY: &str = "syneqis-local-adjudication/v1";
fn t(s: &str) -> SqlValue {
    SqlValue::Text(s.to_owned())
}
fn b(bytes: &[u8]) -> SqlValue {
    SqlValue::Blob(bytes.to_vec())
}
fn n(value: i64) -> SqlValue {
    SqlValue::Integer(value)
}

struct Decision {
    reason: &'static str,
    digest: Option<RawDigest>,
    verdict: Option<String>,
}
impl Decision {
    fn refused(reason: &'static str) -> Self {
        Self {
            reason,
            digest: None,
            verdict: None,
        }
    }
    fn recorded(reason: &'static str, digest: RawDigest) -> Self {
        Self {
            reason,
            digest: Some(digest),
            verdict: None,
        }
    }
}
struct Record {
    fields: Fields,
    digest: RawDigest,
}
impl Record {
    fn checked(envelope: &SqlValue, digest: &SqlValue) -> Outcome<Self> {
        let (SqlValue::Blob(bytes), SqlValue::Blob(stored)) = (envelope, digest) else {
            return Err(storage());
        };
        let hash = RawDigest::of(bytes);
        if stored.as_slice() != hash.as_bytes() {
            return Err(storage());
        }
        Ok(Self {
            fields: decode(bytes)?,
            digest: hash,
        })
    }
}
fn stored(db: &mut SqliteSession, sql: &str, params: &[SqlValue]) -> Outcome<Option<Record>> {
    let rows = db.execute(sql, params)?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    let [envelope, digest] = row.as_slice() else {
        return Err(storage());
    };
    if rows.len() != 1 {
        return Err(storage());
    }
    Record::checked(envelope, digest).map(Some)
}
fn session(db: &mut SqliteSession, p: PinnedProposal<'_>) -> Outcome<Option<Record>> {
    stored(
        db,
        "SELECT envelope,digest FROM adjudication_sessions WHERE proposal_id=?",
        &[t(p.id.as_str())],
    )
}
fn result(db: &mut SqliteSession, p: PinnedProposal<'_>) -> Outcome<Option<Record>> {
    stored(
        db,
        "SELECT envelope,digest FROM adjudication_results WHERE proposal_id=?",
        &[t(p.id.as_str())],
    )
}
fn retry(stored: &Record, presented: &RawDigest) -> Decision {
    if stored.digest == *presented {
        Decision::recorded("ALREADY_RECORDED", stored.digest)
    } else {
        Decision::refused("IDENTITY_CONFLICT")
    }
}
/// Validate the pinned proposal, critic independence and current open council
/// before the authority owner looks up the proposed agent or its registration.
pub fn review_preflight(
    db: &mut SqliteSession,
    scope: &ProductScope,
    actor: &OperatorId,
    a: &Assessment<'_>,
) -> Outcome<Option<&'static str>> {
    match basis::proposal(db, scope, a.proposal)? {
        Ok(p) => assessment_scope(db, actor, a, &p),
        Err(reason) => Ok(Some(reason)),
    }
}
fn assessment_scope(
    db: &mut SqliteSession,
    actor: &OperatorId,
    a: &Assessment<'_>,
    p: &Proposal,
) -> Outcome<Option<&'static str>> {
    if !p.independent(actor, a) {
        return Ok(Some("HMWH_SELF_REVIEW_MISREPRESENTED_AS_INDEPENDENT"));
    }
    if session(db, a.proposal)?.is_none() {
        return Ok(Some("COUNCIL_NOT_OPEN"));
    }
    if !p.cites(a) {
        return Ok(Some("EVIDENCE_NOT_CITED_BY_PROPOSAL"));
    }
    Ok(None)
}
/// Called inside the owner's transaction after a successful current M02
/// evaluation and, for an assessment, an independent M03 reviewer check.
pub fn apply(
    db: &mut SqliteSession,
    scope: &ProductScope,
    position: i64,
    actor: &OperatorId,
    cmd: &Command<'_>,
) -> Outcome<Finding> {
    cmd.validate()?;
    let p = cmd.proposal();
    let decision = match basis::proposal(db, scope, p)? {
        Err(reason) => Decision::refused(reason),
        Ok(proposal) => match cmd {
            Command::Open(_) => open(db, scope, position, actor, p)?,
            Command::Assess(a) => assess(db, scope, position, actor, a, &proposal)?,
            Command::Freeze(_) => freeze(db, scope, position, actor, p)?,
            Command::Arbitrate { council_digest, .. } => {
                arbitrate(db, scope, position, actor, p, &proposal, *council_digest)?
            }
        },
    };
    audit(
        db,
        scope,
        position,
        Some(actor),
        cmd,
        decision.reason,
        decision.digest,
        decision.verdict,
    )
}
pub fn record_refusal(
    db: &mut SqliteSession,
    scope: &ProductScope,
    position: i64,
    actor: Option<&OperatorId>,
    cmd: &Command<'_>,
    reason: &str,
) -> Outcome<Finding> {
    cmd.validate()?;
    audit(db, scope, position, actor, cmd, reason, None, None)
}
fn audit(
    db: &mut SqliteSession,
    scope: &ProductScope,
    position: i64,
    actor: Option<&OperatorId>,
    cmd: &Command<'_>,
    reason: &str,
    digest: Option<RawDigest>,
    verdict: Option<String>,
) -> Outcome<Finding> {
    let request = cmd.request(scope, actor)?;
    db.execute("INSERT INTO adjudication_attempts(authority_position,proposal_id,command,reason,request,request_digest,record_digest) VALUES(?,?,?,?,?,?,?)",
        &[n(position),t(cmd.proposal().id.as_str()),t(cmd.label()),t(reason),b(&request),b(RawDigest::of(&request).as_bytes()),digest.as_ref().map(|d|b(d.as_bytes())).unwrap_or(SqlValue::Null)])?;
    Ok(Finding {
        authority_position: position,
        reason: reason.to_owned(),
        digest,
        verdict,
    })
}
fn open(
    db: &mut SqliteSession,
    scope: &ProductScope,
    position: i64,
    actor: &OperatorId,
    p: PinnedProposal<'_>,
) -> Outcome<Decision> {
    let envelope = encode(basis_fields(
        "syneqis-council-session/v1",
        scope,
        p,
        Some(actor),
    ))?;
    let digest = RawDigest::of(&envelope);
    if let Some(record) = session(db, p)? {
        return Ok(retry(&record, &digest));
    }
    db.execute("INSERT INTO adjudication_sessions(proposal_id,position,actor,envelope,digest) VALUES(?,?,?,?,?)",
        &[t(p.id.as_str()),n(position),t(actor.as_str()),b(&envelope),b(digest.as_bytes())])?;
    Ok(Decision::recorded("COUNCIL_OPENED", digest))
}
fn assess(
    db: &mut SqliteSession,
    scope: &ProductScope,
    position: i64,
    actor: &OperatorId,
    a: &Assessment<'_>,
    proposal: &Proposal,
) -> Outcome<Decision> {
    if let Some(reason) = assessment_scope(db, actor, a, proposal)? {
        return Ok(Decision::refused(reason));
    }
    let status = basis::evidence_status(db, scope, a.evidence.reference, a.evidence.digest)?;
    if status != "READY" {
        return Ok(Decision::refused(status));
    }
    let p = a.proposal;
    let mut f = basis_fields("syneqis-council-assessment/v1", scope, p, Some(actor));
    f.extend(a.fields()?);
    let envelope = encode(f)?;
    let digest = RawDigest::of(&envelope);
    // Check the actor and agent separately. They may already belong to two
    // different records; either conflict must be an ordinary durable refusal.
    if let Some(r) = stored(
        db,
        "SELECT envelope,digest FROM adjudication_assessments WHERE proposal_id=? AND actor=?",
        &[t(p.id.as_str()), t(actor.as_str())],
    )? {
        return Ok(retry(&r, &digest));
    }
    if stored(db,"SELECT envelope,digest FROM adjudication_assessments WHERE proposal_id=? AND reviewer_agent=?",
        &[t(p.id.as_str()),t(a.reviewer_agent.as_str())])?.is_some(){return Ok(Decision::refused("REVIEWER_ALREADY_ASSIGNED"))}
    if result(db, p)?.is_some() {
        return Ok(Decision::refused("COUNCIL_ALREADY_FROZEN"));
    }
    let rows = db.execute(
        "SELECT count(*) FROM adjudication_assessments WHERE proposal_id=?",
        &[t(p.id.as_str())],
    )?;
    match rows.first().map(Vec::as_slice) {
        Some([SqlValue::Integer(count)]) if *count >= MAX_ASSESSMENTS as i64 => {
            return Ok(Decision::refused("COUNCIL_ASSESSMENT_LIMIT"))
        }
        Some([SqlValue::Integer(_)]) => (),
        _ => return Err(storage()),
    }
    db.execute("INSERT INTO adjudication_assessments(proposal_id,position,actor,reviewer_agent,recommendation,rationale,evidence_reference,evidence_digest,envelope,digest) VALUES(?,?,?,?,?,?,?,?,?,?)",
        &[t(p.id.as_str()),n(position),t(actor.as_str()),t(a.reviewer_agent.as_str()),t(a.recommendation.label()),t(a.rationale),b(a.evidence.reference.canonical_wire_bytes()),b(a.evidence.digest.as_bytes()),b(&envelope),b(digest.as_bytes())])?;
    Ok(Decision::recorded("ASSESSMENT_RECORDED", digest))
}
fn freeze(
    db: &mut SqliteSession,
    scope: &ProductScope,
    position: i64,
    actor: &OperatorId,
    p: PinnedProposal<'_>,
) -> Outcome<Decision> {
    let Some(session) = session(db, p)? else {
        return Ok(Decision::refused("COUNCIL_NOT_OPEN"));
    };
    if let Some(r) = result(db, p)? {
        return Ok(Decision::recorded("ALREADY_RECORDED", r.digest));
    }
    let rows=db.execute("SELECT envelope,digest,actor FROM adjudication_assessments WHERE proposal_id=? ORDER BY actor LIMIT ?",
        &[t(p.id.as_str()),n(MAX_ASSESSMENTS as i64+1)])?;
    if rows.is_empty() {
        return Ok(Decision::refused("HMWH_NO_SUBMITTED_ASSESSMENTS"));
    }
    if rows.len() > MAX_ASSESSMENTS {
        return Err(storage());
    }
    let mut assessments = Vec::with_capacity(rows.len());
    let mut aggregate = Recommendation::ProceedToReview;
    for row in rows {
        let [envelope, pin_bytes, SqlValue::Text(reviewer)] = row.as_slice() else {
            return Err(storage());
        };
        let assessment = Record::checked(envelope, pin_bytes)?;
        if string(&assessment.fields, "actor")? != reviewer
            || RawDigest::from_hex(string(&assessment.fields, "proposal_sha256")?)? != *p.digest
        {
            return Err(storage());
        }
        let recommendation =
            Recommendation::from_label(string(&assessment.fields, "recommendation")?)?;
        aggregate = match (aggregate, recommendation) {
            (Recommendation::Block, _) | (_, Recommendation::Block) => Recommendation::Block,
            (Recommendation::Hold, _) | (_, Recommendation::Hold) => Recommendation::Hold,
            _ => Recommendation::ProceedToReview,
        };
        assessments.push(pin(&assessment.digest));
    }
    let mut fields = basis_fields("syneqis-council-result/v1", scope, p, Some(actor));
    fields.insert("assessments".into(), Value::Array(assessments));
    fields.insert("session_sha256".into(), pin(&session.digest));
    fields.insert("recommendation".into(), v(aggregate.label()));
    let envelope = encode(fields)?;
    let digest = RawDigest::of(&envelope);
    db.execute("INSERT INTO adjudication_results(proposal_id,position,actor,recommendation,envelope,digest) VALUES(?,?,?,?,?,?)",
        &[t(p.id.as_str()),n(position),t(actor.as_str()),t(aggregate.label()),b(&envelope),b(digest.as_bytes())])?;
    Ok(Decision::recorded("COUNCIL_FROZEN", digest))
}
struct Verdict {
    label: &'static str,
    next_stage: &'static str,
    basis: &'static str,
}
/// Ordered gates for the single local policy. The only forward route creates a
/// request for human consideration. Neither that request nor an effect is created here.
fn decide(
    in_scope: bool,
    quarantined: bool,
    withheld: bool,
    council: Option<Recommendation>,
) -> Verdict {
    let (label, next_stage, basis) = if !in_scope {
        (
            "BLOCK",
            "NO_PROGRESSION",
            "ARBITER_REQUESTED_ROUTE_OUTSIDE_V1",
        )
    } else if quarantined {
        (
            "QUARANTINE",
            "M11_INCIDENT_EVALUATION",
            "ARBITER_EVIDENCE_INTEGRITY_OR_RESTRICTION_FAILURE",
        )
    } else if withheld {
        ("BLOCK", "NO_PROGRESSION", "ARBITER_EVIDENCE_WITHHELD")
    } else {
        match council {
            None => ("HOLD", "NO_PROGRESSION", "ARBITER_REQUIRED_HMWH_MISSING"),
            Some(Recommendation::Block) => {
                ("BLOCK", "NO_PROGRESSION", "ARBITER_HMWH_RECOMMENDED_BLOCK")
            }
            Some(Recommendation::Hold) => {
                ("HOLD", "NO_PROGRESSION", "ARBITER_HMWH_RECOMMENDED_HOLD")
            }
            Some(Recommendation::ProceedToReview) => (
                "REQUIRE_HUMAN_APPROVAL",
                "M09_APPROVAL_REQUEST_CREATION",
                "ARBITER_REQUIRES_HUMAN_APPROVAL",
            ),
        }
    };
    Verdict {
        label,
        next_stage,
        basis,
    }
}
struct VerdictBasis {
    fields: Fields,
    digest: RawDigest,
    verdict: Verdict,
}
fn evaluate_basis(
    db: &mut SqliteSession,
    scope: &ProductScope,
    p: PinnedProposal<'_>,
    proposal: &Proposal,
    expected: Option<&RawDigest>,
) -> Outcome<Result<VerdictBasis, &'static str>> {
    let record = result(db, p)?;
    let recommendation = match (record, expected) {
        (None, None) => None,
        (Some(_), None) => return Ok(Err("COUNCIL_PIN_REQUIRED")),
        (Some(r), Some(pin_value)) if r.digest == *pin_value => {
            if RawDigest::from_hex(string(&r.fields, "proposal_sha256")?)? != *p.digest
                || string(&r.fields, "proposal")? != p.id.as_str()
            {
                return Err(storage());
            }
            Some(Recommendation::from_label(string(
                &r.fields,
                "recommendation",
            )?)?)
        }
        _ => return Ok(Err("COUNCIL_PIN_MISMATCH")),
    };
    let (evidence, quarantined, withheld) = basis::readiness(db, scope, proposal)?;
    let active_policy = policy::current(db, scope)?;
    let mut verdict = decide(
        proposal.profile.is_some(),
        quarantined,
        withheld,
        recommendation,
    );
    let mut selected_rule = None;
    if verdict.label == "REQUIRE_HUMAN_APPROVAL" {
        let profile = proposal.profile.ok_or_else(storage)?;
        if let Some((restriction, key)) = active_policy.ordinary(profile, proposal.citations.len())
        {
            verdict = restriction;
            selected_rule = Some(key);
        }
    }
    let mut f = basis_fields("syneqis-arbiter-basis/v1", scope, p, None);
    f.insert("policy".into(), v(POLICY));
    f.insert(
        "policy_revision".into(),
        Value::Integer(active_policy.head.revision),
    );
    f.insert("policy_sha256".into(), pin(&active_policy.head.digest));
    f.insert(
        "selected_rule".into(),
        selected_rule.map(v).unwrap_or(Value::Null),
    );
    f.insert(
        "scope_permitted".into(),
        Value::Bool(proposal.profile.is_some()),
    );
    f.insert("evidence".into(), evidence);
    f.insert("council_sha256".into(), opt_pin(expected));
    f.insert(
        "council_recommendation".into(),
        recommendation.map(|r| v(r.label())).unwrap_or(Value::Null),
    );
    let basis = Value::Object(f);
    let basis_digest = RawDigest::of(&WireV1::canonical_wire(&basis, &Limits::hard())?);
    let Value::Object(f) = basis else {
        unreachable!()
    };
    Ok(Ok(VerdictBasis {
        fields: f,
        digest: basis_digest,
        verdict,
    }))
}

/// Re-evaluate the original pinned verdict's entire authority-independent basis
/// for a subsequent approval gate. The caller authenticates the operator and
/// holds the writer transaction through creation of the dependent record.
pub fn current_approval_basis(
    db: &mut SqliteSession,
    scope: &ProductScope,
    p: PinnedProposal<'_>,
    verdict_pin: &RawDigest,
) -> Outcome<Option<&'static str>> {
    let proposal = match basis::proposal(db, scope, p)? {
        Ok(proposal) => proposal,
        Err(reason) => return Ok(Some(reason)),
    };
    let Some(verdict) = stored(
        db,
        "SELECT envelope,digest FROM adjudication_verdicts WHERE proposal_id=? AND digest=?",
        &[t(p.id.as_str()), b(verdict_pin.as_bytes())],
    )?
    else {
        return Ok(Some("VERDICT_PIN_NOT_FOUND"));
    };
    let f = &verdict.fields;
    if verdict.digest != *verdict_pin
        || string(f, "schema")? != "syneqis-arbiter-verdict/v1"
        || string(f, "source_system")? != scope.source_system.as_str()
        || string(f, "tenant")? != scope.tenant.as_str()
        || Some(string(f, "workspace")?) != scope.workspace.as_ref().map(|w| w.as_str())
        || string(f, "proposal")? != p.id.as_str()
        || RawDigest::from_hex(string(f, "proposal_sha256")?)? != *p.digest
    {
        return Err(storage());
    }
    if string(f, "verdict")? != "REQUIRE_HUMAN_APPROVAL"
        || string(f, "next_stage")? != "M09_APPROVAL_REQUEST_CREATION"
    {
        return Ok(Some("VERDICT_NOT_ELIGIBLE"));
    }
    let council = RawDigest::from_hex(string(f, "council_sha256")?)?;
    let original = RawDigest::from_hex(string(f, "basis_sha256")?)?;
    let basis = match evaluate_basis(db, scope, p, &proposal, Some(&council))? {
        Ok(basis) => basis,
        Err(reason) => return Ok(Some(reason)),
    };
    if original != basis.digest || basis.verdict.label != "REQUIRE_HUMAN_APPROVAL" {
        return Ok(Some("STALE_VERDICT_BASIS"));
    }
    Ok(None)
}
fn arbitrate(
    db: &mut SqliteSession,
    scope: &ProductScope,
    position: i64,
    actor: &OperatorId,
    p: PinnedProposal<'_>,
    proposal: &Proposal,
    expected: Option<&RawDigest>,
) -> Outcome<Decision> {
    let VerdictBasis {
        fields: mut f,
        digest: basis_digest,
        verdict,
    } = match evaluate_basis(db, scope, p, proposal, expected)? {
        Ok(basis) => basis,
        Err(reason) => return Ok(Decision::refused(reason)),
    };
    if let Some(existing) = stored(
        db,
        "SELECT envelope,digest FROM adjudication_verdicts WHERE proposal_id=? AND basis_digest=?",
        &[t(p.id.as_str()), b(basis_digest.as_bytes())],
    )? {
        if RawDigest::from_hex(string(&existing.fields, "basis_sha256")?)? != basis_digest
            || string(&existing.fields, "verdict")? != verdict.label
        {
            return Err(storage());
        }
        return Ok(Decision {
            reason: "ALREADY_RECORDED",
            digest: Some(existing.digest),
            verdict: Some(verdict.label.to_owned()),
        });
    }
    f.insert("schema".into(), v("syneqis-arbiter-verdict/v1"));
    f.insert("actor".into(), v(actor.as_str()));
    f.insert("basis_sha256".into(), pin(&basis_digest));
    f.insert("verdict".into(), v(verdict.label));
    f.insert("next_stage".into(), v(verdict.next_stage));
    f.insert("basis".into(), v(verdict.basis));
    let envelope = encode(f)?;
    let digest = RawDigest::of(&envelope);
    db.execute("INSERT INTO adjudication_verdicts(proposal_id,position,actor,verdict,next_stage,basis,council_digest,basis_digest,envelope,digest) VALUES(?,?,?,?,?,?,?,?,?,?)",
        &[t(p.id.as_str()),n(position),t(actor.as_str()),t(verdict.label),t(verdict.next_stage),t(verdict.basis),
         expected.map(|d|b(d.as_bytes())).unwrap_or(SqlValue::Null),b(basis_digest.as_bytes()),b(&envelope),b(digest.as_bytes())])?;
    Ok(Decision {
        reason: "VERDICT_RECORDED",
        digest: Some(digest),
        verdict: Some(verdict.label.to_owned()),
    })
}
