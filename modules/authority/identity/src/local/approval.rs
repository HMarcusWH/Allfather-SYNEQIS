//! Human approvals are evaluated and consumed within the scoped authority writer transaction.
use super::eligibility::{record_check, CapabilityRequest, Compatibility};
use super::Evaluation;
use super::{
    history_schema, n, object, one, required_policy, storage, AccessFinding, LocalAuthority,
    Projection, Schema, SessionSecret,
};
use std::collections::BTreeMap;
pub use syneqis_decision_records::{Action, Command, Finding, History, PinnedProposal};
use syneqis_kernel::{
    CapabilityContractId, OperatorId, ProductScope, RawDigest, Timestamp, ValidatedText, ValkyrieId,
};
use syneqis_storage::{SqlValue, SqliteSession};
use syneqis_wire::Outcome;
use syneqis_wire::Value;

pub(super) fn schema() -> Schema {
    history_schema(syneqis_decision_records::TABLES)
}
impl LocalAuthority {
    pub fn approval(
        &mut self,
        secret: &SessionSecret,
        scope: &ProductScope,
        cmd: Command<'_>,
    ) -> Outcome<Finding> {
        cmd.validate()?;
        let permission = match &cmd {
            Command::Request { .. } => "approval.request_local_record",
            Command::Approve { .. } | Command::Deny { .. } => "approval.decide_exact_artifact",
            Command::Revoke { .. } => "approval.revoke_local_record",
            Command::Consume { .. } => "approval.consume_local_record",
        };
        self.with_evaluation(secret, scope, permission, |db, auth| {
            if !auth.may_request() {
                return syneqis_decision_records::refuse(db, auth.position, &cmd, &auth.reason);
            }
            let actor = OperatorId::parse(auth.actor.as_deref().ok_or_else(storage)?)?;
            syneqis_decision_records::apply(
                db,
                scope,
                &actor,
                &auth.evaluated_at,
                auth.position,
                &cmd,
                |db, original| current_producer(db, &auth, original),
                |db, position| current_signer(db, scope, position, &auth.evaluated_at),
            )
        })
    }
    pub fn verify_decision_history(
        &mut self,
        secret: &SessionSecret,
        scope: &ProductScope,
        sequence: i64,
        tip: &RawDigest,
    ) -> Outcome<History> {
        self.with_evaluation(secret, scope, "decision.verify_integrity", |db, auth| {
            let denied = (!auth.may_request()).then_some(auth.reason.as_str());
            syneqis_decision_records::verify(db, scope, auth.position, sequence, tip, denied)
        })
    }
}
pub(super) fn current_signer(
    db: &mut SqliteSession,
    scope: &ProductScope,
    pos: i64,
    now: &str,
) -> Outcome<bool> {
    let p = required_policy(db)?;
    if &p.scope != scope {
        return Ok(false);
    }
    let row=one(db.execute("SELECT s.actor,s.issued_at,s.expires_at,s.generation,r.revoked_at,e.permission,e.reason
        FROM authority_evaluations e JOIN authority_sessions s ON s.session_id=e.session_id AND s.actor=e.actor
        LEFT JOIN authority_revocations r ON r.session_id=s.session_id WHERE e.position=?",&[n(pos)])?)?;
    let [SqlValue::Text(actor), SqlValue::Text(start), SqlValue::Text(end), SqlValue::Integer(generation), revoked, SqlValue::Text(permission), SqlValue::Text(reason)] =
        row.as_slice()
    else {
        return Err(storage());
    };
    let at = Timestamp::try_from_text(now)?;
    if !matches!(revoked, SqlValue::Null)
        || *generation != p.generation
        || Timestamp::try_from_text(start)?.as_str() > now
        || Timestamp::try_from_text(end)?.as_str() <= now
    {
        return Ok(false);
    }
    if permission != "approval.decide_exact_artifact" || reason != "GRANTED" {
        return Err(storage());
    }
    let profile = Projection::read(object(&p.value)?)?;
    let signer = OperatorId::parse(actor)?;
    Ok(matches!(
        profile.evaluate(scope, &signer, &at, permission)?,
        AccessFinding::Matched { .. }
    ))
}

pub(super) fn current_producer(
    db: &mut SqliteSession,
    auth: &Evaluation,
    original: &BTreeMap<String, Value>,
) -> Outcome<Option<&'static str>> {
    let declared = |key: &str| match original.get(key) {
        Some(Value::Text(s)) => Ok(s.as_str()),
        _ => Err(storage()),
    };
    let agent = ValkyrieId::parse(declared("agent")?)?;
    let contract = CapabilityContractId::parse(declared("contract")?)?;
    let request = CapabilityRequest {
        agent: &agent,
        contract: &contract,
        version: declared("contract_version")?
            .parse()
            .map_err(|_| storage())?,
        tool: declared("tool")?,
        operation: declared("operation")?,
        action_class: declared("action_class")?,
        output: declared("output")?,
        data_scope: declared("data_scope")?,
    };
    Ok(
        match record_check(db, auth, &request)?.ok_or_else(storage)? {
            Compatibility::MatchesProfile => None,
            Compatibility::Refused(reason) => Some(reason),
        },
    )
}
