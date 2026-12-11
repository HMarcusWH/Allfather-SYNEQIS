//! Current operator authority for synthetic council and arbiter records.
use super::eligibility::record_check;
use super::inspection::{Inspection, ReadOutcome};
use super::{
    b, history_schema, n, storage, t, CapabilityRequest, Compatibility, LocalAuthority, Schema,
    SessionSecret,
};
use syneqis_adjudication::{apply, record_refusal, review_preflight, INDEXES, TABLES};
use syneqis_kernel::{OperatorId, ProductScope, RawDigest};
use syneqis_proposals::ProposalProfile;
use syneqis_storage::{SqlValue, SqliteSession};
use syneqis_wire::{ApiC3938B54D1E7, Limits, Outcome, Value, WireV1};

pub use syneqis_adjudication::{Assessment, Command, Finding, PinnedProposal, Recommendation};

pub(super) fn schema() -> Schema {
    let mut schema = history_schema(TABLES);
    schema.extend(
        INDEXES
            .iter()
            .map(|&(name, sql)| (name.to_owned(), sql.to_owned())),
    );
    schema
}

impl LocalAuthority {
    /// Evaluate the operator, review assignment and domain command under one writer lock.
    pub fn adjudicate(
        &mut self,
        secret: &SessionSecret,
        scope: &ProductScope,
        command: Command<'_>,
    ) -> Outcome<Finding> {
        command.validate()?;
        let permission = match &command {
            Command::Open(_) | Command::Freeze(_) => "hmwh.initiate_review",
            Command::Assess(_) => "hmwh.assess",
            Command::Arbitrate { .. } => "arbiter.evaluate",
        };
        self.with_evaluation(secret, scope, permission, |db, auth| {
            let actor = auth.actor.as_deref().map(OperatorId::parse).transpose()?;
            if !auth.may_request() {
                return record_refusal(db, scope, auth.position, actor.as_ref(), &command, &auth.reason);
            }
            let actor = actor.as_ref().ok_or_else(storage)?;
            if let Command::Assess(assessment) = &command {
                if let Some(reason) = review_preflight(db, scope, actor, assessment)? {
                    return record_refusal(db, scope, auth.position, Some(actor), &command, reason);
                }
                // The local registry assigns a single registration operator to each agent.
                // A critic may present only their own reviewer identity in this profile.
                let registration = db.execute(
                    "SELECT 1 FROM capability_agents a JOIN authority_evaluations e ON e.position=a.registered_at
                     WHERE a.agent_id=? AND e.actor=? AND e.reason='GRANTED'",
                    &[t(assessment.reviewer_agent.as_str()), t(actor.as_str())],
                )?;
                if registration.is_empty() {
                    return record_refusal(db, scope, auth.position, Some(actor), &command, "REVIEWER_OPERATOR_MISMATCH");
                }
                let profile = ProposalProfile::ReplayAssessment;
                let capability = CapabilityRequest {
                    agent: assessment.reviewer_agent,
                    contract: assessment.reviewer_contract,
                    version: assessment.version,
                    tool: profile.tool(),
                    operation: profile.operation(),
                    action_class: profile.action_class(),
                    output: profile.output(),
                    data_scope: profile.data_scope(),
                };
                match record_check(db, &auth, &capability)?.ok_or_else(storage)? {
                    Compatibility::MatchesProfile => (),
                    Compatibility::Refused(reason) => {
                        return record_refusal(db, scope, auth.position, Some(actor), &command, reason);
                    }
                }
            }
            apply(db, scope, auth.position, actor, &command)
        })
    }
}

#[derive(Clone, Copy)]
pub enum RecordKind {
    Council,
    Verdict,
}

impl LocalAuthority {
    /// Recover a historical council result or verdict by both its proposal and record pins.
    pub fn inspect_adjudication(
        &mut self,
        secret: &SessionSecret,
        scope: &ProductScope,
        proposal: PinnedProposal<'_>,
        kind: RecordKind,
        pin: &RawDigest,
    ) -> Outcome<Inspection> {
        let (permission, label) = match kind {
            RecordKind::Council => ("hmwh.read", "COUNCIL"),
            RecordKind::Verdict => ("arbiter.read", "VERDICT"),
        };
        self.with_evaluation(secret, scope, permission, |db, auth| {
            let outcome = if auth.may_request() {
                read_record(db, scope, &proposal, kind, pin)?
            } else {
                ReadOutcome::Refused(auth.reason)
            };
            let reason = match &outcome {
                ReadOutcome::Found { .. } => "FOUND",
                ReadOutcome::Refused(reason) => reason,
            };
            db.execute("INSERT INTO adjudication_reads(authority_position,kind,proposal_id,proposal_digest,record_digest,outcome)
                VALUES(?,?,?,?,?,?)", &[
                n(auth.position), t(label), t(proposal.id.as_str()), b(proposal.digest.as_bytes()), b(pin.as_bytes()), t(reason),
            ])?;
            Ok(Inspection { authority_position: auth.position, outcome })
        })
    }
}

fn read_record(
    db: &mut SqliteSession,
    scope: &ProductScope,
    proposal: &PinnedProposal<'_>,
    kind: RecordKind,
    pin: &RawDigest,
) -> Outcome<ReadOutcome> {
    let (table, schema) = match kind {
        RecordKind::Council => ("adjudication_results", "syneqis-council-result/v1"),
        RecordKind::Verdict => ("adjudication_verdicts", "syneqis-arbiter-verdict/v1"),
    };
    // Bind both supplied pins and the original authenticated scope before loading bytes.
    let sql = format!(
        "SELECT r.position,
        CASE WHEN length(r.envelope)<=?7 THEN r.envelope END, r.actor
        FROM {table} r JOIN decision_proposals p ON p.proposal_id=r.proposal_id
        JOIN decision_missions m ON m.mission_id=p.mission_id
        WHERE p.proposal_id=?1 AND p.submission_digest=?2 AND r.digest=?3 AND
        m.source_system=?4 AND m.tenant=?5 AND m.workspace=?6 LIMIT 2"
    );
    let workspace = scope.workspace.as_ref().ok_or_else(storage)?.as_str();
    let rows = db.execute(
        &sql,
        &[
            t(proposal.id.as_str()),
            b(proposal.digest.as_bytes()),
            b(pin.as_bytes()),
            t(scope.source_system.as_str()),
            t(scope.tenant.as_str()),
            t(workspace),
            n(Limits::hard().object_bytes as i64),
        ],
    )?;
    let row = match rows.as_slice() {
        [] => {
            return Ok(ReadOutcome::Refused(
                "ADJUDICATION_PIN_NOT_FOUND".to_owned(),
            ))
        }
        [row] => row,
        _ => return Err(storage()),
    };
    let [SqlValue::Integer(position), SqlValue::Blob(envelope), SqlValue::Text(actor)] =
        row.as_slice()
    else {
        return Err(storage());
    };
    if RawDigest::of(envelope) != *pin {
        return Err(storage());
    }
    let Value::Object(fields) = WireV1::parse_strict(envelope, &Limits::hard())? else {
        return Err(storage());
    };
    for (field, expected) in [
        ("schema", schema),
        ("proposal", proposal.id.as_str()),
        ("source_system", scope.source_system.as_str()),
        ("tenant", scope.tenant.as_str()),
        ("workspace", workspace),
        ("actor", actor.as_str()),
    ] {
        if !matches!(fields.get(field), Some(Value::Text(actual)) if actual == expected) {
            return Err(storage());
        }
    }
    let Some(Value::Text(proposal_hex)) = fields.get("proposal_sha256") else {
        return Err(storage());
    };
    if RawDigest::from_hex(proposal_hex)? != *proposal.digest {
        return Err(storage());
    }
    Ok(ReadOutcome::Found {
        payload: envelope.clone(),
        envelope: None,
        original_position: *position,
    })
}
