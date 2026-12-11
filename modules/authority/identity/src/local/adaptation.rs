//! Owner-local configuration decisions with current N03 and exact N06 checks.
use super::approval::{current_producer, current_signer};
use super::{history_schema, n, storage, LocalAuthority, Schema, SessionSecret};
use syneqis_adaptation::{self as domain, ApprovalOrigin};
pub use syneqis_adaptation::{
    Candidate, Content, Finding, Pins, Resolution, SelectedConfiguration, Selection, SelectionPlan,
};
use syneqis_decision_records::{recheck_consumed, Action};
use syneqis_kernel::{OperatorId, ProductScope, RawDigest};
use syneqis_wire::{Outcome, Value};

pub(super) fn schema() -> Schema {
    let mut schema = history_schema(domain::TABLES);
    let head = "CREATE INDEX adaptation_selection_head ON adaptation_selections(source_system,tenant,workspace,slot,position DESC)";
    schema.push(("adaptation_selection_head".to_owned(), head.to_owned()));
    let assessment = "CREATE INDEX adaptation_assessment_head ON adaptation_assessments(candidate,position DESC)";
    schema.push(("adaptation_assessment_head".to_owned(), assessment.to_owned()));
    schema
}

impl LocalAuthority {
    /// Stage immutable configuration bytes. Staging never selects the version.
    pub fn stage_adaptation(
        &mut self,
        secret: &SessionSecret,
        scope: &ProductScope,
        candidate: &Candidate<'_>,
    ) -> Outcome<Finding> {
        self.with_evaluation(secret, scope, "adaptation.stage", |db, auth| {
            if !auth.may_request() {
                return domain::record_denial(db, auth.position, "STAGE", &auth.reason);
            }
            domain::stage(db, scope, auth.position, candidate)
        })
    }

    /// Retain the report under its independently expected digest. A successful
    /// assessment supplies a prerequisite for selection.
    pub fn assess_adaptation(
        &mut self,
        secret: &SessionSecret,
        scope: &ProductScope,
        slot: &str,
        report: &[u8],
        expected: RawDigest,
    ) -> Outcome<Finding> {
        self.with_evaluation(secret, scope, "adaptation.assess", |db, auth| {
            if !auth.may_request() {
                return domain::record_denial(db, auth.position, "ASSESS", &auth.reason);
            }
            domain::assess(db, scope, auth.position, slot, report, expected)
        })
    }

    /// Select or restore a version using an already consumed exact approval.
    /// Authorization, fresh approval readback and history commit share a writer transaction.
    pub fn apply_adaptation(
        &mut self,
        secret: &SessionSecret,
        scope: &ProductScope,
        plan: &SelectionPlan<'_>,
        action: Action<'_>,
        request: &RawDigest,
    ) -> Outcome<Finding> {
        self.with_evaluation(secret, scope, "adaptation.apply", |db, auth| {
            let position = auth.position;
            let deny = |db: &mut syneqis_storage::SqliteSession, why| {
                domain::record_denial(db, position, "APPLY", why)
            };
            if !auth.may_request() {
                return deny(db, &auth.reason);
            }
            let expected = plan.action_bytes(scope)?;
            if expected != action.bytes || RawDigest::of(&expected) != *action.digest {
                return deny(db, "ACTION_PIN_MISMATCH");
            }
            let actor = OperatorId::parse(auth.actor.as_deref().ok_or_else(storage)?)?;
            let origin = match recheck_consumed(db, scope, &actor, &auth.evaluated_at, action, request)? {
                Ok(origin) => origin,
                Err(reason) => return deny(db, &reason),
            };
            let Some(Value::Array(citations)) = origin.proposal.get("citations") else {
                return Err(storage());
            };
            let assessment_cited = citations.iter().any(|citation| {
                let Value::Object(citation) = citation else { return false; };
                match citation.get("payload_sha256") {
                    Some(Value::Text(digest)) => matches!(RawDigest::from_hex(digest), Ok(pin) if pin == plan.assessment),
                    _ => false,
                }
            });
            if !assessment_cited {
                return deny(db, "ASSESSMENT_NOT_CITED");
            }
            let matches_session = db.execute(
                "SELECT 1 FROM authority_evaluations current
                 JOIN authority_evaluations origin ON origin.session_id=current.session_id
                 AND origin.actor=current.actor AND origin.generation=current.generation
                 AND origin.policy_digest=current.policy_digest AND origin.source_system=current.source_system
                 AND origin.tenant=current.tenant AND origin.workspace=current.workspace
                 WHERE current.position=? AND origin.position=? AND origin.reason='GRANTED'
                 AND origin.permission='approval.consume_local_record'",
                &[n(position), n(origin.effect_position)],
            )?;
            if matches_session.is_empty() {
                return deny(db, "ORIGIN_SESSION_INACTIVE");
            }
            if !current_signer(db, scope, origin.signer_position, &auth.evaluated_at)? {
                return deny(db, "SIGNER_AUTHORITY_INACTIVE");
            }
            if let Some(reason) = current_producer(db, &auth, &origin.proposal)? {
                return deny(db, reason);
            }
            domain::apply(db, scope, position, plan, ApprovalOrigin {
                request: *request,
                action: *action.digest,
                effect_position: origin.effect_position,
            })
        })
    }

    /// Resolve active or historical text and configuration against complete pins.
    /// The returned data is evidence of selection and has no execution authority.
    pub fn resolve_adaptation(
        &mut self,
        secret: &SessionSecret,
        scope: &ProductScope,
        slot: &str,
        historical: Option<RawDigest>,
        expected: Pins,
    ) -> Outcome<Resolution> {
        self.with_evaluation(secret, scope, "adaptation.read", |db, auth| {
            if !auth.may_request() {
                let finding = domain::record_denial(db, auth.position, "RESOLVE", &auth.reason)?;
                return Ok(Resolution { finding, selected: None });
            }
            domain::resolve(db, scope, auth.position, slot, historical, expected)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{ok, policy_for};
    use super::super::*;

    #[test]
    fn authenticated_v8_upgrade_preserves_prior_authority_and_checks_new_schema() {
        let mut db = ok(SqliteSession::in_memory());
        ok(create_schema(&mut db, v8_schema()));
        ok(db.execute("PRAGMA application_id=0x53594e41", &[]));
        ok(db.execute("PRAGMA user_version=8", &[]));
        let mut authority = LocalAuthority { db, poisoned: false };
        let policy = policy_for("evidence.read");
        let (scope, _) = ok(policy_value(policy.as_bytes()));
        ok(authority.install_policy(None, policy.as_bytes(), &RawDigest::of(policy.as_bytes())));
        let observer = ok(authority.issue_session(&ok(OperatorId::parse("auditor")), 300));
        let before = ok(authority.evaluate(&observer.secret, &scope, "evidence.read"));
        let rows = ok(authority.db.execute("SELECT * FROM authority_evaluations", &[]));
        ok(authority.tx(admit));
        ok(authority.tx(admit));
        assert_eq!(ok(number(&mut authority.db, "PRAGMA user_version")), 9);
        assert_eq!(ok(authority.db.execute("SELECT * FROM authority_evaluations", &[])), rows);
        let after = ok(authority.evaluate(&observer.secret, &scope, "evidence.read"));
        assert!(after.may_request());
        assert_eq!(after.position, before.position + 1);
        let drop = "DROP TRIGGER adaptation_selections_no_update";
        ok(authority.db.execute(drop, &[]));
        assert!(authority.tx(admit).is_err());
    }
}
