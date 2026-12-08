//! Authenticated proposals and owner-directed installation of a native arbiter policy.
use super::{fault, required_policy, LocalAuthority, SessionSecret};
use syneqis_adjudication::policy::{self, MAX_POLICY_BYTES};
pub use syneqis_adjudication::policy::{PolicyHead, PolicyProposal};
use syneqis_kernel::{ProductScope, RawDigest};
use syneqis_wire::{FaultCode, Outcome};

impl LocalAuthority {
    /// The authenticated operator's proposal records the exact document bytes. Activation requires
    /// a separate owner operation with both the proposed digest and its expected predecessor.
    pub fn propose_arbiter_policy(
        &mut self,
        secret: &SessionSecret,
        scope: &ProductScope,
        document: &[u8],
        pin: &RawDigest,
    ) -> Outcome<PolicyProposal> {
        if document.len() > MAX_POLICY_BYTES {
            return Err(fault(FaultCode::Limit));
        }
        self.with_evaluation(secret, scope, "policy_change.propose", |db, e| {
            policy::propose(
                db,
                scope,
                e.position,
                document,
                pin,
                (!e.may_request()).then_some(e.reason.as_str()),
            )
        })
    }
    /// Trusted owner operation for selecting the current predecessor from this authority store.
    pub fn arbiter_policy_head(&mut self, scope: &ProductScope) -> Outcome<PolicyHead> {
        self.tx(|db| {
            if required_policy(db)?.scope != *scope {
                return Err(fault(FaultCode::Scope));
            }
            policy::head(db, scope)
        })
    }
    /// Trusted owner operation with the same local custody boundary as install_policy.
    pub fn install_arbiter_policy(
        &mut self,
        scope: &ProductScope,
        expected: PolicyHead,
        approved: &RawDigest,
    ) -> Outcome<PolicyHead> {
        self.tx(|db| {
            if required_policy(db)?.scope != *scope {
                return Err(fault(FaultCode::Scope));
            }
            policy::activate(db, scope, expected, approved)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local::tests::{ok, policy_for};
    use syneqis_kernel::OperatorId;
    use syneqis_storage::SqlValue;
    #[test]
    fn proposal_permission_and_owner_pins_are_separate_and_history_cannot_be_updated() {
        use crate::local::{admit, policy_value};
        let mut authority = LocalAuthority {
            db: ok(syneqis_storage::SqliteSession::in_memory()),
            poisoned: false,
        };
        ok(authority.tx(admit));
        let policy = policy_for("arbiter.read");
        let (scope, _) = ok(policy_value(policy.as_bytes()));
        ok(authority.install_policy(None, policy.as_bytes(), &RawDigest::of(policy.as_bytes())));
        let id = ok(OperatorId::parse("auditor"));
        let session = ok(authority.issue_session(&id, 3600));
        let head = ok(authority.arbiter_policy_head(&scope));
        let prior = head
            .digest
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let bytes=format!(r#"{{"schema":"syneqis-arbiter-rules/v1","source_system":"{}","tenant":"{}","workspace":"{}","revision":1,"predecessor_sha256":"{}","rules":[]}}"#,
            scope.source_system.as_str(),scope.tenant.as_str(),scope.workspace.as_ref().unwrap().as_str(),prior).into_bytes();
        let pin = RawDigest::of(&bytes);
        assert_eq!(
            ok(authority.propose_arbiter_policy(&session.secret, &scope, &bytes, &pin)).reason,
            "PERMISSION_NOT_GRANTED"
        );
        assert!(authority
            .install_arbiter_policy(&scope, head, &pin)
            .is_err());
        let policy = policy_for("policy_change.propose");
        ok(authority.install_policy(
            Some(1),
            policy.as_bytes(),
            &RawDigest::of(policy.as_bytes()),
        ));
        let session = ok(authority.issue_session(&id, 3600));
        assert_eq!(
            ok(authority.propose_arbiter_policy(&session.secret, &scope, &bytes, &pin)).reason,
            "POLICY_PROPOSED"
        );
        assert_eq!(ok(authority.arbiter_policy_head(&scope)), head);
        let new = ok(authority.install_arbiter_policy(&scope, head, &pin));
        assert_eq!(new.revision, 1);
        assert_eq!(new.digest, pin);
        for table in [
            "adjudication_policy_proposals",
            "adjudication_policy_history",
            "adjudication_policy_attempts",
        ] {
            assert!(authority
                .db
                .execute(&format!("DELETE FROM {table}"), &[])
                .is_err());
        }
        assert_eq!(
            ok(authority.db.execute(
                "SELECT reason FROM adjudication_policy_attempts ORDER BY authority_position",
                &[]
            )),
            vec![
                vec![SqlValue::Text("PERMISSION_NOT_GRANTED".into())],
                vec![SqlValue::Text("POLICY_PROPOSED".into())]
            ]
        );
    }
}
