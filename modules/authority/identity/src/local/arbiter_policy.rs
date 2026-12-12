//! Authenticated proposals and owner-directed installation of a native arbiter policy.
use super::{fault, required_policy, storage, LocalAuthority, SessionSecret};
use syneqis_adjudication::policy::{self, MAX_POLICY_BYTES};
pub use syneqis_adjudication::policy::{PolicyHead, PolicyProposal};
use syneqis_kernel::{ProductScope, RawDigest};
use syneqis_storage::SqlValue;
use syneqis_wire::{ApiC3938B54D1E7, FaultCode, Limits, Outcome, Value, WireV1};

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
        self.install_arbiter_policy_with_receipt(scope, expected, approved)
            .map(|(head, _)| head)
    }

    /// The owner retains the canonical receipt independently. The boundary
    /// after the last evaluation is captured under the activation writer lock.
    /// A retry cannot reconstruct this boundary and never issues a new receipt.
    pub fn install_arbiter_policy_with_receipt(
        &mut self,
        scope: &ProductScope,
        expected: PolicyHead,
        approved: &RawDigest,
    ) -> Outcome<(PolicyHead, Option<Vec<u8>>)> {
        self.tx(|db| {
            if required_policy(db)?.scope != *scope {
                return Err(fault(FaultCode::Scope));
            }
            let prior = policy::head(db, scope)?;
            let head = policy::activate(db, scope, expected, approved)?;
            if prior == head {
                return Ok((head, None));
            }
            let rows = db.execute(
                "SELECT p.position,(SELECT MAX(position) FROM authority_evaluations)
                 FROM adjudication_policy_proposals p
                 JOIN adjudication_policy_attempts a ON p.position=a.authority_position
                 WHERE p.digest=? AND p.digest=a.expected_digest AND p.digest=a.content_digest
                 AND a.reason='POLICY_PROPOSED'",
                &[SqlValue::Blob(approved.as_bytes().to_vec())],
            )?;
            let [row] = rows.as_slice() else { return Err(storage()); };
            let [SqlValue::Integer(proposed), SqlValue::Integer(boundary)] = row.as_slice()
                else { return Err(storage()); };
            if *proposed <= 0 || proposed > boundary || expected != prior {
                return Err(storage());
            }
            let workspace = scope.workspace.as_ref().ok_or_else(|| fault(FaultCode::Scope))?;
            let pin = |hash: RawDigest| Value::Text(hash.as_bytes().iter().map(|b| format!("{b:02x}")).collect());
            let fields = [
                ("schema", Value::Text("syneqis-policy-activation/v1".into())),
                ("source_system", Value::Text(scope.source_system.as_str().into())),
                ("tenant", Value::Text(scope.tenant.as_str().into())),
                ("workspace", Value::Text(workspace.as_str().into())),
                ("revision", Value::Integer(head.revision)),
                ("policy_sha256", pin(head.digest)),
                ("predecessor_sha256", pin(expected.digest)),
                ("proposed_at", Value::Integer(*proposed)),
                ("after_position", Value::Integer(*boundary)),
            ];
            let receipt = Value::Object(fields.into_iter().map(|(k, v)| (k.into(), v)).collect());
            Ok((head, Some(WireV1::canonical_wire(&receipt, &Limits::hard())?)))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local::tests::{ok, policy_for};
    use syneqis_kernel::OperatorId;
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
        let marker = ok(authority.evaluate(&session.secret, &scope, "policy_change.propose"));
        let (new, receipt) = ok(authority.install_arbiter_policy_with_receipt(&scope, head, &pin));
        let receipt = String::from_utf8(receipt.unwrap()).unwrap();
        assert!(receipt.contains(&format!("\"after_position\":{}", marker.position)));
        assert!(receipt.contains(&format!("\"proposed_at\":{}", marker.position - 1)));
        assert!(receipt.contains(&format!("\"predecessor_sha256\":\"{prior}\"")));
        let later = ok(authority.evaluate(&session.secret, &scope, "policy_change.propose"));
        assert!(later.position > marker.position);
        assert_eq!(ok(authority.install_arbiter_policy_with_receipt(&scope, head, &pin)), (new, None));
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
