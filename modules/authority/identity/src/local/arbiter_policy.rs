//! Authenticated proposals and owner-directed installation of a native arbiter policy.
use super::{b, clock, fault, n, required_policy, storage, t, LocalAuthority, SessionSecret};
use syneqis_adjudication::policy::{self, MAX_POLICY_BYTES};
pub use syneqis_adjudication::policy::{PolicyHead, PolicyProposal};
use syneqis_kernel::{ProductScope, RawDigest};
use syneqis_storage::SqlValue;
use syneqis_wire::{ApiC3938B54D1E7, FaultCode, Limits, Outcome, Value, WireV1};

const MAX_REVISIONS: i64 = 128;

fn activation_receipt(
    scope: &ProductScope,
    head: PolicyHead,
    predecessor: RawDigest,
    proposed: i64,
    after: i64,
) -> Outcome<Vec<u8>> {
    let workspace = scope
        .workspace
        .as_ref()
        .ok_or_else(|| fault(FaultCode::Scope))?;
    let pin =
        |hash: RawDigest| Value::Text(hash.as_bytes().iter().map(|b| format!("{b:02x}")).collect());
    let fields = [
        ("schema", Value::Text("syneqis-policy-activation/v1".into())),
        (
            "source_system",
            Value::Text(scope.source_system.as_str().into()),
        ),
        ("tenant", Value::Text(scope.tenant.as_str().into())),
        ("workspace", Value::Text(workspace.as_str().into())),
        ("revision", Value::Integer(head.revision)),
        ("policy_sha256", pin(head.digest)),
        ("predecessor_sha256", pin(predecessor)),
        ("proposed_at", Value::Integer(proposed)),
        ("after_position", Value::Integer(after)),
    ];
    let receipt = Value::Object(fields.into_iter().map(|(k, v)| (k.into(), v)).collect());
    WireV1::canonical_wire(&receipt, &Limits::hard())
}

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
    /// An exact retry never issues a new receipt. The original boundary
    /// can be recovered separately for activations with an owner marker.
    pub fn install_arbiter_policy_with_receipt(
        &mut self,
        scope: &ProductScope,
        expected: PolicyHead,
        approved: &RawDigest,
    ) -> Outcome<(PolicyHead, Option<Vec<u8>>)> {
        self.tx(|db| {
            let authority = required_policy(db)?;
            if authority.scope != *scope {
                return Err(fault(FaultCode::Scope));
            }
            let prior = policy::head(db, scope)?;
            let head = policy::activate(db, scope, expected, approved)?;
            if prior == head {
                return Ok((head, None));
            }
            // The uncommitted activation is rolled back on a capacity refusal.
            if head.revision > MAX_REVISIONS {
                return Err(fault(FaultCode::Limit));
            }
            let rows = db.execute(
                "SELECT p.position,(SELECT MAX(position) FROM authority_evaluations)
                 FROM adjudication_policy_proposals p
                 JOIN adjudication_policy_attempts a ON p.position=a.authority_position
                 WHERE p.digest=? AND p.digest=a.expected_digest AND p.digest=a.content_digest
                 AND a.reason='POLICY_PROPOSED'",
                &[SqlValue::Blob(approved.as_bytes().to_vec())],
            )?;
            let [row] = rows.as_slice() else {
                return Err(storage());
            };
            let [SqlValue::Integer(proposed), SqlValue::Integer(boundary)] = row.as_slice() else {
                return Err(storage());
            };
            if *proposed <= 0 || proposed > boundary || expected != prior {
                return Err(storage());
            }
            let receipt = activation_receipt(scope, head, expected.digest, *proposed, *boundary)?;
            // This owner-only audit marker cannot grant an operator permission.
            // Its position is exactly one after the original activation cut.
            let (now, _) = clock(db, 0)?;
            let workspace = scope.workspace.as_ref().ok_or_else(storage)?;
            db.execute(
                "INSERT INTO authority_evaluations(position,evaluated_at,generation,policy_digest,
                    source_system,tenant,workspace,permission,reason,matched_roles)
                 VALUES(?,?,?,?,?,?,?,'policy_change.activate','OWNER_ACTIVATED',?)",
                &[
                    n(boundary.checked_add(1).ok_or_else(storage)?),
                    t(now.as_str()),
                    n(authority.generation),
                    b(authority.digest.as_bytes()),
                    t(scope.source_system.as_str()),
                    t(scope.tenant.as_str()),
                    t(workspace.as_str()),
                    b(b"[]"),
                ],
            )?;
            Ok((head, Some(receipt)))
        })
    }

    /// Reconstruct the original receipt from immutable audit rows. A legacy
    /// installation lacking a marker has no locally recoverable boundary.
    pub fn arbiter_policy_activation_receipt(
        &mut self,
        scope: &ProductScope,
        revision: i64,
    ) -> Outcome<Option<Vec<u8>>> {
        if !(1..=MAX_REVISIONS).contains(&revision) {
            return Err(fault(FaultCode::Limit));
        }
        self.tx(|db| {
            if required_policy(db)?.scope != *scope {
                return Err(fault(FaultCode::Scope));
            }
            // Only a draft against the active predecessor can succeed. Each
            // marker therefore belongs to exactly one installed draft interval.
            let rows = db.execute(
                "SELECT h.digest,h.predecessor_digest,p.position,a.position
                 FROM adjudication_policy_history h
                 JOIN adjudication_policy_proposals p ON p.digest=h.digest
                 JOIN authority_evaluations a ON a.position>p.position AND a.position<COALESCE(
                    (SELECT q.position FROM adjudication_policy_history j
                     JOIN adjudication_policy_proposals q ON q.digest=j.digest
                     WHERE j.revision=h.revision+1),9223372036854775807)
                 JOIN authority_policies m ON m.generation=a.generation AND m.digest=a.policy_digest
                 WHERE h.revision=? AND h.source_system=? AND h.tenant=? AND h.workspace=?
                 AND a.source_system=h.source_system AND a.tenant=h.tenant AND a.workspace=h.workspace
                 AND a.permission='policy_change.activate' AND a.reason='OWNER_ACTIVATED'
                 AND a.actor IS NULL AND a.session_id IS NULL AND a.matched_roles=? LIMIT 2",
                &[n(revision), t(scope.source_system.as_str()), t(scope.tenant.as_str()),
                  t(scope.workspace.as_ref().ok_or_else(storage)?.as_str()), b(b"[]")],
            )?;
            if rows.is_empty() {
                return Ok(None);
            }
            let [row] = rows.as_slice() else { return Err(storage()); };
            let [SqlValue::Blob(digest), SqlValue::Blob(prior), SqlValue::Integer(start), SqlValue::Integer(marker)]
                = row.as_slice() else { return Err(storage()); };
            let pin = |hash: &[u8]| {
                let hex = hash.iter().map(|x| format!("{x:02x}")).collect::<String>();
                RawDigest::from_hex(&hex)
            };
            let head = PolicyHead { revision, digest: pin(digest)? };
            activation_receipt(scope, head, pin(prior)?, *start, *marker - 1).map(Some)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local::tests::{ok, policy_for};
    use syneqis_kernel::OperatorId;
    #[test]
    fn receipts_survive_rotation_and_capacity_refuses_without_a_new_marker() {
        use crate::local::{admit, policy_value};
        let mut authority = LocalAuthority {
            db: ok(syneqis_storage::SqliteSession::in_memory()),
            poisoned: false,
        };
        ok(authority.tx(admit));
        let policy = policy_for("policy_change.propose");
        let (scope, _) = ok(policy_value(policy.as_bytes()));
        ok(authority.install_policy(None, policy.as_bytes(), &RawDigest::of(policy.as_bytes())));
        let session = ok(authority.issue_session(&ok(OperatorId::parse("auditor")), 3600));
        let mut head = ok(authority.arbiter_policy_head(&scope));
        let mut first = None;
        for revision in 1..=129 {
            let prior = head
                .digest
                .as_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            let bytes = format!(r#"{{"schema":"syneqis-arbiter-rules/v1","source_system":"{}","tenant":"{}","workspace":"{}","revision":{},"predecessor_sha256":"{}","rules":[]}}"#,
                scope.source_system.as_str(), scope.tenant.as_str(), scope.workspace.as_ref().unwrap().as_str(), revision, prior).into_bytes();
            let pin = RawDigest::of(&bytes);
            assert_eq!(
                ok(authority.propose_arbiter_policy(&session.secret, &scope, &bytes, &pin)).reason,
                "POLICY_PROPOSED"
            );
            let result = authority.install_arbiter_policy_with_receipt(&scope, head, &pin);
            if revision == 129 {
                assert!(matches!(
                    result,
                    Err(syneqis_wire::Fault {
                        code: FaultCode::Limit,
                        ..
                    })
                ));
                break;
            }
            let (new, receipt) = ok(result);
            if revision == 1 {
                first = receipt.clone();
            }
            if revision == 128 {
                assert_eq!(
                    ok(authority.install_arbiter_policy_with_receipt(&scope, head, &pin)),
                    (new, None)
                );
                assert_eq!(
                    ok(authority.arbiter_policy_activation_receipt(&scope, revision)),
                    receipt
                );
            }
            head = new;
        }
        assert!(first.is_some());
        assert_eq!(
            ok(authority.arbiter_policy_activation_receipt(&scope, 1)),
            first
        );
        assert_eq!(ok(authority.arbiter_policy_head(&scope)), head);
        assert_eq!(
            ok(super::super::number(
                &mut authority.db,
                "SELECT count(*) FROM authority_evaluations WHERE reason='OWNER_ACTIVATED'"
            )),
            128
        );
    }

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
        assert_eq!(
            ok(authority.install_arbiter_policy_with_receipt(&scope, head, &pin)),
            (new, None)
        );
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
