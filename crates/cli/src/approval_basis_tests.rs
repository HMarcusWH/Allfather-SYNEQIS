//! A grant cannot outlive the producer or arbiter basis under which it was approved.
use super::*;
use syneqis_identity::local::{registry::AgentState, Governed};
use syneqis_kernel::ValkyrieId;

#[test]
fn revoking_original_producer_after_human_approval_blocks_consumption() {
    let mut f = fixture(180);
    f.grant();
    let producer = ok(ValkyrieId::parse("author-agent"));
    assert!(matches!(
        ok(f.db.transition_agent(
            &f.users.producer.secret,
            &f.scope,
            &producer,
            AgentState::Active,
            AgentState::Revoked
        )),
        Governed::Completed(())
    ));
    assert_eq!(ok(f.consume()).reason, "VALKYRIE_REVOKED");
    let mut observer = ok(SqliteSession::open_read_only(&f.path()));
    assert_no_effect(&mut observer);
}

#[test]
fn a_new_arbiter_policy_invalidates_a_previously_granted_action() {
    let Value::Object(mut profile) = ok(WireV1::parse_strict(POLICY, &limits())) else {
        panic!("expected local authority policy")
    };
    let Some(Value::Array(permissions)) = profile.get_mut("role_permissions") else {
        panic!("expected role permissions")
    };
    permissions.push(object([
        ("role_id", text("human")),
        ("permission_key", text("policy_change.propose")),
    ]));
    let policy = ok(WireV1::canonical_wire(&Value::Object(profile), &limits()));
    let mut f = fixture_at_policy(180, &policy, &hex(RawDigest::of(&policy).as_bytes()));
    f.grant();
    let head = ok(f.db.arbiter_policy_head(&f.scope));
    let rules = ok(WireV1::canonical_wire(
        &object([
            ("schema", text("syneqis-arbiter-rules/v1")),
            ("source_system", text(f.scope.source_system.as_str())),
            ("tenant", text(f.scope.tenant.as_str())),
            (
                "workspace",
                text(f.scope.workspace.as_ref().unwrap().as_str()),
            ),
            ("revision", Value::Integer(head.revision + 1)),
            ("predecessor_sha256", text(&hex(head.digest.as_bytes()))),
            ("rules", Value::Array(vec![])),
        ]),
        &limits(),
    ));
    let pin = RawDigest::of(&rules);
    let proposed =
        ok(f.db.propose_arbiter_policy(&f.human.secret, &f.scope, &rules, &pin));
    assert_eq!(proposed.reason, "POLICY_PROPOSED");
    assert_eq!(
        ok(f.db.install_arbiter_policy(&f.scope, head, &pin)).digest,
        pin
    );
    assert_eq!(ok(f.consume()).reason, "STALE_VERDICT_BASIS");
    let mut observer = ok(SqliteSession::open_read_only(&f.path()));
    assert_no_effect(&mut observer);
}
