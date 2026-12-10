use super::approval_tests::v4_store;
use super::tests::{assert_schema_pin, ok, policy_for};
use super::*;

#[test]
fn exact_v5_upgrade_is_atomic_and_retains_prior_sessions_and_positions() {
    let mut store = v4_store();
    ok(create_schema(&mut store.db, approval::schema()));
    ok(store.db.execute("PRAGMA user_version=5", &[]));
    // Sorted names and SQL from the 112 objects of the installed N06/N07 approval-demo store.
    assert_schema_pin(
        &mut store.db,
        "8dfe29fc230e650a8ed00112fa1461cdd8114fe544541f0fc674957e1cdc6c3f",
    );

    let policy = policy_for("evidence.read");
    let (scope, _) = ok(policy_value(policy.as_bytes()));
    ok(store.install_policy(None, policy.as_bytes(), &RawDigest::of(policy.as_bytes())));
    let reader = ok(store.issue_session(&ok(OperatorId::parse("auditor")), 300));
    let original = ok(store.evaluate(&reader.secret, &scope, "evidence.read"));
    assert!(original.may_request());
    let audits = ok(store.db.execute("SELECT * FROM authority_evaluations", &[]));
    let triggers = ok(store.db.execute(
        "SELECT sql FROM sqlite_schema WHERE name='record_effects_no_update'",
        &[],
    ));
    let [SqlValue::Text(trigger)] = triggers[0].as_slice() else {
        panic!("missing trigger")
    };
    ok(store
        .db
        .execute("DROP TRIGGER record_effects_no_update", &[]));
    assert!(store.tx(admit).is_err());
    assert_eq!(ok(number(&mut store.db, "PRAGMA user_version")), 5);
    assert_eq!(
        ok(number(
            &mut store.db,
            "SELECT count(*) FROM sqlite_schema WHERE name LIKE 'monitor_%'"
        )),
        0
    );
    ok(store.db.execute(trigger, &[]));
    ok(store.tx(admit));
    ok(store.tx(admit));
    assert_eq!(ok(number(&mut store.db, "PRAGMA user_version")), 9);
    assert_eq!(
        ok(store.db.execute("SELECT * FROM authority_evaluations", &[])),
        audits
    );
    let replay = ok(store.evaluate(&reader.secret, &scope, "evidence.read"));
    assert!(replay.may_request());
    assert_eq!(replay.position, original.position + 1);
}

#[test]
fn v7_upgrade_adds_recurring_history_without_rewriting_one_shot_tables() {
    let mut store = v4_store();
    ok(create_schema(&mut store.db, approval::schema()));
    ok(create_schema(&mut store.db, monitoring::schema()));
    ok(create_schema(&mut store.db, release::schema()));
    ok(store.db.execute("PRAGMA user_version=7", &[]));
    let historical = "SELECT name,sql FROM sqlite_schema WHERE name LIKE 'monitor_%'
        AND name NOT LIKE 'monitor_occurrence%' ORDER BY name";
    let prior = ok(store.db.execute(historical, &[]));
    assert_eq!(prior.len(), 12);
    let policy = policy_for("evidence.read");
    let (scope, _) = ok(policy_value(policy.as_bytes()));
    ok(store.install_policy(None, policy.as_bytes(), &RawDigest::of(policy.as_bytes())));
    let reader = ok(store.issue_session(&ok(OperatorId::parse("auditor")), 300));
    let original = ok(store.evaluate(&reader.secret, &scope, "evidence.read"));
    let audits = ok(store.db.execute("SELECT * FROM authority_evaluations", &[]));

    ok(store.tx(admit));
    ok(store.tx(admit));
    assert_eq!(ok(number(&mut store.db, "PRAGMA user_version")), 9);
    assert_eq!(ok(store.db.execute(historical, &[])), prior);
    assert_eq!(ok(store.db.execute("SELECT * FROM authority_evaluations", &[])), audits);
    let replay = ok(store.evaluate(&reader.secret, &scope, "evidence.read"));
    assert!(replay.may_request());
    assert_eq!(replay.position, original.position + 1);
}
