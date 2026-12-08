use super::adjudication_tests::v3_store;
use super::tests::{assert_schema_pin, ok, policy_for};
use super::*;

pub(super) fn v4_store() -> LocalAuthority {
    let mut store = v3_store();
    ok(create_schema(&mut store.db, adjudication::schema()));
    ok(store.db.execute("PRAGMA user_version=4", &[]));
    // Observed on the N05 development build after active arbiter policy installation was added.
    assert_schema_pin(
        &mut store.db,
        "ce74f3793daad526f12d36533b539ea3347c183f950dd7728be9023f260a6897",
    );
    store
}

#[test]
fn upgrade_v4_preserves_audited_history_and_rejects_an_altered_predecessor() {
    let mut store = v4_store();
    let policy = policy_for("arbiter.read");
    let (scope, _) = ok(policy_value(policy.as_bytes()));
    ok(store.install_policy(None, policy.as_bytes(), &RawDigest::of(policy.as_bytes())));
    let user = ok(store.issue_session(&ok(OperatorId::parse("auditor")), 300));
    let old = ok(store.evaluate(&user.secret, &scope, "arbiter.read"));
    assert!(old.may_request());
    let rows = ok(store.db.execute("SELECT * FROM authority_evaluations", &[]));
    let sql = "SELECT sql FROM sqlite_schema WHERE name='adjudication_reads_no_update'";
    let ddl = ok(store.db.execute(sql, &[]));
    let [SqlValue::Text(original)] = ddl[0].as_slice() else {
        panic!("missing trigger")
    };
    ok(store
        .db
        .execute("DROP TRIGGER adjudication_reads_no_update", &[]));
    assert!(store.tx(admit).is_err());
    assert_eq!(ok(number(&mut store.db, "PRAGMA user_version")), 4);
    assert_eq!(
        ok(number(
            &mut store.db,
            "SELECT count(*) FROM sqlite_schema WHERE name LIKE 'record_%'"
        )),
        0
    );
    ok(store.db.execute(original, &[]));
    ok(store.tx(admit));
    ok(store.tx(admit));
    assert_eq!(ok(number(&mut store.db, "PRAGMA user_version")), 6);
    assert_eq!(
        ok(store.db.execute("SELECT * FROM authority_evaluations", &[])),
        rows
    );
    let again = ok(store.evaluate(&user.secret, &scope, "arbiter.read"));
    assert_eq!(again.position, old.position + 1);
}
