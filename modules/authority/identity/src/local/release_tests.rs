use super::approval_tests::v4_store;
use super::tests::{assert_schema_pin,ok,policy_for};
use super::*;

#[test]
fn exact_v6_upgrade_preserves_prior_rows_and_rejects_an_altered_schema() {
    let mut store=v4_store();
    ok(create_schema(&mut store.db,approval::schema()));
    ok(create_schema(&mut store.db,monitoring::schema()));
    ok(store.db.execute("PRAGMA user_version=6",&[]));
    // Independent observation from the installed c8de26effc21 owner package.
    assert_schema_pin(&mut store.db,"96c278b4c5c24493208a0e492ef7f9f0d60a55d454e4914f45587643aca5764b");
    let policy=policy_for("evidence.read");
    let (scope,_)=ok(policy_value(policy.as_bytes()));
    ok(store.install_policy(None,policy.as_bytes(),&RawDigest::of(policy.as_bytes())));
    let session=ok(store.issue_session(&ok(OperatorId::parse("auditor")),300));
    let before=ok(store.evaluate(&session.secret,&scope,"evidence.read"));
    assert!(before.may_request());
    let saved=ok(store.db.execute("SELECT * FROM authority_evaluations",&[]));
    let sql=ok(store.db.execute("SELECT sql FROM sqlite_schema WHERE name='monitor_captures_no_update'",&[]));
    let [SqlValue::Text(trigger)]=sql[0].as_slice() else { panic!("missing schema guard") };
    ok(store.db.execute("DROP TRIGGER monitor_captures_no_update",&[]));
    assert!(store.tx(admit).is_err());
    assert_eq!(ok(number(&mut store.db,"PRAGMA user_version")),6);
    assert_eq!(ok(number(&mut store.db,"SELECT count(*) FROM sqlite_schema WHERE name LIKE 'release_%'")),0);
    ok(store.db.execute(trigger,&[]));
    ok(store.tx(admit));
    ok(store.tx(admit));
    assert_eq!(ok(number(&mut store.db,"PRAGMA user_version")),9);
    assert_eq!(ok(store.db.execute("SELECT * FROM authority_evaluations",&[])),saved);
    let next=ok(store.evaluate(&session.secret,&scope,"evidence.read"));
    assert!(next.may_request());
    assert_eq!(next.position,before.position+1);
}
