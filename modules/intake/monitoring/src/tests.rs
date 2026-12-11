use super::*;
use syneqis_kernel::{SourceSystemId, TenantId, WorkspaceId};

fn scope(name: &str) -> ProductScope {
    ProductScope {
        source_system: SourceSystemId::parse("demo").ok().unwrap(),
        tenant: TenantId::parse("test").ok().unwrap(),
        workspace: Some(WorkspaceId::parse(name).ok().unwrap()),
    }
}
const DUE: &str = "2028-02-29T23:59:59.999Z";
const END: &str = "2028-03-01T00:00:00.000Z";
fn source(scope: &ProductScope, version: &str) -> NativeRef {
    scope
        .record_ref("EVIDENCE", "instrument", version, &Limits::hard())
        .ok()
        .unwrap()
}

#[test]
fn descriptor_fixes_scope_route_and_one_observation_window() {
    let sc = scope("lab");
    let src = source(&sc, "001");
    let pin = RawDigest::of(b"local source");
    let bytes = descriptor(&sc, &src, &pin, DUE, END, None).ok().unwrap();
    let parsed = descriptor::parse(&sc, &bytes).ok().unwrap();
    assert!(parsed.source.same_identity(&src));
    assert_eq!(parsed.source_digest, pin);
    assert!(descriptor::parse(&scope("foreign"), &bytes).is_err());
    assert!(descriptor(
        &sc,
        &sc.record_ref("REQUEST", "instrument", "001", &Limits::hard())
            .ok()
            .unwrap(),
        &pin,
        DUE,
        END,
        None
    )
    .is_err());
    for (start, end, ok) in [
        (DUE, END, true),
        (DUE, DUE, false),
        (END, DUE, false),
        ("2000-02-29T00:00:00.000Z", "2000-03-01T00:00:00.000Z", true),
        (
            "1900-02-29T00:00:00.000Z",
            "1900-03-01T00:00:00.000Z",
            false,
        ),
        ("2100-02-28T00:00:00.000Z", "2100-03-01T00:00:00.000Z", true),
        ("2026-12-31T23:59:59.000Z", "2027-01-01T23:59:59.000Z", true),
        (
            "2026-12-31T23:59:59.000Z",
            "2027-01-01T23:59:59.001Z",
            false,
        ),
    ] {
        assert_eq!(
            descriptor(&sc, &src, &pin, start, end, None).is_ok(),
            ok,
            "{start} to {end}"
        );
    }
    for (key, value) in [
        ("route", "EXTERNAL"),
        ("transport", "outside"),
        ("source_sha256", "invalid-pin"),
    ] {
        let mut f = object(&bytes).ok().unwrap();
        f.insert(key.into(), v(value));
        assert!(descriptor::parse(&sc, &encode(f).ok().unwrap()).is_err());
    }
    let mut spaced = bytes.clone();
    spaced.push(b' ');
    assert!(descriptor::parse(&sc, &spaced).is_err());
    assert!(descriptor::parse(&sc, &vec![b' '; descriptor::LIMIT as usize + 1]).is_err());
}

#[test]
fn recurring_descriptor_binds_nonoverlapping_windows_and_a_finite_horizon() {
    let sc = scope("lab");
    let src = source(&sc, "001");
    let pin = RawDigest::of(b"retained source");
    let rule = Recurrence {
        cadence_ms: 60_000,
        occurrences: 4,
    };
    let bytes = recurring_descriptor(&sc, &src, &pin, DUE, END, rule).ok().unwrap();
    let schedule = descriptor::parse(&sc, &bytes).ok().unwrap();
    assert_eq!(schedule.recurrence, Some(rule));
    assert_eq!(rule.offset(1), Some(0));
    assert_eq!(rule.offset(4), Some(180_000));
    assert_eq!(rule.offset(5), None);
    assert!(!schedule.expires(END).ok().unwrap());
    assert!(schedule.expires("2028-03-01T00:03:00.000Z").ok().unwrap());
    assert!(descriptor::parse(&scope("foreign"), &bytes).is_err());
    for (cadence_ms, occurrences) in [(0, 3), (60_000, 1), (60_000, 33), (3_600_000, 2)] {
        assert!(recurring_descriptor(
            &sc, &src, &pin, DUE, END, Recurrence { cadence_ms, occurrences },
        ).is_err());
    }
    let mut fields = object(&bytes).ok().unwrap();
    fields.insert("supersedes_request_sha256".into(), hex_value(&pin));
    assert!(descriptor::parse(&sc, &encode(fields).ok().unwrap()).is_err());
}

fn db() -> SqliteSession {
    let mut db = SqliteSession::in_memory().ok().unwrap();
    for sql in [
        "CREATE TABLE authority_evaluations(position INTEGER PRIMARY KEY) STRICT",
        "CREATE TABLE record_effects(request_digest BLOB PRIMARY KEY) STRICT",
        "CREATE TABLE decision_evidence(reference BLOB PRIMARY KEY) STRICT",
    ] {
        db.execute(sql, &[]).ok().unwrap();
    }
    for (_, sql) in TABLES {
        db.execute(sql, &[]).ok().unwrap();
    }
    for pos in 1..=12 {
        db.execute("INSERT INTO authority_evaluations VALUES(?)", &[n(pos)])
            .ok()
            .unwrap();
    }
    db
}
fn schedule(
    db: &mut SqliteSession,
    sc: &ProductScope,
    pos: i64,
    source: &NativeRef,
    prev: Option<&RawDigest>,
) -> RawDigest {
    let request = RawDigest::of(&pos.to_be_bytes());
    db.execute("INSERT INTO record_effects VALUES(?)", &[pin(&request)])
        .ok()
        .unwrap();
    db.execute(
        "INSERT INTO decision_evidence VALUES(?) ON CONFLICT DO NOTHING",
        &[b(source.canonical_wire_bytes())],
    )
    .ok()
    .unwrap();
    db.execute(
        "INSERT INTO monitor_schedules VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        &[
            pin(&request),
            n(pos),
            t("owner"),
            t(sc.source_system.as_str()),
            t(sc.tenant.as_str()),
            t(workspace(sc).ok().unwrap()),
            pin(&request),
            b(source.canonical_wire_bytes()),
            pin(&RawDigest::of(b"payload")),
            t(DUE),
            t(END),
            prev.map(pin).unwrap_or(SqlValue::Null),
        ],
    )
    .ok()
    .unwrap();
    request
}
fn record_capture(
    db: &mut SqliteSession,
    req: &RawDigest,
    pos: i64,
    parent: Option<&RawDigest>,
) -> Outcome<Vec<Vec<SqlValue>>> {
    db.execute(
        "INSERT INTO monitor_captures VALUES(?,?,?,?,?,?,?,?)",
        &[
            pin(req),
            n(pos),
            n(1),
            b(b"payload"),
            pin(&RawDigest::of(b"payload")),
            b(b"fixture"),
            pin(&RawDigest::of(&pos.to_be_bytes())),
            parent.map(pin).unwrap_or(SqlValue::Null),
        ],
    )
}

#[test]
fn terminal_expiry_is_retained_if_a_later_clock_read_moves_earlier() {
    let mut db = db();
    let sc = scope("lab");
    let req = schedule(&mut db, &sc, 1, &source(&sc, "1"), None);
    assert!(!terminal_expiry(&mut db, &req, 2, DUE, END).ok().unwrap());
    assert!(terminal_expiry(&mut db, &req, 3, END, END).ok().unwrap());
    assert!(terminal_expiry(&mut db, &req, 4, DUE, END).ok().unwrap());
    assert_eq!(
        db.execute("SELECT position FROM monitor_expirations", &[])
            .ok()
            .unwrap(),
        vec![vec![n(3)]]
    );
}

#[test]
fn failed_registered_correction_leaves_room_for_one_winning_revision() {
    let mut db = db();
    let sc = scope("lab");
    let owner = OperatorId::parse("owner").ok().unwrap();
    let parent = schedule(&mut db, &sc, 1, &source(&sc, "01"), None);
    let make = |version| Schedule {
        source: source(&sc, version),
        source_digest: RawDigest::of(b"payload"),
        due: DUE.into(),
        expiry: END.into(),
        predecessor: Some(parent),
        recurrence: None,
    };
    assert_eq!(
        correction(&mut db, &sc, &owner, &make("02"), 2)
            .ok()
            .unwrap(),
        Some("CORRECTION_ORIGIN_NOT_FOUND")
    );
    record_capture(&mut db, &parent, 2, None).ok().unwrap();
    assert_eq!(
        correction(&mut db, &sc, &owner, &make("01"), 2)
            .ok()
            .unwrap(),
        Some("CORRECTION_SOURCE_MISMATCH")
    );
    assert_eq!(
        correction(&mut db, &sc, &owner, &make("02"), 2)
            .ok()
            .unwrap(),
        None
    );
    let abandoned = schedule(&mut db, &sc, 3, &source(&sc, "02"), Some(&parent));
    assert!(terminal_expiry(&mut db, &abandoned, 4, END, END)
        .ok()
        .unwrap());
    assert_eq!(
        correction(&mut db, &sc, &owner, &make("03"), 2)
            .ok()
            .unwrap(),
        None
    );
    let replacement = schedule(&mut db, &sc, 5, &source(&sc, "03"), Some(&parent));
    let sibling = schedule(&mut db, &sc, 6, &source(&sc, "04"), Some(&parent));
    record_capture(&mut db, &replacement, 7, Some(&parent))
        .ok()
        .unwrap();
    let mut rollback = make("01");
    rollback.predecessor = Some(replacement);
    assert_eq!(
        correction(&mut db, &sc, &owner, &rollback, 1).ok().unwrap(),
        Some("CORRECTION_SOURCE_MISMATCH")
    );
    assert_eq!(
        correction(&mut db, &sc, &owner, &make("04"), 2)
            .ok()
            .unwrap(),
        Some("CORRECTION_ALREADY_CAPTURED")
    );
    assert!(record_capture(&mut db, &sibling, 8, Some(&parent)).is_err());
    assert_eq!(
        db.execute("SELECT count(*) FROM monitor_captures", &[])
            .ok()
            .unwrap(),
        vec![vec![n(2)]]
    );
    assert_eq!(
        db.execute(
            "SELECT request_digest FROM monitor_captures WHERE supersedes=?",
            &[pin(&parent)]
        )
        .ok()
        .unwrap(),
        vec![vec![pin(&replacement)]]
    );
}
