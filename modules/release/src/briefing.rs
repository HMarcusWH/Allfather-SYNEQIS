use super::{fault, hex, object, text, wire, Plan, Projection, AUDIENCES};
use std::collections::BTreeMap;
use syneqis_kernel::{ProductScope, RawDigest};
use syneqis_wire::{ApiC3938B54D1E7, FaultCode, Id, Limits, Outcome, ValidatedText, Value,
    WireRead, WireV1};

const MAX_BRIEFING_BYTES: usize = 16_384;
const MAX_CHANGES: usize = 32;
const MAX_FACT_BYTES: usize = 240;

type Fields = BTreeMap<String, Value>;

fn fields(value: &Value, size: usize) -> Outcome<&Fields> {
    match value {
        Value::Object(map) if map.len() == size => Ok(map),
        _ => Err(fault(FaultCode::Shape)),
    }
}

fn field<'a>(map: &'a Fields, key: &str) -> Outcome<&'a Value> {
    map.get(key).ok_or_else(|| fault(FaultCode::Shape))
}

fn string<'a>(map: &'a Fields, key: &str) -> Outcome<&'a str> {
    match field(map, key)? {
        Value::Text(value) => Ok(value),
        _ => Err(fault(FaultCode::Shape)),
    }
}

fn checked_pin(map: &Fields, name: &str) -> Outcome<RawDigest> {
    let pin = RawDigest::from_hex(string(map, name)?)?;
    if *pin.as_bytes() == [0; 32] { return Err(fault(FaultCode::Identity)); }
    Ok(pin)
}

struct Capture<'a> {
    capture_pin: RawDigest,
    source_pin: RawDigest,
    source_id: &'a str,
    version: &'a str,
}

fn capture<'a>(scope: &ProductScope, value: &'a Value) -> Outcome<Capture<'a>> {
    let parts = fields(value, 3)?;
    let reference = field(parts, "reference")?;
    let reference_fields = fields(reference, 6)?;
    let source_id = string(reference_fields, "native_id")?;
    let version = string(reference_fields, "version")?;
    let expected = scope.record_ref("EVIDENCE", source_id, version, &Limits::hard())?;
    if wire(reference)? != expected.canonical_wire_bytes() {
        return Err(fault(FaultCode::Scope));
    }
    Ok(Capture {
        capture_pin: checked_pin(parts, "capture_sha256")?,
        source_pin: checked_pin(parts, "source_sha256")?,
        source_id,
        version,
    })
}

fn fact(value: &Value) -> Outcome<Option<&str>> {
    match value {
        Value::Null => Ok(None),
        Value::Text(text) if text.len() <= MAX_FACT_BYTES && !text.trim().is_empty()
            && !text.chars().any(char::is_control) => Ok(Some(text)),
        _ => Err(fault(FaultCode::Shape)),
    }
}

fn validate_changes(value: &Value) -> Outcome<()> {
    let Value::Array(changes) = value else { return Err(fault(FaultCode::Shape)); };
    if changes.is_empty() || changes.len() > MAX_CHANGES { return Err(fault(FaultCode::Limit)); }
    let mut previous = None;
    for change in changes {
        let change = fields(change, 3)?;
        let name = string(change, "name")?;
        Id::try_from_text(name)?;
        if previous.is_some_and(|prior| prior >= name)
            || fact(field(change, "before")?)? == fact(field(change, "after")?)? {
            return Err(fault(FaultCode::Conflict));
        }
        previous = Some(name);
    }
    Ok(())
}

/// Prepare the two product-local projections of exact N12 briefing bytes.
/// This checks the briefing and audience contract, not the underlying captures
/// or release authority. The native owner checks the cited report commitment
/// and exact approval before publishing.
pub fn prepare_briefing(scope: &ProductScope, raw: &[u8]) -> Outcome<Plan> {
    let workspace = scope.workspace.as_ref().ok_or_else(|| fault(FaultCode::Scope))?.as_str();
    let source_system = scope.source_system.as_str();
    let tenant = scope.tenant.as_str();
    if (source_system, tenant, workspace) != ("demo", "synthetic", "council-lab") {
        return Err(fault(FaultCode::Scope));
    }
    if raw.is_empty() || raw.len() > MAX_BRIEFING_BYTES { return Err(fault(FaultCode::Limit)); }
    let value = WireV1::parse_strict(raw, &Limits::hard())?;
    if wire(&value)? != raw { return Err(fault(FaultCode::Encoding)); }
    let report = fields(&value, 10)?;
    if string(report, "schema")? != "syneqis-competition-briefing-input/v1"
        || string(report, "status")? != "AWAITING_ADJUDICATION"
        || !matches!(field(report, "correction")?, Value::Bool(_)) {
        return Err(fault(FaultCode::Shape));
    }
    if string(report, "source_system")? != source_system || string(report, "tenant")? != tenant
        || string(report, "workspace")? != workspace {
        return Err(fault(FaultCode::Scope));
    }
    Id::try_from_text(string(report, "competitor")?)?;
    let before = capture(scope, field(report, "before")?)?;
    let after = capture(scope, field(report, "after")?)?;
    if before.capture_pin == after.capture_pin || before.source_pin == after.source_pin
        || before.source_id != after.source_id || before.version == after.version {
        return Err(fault(FaultCode::Identity));
    }
    validate_changes(field(report, "changes")?)?;

    let limited = wire(&object([
        ("schema", text("syneqis-local-briefing-projection/v1")),
        ("scope", super::scope_value(scope, AUDIENCES[1])?),
        ("status", text("WITHHELD_BY_POLICY")),
    ]))?;
    let bindings = [(AUDIENCES[0], raw), (AUDIENCES[1], limited.as_slice())].map(|(audience, bytes)| {
        object([
            ("audience", text(audience)),
            ("projection_sha256", text(&hex(RawDigest::of(bytes).as_bytes()))),
        ])
    });
    let action = wire(&object([
        ("schema", text("syneqis-local-briefing-release-plan/v1")),
        ("operation", text("M20_LOCAL_BRIEFING_PROJECTION")),
        ("source_system", text(source_system)),
        ("tenant", text(tenant)),
        ("workspace", text(workspace)),
        ("source_cut_sha256", text(&hex(RawDigest::of(raw).as_bytes()))),
        ("audiences", Value::Array(bindings.into())),
    ]))?;
    Ok(Plan { action, projection: Projection::Briefing { full: raw.to_vec(), limited } })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::PathBuf};
    use syneqis_kernel::{MissionId, SourceSystemId, TenantId, WorkspaceId};
    use syneqis_wire::Fault;

    fn ok<T>(value: Outcome<T>) -> T { value.ok().expect("valid briefing fixture") }

    fn scope(workspace: &str) -> ProductScope {
        ProductScope {
            source_system: ok(SourceSystemId::parse("demo")),
            tenant: ok(TenantId::parse("synthetic")),
            workspace: Some(ok(WorkspaceId::parse(workspace))),
        }
    }

    fn report(briefing_scope: &ProductScope) -> Value {
        let commitment = |scope: &ProductScope, version: &str| {
            let reference = ok(scope.record_ref("EVIDENCE", "comparison-feed", version, &Limits::hard()));
            object([
                ("capture_sha256", text(&hex(RawDigest::of(version.as_bytes()).as_bytes()))),
                ("source_sha256", text(&hex(RawDigest::of(reference.canonical_wire_bytes()).as_bytes()))),
                ("reference", ok(WireV1::parse_strict(reference.canonical_wire_bytes(), &Limits::hard()))),
            ])
        };
        object([
            ("schema", text("syneqis-competition-briefing-input/v1")),
            ("status", text("AWAITING_ADJUDICATION")),
            ("source_system", text("demo")),
            ("tenant", text("synthetic")),
            ("workspace", text("council-lab")),
            ("competitor", text("example-competitor")),
            ("before", commitment(&scope("council-lab"), "01")),
            ("after", commitment(briefing_scope, "02")),
            ("correction", Value::Bool(true)),
            ("changes", Value::Array(vec![object([
                ("name", text("offering")), ("before", text("Standard plan")), ("after", text("Pilot plan")),
            ])])),
        ])
    }

    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }

    #[test]
    fn exact_report_is_disclosed_only_to_the_full_local_audience() {
        let scope = scope("council-lab");
        let raw = ok(wire(&report(&scope)));
        let plan = ok(prepare_briefing(&scope, &raw));
        let scratch = Scratch(std::env::temp_dir().join(format!("syneqis-briefing-projection-{}",
            MissionId::new_v4().expect("temporary directory id").as_str())));
        fs::create_dir(&scratch.0).unwrap();
        let out = scratch.0.join("release");
        assert!(!ok(plan.confirm_local(&out)));
        ok(plan.materialize_local(&out));
        assert!(ok(plan.confirm_local(&out)));
        assert_eq!(fs::read(out.join("review-full/briefing.json")).unwrap(), raw);
        let limited = fs::read(out.join("review-limited/briefing.json")).unwrap();
        assert_eq!(limited, br#"{"schema":"syneqis-local-briefing-projection/v1","scope":{"audience":"review-limited","source_system":"demo","tenant":"synthetic","workspace":"council-lab"},"status":"WITHHELD_BY_POLICY"}"#);
        let action = ok(WireV1::parse_strict(plan.action_bytes(), &Limits::hard()));
        let action = ok(fields(&action, 7));
        let full_pin = RawDigest::of(&raw);
        assert_eq!(ok(checked_pin(action, "source_cut_sha256")), full_pin);
        let Value::Array(bindings) = ok(field(action, "audiences")) else { panic!("audience bindings missing"); };
        for (binding, name, pin) in [(0, "review-full", full_pin), (1, "review-limited", RawDigest::of(&limited))] {
            let observed = ok(fields(&bindings[binding], 2));
            assert_eq!(ok(string(observed, "audience")), name);
            assert_eq!(ok(checked_pin(observed, "projection_sha256")), pin);
        }
        assert!(plan.materialize_local(&out).is_err());
        fs::write(out.join("review-limited/extra.json"), b"{}\n").unwrap();
        assert!(plan.confirm_local(&out).is_err());
    }

    #[test]
    fn rejects_foreign_scope_and_substituted_source_commitment() {
        let native = scope("council-lab");
        let foreign = scope("another-lab");
        let raw = ok(wire(&report(&native)));
        assert!(matches!(prepare_briefing(&foreign, &raw), Err(Fault { code: FaultCode::Scope, .. })));
        assert!(matches!(prepare_briefing(&native, &ok(wire(&report(&foreign)))),
            Err(Fault { code: FaultCode::Scope, .. })));
        let Value::Object(mut fields) = report(&native) else { panic!("briefing object missing"); };
        let before = ok(wire(fields.get("before").expect("first capture missing")));
        fields.insert("after".to_owned(), ok(WireV1::parse_strict(&before, &Limits::hard())));
        assert!(matches!(prepare_briefing(&native, &ok(wire(&Value::Object(fields)))),
            Err(Fault { code: FaultCode::Identity, .. })));
        let mut noncanonical = raw;
        noncanonical.push(b'\n');
        assert!(prepare_briefing(&native, &noncanonical).is_err());
    }
}
