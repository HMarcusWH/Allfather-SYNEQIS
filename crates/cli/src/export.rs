use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use syneqis_cli::ApiA10697DE959B;
use syneqis_export::{ApiFBBD9BFE814A, ExportV1};
use syneqis_wire::{Api43BE90E95A9E, ApiC3938B54D1E7, CliReply, DisclosurePolicy, ExpectedSet, FaultCode,
    FromCheckedWire, Id, Manifest, Outcome, Snapshot, ValidatedText, Value, WireRead, WireV1};

use super::{digest_value, distinct_paths, fault, flag_values, limits, read_input, reply, success, CliV1};

fn field<'a>(value: &'a Value, key: &str) -> Outcome<&'a Value> {
    let Value::Object(object) = value else { return Err(fault(FaultCode::Shape)) };
    object.get(key).ok_or_else(|| fault(FaultCode::Shape))
}

fn command(argv: &[String]) -> Outcome<CliReply> {
    let args = flag_values(argv, &["--snapshot", "--disclosure", "--expected", "--out"])?;
    let snapshot_path = Path::new(args["--snapshot"]);
    let policy_path = Path::new(args["--disclosure"]);
    let expected_path = Path::new(args["--expected"]);
    let out = Path::new(args["--out"]);
    match fs::symlink_metadata(out) {
        Ok(_) => return Err(fault(FaultCode::Busy)),
        Err(error) if error.kind() == ErrorKind::NotFound => (),
        Err(_) => return Err(fault(FaultCode::Io)),
    }
    distinct_paths(&[snapshot_path, policy_path, expected_path, out])?;

    let limits = limits();
    let snapshot = Snapshot::try_from_wire(&read_input(snapshot_path, limits.object_bytes)?, &limits)?;
    let policy = DisclosurePolicy::try_from_wire(&read_input(policy_path, limits.object_bytes)?, &limits)?;
    let expected = ExpectedSet::try_from_wire(&read_input(expected_path, limits.object_bytes)?, &limits)?;
    let snapshot_data = WireV1::parse_strict(snapshot.canonical_wire_bytes(), &limits)?;
    let policy_data = WireV1::parse_strict(policy.canonical_wire_bytes(), &limits)?;
    let expected_data = WireV1::parse_strict(expected.canonical_wire_bytes(), &limits)?;
    let scope = field(&snapshot_data, "scope")?;
    let expected_scope = field(&expected_data, "scope")?;
    if WireV1::canonical_wire(scope, &limits)? != WireV1::canonical_wire(expected_scope, &limits)? {
        return Err(fault(FaultCode::Scope));
    }
    let (Value::Text(audience), Value::Text(policy_audience)) = (field(scope, "audience")?, field(&policy_data, "audience")?) else {
        return Err(fault(FaultCode::Scope));
    };
    if audience != policy_audience {
        return Err(fault(FaultCode::Scope));
    }
    let Value::Text(name) = field(&expected_data, "set_id")? else { return Err(fault(FaultCode::Shape)) };
    let expected_id = Id::try_from_text(name)?;
    let expected_digest = WireV1::digest_checked_wire(&expected);
    let result = match ExportV1::export_snapshot(&snapshot, &policy, &expected_id, &expected_digest, out) {
        Err(error) if matches!(error.code, FaultCode::Conflict) && fs::symlink_metadata(out).is_ok() => {
            return Err(fault(FaultCode::Busy));
        }
        other => other?,
    };
    let manifest = Manifest::try_from_wire(&read_input(&out.join("manifest.json"), limits.object_bytes)?, &limits)?;
    if WireV1::digest_manifest(&manifest)?.sha256 != result.bundle.sha256 {
        return Err(fault(FaultCode::Identity));
    }
    let manifest_data = WireV1::parse_strict(manifest.canonical_wire_bytes(), &limits)?;
    let Value::Text(bundle_id) = field(&manifest_data, "bundle_id")? else { return Err(fault(FaultCode::Shape)) };
    success(Value::Object([
        ("bundle_digest".to_owned(), digest_value(&result.bundle)),
        ("bundle_id".to_owned(), Value::Text(bundle_id.to_owned())),
        ("count".to_owned(), Value::Integer(i64::from(result.count))),
    ].into_iter().collect()))
}

impl ApiA10697DE959B for CliV1 {
    fn run_export(argv: &[String]) -> Outcome<CliReply> { reply(command(argv)) }
}
