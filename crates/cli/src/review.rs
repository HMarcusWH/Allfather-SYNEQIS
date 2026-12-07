use super::{database_sidecars, digest_value, distinct_paths, fault, flag_values, hex, limits, read_input, reply, success, CliV1};
use std::collections::BTreeMap;
use std::path::Path;
use syneqis_cli::Api4D94DFD25FAA;
use syneqis_recipient::{Api16E0A1C8ADD9, Api6E83CB2A0868, Api79AE0833C1C6, IntakeState, Prerequisites, RecipientV1};
use syneqis_wire::{
    Api43BE90E95A9E, ApiB4CD883AE10B, ApiC3938B54D1E7, ApiD7A5190CCB1B, CaptureDirectory,
    CliReply, Digest, DigestProfile, ExpectedSet, FaultCode, FromCheckedWire, HandoffTrust,
    NativeRef, Outcome, Receipt, SameKey, Value, WireRead, WireV1,
};

const VERIFIER_POLICY_PIN: &str = "8fef4f22cc9924b16426d7019bbc1ae50bfa54efa0700807c3192613db90a122";

fn get<'a>(value: &'a Value, key: &str) -> Outcome<&'a Value> {
    match value {
        Value::Object(fields) => fields.get(key).ok_or_else(|| fault(FaultCode::Identity)),
        _ => Err(fault(FaultCode::Identity)),
    }
}

fn text(value: &Value) -> Outcome<&str> {
    match value {
        Value::Text(value) => Ok(value),
        _ => Err(fault(FaultCode::Identity)),
    }
}

fn state(value: &IntakeState) -> &'static str {
    match value {
        IntakeState::Received => "RECEIVED",
        IntakeState::Pending => "PENDING",
        IntakeState::Acknowledged => "ACKNOWLEDGED",
        IntakeState::Quarantined => "QUARANTINED",
        IntakeState::Conflict => "CONFLICT",
        IntakeState::Corrected => "CORRECTED",
        IntakeState::Withdrawn => "WITHDRAWN",
    }
}

fn read_wire<T: FromCheckedWire>(path: &Path) -> Outcome<T> {
    T::try_from_wire(&read_input(path, limits().object_bytes)?, &limits())
}

fn review(args: &[String]) -> Outcome<CliReply> {
    let flags = flag_values(args, &[
        "--bundle", "--receipt", "--expected", "--policy", "--trust", "--at",
        "--verifier-release", "--subject", "--db",
    ])?;
    let bundle = Path::new(flags["--bundle"]);
    let receipt_path = Path::new(flags["--receipt"]);
    let expected_path = Path::new(flags["--expected"]);
    let policy_path = Path::new(flags["--policy"]);
    let subject_path = Path::new(flags["--subject"]);
    let db = Path::new(flags["--db"]);
    let trust_path = (flags["--trust"] != "-").then(|| Path::new(flags["--trust"]));
    let mut guarded = vec![bundle, receipt_path, expected_path, policy_path, subject_path, db];
    guarded.extend(trust_path);
    let database_files = database_sidecars(db);
    guarded.extend(database_files.iter().map(|path| path.as_path()));
    distinct_paths(&guarded)?;

    let observed_at = WireV1::parse_timestamp(flags["--at"])?;
    let verifier_release = WireV1::parse_id(flags["--verifier-release"])?;
    let policy = WireV1::parse_strict(&read_input(policy_path, limits().object_bytes)?, &limits())?;
    let policy_digest = WireV1::digest_wire_value(&policy, &limits())?;
    if hex(&policy_digest.sha256) != VERIFIER_POLICY_PIN
        || text(get(&policy, "freeze_clock")?)? != observed_at.as_str()
    {
        return Err(fault(FaultCode::Identity));
    }
    let expected: ExpectedSet = read_wire(expected_path)?;
    let receipt: Receipt = read_wire(receipt_path)?;
    let subject: NativeRef = read_wire(subject_path)?;
    let trust = trust_path.map(read_wire::<HandoffTrust>).transpose()?;
    let package = WireV1::capture_directory(bundle, &limits()).map_err(|error| {
        if matches!(error.code, FaultCode::Conflict) && error.locus.is_some() {
            fault(FaultCode::Identity)
        } else {
            error
        }
    })?;

    let expected_digest = WireV1::digest_checked_wire(&expected);
    let manifest = WireV1::parse_strict(package.manifest().canonical_wire_bytes(), &limits())?;
    let expected_body = WireV1::parse_strict(expected.canonical_wire_bytes(), &limits())?;
    let binding = get(&manifest, "expected_set_digest")?;
    if text(get(&manifest, "expected_set_id")?)? != text(get(&expected_body, "set_id")?)?
        || text(get(binding, "algorithm")?)? != "sha256"
        || text(get(binding, "profile")?)? != "syneqis-wire-v1"
        || text(get(binding, "hex")?)? != hex(&expected_digest.sha256)
    {
        return Err(fault(FaultCode::Identity));
    }

    let prerequisites = Prerequisites {
        expected: expected_digest,
        policy: Digest { profile: DigestProfile::Wire, sha256: policy_digest.sha256 },
        trust: trust.as_ref().map(|document| WireV1::digest_checked_wire(document)),
        verifier_release,
        observed_at,
    };
    RecipientV1::bind_receipt(&package, &receipt, &prerequisites)?;
    let receipt_body = WireV1::parse_strict(receipt.canonical_wire_bytes(), &limits())?;
    let Value::Array(present) = get(get(&receipt_body, "coverage")?, "present")? else {
        return Err(fault(FaultCode::Identity));
    };
    let in_receipt = present.iter().try_fold(0, |count, value| -> Outcome<usize> {
        let canonical = WireV1::canonical_wire(value, &limits())?;
        Ok(count + usize::from(canonical == subject.canonical_wire_bytes()))
    })?;
    let disclosed = package.members().iter().filter(|member| member.identity().same_identity(&subject)).count();
    if disclosed != 1 || in_receipt != 1 {
        return Err(fault(FaultCode::MissingPrerequisite));
    }

    let receipt_digest = WireV1::digest_checked_wire(&receipt);
    let intent_id = format!("intent-{}", hex(&WireV1::digest_checked_wire(&subject).sha256));
    let mut store = RecipientV1::open(db)?;
    let (result, current_state, intent, exit) = match RecipientV1::intake(store.as_mut(), &subject, &package, &receipt, &prerequisites)? {
        SameKey::Created(intent) => ("CREATED", state(&intent.state), intent.id.as_str().to_owned(), 0),
        SameKey::Existing(intent) => ("EXISTING", state(&intent.state), intent.id.as_str().to_owned(), 0),
        SameKey::Conflict => ("CONFLICT", "CONFLICT", intent_id, 10),
    };
    let mut response = success(Value::Object(BTreeMap::from([
        ("intent_id".to_owned(), Value::Text(intent)),
        ("receipt_digest".to_owned(), digest_value(&receipt_digest)),
        ("result".to_owned(), Value::Text(result.to_owned())),
        ("state".to_owned(), Value::Text(current_state.to_owned())),
    ])))?;
    response.exit_code = exit;
    Ok(response)
}

impl Api4D94DFD25FAA for CliV1 {
    fn run_review(args: &[String]) -> Outcome<CliReply> {
        reply(review(args))
    }
}
