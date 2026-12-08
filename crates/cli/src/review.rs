use super::{database_sidecars, digest_value, distinct_paths, fault, flag_values, hex, limits, read_input, reply, success, CliV1};
use std::collections::BTreeMap;
use std::path::Path;
use syneqis_cli::Api4D94DFD25FAA;
use syneqis_recipient::{Api01143DAF75B1, Api16E0A1C8ADD9, Api6E83CB2A0868, Api79AE0833C1C6, IntakeState, Prerequisites, RecipientV1};
use syneqis_wire::{
    Ack, Api43BE90E95A9E, ApiB4CD883AE10B, ApiC3938B54D1E7, ApiD7A5190CCB1B, CaptureDirectory,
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

const N10_CLOCK: &str = "2030-01-02T09:31:00.000Z";
const N10_VERIFIER: &str = "syneqis-d0-verifier-2.4";
const N10_SUBJECT: &[u8] = br#"{"kind":"REQUEST","native_id":"RQ-017","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"}"#;

fn n10_pins(audience: &str) -> Outcome<(&'static str, &'static str, &'static str, usize)> {
    match audience {
        "review-full" => Ok((
            "e87fa2259e5407c6a593f5e7782adb45cc4c5c4045b7007d4cde7d240e4b04a6",
            "b842935499986d71df51880c00d35052de339ea262cda703ecfd38e610a57028",
            "956632e16acd1e7df760b22ee73ee8c47a3bdca598d4692d4f60c4add24016b1", 3)),
        "review-limited" => Ok((
            "c1e1c5aa31163b826e286e1fa74621eed73d89ec8136f97bb54935bca86e83ec",
            "614c2f94bcd1bc420ece674f7a00f626ab33e4808a7f1be17123f40b750c870e",
            "2665ba0032f02e7f4c4cbe3a97bd186f431c87018fe57690412f3fe68108ff50", 1)),
        _ => Err(fault(FaultCode::Scope)),
    }
}

fn n10_array(value: &Value) -> Outcome<&[Value]> {
    match value {
        Value::Array(values) => Ok(values),
        _ => Err(fault(FaultCode::Identity)),
    }
}

fn n10_digest_field(value: &Value, expected: &Digest) -> Outcome<bool> {
    Ok(text(get(value, "algorithm")?)? == "sha256"
        && text(get(value, "profile")?)? == "syneqis-wire-v1"
        && text(get(value, "hex")?)? == hex(&expected.sha256))
}

/// A receipt must be supplied by the verifier operator with a separately
/// retained canonical digest. This command never mints a receipt or trust.
/// The store keeps the original subject and its audience/release namespace.
pub(super) fn n10_intake(args: &[String]) -> Outcome<CliReply> {
    let flags = flag_values(args, &["--audience", "--bundle", "--receipt",
        "--receipt-sha256", "--expected", "--policy", "--trust", "--trust-sha256", "--db"])?;
    let audience = flags["--audience"];
    let (manifest_pin, expected_pin, policy_pin, present_count) = n10_pins(audience)?;
    let bundle = Path::new(flags["--bundle"]);
    let receipt_path = Path::new(flags["--receipt"]);
    let expected_path = Path::new(flags["--expected"]);
    let policy_path = Path::new(flags["--policy"]);
    let db = Path::new(flags["--db"]);
    let trust_path = (flags["--trust"] != "-").then(|| Path::new(flags["--trust"]));
    let database_files = database_sidecars(db);
    let mut guarded = vec![bundle, receipt_path, expected_path, policy_path, db];
    guarded.extend(trust_path);
    guarded.extend(database_files.iter().map(|path| path.as_path()));
    distinct_paths(&guarded)?;

    let policy = WireV1::parse_strict(&read_input(policy_path, limits().object_bytes)?, &limits())?;
    let policy_digest = WireV1::digest_wire_value(&policy, &limits())?;
    if hex(&policy_digest.sha256) != policy_pin || text(get(&policy,"freeze_clock")?)? != N10_CLOCK {
        return Err(fault(FaultCode::Identity));
    }
    let expected: ExpectedSet = read_wire(expected_path)?;
    let expected_digest = WireV1::digest_checked_wire(&expected);
    if hex(&expected_digest.sha256) != expected_pin { return Err(fault(FaultCode::Identity)); }
    let receipt: Receipt = read_wire(receipt_path)?;
    let receipt_digest = WireV1::digest_checked_wire(&receipt);
    if hex(&receipt_digest.sha256) != flags["--receipt-sha256"] {
        return Err(fault(FaultCode::Identity));
    }
    let trust: Option<HandoffTrust> = trust_path.map(read_wire).transpose()?;
    let trust_digest = trust.as_ref().map(|value| WireV1::digest_checked_wire(value));
    match trust_digest.as_ref() {
        Some(pin) if hex(&pin.sha256) == flags["--trust-sha256"] => (),
        None if flags["--trust-sha256"] == "none" => (),
        _ => return Err(fault(FaultCode::Identity)),
    }
    let package = WireV1::capture_directory(bundle, &limits())?;
    let manifest_digest = WireV1::digest_manifest(package.manifest())?;
    if hex(&manifest_digest.sha256) != manifest_pin || package.members().len() != present_count {
        return Err(fault(FaultCode::Identity));
    }
    let manifest = WireV1::parse_strict(package.manifest().canonical_wire_bytes(), &limits())?;
    let expected_value = WireV1::parse_strict(expected.canonical_wire_bytes(), &limits())?;
    if text(get(get(&manifest,"scope")?,"audience")?)? != audience
        || text(get(&manifest,"expected_set_id")?)? != text(get(&expected_value,"set_id")?)?
        || !n10_digest_field(get(&manifest,"expected_set_digest")?, &expected_digest)?
    {
        return Err(fault(FaultCode::Scope));
    }
    let prerequisites = Prerequisites { expected: expected_digest, policy: policy_digest,
        trust: trust_digest, verifier_release: WireV1::parse_id(N10_VERIFIER)?,
        observed_at: WireV1::parse_timestamp(N10_CLOCK)? };
    RecipientV1::bind_receipt(&package, &receipt, &prerequisites)?;

    // Do not accept an altered denominator or a limited projection that
    // relabels withheld required evidence as complete.
    let receipt_value = WireV1::parse_strict(receipt.canonical_wire_bytes(), &limits())?;
    let coverage = get(&receipt_value,"coverage")?;
    let cases = n10_array(get(&expected_value,"case_specs")?)?;
    let [case] = cases else { return Err(fault(FaultCode::Identity)); };
    if WireV1::canonical_wire(get(coverage,"expected")?, &limits())?
        != WireV1::canonical_wire(get(case,"required_event_refs")?, &limits())?
        || n10_array(get(coverage,"present")?)?.len() != present_count
        || n10_array(get(coverage,"withheld")?)?.len() != 3-present_count
        || ["missing","unexpected","unresolved"].iter().any(|key|
            n10_array(get(coverage,key).unwrap_or(&Value::Null)).map_or(true, |v| !v.is_empty()))
    {
        return Err(fault(FaultCode::Identity));
    }
    let checks = n10_array(get(&receipt_value,"checks")?)?;
    let [_, trust_check, coverage_check, links_check] = checks else {
        return Err(fault(FaultCode::Identity));
    };
    let complete = if present_count == 3 { "VALID" } else { "INCOMPLETE" };
    if text(get(coverage_check,"status")?)? != complete
        || text(get(links_check,"status")?)? != complete {
        return Err(fault(FaultCode::Identity));
    }
    if text(get(trust_check,"status")?)? == "VALID" {
        let trust = trust.as_ref().ok_or_else(|| fault(FaultCode::Identity))?;
        let t = WireV1::parse_strict(trust.canonical_wire_bytes(), &limits())?;
        if text(get(&t,"issuer_id")?)? != "fixture-review-custodian"
            || text(get(&t,"method")?)? != "OFFLINE_INDEPENDENT_HANDOFF"
            || text(get(&t,"producer_id")?)? != "fixture-source"
            || text(get(&t,"producer_release")?)? != "n10-fixture"
            || text(get(&t,"valid_until")?)? <= N10_CLOCK
            || !n10_digest_field(get(&t,"package_digest")?, &manifest_digest)?
            || !n10_digest_field(get(&t,"expected_set_digest")?, &prerequisites.expected)?
            || !n10_digest_field(get(&t,"policy_digest")?, &prerequisites.policy)?
        {
            return Err(fault(FaultCode::Identity));
        }
    }
    let subject = NativeRef::try_from_wire(N10_SUBJECT, &limits())?;
    // Check the typed subject against the independently pinned expected set
    // before allowing the original P05 intake operation to write.
    if WireV1::canonical_wire(get(case,"request_ref")?, &limits())?.as_slice() != N10_SUBJECT {
        return Err(fault(FaultCode::Identity));
    }
    let mut store = RecipientV1::open_n10_intake(db, audience, &receipt_digest,
        trust.as_ref(), prerequisites.trust.as_ref())?;
    let intent_id = store.intake_identity(&subject,&package)?;
    let (result, intake_state, exit) = match RecipientV1::intake(store.as_mut(), &subject, &package, &receipt, &prerequisites)? {
        SameKey::Created(intent) => ("CREATED", state(&intent.state), 0),
        SameKey::Existing(intent) => ("EXISTING", state(&intent.state), 0),
        SameKey::Conflict => ("CONFLICT", "CONFLICT", 10),
    };
    let mut response = success(Value::Object(BTreeMap::from([
        ("audience".to_owned(),Value::Text(audience.to_owned())),
        ("release_lineage".to_owned(),Value::Text("n10-t04-release".to_owned())),
        ("release_version".to_owned(),Value::Text("1".to_owned())),
        ("subject".to_owned(),WireV1::parse_strict(N10_SUBJECT,&limits())?),
        ("intent_id".to_owned(),Value::Text(intent_id.as_str().to_owned())),
        ("bundle_digest".to_owned(),digest_value(&manifest_digest)),
        ("receipt_digest".to_owned(),digest_value(&receipt_digest)),
        ("result".to_owned(),Value::Text(result.to_owned())),
        ("state".to_owned(),Value::Text(intake_state.to_owned())),
    ])))?;
    response.exit_code = exit;
    Ok(response)
}

/// Explicit synthetic local acknowledgement, never a native partner ack.
/// The existing P05 handoff gate requires RECEIVED, not just intact bytes.
pub(super) fn n10_local_ack(args: &[String]) -> Outcome<CliReply> {
    let flags = flag_values(args, &["--audience","--db","--ack","--ack-sha256"])?;
    let audience = flags["--audience"];
    n10_pins(audience)?;
    let db = Path::new(flags["--db"]);
    let ack_path = Path::new(flags["--ack"]);
    let sidecars = database_sidecars(db);
    let mut guarded = vec![db,ack_path];
    guarded.extend(sidecars.iter().map(|path| path.as_path()));
    distinct_paths(&guarded)?;
    if !db.is_file() { return Err(fault(FaultCode::MissingPrerequisite)); }
    let ack: Ack = read_wire(ack_path)?;
    let digest = WireV1::digest_checked_wire(&ack);
    if hex(&digest.sha256) != flags["--ack-sha256"] {
        return Err(fault(FaultCode::Identity));
    }
    let subject = NativeRef::try_from_wire(N10_SUBJECT,&limits())?;
    let mut store = RecipientV1::open_n10_audience(db,audience)?;
    let intent = {
        let mut tx = store.begin()?;
        let intent = tx.find_intent(&subject)?.ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
        tx.rollback()?;
        intent
    };
    let ack_value = WireV1::parse_strict(ack.canonical_wire_bytes(),&limits())?;
    let local_id = format!("local-synthetic-{}",intent.id.as_str());
    if text(get(&ack_value,"native_record_id")?)? != local_id {
        return Err(fault(FaultCode::Scope));
    }
    let stored = RecipientV1::record_ack(store.as_mut(),&intent,&ack)?;
    if stored.canonical_wire_bytes() != ack.canonical_wire_bytes() {
        return Err(fault(FaultCode::Identity));
    }
    success(Value::Object(BTreeMap::from([
        ("audience".to_owned(),Value::Text(audience.to_owned())),
        ("intent_id".to_owned(),Value::Text(intent.id.as_str().to_owned())),
        ("ack_digest".to_owned(),digest_value(&digest)),
        ("state".to_owned(),Value::Text("ACKNOWLEDGED".to_owned())),
        ("scope".to_owned(),Value::Text("SYNTHETIC_LOCAL_ONLY".to_owned())),
        ("native_partner_acknowledgement".to_owned(),Value::Text("NOT_ASSESSED".to_owned())),
    ])))
}
