use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use syneqis_wire::{
    Api43BE90E95A9E, ApiB4CD883AE10B, ApiC3938B54D1E7, ApiD7A5190CCB1B, ApiD8370A14211C,
    Basis, Check, CliReply, Digest, DigestProfile, DisclosurePolicy, ExpectedSet, Fault, FaultCode,
    FromCheckedWire, FrozenPackage, Gap, HandoffTrust, Id, Limits, NativeRef, Outcome, Receipt,
    ReceiptInputs, RequiredLink, Status, Timestamp, Value, VerifierPolicy, WireRead, WireV1,
};

use crate::coverage::MemberIndex;
use crate::error::{fault, shape};
use crate::integrity::is_withheld;
use crate::references::linked;
use crate::{
    Api29768AFF84A6, Api45E7CC484F6F, Api4BEDA9D401F7, Api57473E71B434, Api73E38FA00F15,
    Api75FC300C36DF, ApiC4D54B086349, NativeWitnesses, VerifierV1,
};

const POLICY_PIN: &str = "8fef4f22cc9924b16426d7019bbc1ae50bfa54efa0700807c3192613db90a122";
const EXPECTED_PIN: &str = "b6b4d019041385e483cfca4fe2d8dff0767c9742b260db905ce48ea231957ad2";

pub(crate) const HARD: Limits = Limits {
    bundle_bytes: 67_108_864,
    object_bytes: 1_048_576,
    members: 4096,
    depth: 32,
    string_bytes: 16_384,
    path_bytes: 240,
    array_items: 4096,
    object_keys: 256,
    component_bytes: 64,
};

pub(crate) fn decoded<T: WireRead>(value: &T) -> Outcome<Value> {
    WireV1::parse_strict(value.canonical_wire_bytes(), &HARD)
}

pub(crate) fn object(value: &Value) -> Outcome<&BTreeMap<String, Value>> {
    match value {
        Value::Object(value) => Ok(value),
        _ => Err(shape()),
    }
}

pub(crate) fn array(value: &Value) -> Outcome<&[Value]> {
    match value {
        Value::Array(value) => Ok(value),
        _ => Err(shape()),
    }
}

pub(crate) fn field<'a>(value: &'a Value, key: &str) -> Outcome<&'a Value> {
    object(value)?.get(key).ok_or_else(shape)
}

pub(crate) fn string(value: &Value) -> Outcome<&str> {
    match value {
        Value::Text(value) => Ok(value),
        _ => Err(shape()),
    }
}

pub(crate) fn number(value: &Value) -> Outcome<i64> {
    match value {
        Value::Integer(value) => Ok(*value),
        _ => Err(shape()),
    }
}

pub(crate) fn obj<const N: usize>(entries: [(&str, Value); N]) -> Value {
    Value::Object(entries.into_iter().map(|(key, value)| (key.to_owned(), value)).collect())
}

pub(crate) fn text(value: &str) -> Value {
    Value::Text(value.to_owned())
}

pub(crate) fn id(value: &str) -> Outcome<Id> {
    WireV1::parse_id(value)
}

pub(crate) fn native_ref(value: &Value) -> Outcome<NativeRef> {
    NativeRef::try_from_wire(&WireV1::canonical_wire(value, &HARD)?, &HARD)
}

pub(crate) fn wire_digest(value: &Value) -> Outcome<Digest> {
    WireV1::digest_wire_value(value, &HARD)
}

pub(crate) fn hex(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(64);
    for &byte in bytes {
        result.push(HEX[usize::from(byte >> 4)] as char);
        result.push(HEX[usize::from(byte & 15)] as char);
    }
    result
}

fn profile_name(profile: &DigestProfile) -> &'static str {
    match profile {
        DigestProfile::Wire => "syneqis-wire-v1",
        DigestProfile::Raw => "sha256-raw-v1",
        DigestProfile::NativeCanonical => "b02-native-v1",
        DigestProfile::NativeChain => "b02-chain-v1",
        DigestProfile::JournalOperator => "b02-journal-v1",
        DigestProfile::JournalService => "b02-journal-v2",
        DigestProfile::LedgerGenesis => "b02-m10-genesis-v1",
        DigestProfile::LedgerPayload => "b02-m10-payload-v1",
        DigestProfile::LedgerChain => "b02-m10-chain-v1",
    }
}

pub(crate) fn same_digest(left: &Digest, right: &Digest) -> bool {
    std::mem::discriminant(&left.profile) == std::mem::discriminant(&right.profile) && left.sha256 == right.sha256
}

pub(crate) fn read_digest(value: &Value) -> Outcome<Digest> {
    if string(field(value, "algorithm")?)? != "sha256" {
        return Err(shape());
    }
    let profile = match string(field(value, "profile")?)? {
        "syneqis-wire-v1" => DigestProfile::Wire,
        "sha256-raw-v1" => DigestProfile::Raw,
        "b02-native-v1" => DigestProfile::NativeCanonical,
        "b02-chain-v1" => DigestProfile::NativeChain,
        "b02-journal-v1" => DigestProfile::JournalOperator,
        "b02-journal-v2" => DigestProfile::JournalService,
        "b02-m10-genesis-v1" => DigestProfile::LedgerGenesis,
        "b02-m10-payload-v1" => DigestProfile::LedgerPayload,
        "b02-m10-chain-v1" => DigestProfile::LedgerChain,
        _ => return Err(shape()),
    };
    let text = string(field(value, "hex")?)?.as_bytes();
    if text.len() != 64 {
        return Err(shape());
    }
    let mut sha256 = [0; 32];
    let nibble = |byte: u8| match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(shape()),
    };
    for (out, pair) in sha256.iter_mut().zip(text.chunks_exact(2)) {
        *out = nibble(pair[0])? << 4 | nibble(pair[1])?;
    }
    Ok(Digest { profile, sha256 })
}

pub(crate) fn digest_value(value: &Digest) -> Value {
    obj([("algorithm", text("sha256")), ("profile", text(profile_name(&value.profile))), ("hex", text(&hex(&value.sha256)))])
}

fn read_limits(value: &Value) -> Outcome<Limits> {
    let component = |key| u32::try_from(number(field(value, key)?)?).map_err(|_| shape());
    let size = |key| u64::try_from(number(field(value, key)?)?).map_err(|_| shape());
    let path_bytes = component("max_path_bytes")?;
    let limits = Limits {
        bundle_bytes: size("max_bundle_bytes")?,
        object_bytes: size("max_object_bytes")?,
        members: component("max_members")?,
        depth: component("max_depth")?,
        string_bytes: component("max_string_bytes")?,
        path_bytes,
        array_items: HARD.array_items,
        object_keys: HARD.object_keys,
        component_bytes: path_bytes.min(HARD.component_bytes),
    };
    WireV1::validate_limits(&limits, &HARD)?;
    Ok(limits)
}

fn read_policy(value: &Value) -> Outcome<VerifierPolicy> {
    let scalar_id = |key| id(string(field(value, key)?)?);
    let ids = |key| array(field(value, key)?)?.iter().map(|item| id(string(item)?)).collect::<Outcome<Vec<_>>>();
    let link = field(value, "required_link")?;
    Ok(VerifierPolicy {
        policy_id: scalar_id("policy_id")?,
        version: scalar_id("version")?,
        limits: read_limits(field(value, "limits")?)?,
        accepted_disclosure_digest: read_digest(field(value, "accepted_disclosure_digest")?)?,
        producer_id: scalar_id("producer_id")?,
        producer_release: scalar_id("producer_release")?,
        required_checks: ids("required_checks")?,
        supported_schema_versions: ids("supported_schema_versions")?,
        registered_conditions: ids("registered_conditions")?,
        required_link: RequiredLink { from: native_ref(field(link, "from")?)?, to: native_ref(field(link, "to")?)? },
        freeze_clock: WireV1::parse_timestamp(string(field(value, "freeze_clock")?)?)?,
    })
}

pub(crate) fn policy_digest(policy: &VerifierPolicy) -> Outcome<Digest> {
    WireV1::validate_limits(&policy.limits, &HARD)?;
    if policy.limits.array_items != HARD.array_items || policy.limits.object_keys != HARD.object_keys || policy.limits.component_bytes != HARD.component_bytes {
        return Err(shape());
    }
    let limits = &policy.limits;
    let as_array = |ids: &[Id]| Value::Array(ids.iter().map(|value| text(value.as_str())).collect());
    wire_digest(&obj([
        ("policy_id", text(policy.policy_id.as_str())), ("version", text(policy.version.as_str())),
        ("supported_schema_versions", as_array(&policy.supported_schema_versions)),
        ("registered_conditions", as_array(&policy.registered_conditions)),
        ("required_link", obj([("from", decoded(&policy.required_link.from)?), ("to", decoded(&policy.required_link.to)?)])),
        ("freeze_clock", text(policy.freeze_clock.as_str())),
        ("accepted_disclosure_digest", digest_value(&policy.accepted_disclosure_digest)),
        ("required_checks", as_array(&policy.required_checks)),
        ("producer_id", text(policy.producer_id.as_str())), ("producer_release", text(policy.producer_release.as_str())),
        ("limits", obj([
            ("max_bundle_bytes", Value::Integer(limits.bundle_bytes as i64)),
            ("max_object_bytes", Value::Integer(limits.object_bytes as i64)),
            ("max_members", Value::Integer(i64::from(limits.members))),
            ("max_depth", Value::Integer(i64::from(limits.depth))),
            ("max_string_bytes", Value::Integer(i64::from(limits.string_bytes))),
            ("max_path_bytes", Value::Integer(i64::from(limits.path_bytes))),
        ])),
    ]))
}

fn tight_limits(first: &Limits, second: &Limits) -> Limits {
    Limits {
        bundle_bytes: first.bundle_bytes.min(second.bundle_bytes), object_bytes: first.object_bytes.min(second.object_bytes),
        members: first.members.min(second.members), depth: first.depth.min(second.depth),
        string_bytes: first.string_bytes.min(second.string_bytes), path_bytes: first.path_bytes.min(second.path_bytes),
        array_items: first.array_items.min(second.array_items), object_keys: first.object_keys.min(second.object_keys),
        component_bytes: first.component_bytes.min(second.component_bytes),
    }
}

struct Problem {
    fault: Fault,
    exit: u8,
    code: &'static str,
    stage: &'static str,
}

type VerifyResult<T> = Result<T, Problem>;

fn invalid(code: &'static str, stage: &'static str) -> Problem {
    Problem { fault: shape(), exit: 20, code, stage }
}

fn parse_failure(fault: Fault) -> Problem {
    Problem { fault, exit: 20, code: "CONTRACT", stage: "PARSE" }
}

fn package_failure(fault: Fault) -> Problem {
    if matches!(fault.code, FaultCode::Io | FaultCode::InconsistentCut) {
        return Problem { fault, exit: 30, code: "LOCAL_IO", stage: "IO" };
    }
    let code = if matches!(fault.code, FaultCode::Conflict) && fault.locus.is_some() {
        "MEMBER_DIGEST"
    } else {
        "PACKAGE_INVALID"
    };
    Problem { fault, exit: 20, code, stage: "INTEGRITY" }
}

fn demand(condition: bool, code: &'static str, stage: &'static str) -> VerifyResult<()> {
    if condition { Ok(()) } else { Err(invalid(code, stage)) }
}

struct Prepared {
    expected: Value,
    disclosure: Value,
    policy_digest: Digest,
    expected_digest: Digest,
    disclosure_digest: Digest,
    limits: Limits,
}

fn prepare(expected: &ExpectedSet, policy: &VerifierPolicy, disclosure: &DisclosurePolicy, at: &Timestamp) -> VerifyResult<Prepared> {
    let policy_digest = policy_digest(policy).map_err(|_| invalid("PROFILE", "POLICY"))?;
    demand(hex(&policy_digest.sha256) == POLICY_PIN, "PROFILE", "POLICY")?;
    demand(at.as_str() == policy.freeze_clock.as_str(), "CLOCK", "POLICY")?;
    let expected_digest = WireV1::digest_checked_wire(expected);
    demand(hex(&expected_digest.sha256) == EXPECTED_PIN, "EXPECTED_BINDING", "POLICY")?;
    let disclosure_digest = WireV1::digest_checked_wire(disclosure);
    demand(same_digest(&disclosure_digest, &policy.accepted_disclosure_digest), "DISCLOSURE_BINDING", "POLICY")?;
    let expected = decoded(expected).map_err(parse_failure)?;
    let disclosure = decoded(disclosure).map_err(parse_failure)?;
    let disclosure_limits = read_limits(field(&disclosure, "limits").map_err(parse_failure)?).map_err(parse_failure)?;
    let limits = tight_limits(&policy.limits, &disclosure_limits);
    WireV1::validate_limits(&limits, &HARD).map_err(parse_failure)?;
    Ok(Prepared { expected, disclosure, policy_digest, expected_digest, disclosure_digest, limits })
}

fn disclosure_allowed(
    manifest: &Value, package: &FrozenPackage, policy: &Value, withheld: fn(&Value) -> bool,
) -> Outcome<bool> {
    if string(field(field(manifest, "scope")?, "audience")?).ok() != Some(string(field(policy, "audience")?)?) {
        return Ok(false);
    }
    let kinds = array(field(policy, "allowed_kinds")?)?;
    let fields = field(policy, "allowed_fields")?;
    for member in package.members() {
        let envelope = decoded(member.envelope())?;
        let kind = string(field(&envelope, "record_kind")?)?;
        if !kinds.iter().any(|entry| string(entry).ok() == Some(kind)) {
            return Ok(false);
        }
        let permitted = array(field(fields, kind)?)?;
        for (name, value) in object(field(&envelope, "payload")?)? {
            if !permitted.iter().any(|entry| string(entry).ok() == Some(name.as_str())) && !withheld(value) {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

fn copy_refs(values: &[NativeRef]) -> Outcome<Vec<NativeRef>> {
    values.iter().map(|reference| native_ref(&decoded(reference)?)).collect()
}

fn scoped_gap(code: &str, reference: Option<&NativeRef>, detail: &str) -> Outcome<Gap> {
    Ok(Gap {
        code: id(code)?, reference: reference.map(|value| native_ref(&decoded(value)?)).transpose()?,
        detail: detail.to_owned(), affected_predicates: vec![id("E015")?],
    })
}

fn profile_link(prepared: &Prepared, package: &FrozenPackage, policy: &VerifierPolicy) -> Outcome<Option<bool>> {
    let cases = array(field(&prepared.expected, "case_specs")?)?;
    let [case] = cases else { return Ok(None); };
    let case_id = string(field(case, "case_id")?)?;
    let request = native_ref(field(case, "request_ref")?)?;
    let mut request_present = false;
    let mut correct_link = false;
    for member in package.members() {
        let envelope = decoded(member.envelope())?;
        if string(field(&envelope, "case_id")?)? != case_id {
            return Ok(None);
        }
        request_present |= member.identity().same_identity(&request);
        if member.identity().same_identity(&policy.required_link.from) && linked(&envelope, &policy.required_link.to)? {
            let reviewer = field(field(&envelope, "payload")?, "reviewer_ref")?;
            correct_link |= string(reviewer).ok() == Some("reviewer-001");
        }
    }
    Ok(request_present.then_some(correct_link))
}

enum TrustInput<'a> {
    Provided(Option<&'a HandoffTrust>),
    File(Option<&'a str>),
}

struct Inspection {
    receipt: Receipt,
    incomplete: bool,
}

fn inspect(
    package: &FrozenPackage, expected: &ExpectedSet, policy: &VerifierPolicy, at: &Timestamp,
    verifier: &Id, prepared: &Prepared, trust_input: TrustInput<'_>,
) -> VerifyResult<Inspection> {
    let mut integrity = VerifierV1::check_disclosed_bytes(package).map_err(package_failure)?;
    let manifest = decoded(package.manifest()).map_err(package_failure)?;
    let scope = field(&manifest, "scope").map_err(package_failure)?;
    let typed_scope = crate::references::scope_value(scope).map_err(package_failure)?;
    let members = MemberIndex::new(package);
    let mut reference_checks = members.reference_checks(&typed_scope).map_err(package_failure)?;
    let manifest_id = string(field(&manifest, "expected_set_id").map_err(package_failure)?).map_err(package_failure)?;
    let expected_id = string(field(&prepared.expected, "set_id").map_err(parse_failure)?).map_err(parse_failure)?;
    let manifest_expected = read_digest(field(&manifest, "expected_set_digest").map_err(package_failure)?).map_err(package_failure)?;
    demand(manifest_id == expected_id && same_digest(&manifest_expected, &prepared.expected_digest), "EXPECTED_BINDING", "INTEGRITY")?;
    let expected_scope = field(&prepared.expected, "scope").map_err(parse_failure)?;
    let manifest_policy = read_digest(field(&manifest, "policy_digest").map_err(package_failure)?).map_err(package_failure)?;
    let scopes_match = same_digest(&wire_digest(scope).map_err(package_failure)?, &wire_digest(expected_scope).map_err(parse_failure)?);
    demand(scopes_match && same_digest(&manifest_policy, &prepared.disclosure_digest), "DISCLOSURE_BINDING", "POLICY")?;
    let release = string(field(&manifest, "producer_release").map_err(package_failure)?).map_err(package_failure)?;
    demand(release == policy.producer_release.as_str() && typed_scope.source_system.as_str() == policy.producer_id.as_str(), "PRODUCER_BINDING", "INTEGRITY")?;
    let permitted = disclosure_allowed(&manifest, package, &prepared.disclosure, is_withheld).unwrap_or(false);
    demand(permitted, "DISCLOSURE_FIELDS", "POLICY")?;

    let loaded_trust;
    let trust = match trust_input {
        TrustInput::Provided(trust) => trust,
        TrustInput::File(path) => {
            loaded_trust = path.map(read_record::<HandoffTrust>).transpose()?;
            loaded_trust.as_ref()
        }
    };
    let trust_check = VerifierV1::check_trust(package.manifest(), expected, trust, policy, at).map_err(parse_failure)?;
    let trusted = matches!(trust_check.status, Status::Valid);
    let coverage = members.compare(expected, &[]).map_err(parse_failure)?;
    let link = profile_link(prepared, package, policy).map_err(|_| invalid("PROFILE", "COVERAGE"))?
        .ok_or_else(|| invalid("PROFILE", "COVERAGE"))?;
    demand(coverage.unexpected.is_empty() && (!coverage.missing.is_empty() || link), "PROFILE", "COVERAGE")?;

    let mut integrity_check = integrity.pop().ok_or_else(|| invalid("RECEIPT_CONTRACT", "RECEIPT"))?;
    integrity_check.refs = copy_refs(&coverage.present).map_err(parse_failure)?;
    let coverage_gap = coverage.missing.first().map(|reference| scoped_gap("MISSING_REQUIRED_REVIEW", Some(reference), "The specified human review is absent.")).transpose().map_err(parse_failure)?;
    let mut link_check = reference_checks.pop().ok_or_else(|| invalid("RECEIPT_CONTRACT", "RECEIPT"))?;
    link_check.refs = copy_refs(&coverage.present).map_err(parse_failure)?;
    if !link {
        link_check.status = Status::Incomplete;
        link_check.gap = Some(scoped_gap("REVIEW_LINK_ABSENT", Some(&policy.required_link.from), "The expected review-to-request link is absent.").map_err(parse_failure)?);
    }
    let links_complete = matches!(link_check.status, Status::Valid);
    let checks = [
        integrity_check,
        trust_check,
        Check { id: id("EXPECTED_COVERAGE").map_err(parse_failure)?, status: if coverage.missing.is_empty() { Status::Valid } else { Status::Incomplete },
            basis: Basis::IndependentlyObserved, refs: copy_refs(&coverage.expected).map_err(parse_failure)?, gap: coverage_gap },
        link_check,
    ];
    let inputs = ReceiptInputs {
        bundle: WireV1::digest_manifest(package.manifest()).map_err(package_failure)?,
        expected: WireV1::digest_checked_wire(expected),
        policy: Digest { profile: DigestProfile::Wire, sha256: prepared.policy_digest.sha256 },
        trust: trust.map(|value| WireV1::digest_checked_wire(value)),
        verifier: id(verifier.as_str()).map_err(parse_failure)?,
        at: WireV1::parse_timestamp(at.as_str()).map_err(parse_failure)?,
    };
    let residual = scoped_gap("SYNTHETIC_R017_ONLY", None, "Synthetic R-017 human-review evidence only.").map_err(parse_failure)?;
    let receipt = VerifierV1::make_receipt(&checks, &coverage, &inputs, &[residual])
        .map_err(|_| invalid("RECEIPT_CONTRACT", "RECEIPT"))?;
    Ok(Inspection { receipt, incomplete: !trusted || !coverage.missing.is_empty() || !links_complete })
}

impl Api29768AFF84A6 for VerifierV1 {
    fn verify_bundle(package: &FrozenPackage, expected: &ExpectedSet, trust: Option<&HandoffTrust>, policy: &VerifierPolicy, disclosure: &DisclosurePolicy, witnesses: &NativeWitnesses, at: &Timestamp, verifier: &Id) -> Outcome<Receipt> {
        // The fixed four-check profile has no native evidence fields. Never
        // discard supplied witnesses while returning a successful receipt.
        if !witnesses.inputs.is_empty() || !witnesses.journal_anchors.is_empty()
            || !witnesses.ledger_anchors.is_empty()
        {
            return Err(fault(FaultCode::Unsupported));
        }
        let prepared = prepare(expected, policy, disclosure, at).map_err(|failure| failure.fault)?;
        inspect(package, expected, policy, at, verifier, &prepared, TrustInput::Provided(trust))
            .map(|inspection| inspection.receipt).map_err(|failure| failure.fault)
    }
}

fn io_failure(_: std::io::Error) -> Problem {
    Problem { fault: fault(FaultCode::Io), exit: 30, code: "LOCAL_IO", stage: "IO" }
}

fn read_limited(input: File) -> VerifyResult<Vec<u8>> {
    let mut bytes = Vec::new();
    input.take(HARD.object_bytes + 1).read_to_end(&mut bytes).map_err(io_failure)?;
    if bytes.len() as u64 > HARD.object_bytes {
        return Err(parse_failure(fault(FaultCode::Limit)));
    }
    Ok(bytes)
}

fn read_document(path: &str) -> VerifyResult<Vec<u8>> {
    read_limited(File::open(path).map_err(io_failure)?)
}

fn read_record<T: FromCheckedWire>(path: &str) -> VerifyResult<T> {
    T::try_from_wire(&read_document(path)?, &HARD).map_err(parse_failure)
}

fn arguments<'a>(argv: &'a [String], required: &[&str], optional: &[&str]) -> VerifyResult<BTreeMap<&'a str, &'a str>> {
    let bad_arguments = || Problem { fault: fault(FaultCode::BadArguments), exit: 64, code: "USAGE", stage: "ARGS" };
    let mut pairs = argv.chunks_exact(2);
    let mut options = BTreeMap::new();
    for pair in pairs.by_ref() {
        let key = pair[0].as_str();
        if (!required.contains(&key) && !optional.contains(&key)) || options.insert(key, pair[1].as_str()).is_some() {
            return Err(bad_arguments());
        }
    }
    if !pairs.remainder().is_empty() || required.iter().any(|key| !options.contains_key(key)) {
        return Err(bad_arguments());
    }
    Ok(options)
}

fn process(argv: &[String]) -> VerifyResult<Inspection> {
    let args = arguments(argv, &["--bundle", "--expected", "--policy", "--disclosure", "--as-of"], &["--trust"])?;
    let policy_input = WireV1::parse_strict(&read_document(args["--policy"])?, &HARD).map_err(parse_failure)?;
    demand(hex(&wire_digest(&policy_input).map_err(parse_failure)?.sha256) == POLICY_PIN, "PROFILE", "POLICY")?;
    let policy = read_policy(&policy_input).map_err(|_| invalid("PROFILE", "POLICY"))?;
    let at = WireV1::parse_timestamp(args["--as-of"]).map_err(|_| invalid("CLOCK", "POLICY"))?;
    demand(at.as_str() == policy.freeze_clock.as_str(), "CLOCK", "POLICY")?;
    let expected: ExpectedSet = read_record(args["--expected"])?;
    demand(hex(&WireV1::digest_checked_wire(&expected).sha256) == EXPECTED_PIN, "EXPECTED_BINDING", "POLICY")?;
    let disclosure: DisclosurePolicy = read_record(args["--disclosure"])?;
    let prepared = prepare(&expected, &policy, &disclosure, &at)?;
    let package = VerifierV1::open_bounded_bundle(Path::new(args["--bundle"]), &prepared.limits).map_err(package_failure)?;
    let verifier = id(crate::receipt::RELEASE).map_err(parse_failure)?;
    inspect(&package, &expected, &policy, &at, &verifier, &prepared, TrustInput::File(args.get("--trust").copied()))
}

/// Open before checking the descriptor's type to avoid reopening a different
/// file. Nonblocking open also lets us reject a FIFO without waiting for a writer.
fn read_regular_document(path: &str) -> VerifyResult<Vec<u8>> {
    const O_NONBLOCK: i32 = 0o4000;
    let file = OpenOptions::new().read(true).custom_flags(O_NONBLOCK)
        .open(path).map_err(io_failure)?;
    demand(file.metadata().map_err(io_failure)?.is_file(), "CONTRACT", "PARSE")?;
    read_limited(file)
}

fn projected_field(value: &Value) -> bool {
    let Value::Object(marker) = value else { return false; };
    marker.len() == 2 && is_withheld(value)
        && matches!(marker.get("reason_code"), Some(Value::Text(reason)) if reason == "POLICY_FIELD")
}

/// This profile binds an independent manifest pin to the captured package and
/// evaluates v1 payload disclosure. It does not issue a trust or coverage receipt.
fn verify_disclosure(argv: &[String]) -> VerifyResult<(u8, Vec<u8>)> {
    let args = arguments(argv, &["--bundle", "--disclosure", "--manifest-sha256"], &[])?;
    let pinned = args["--manifest-sha256"];
    demand(pinned.len() == 64 && pinned.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "MANIFEST_BINDING", "POLICY")?;
    let policy = DisclosurePolicy::try_from_wire(&read_regular_document(args["--disclosure"])?, &HARD)
        .map_err(parse_failure)?;
    let rules = decoded(&policy).map_err(parse_failure)?;
    demand(string(field(&rules, "transform_version").map_err(parse_failure)?).map_err(parse_failure)? == "1",
        "PROFILE", "POLICY")?;
    let limits = read_limits(field(&rules, "limits").map_err(parse_failure)?).map_err(parse_failure)?;
    let package = VerifierV1::open_bounded_bundle(Path::new(args["--bundle"]), &limits)
        .map_err(package_failure)?;
    let manifest_digest = WireV1::digest_manifest(package.manifest()).map_err(package_failure)?;
    demand(hex(&manifest_digest.sha256) == pinned, "MANIFEST_BINDING", "INTEGRITY")?;

    let manifest = decoded(package.manifest()).map_err(package_failure)?;
    let declared_policy = read_digest(field(&manifest, "policy_digest").map_err(package_failure)?)
        .map_err(package_failure)?;
    let policy_digest = WireV1::digest_checked_wire(&policy);
    demand(same_digest(&declared_policy, &policy_digest), "DISCLOSURE_BINDING", "POLICY")?;
    VerifierV1::check_disclosed_bytes(&package).map_err(package_failure)?;
    let permitted = disclosure_allowed(&manifest, &package, &rules, projected_field).map_err(package_failure)?;
    demand(permitted, "DISCLOSURE_FIELDS", "POLICY")?;

    let scope = crate::references::scope_value(field(&manifest, "scope").map_err(package_failure)?)
        .map_err(package_failure)?;
    let checks = VerifierV1::check_references(&package, &scope).map_err(package_failure)?;
    let links_present = checks.iter().all(|check| matches!(check.status, Status::Valid));
    let report = obj([
        ("profile", text("verify-disclosure-v1")),
        ("manifest_digest", digest_value(&manifest_digest)),
        ("disclosure_digest", digest_value(&policy_digest)),
        ("member_count", Value::Integer(package.members().len() as i64)),
        ("all_declared_links_present", Value::Bool(links_present)),
    ]);
    Ok((0, WireV1::canonical_wire(&report, &HARD).map_err(package_failure)?))
}

/// Fixed, separately pinned public N10 receipt profile. This is not a
/// general-purpose verifier, a native assessment or an operational grant.
/// It uses the original typed receipt contract without changing R-017.
fn verify_n10(argv: &[String], corrected:bool) -> VerifyResult<(u8, Vec<u8>)> {
    let args = arguments(argv, &["--audience", "--bundle", "--expected", "--policy",
        "--disclosure", "--as-of"], &["--trust", "--trust-sha256"])?;
    let (manifest_pin, expected_pin, disclosure_pin, verifier_policy_pin, count) =
        match (corrected,args["--audience"]) {
            (true,"review-full") => (
                "4dc7dad002001632675413a4cdf930948bc49dfa1bba98ddfc75c3b85f22fbb8",
                "124be078ba22b3117d25e559486b0d551b6366ba774e807bc8f37b9efa067e79",
                "866d5cf8061febfb40df8b2f7d8bbf892caaed7699b3d12444047959d14bc36e",
                "9c9e8844af3c71af88fe8a3b3b9bad07f6befb23afbdf448a1b35c499bc301ec",3usize),
            (true,"review-limited") => (
                "01df1f0176267832063a3a09bd02625d56ca08c5e286e277f74c6ba5b027f5db",
                "79b04ab8385a508e4b6f4f78bab8fefcca8322fe524a5883efb9529733e07ef4",
                "cec006352661728fddbd5bec81118c6bba28b40cd1c14493d8cdfec3316b0ea2",
                "ea128ff13425cd8c67f0cd2a1199a2fbe3174c7347f745bb373deeb9d8674d73",1usize),
            (false,"review-full") => (
                "e87fa2259e5407c6a593f5e7782adb45cc4c5c4045b7007d4cde7d240e4b04a6",
                "b842935499986d71df51880c00d35052de339ea262cda703ecfd38e610a57028",
                "866d5cf8061febfb40df8b2f7d8bbf892caaed7699b3d12444047959d14bc36e",
                "956632e16acd1e7df760b22ee73ee8c47a3bdca598d4692d4f60c4add24016b1", 3usize),
            (false,"review-limited") => (
                "c1e1c5aa31163b826e286e1fa74621eed73d89ec8136f97bb54935bca86e83ec",
                "614c2f94bcd1bc420ece674f7a00f626ab33e4808a7f1be17123f40b750c870e",
                "cec006352661728fddbd5bec81118c6bba28b40cd1c14493d8cdfec3316b0ea2",
                "2665ba0032f02e7f4c4cbe3a97bd186f431c87018fe57690412f3fe68108ff50", 1usize),
            _ => return Err(invalid("PROFILE", "POLICY")),
        };
    let policy_value = WireV1::parse_strict(&read_regular_document(args["--policy"])?, &HARD)
        .map_err(parse_failure)?;
    let policy_pin = wire_digest(&policy_value).map_err(parse_failure)?;
    demand(hex(&policy_pin.sha256) == verifier_policy_pin, "PROFILE", "POLICY")?;
    let policy = read_policy(&policy_value).map_err(parse_failure)?;
    demand(same_digest(&policy_digest(&policy).map_err(parse_failure)?, &policy_pin),
        "PROFILE", "POLICY")?;
    let at = WireV1::parse_timestamp(args["--as-of"]).map_err(parse_failure)?;
    demand(at.as_str() == policy.freeze_clock.as_str(), "CLOCK", "POLICY")?;
    let expected = ExpectedSet::try_from_wire(&read_regular_document(args["--expected"])?, &HARD)
        .map_err(parse_failure)?;
    let expected_digest = WireV1::digest_checked_wire(&expected);
    demand(hex(&expected_digest.sha256) == expected_pin, "EXPECTED_BINDING", "POLICY")?;
    let disclosure = DisclosurePolicy::try_from_wire(&read_regular_document(args["--disclosure"])?, &HARD)
        .map_err(parse_failure)?;
    let disclosure_digest = WireV1::digest_checked_wire(&disclosure);
    demand(hex(&disclosure_digest.sha256) == disclosure_pin
        && same_digest(&disclosure_digest, &policy.accepted_disclosure_digest),
        "DISCLOSURE_BINDING", "POLICY")?;
    let rules = decoded(&disclosure).map_err(parse_failure)?;
    let limits = tight_limits(&policy.limits,
        &read_limits(field(&rules,"limits").map_err(parse_failure)?).map_err(parse_failure)?);
    let package = VerifierV1::open_bounded_bundle(Path::new(args["--bundle"]), &limits)
        .map_err(package_failure)?;
    let bundle = WireV1::digest_manifest(package.manifest()).map_err(package_failure)?;
    demand(hex(&bundle.sha256) == manifest_pin && package.members().len() == count,
        "MANIFEST_BINDING", "INTEGRITY")?;
    let manifest = decoded(package.manifest()).map_err(package_failure)?;
    let scope = crate::references::scope_value(field(&manifest, "scope").map_err(package_failure)?)
        .map_err(package_failure)?;
    let expected_value = decoded(&expected).map_err(parse_failure)?;
    demand(scope.audience.as_ref().map(|value| value.as_str()) == Some(args["--audience"])
        && same_digest(&wire_digest(field(&manifest,"scope").map_err(package_failure)?).map_err(package_failure)?,
            &wire_digest(field(&expected_value,"scope").map_err(parse_failure)?).map_err(parse_failure)?)
        && same_digest(&read_digest(field(&manifest,"expected_set_digest").map_err(package_failure)?).map_err(package_failure)?, &expected_digest)
        && same_digest(&read_digest(field(&manifest,"policy_digest").map_err(package_failure)?).map_err(package_failure)?, &disclosure_digest)
        && string(field(&manifest,"expected_set_id").map_err(package_failure)?).map_err(package_failure)?
            == string(field(&expected_value,"set_id").map_err(parse_failure)?).map_err(parse_failure)?
        && string(field(&manifest,"producer_release").map_err(package_failure)?).map_err(package_failure)?
            == policy.producer_release.as_str()
        && scope.source_system.as_str() == policy.producer_id.as_str(),
        "EXPECTED_BINDING", "INTEGRITY")?;
    let permitted = disclosure_allowed(&manifest, &package, &rules, projected_field)
        .map_err(package_failure)?;
    demand(permitted, "DISCLOSURE_FIELDS", "POLICY")?;
    let mut integrity = VerifierV1::check_disclosed_bytes(&package).map_err(package_failure)?;
    let members = MemberIndex::new(&package);
    let mut references = members.reference_checks(&scope).map_err(package_failure)?;
    // An omission is counted as withheld only when the exact, independently
    // pinned manifest identifies it. Do not remove it from the denominator.
    let mut omissions = Vec::new();
    for omission in array(field(&manifest,"omissions").map_err(package_failure)?).map_err(package_failure)? {
        demand(string(field(omission,"code").map_err(package_failure)?).map_err(package_failure)?
            == "WITHHELD_KIND", "PROFILE", "COVERAGE")?;
        let reference = native_ref(field(omission,"reference").map_err(package_failure)?)
            .map_err(package_failure)?;
        omissions.push(Check { id: id("N10_WITHHELD").map_err(parse_failure)?,
            status: Status::Incomplete, basis: Basis::DisclosedRecomputed, refs: Vec::new(),
            gap: Some(Gap { code: id("WITHHELD").map_err(parse_failure)?,
                reference: Some(reference), detail: "Record withheld by the frozen audience policy.".to_owned(),
                affected_predicates: Vec::new() }) });
    }
    let coverage = members.compare(&expected, &omissions).map_err(parse_failure)?;
    demand(coverage.expected.len() == 3 && coverage.present.len() == count
        && coverage.withheld.len() == 3 - count && omissions.len() == 3 - count
        && coverage.missing.is_empty() && coverage.unexpected.is_empty() && coverage.unresolved.is_empty(),
        "PROFILE", "COVERAGE")?;
    let linked_checkpoint = members.get(&policy.required_link.from)
        .map(|member| decoded(member.envelope()).and_then(|row| linked(&row, &policy.required_link.to)))
        .transpose().map_err(package_failure)?.unwrap_or(false);
    demand(linked_checkpoint == (count == 3), "PROFILE", "COVERAGE")?;
    let mut link_check = references.pop().ok_or_else(|| invalid("RECEIPT_CONTRACT","RECEIPT"))?;
    if !linked_checkpoint {
        link_check.status = Status::Incomplete;
        link_check.gap = Some(Gap { code: id("N10_REQUIRED_LINK_WITHHELD").map_err(parse_failure)?,
            reference: Some(native_ref(&decoded(&policy.required_link.from).map_err(parse_failure)?).map_err(parse_failure)?),
            detail: "The required checkpoint-to-request link cannot be checked in this audience.".to_owned(),
            affected_predicates: Vec::new() });
    }
    if let Some(gap) = link_check.gap.as_mut() { gap.affected_predicates.clear(); }
    let trust = match (args.get("--trust"), args.get("--trust-sha256")) {
        (None,None) => None,
        (Some(path),Some(pin)) => {
            let trust = HandoffTrust::try_from_wire(&read_regular_document(path)?, &HARD).map_err(parse_failure)?;
            demand(hex(&WireV1::digest_checked_wire(&trust).sha256) == *pin,
                "TRUST_BINDING", "POLICY")?;
            Some(trust)
        },
        _ => return Err(invalid("TRUST_BINDING","POLICY")),
    };
    // This is the existing offline handoff mechanism, with a different
    // independently frozen policy and a separately supplied exact trust pin.
    // The test custodian is fictional; this never establishes partner trust.
    let mut trust_check = VerifierV1::check_trust(package.manifest(), &expected, trust.as_ref(), &policy, &at)
        .map_err(parse_failure)?;
    if let Some(gap) = trust_check.gap.as_mut() { gap.affected_predicates.clear(); }
    let coverage_gap = coverage.withheld.first().map(|reference| -> Outcome<Gap> {
        Ok(Gap { code: id("N10_REQUIRED_EVENTS_WITHHELD")?, reference: Some(native_ref(&decoded(reference)?)?),
            detail: "The frozen denominator includes events withheld from this audience.".to_owned(),
            affected_predicates: Vec::new() })
    }).transpose().map_err(parse_failure)?;
    let complete = matches!(trust_check.status, Status::Valid)
        && coverage.withheld.is_empty() && matches!(link_check.status, Status::Valid);
    let checks = [
        integrity.pop().ok_or_else(|| invalid("RECEIPT_CONTRACT","RECEIPT"))?,
        trust_check,
        Check { id: id("EXPECTED_COVERAGE").map_err(parse_failure)?,
            status: if coverage.withheld.is_empty() { Status::Valid } else { Status::Incomplete },
            basis: Basis::IndependentlyObserved, refs: copy_refs(&coverage.expected).map_err(parse_failure)?,
            gap: coverage_gap },
        link_check,
    ];
    let inputs = ReceiptInputs { bundle, expected: expected_digest, policy: policy_pin,
        trust: trust.as_ref().map(|value| WireV1::digest_checked_wire(value)),
        verifier: id(crate::receipt::RELEASE).map_err(parse_failure)?, at };
    let residual = Gap { code: id("SYNTHETIC_N10_T04_ONLY").map_err(parse_failure)?, reference: None,
        detail: if corrected {"Fixed corrected T04 source revision only; no new execution, supersession, native preimage, partner receipt or assessment established."} else {"Fixed public synthetic T04 audience trace only; no native preimage, live authority, partner receipt or assessment established."}.to_owned(),
        affected_predicates: Vec::new() };
    let receipt = VerifierV1::make_receipt(&checks, &coverage, &inputs, &[residual])
        .map_err(|_| invalid("RECEIPT_CONTRACT","RECEIPT"))?;
    Ok((if complete { 0 } else { 10 }, receipt.canonical_wire_bytes().to_vec()))
}

/// Report byte-level observations from a single immutable capture. This route has
/// no expected set or trust policy and never constructs a verification receipt.
fn inspect_record(argv: &[String]) -> VerifyResult<(u8, Vec<u8>)> {
    let args = arguments(argv, &["--bundle", "--identity"], &[])?;
    let requested = NativeRef::try_from_wire(&read_regular_document(args["--identity"])?, &HARD)
        .map_err(parse_failure)?;
    let package = VerifierV1::open_bounded_bundle(Path::new(args["--bundle"]), &HARD)
        .map_err(package_failure)?;
    VerifierV1::check_disclosed_bytes(&package).map_err(package_failure)?;

    let member = package.members().iter().find(|member| member.identity().same_identity(&requested))
        .ok_or_else(|| invalid("RECORD_ABSENT", "LOOKUP"))?;
    let envelope = decoded(member.envelope()).map_err(package_failure)?;
    let payload = field(&envelope, "payload").map_err(package_failure)?;
    let observation = obj([
        ("source_ref", decoded(member.identity()).map_err(package_failure)?),
        ("member_digest", digest_value(&WireV1::digest_bytes(member.raw()))),
        ("disclosed_digest", digest_value(&wire_digest(payload).map_err(package_failure)?)),
    ]);
    Ok((0, WireV1::canonical_wire(&observation, &HARD).map_err(package_failure)?))
}

impl Api73E38FA00F15 for VerifierV1 {
    fn run_verify(argv: &[String]) -> Outcome<CliReply> {
        let result = match argv.split_first() {
            Some((command, args)) if command == "inspect-record" => inspect_record(args),
            Some((command, args)) if command == "verify-disclosure-v1" => verify_disclosure(args),
            Some((command, args)) if command == "verify-n10-v1" => verify_n10(args,false),
            Some((command, args)) if command == "verify-n10-v2" => verify_n10(args,true),
            _ => process(argv).map(|inspection| {
                let exit = if inspection.incomplete { 10 } else { 0 };
                (exit, inspection.receipt.canonical_wire_bytes().to_vec())
            }),
        };
        let reply = match result {
            Ok((exit_code, mut bytes)) => {
                if bytes.len() >= HARD.object_bytes as usize {
                    return Err(fault(FaultCode::Limit));
                }
                bytes.push(b'\n');
                CliReply { exit_code, stdout_json: Some(bytes), diagnostic_code: None }
            }
            Err(problem) => {
                let json = format!("{{\"code\":\"{}\",\"stage\":\"{}\"}}\n", problem.code, problem.stage);
                CliReply { exit_code: problem.exit, stdout_json: Some(json.into_bytes()), diagnostic_code: Some(id(problem.code)?) }
            }
        };
        Ok(reply)
    }
}
