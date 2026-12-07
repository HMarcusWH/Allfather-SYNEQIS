//! Native, data-only receiving boundary for the R00-v1 research profile.
//! The caller supplies the catalogue pin and the per-run checker pin independently.
#![forbid(unsafe_code)]

mod document;
mod request;
mod schema;
use document::*;
pub use request::{Budget, PinnedObject, ResearchRequest};
use std::collections::{BTreeMap, BTreeSet};
use syneqis_wire::{
    Api43BE90E95A9E, ApiD8370A14211C, FromCheckedWire, Limits, ResearchResult, Value, WireV1,
};

pub type Hash = [u8; 32];
pub type Result<T> = std::result::Result<T, Error>;
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Error {
    Wire,
    Shape,
    Limit,
    Binding,
    MissingBytes,
    OutputBudget,
    Catalogue,
    Checker,
    Residual,
    UnsupportedSchema,
    InputSchema,
}

/// Independent commitments supplied by the consuming operator, outside the submission.
pub struct TrustPins {
    pub catalogue_wire: Hash,
    pub report_raw: Hash,
}
/// Strict wire JSON documents and immutable, raw-SHA-256-addressed payloads.
pub struct Submission<'a> {
    pub request: &'a [u8],
    pub catalogue: &'a [u8],
    pub result: &'a [u8],
    pub report: &'a [u8],
    pub receipt: &'a [u8],
    pub payloads: &'a BTreeMap<Hash, Vec<u8>>,
}
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Status {
    CheckedScoped,
    Exhausted,
    Incomplete,
    Invalid,
    Unverified,
}
#[derive(Debug, Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub enum Profile {
    Raw,
    Wire,
}
#[derive(Debug, Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub struct ProfileDigest {
    pub profile: Profile,
    pub hash: Hash,
}
#[derive(Debug)]
pub struct Residual {
    pub id: String,
    pub target_raw: Hash,
    pub observed: Vec<ProfileDigest>,
    pub missing: Vec<ProfileDigest>,
    pub row_wire: Hash,
}
#[derive(Debug)]
pub struct Comparison {
    pub request: ResearchRequest,
    pub status: Status,
    pub request_wire: Hash,
    pub catalogue_wire: Hash,
    pub result_wire: Hash,
    pub report_raw: Hash,
    pub residuals: Vec<Residual>,
}

/// The result validator in syneqis-wire implements this frozen v1 schema.
const OUTPUT_SCHEMA: &str = "b347f1ea8d3dcd77ecd03c6230fc4c31ad46ae1b4c06b0c27b9d4a302a9ad10e";

fn hash(bytes: &[u8]) -> Hash {
    WireV1::digest_bytes(bytes).sha256
}
fn wire(value: &Value, limits: &Limits) -> Result<Hash> {
    Ok(hash(&canonical(value, limits)?))
}
fn check(ok: bool, error: Error) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(error)
    }
}

fn from_hex(s: &str) -> Result<Hash> {
    let mut bytes = [0; 32];
    if s.len() != 64
        || !s
            .as_bytes()
            .iter()
            .all(|b| matches!(b, b'0'..=b'9'|b'a'..=b'f'))
    {
        return Err(Error::Shape);
    }
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| Error::Shape)?;
    }
    Ok(bytes)
}
impl ProfileDigest {
    fn parse(value: &Value) -> Result<Self> {
        let d = closed(value, &["algorithm", "profile", "hex"])?;
        check(text(&d["algorithm"])? == "sha256", Error::Shape)?;
        let profile = match text(&d["profile"])? {
            "syneqis-wire-v1" => Profile::Wire,
            "sha256-raw-v1" => Profile::Raw,
            _ => return Err(Error::Shape),
        };
        Ok(Self {
            profile,
            hash: from_hex(text(&d["hex"])?)?,
        })
    }
    fn expect(value: &Value, profile: Profile) -> Result<Hash> {
        let d = Self::parse(value)?;
        check(d.profile == profile, Error::Binding)?;
        Ok(d.hash)
    }
}

struct Inputs<'a> {
    blobs: &'a BTreeMap<Hash, Vec<u8>>,
    limits: &'a Limits,
}
impl<'a> Inputs<'a> {
    fn payload(&self, digest: &Hash) -> Result<&'a [u8]> {
        self.blobs
            .get(digest)
            .map(Vec::as_slice)
            .ok_or(Error::MissingBytes)
    }
    fn raw(&self, value: &Value) -> Result<Hash> {
        let digest = ProfileDigest::expect(value, Profile::Raw)?;
        self.payload(&digest)?;
        Ok(digest)
    }
    fn descriptor(&self, value: &Value) -> Result<Hash> {
        let row = closed(value, &["format", "source", "revision", "digest"])?;
        for k in ["format", "source", "revision"] {
            id(&row[k])?;
        }
        self.raw(&row["digest"])
    }
}

fn eligible<'a>(
    catalogue: &'a Value,
    operation: &str,
    revision: &str,
    inputs: &Inputs,
) -> Result<&'a Object> {
    let catalogue = closed(catalogue, &["type", "entries"])?;
    check(
        text(&catalogue["type"])? == "r00.catalogue.v1",
        Error::Catalogue,
    )?;
    let mut previous = None;
    let mut selected = None;
    for entry in array(&catalogue["entries"])? {
        let row = closed(
            entry,
            &[
                "operation",
                "operation_revision",
                "service",
                "service_release",
                "checker",
                "input_schema",
                "output_schema",
                "checker_source",
                "eligibility",
            ],
        )?;
        let key = (id(&row["operation"])?, id(&row["operation_revision"])?);
        check(previous.is_none_or(|prior| prior < key), Error::Catalogue)?;
        previous = Some(key);
        for k in ["service", "service_release", "checker"] {
            id(&row[k])?;
        }
        for k in [
            "input_schema",
            "output_schema",
            "checker_source",
            "eligibility",
        ] {
            inputs.raw(&row[k])?;
        }
        if key == (operation, revision) {
            selected = Some(row);
        }
    }
    selected.ok_or(Error::Catalogue)
}

fn check_budget(
    documents: &[&[u8]],
    payloads: &BTreeMap<Hash, Vec<u8>>,
    limits: &Limits,
) -> Result<()> {
    WireV1::validate_limits(limits, limits).map_err(|_| Error::Limit)?;
    check(payloads.len() <= limits.members as usize, Error::Limit)?;
    let mut total = 0u64;
    for bytes in documents
        .iter()
        .copied()
        .chain(payloads.values().map(Vec::as_slice))
    {
        check(bytes.len() as u64 <= limits.object_bytes, Error::Limit)?;
        total = total.checked_add(bytes.len() as u64).ok_or(Error::Limit)?;
    }
    check(total <= limits.bundle_bytes, Error::Limit)?;
    for (key, bytes) in payloads {
        check(hash(bytes) == *key, Error::Binding)?;
    }
    Ok(())
}

fn identities(values: &Value) -> Result<Vec<ProfileDigest>> {
    let mut out = Vec::new();
    for value in array(values)? {
        let d = ProfileDigest::parse(value)?;
        check(out.last().is_none_or(|prior| *prior < d), Error::Residual)?;
        out.push(d);
    }
    Ok(out)
}

fn residuals(
    rows: &Value,
    gaps: &Value,
    target_raw: Hash,
    inputs: &Inputs,
) -> Result<Vec<Residual>> {
    let rows = array(rows)?;
    let gaps = array(gaps)?;
    check(rows.len() == gaps.len(), Error::Residual)?;
    let mut seen = BTreeSet::new();
    let mut residuals = Vec::new();
    for (row, gap) in rows.iter().zip(gaps) {
        let r = closed(row, &["id", "gap", "target", "observed", "missing"])?;
        let code = id(&r["id"])?;
        let gap_code = object(gap)?.get("code").ok_or(Error::Shape)?;
        check(
            code == text(gap_code)? && seen.insert(code),
            Error::Residual,
        )?;
        check(
            ProfileDigest::expect(&r["gap"], Profile::Wire)? == wire(gap, inputs.limits)?
                && ProfileDigest::expect(&r["target"], Profile::Raw)? == target_raw,
            Error::Residual,
        )?;
        let observed = identities(&r["observed"])?;
        let missing = identities(&r["missing"])?;
        for d in &observed {
            check(missing.binary_search(d).is_err(), Error::Residual)?;
            let bytes = inputs.payload(&d.hash)?;
            if d.profile == Profile::Wire {
                check(
                    canonical(&parse(bytes, inputs.limits)?, inputs.limits)? == bytes,
                    Error::Residual,
                )?;
            }
        }
        residuals.push(Residual {
            id: code.to_owned(),
            target_raw,
            observed,
            missing,
            row_wire: wire(row, inputs.limits)?,
        });
    }
    Ok(residuals)
}

fn check_output(
    pin: &Value,
    output_ref: &Value,
    status: Status,
    budget: &Budget,
    inputs: &Inputs,
) -> Result<()> {
    if matches!((pin, output_ref), (Value::Null, Value::Null)) {
        return Ok(());
    }
    let digest = ProfileDigest::expect(pin, Profile::Raw)?;
    let bytes = inputs.payload(&digest)?;
    check(digest == reference(output_ref)?, Error::Binding)?;
    if status == Status::CheckedScoped && bytes.len() as u64 > budget.output_bytes {
        return Err(Error::OutputBudget);
    }
    Ok(())
}

fn reference(value: &Value) -> Result<Hash> {
    from_hex(text(value)?.strip_prefix("sha256:").ok_or(Error::Shape)?)
}
fn result_status(v: &Value) -> Result<Status> {
    match text(v)? {
        "CHECKED_SCOPED" => Ok(Status::CheckedScoped),
        "EXHAUSTED" => Ok(Status::Exhausted),
        "INVALID" => Ok(Status::Invalid),
        "UNVERIFIED" => Ok(Status::Unverified),
        "INCOMPLETE" => Ok(Status::Incomplete),
        _ => Err(Error::Shape),
    }
}

/// Compare an immutable research submission. Success preserves the reported research
/// status, including negative and incomplete results; it grants no execution rights.
pub fn compare(submission: &Submission, pins: &TrustPins, limits: &Limits) -> Result<Comparison> {
    check_budget(
        &[
            submission.request,
            submission.catalogue,
            submission.result,
            submission.report,
            submission.receipt,
        ],
        submission.payloads,
        limits,
    )?;
    let inputs = Inputs {
        blobs: submission.payloads,
        limits,
    };
    let catalogue = parse(submission.catalogue, limits)?;
    let catalogue_wire = wire(&catalogue, limits)?;
    check(catalogue_wire == pins.catalogue_wire, Error::Catalogue)?;
    let report = parse(submission.report, limits)?;
    let report_bytes = submission.report;
    let report_raw = hash(report_bytes);
    check(
        report_raw == pins.report_raw && canonical(&report, limits)? == report_bytes,
        Error::Checker,
    )?;
    let rep = closed(
        &report,
        &[
            "type",
            "request",
            "catalogue",
            "checker",
            "checker_source",
            "result",
            "target",
            "input",
            "policy",
            "observation",
            "output",
            "residuals",
        ],
    )?;
    check(
        text(&rep["type"])? == "r00.checker-report.v1",
        Error::Checker,
    )?;
    let (request, request_wire) = ResearchRequest::read(submission.request, &inputs)?;
    let (target_raw, input_raw, policy_raw) =
        (request.target.raw, request.input.raw, request.policy.raw);
    let op = eligible(
        &catalogue,
        &request.operation,
        &request.operation_revision,
        &inputs,
    )?;
    check(
        text(&op["service"])? == request.service
            && text(&op["service_release"])? == request.service_release,
        Error::Catalogue,
    )?;
    check(
        inputs.raw(&op["output_schema"])? == from_hex(OUTPUT_SCHEMA)?,
        Error::UnsupportedSchema,
    )?;
    schema::check(
        inputs.payload(&inputs.raw(&op["input_schema"])?)?,
        inputs.payload(&input_raw)?,
        limits,
    )?;

    // The sealed wire receiver checks the frozen result schema, including closed fields.
    let checked =
        ResearchResult::try_from_wire(submission.result, limits).map_err(|_| Error::Shape)?;
    let result_wire = WireV1::digest_checked_wire(&checked).sha256;
    let result = parse(submission.result, limits)?;
    let result = object(&result)?;
    let status = result_status(&result["result_status"])?;
    for (name, digest) in [
        ("catalogue", catalogue_wire),
        ("request", request_wire),
        ("result", result_wire),
    ] {
        check(
            ProfileDigest::expect(&rep[name], Profile::Wire)? == digest,
            Error::Binding,
        )?;
    }
    for (name, digest) in [
        ("target", target_raw),
        ("input", input_raw),
        ("policy", policy_raw),
    ] {
        check(
            ProfileDigest::expect(&rep[name], Profile::Raw)? == digest,
            Error::Binding,
        )?;
    }
    let checker = text(&op["checker"])?;
    let checker_source = inputs.raw(&op["checker_source"])?;
    check(
        text(&rep["checker"])? == checker
            && text(&result["checker_release"])? == checker
            && inputs.raw(&rep["checker_source"])? == checker_source,
        Error::Checker,
    )?;
    check(
        text(&result["service_id"])? == request.service
            && text(&result["operation_id"])? == request.operation
            && text(&result["service_release"])? == request.service_release,
        Error::Binding,
    )?;
    check(
        ProfileDigest::expect(&result["target_digest"], Profile::Raw)? == target_raw
            && ProfileDigest::expect(&result["input_digest"], Profile::Raw)? == input_raw,
        Error::Binding,
    )?;
    check(
        Budget::read(&result["resource_budget"])? == request.budget
            && wire(&result["assumptions"], limits)? == request.assumptions_wire,
        Error::Binding,
    )?;
    let receipt = parse(submission.receipt, limits)?;
    let receipt = closed(
        &receipt,
        &["input", "target", "result", "checker_revision", "report"],
    )?;
    check(
        ProfileDigest::expect(&receipt["input"], Profile::Raw)? == input_raw
            && ProfileDigest::expect(&receipt["target"], Profile::Raw)? == target_raw
            && ProfileDigest::expect(&receipt["result"], Profile::Wire)? == result_wire,
        Error::Binding,
    )?;
    let pinned = inputs.descriptor(&receipt["report"])?;
    let descriptor = object(&receipt["report"])?;
    check(
        pinned == report_raw
            && inputs.payload(&pinned)? == report_bytes
            && text(&descriptor["format"])? == "r00.checker-report.v1"
            && text(&descriptor["source"])? == checker
            && from_hex(text(&descriptor["revision"])?)? == checker_source
            && text(&receipt["checker_revision"])? == checker,
        Error::Checker,
    )?;
    let refs = array(&result["receipt_refs"])?;
    check(
        refs.len() == 1 && reference(&refs[0])? == inputs.raw(&rep["observation"])?,
        Error::Binding,
    )?;
    check_output(
        &rep["output"],
        &result["output_ref"],
        status,
        &request.budget,
        &inputs,
    )?;
    let residuals = residuals(&rep["residuals"], &result["residuals"], target_raw, &inputs)?;
    if status == Status::CheckedScoped {
        check(residuals.is_empty(), Error::Residual)?;
        for a in array(&result["assumptions"])? {
            let a = object(a)?;
            match text(&a["status"])? {
                "NOT_APPLICABLE" => {}
                "ESTABLISHED" => {
                    inputs.payload(&reference(&a["evidence_ref"])?)?;
                }
                _ => return Err(Error::Binding),
            }
        }
    }
    Ok(Comparison {
        request,
        status,
        request_wire,
        catalogue_wire,
        result_wire,
        report_raw,
        residuals,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex(v: Hash) -> String {
        v.iter().map(|b| format!("{b:02x}")).collect()
    }
    #[test]
    fn checked_output_limit_counts_raw_bytes_including_whitespace() {
        let limits = Limits::hard();
        let budget = Budget {
            steps: 1,
            wall_ms: 1,
            memory_bytes: 512,
            output_bytes: 2,
        };
        for (bytes, expected) in [
            (b"2\n".as_slice(), Ok(())),
            (b"2 \n", Err(Error::OutputBudget)),
        ] {
            let digest = hash(bytes);
            let payloads = BTreeMap::from([(digest, bytes.to_vec())]);
            let inputs = Inputs {
                blobs: &payloads,
                limits: &limits,
            };
            let pin = format!(
                r#"{{"algorithm":"sha256","hex":"{}","profile":"sha256-raw-v1"}}"#,
                hex(digest)
            );
            let pin = parse(pin.as_bytes(), &limits).unwrap();
            let reference = Value::Text(format!("sha256:{}", hex(digest)));
            assert_eq!(
                check_output(&pin, &reference, Status::CheckedScoped, &budget, &inputs),
                expected
            );
            for other in [
                Status::Invalid,
                Status::Exhausted,
                Status::Incomplete,
                Status::Unverified,
            ] {
                assert_eq!(
                    check_output(&pin, &reference, other, &budget, &inputs),
                    Ok(())
                );
            }
        }
    }

    #[test]
    fn residual_identity_covers_the_whole_gap_and_separates_seen_from_missing() {
        let limits = Limits {
            bundle_bytes: 65536,
            object_bytes: 8192,
            members: 32,
            depth: 16,
            string_bytes: 1024,
            path_bytes: 240,
            array_items: 128,
            object_keys: 48,
            component_bytes: 64,
        };
        let gap =
            br#"{"affected_predicates":[],"code":"MISSING","detail":"item","reference":null}"#;
        let pin = |sha: Hash, profile: &str| {
            format!(
                r#"{{"algorithm":"sha256","hex":"{}","profile":"{profile}"}}"#,
                hex(sha)
            )
        };
        let gap_pin = pin(hash(gap), "syneqis-wire-v1");
        let target = hash(b"target");
        let target_pin = pin(target, "sha256-raw-v1");
        let observed_hash = hash(b"collected");
        let observed = pin(observed_hash, "sha256-raw-v1");
        let absent = pin(hash(b"absent"), "sha256-raw-v1");
        let payloads = BTreeMap::from([(observed_hash, b"collected".to_vec())]);
        let inputs = Inputs {
            blobs: &payloads,
            limits: &limits,
        };
        let row = |missing: &str| {
            format!(
                r#"[{{"id":"MISSING","gap":{gap_pin},"target":{target_pin},"observed":[{observed}],"missing":[{missing}]}}]"#
            )
        };
        let gaps = format!("[{}]", std::str::from_utf8(gap).unwrap());
        let run = |rows: &str, gaps: &str| {
            residuals(
                &parse(rows.as_bytes(), &limits)?,
                &parse(gaps.as_bytes(), &limits)?,
                target,
                &inputs,
            )
        };
        let matched = run(&row(&absent), &gaps).unwrap();
        assert_eq!(matched[0].observed[0].hash, observed_hash);
        assert_eq!(matched[0].missing[0].hash, hash(b"absent"));
        assert_eq!(run(&row(&observed), &gaps).unwrap_err(), Error::Residual);
        assert_eq!(
            run(&row(&absent), &gaps.replace("item", "changed")).unwrap_err(),
            Error::Residual
        );
    }
}
