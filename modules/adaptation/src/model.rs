use std::collections::BTreeMap;
use std::fmt::Write;
use syneqis_kernel::{ProductScope, RawDigest};
use syneqis_wire::{ApiC3938B54D1E7, Fault, FaultCode, Id, Limits, Outcome, ValidatedText, Value, WireV1};

const MAX_CONTENT_BYTES: usize = 65_536;
const MAX_REPORT_BYTES: usize = 4_096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Pins {
    pub configuration: RawDigest,
    pub prompt: RawDigest,
    pub provider: RawDigest,
    pub schema: RawDigest,
}

#[derive(Clone, Copy)]
pub struct Content<'a> {
    pub configuration: &'a [u8],
    pub prompt: &'a [u8],
    pub provider: &'a [u8],
    pub schema: &'a [u8],
}

impl Content<'_> {
    pub fn pins(&self) -> Pins {
        Pins {
            configuration: RawDigest::of(self.configuration),
            prompt: RawDigest::of(self.prompt),
            provider: RawDigest::of(self.provider),
            schema: RawDigest::of(self.schema),
        }
    }

    fn validate(&self) -> Outcome<()> {
        if [self.configuration, self.prompt, self.provider, self.schema]
            .iter()
            .any(|value| value.len() > MAX_CONTENT_BYTES)
        {
            return Err(fault(FaultCode::Limit));
        }
        object(self.configuration)?;
        object(self.schema)?;
        let provider = object(self.provider)?;
        if provider.len() != 2 || read_text(&provider, "backend")? != "fixture" {
            return Err(fault(FaultCode::Unsupported));
        }
        id(read_text(&provider, "model")?)?;

        let prompt = std::str::from_utf8(self.prompt).map_err(|_| fault(FaultCode::Encoding))?;
        if prompt.trim().is_empty() || prompt.contains('\0') {
            return Err(fault(FaultCode::Shape));
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Candidate<'a> {
    pub slot: &'a str,
    pub version: &'a str,
    pub modality: &'a str,
    pub content: Content<'a>,
    pub expected: Pins,
}

impl Candidate<'_> {
    pub fn commitment(&self, scope: &ProductScope) -> Outcome<RawDigest> {
        for value in [self.slot, self.version, self.modality] {
            id(value)?;
        }
        self.content.validate()?;
        if self.content.pins() != self.expected {
            return Err(fault(FaultCode::Conflict));
        }
        Ok(RawDigest::of(&document(scope, [
            ("schema", text("syneqis-adaptation-candidate/v1")),
            ("slot", text(self.slot)),
            ("version", text(self.version)),
            ("modality", text(self.modality)),
            ("configuration_sha256", hash(self.expected.configuration)),
            ("prompt_sha256", hash(self.expected.prompt)),
            ("provider_sha256", hash(self.expected.provider)),
            ("contract_schema_sha256", hash(self.expected.schema)),
        ])?))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct SelectionPlan<'a> {
    pub slot: &'a str,
    pub candidate: RawDigest,
    pub assessment: RawDigest,
    pub expected_current: Option<RawDigest>,
    /// An earlier successful selection in the same scope and slot.
    pub restore: Option<RawDigest>,
}

impl SelectionPlan<'_> {
    /// Exact bytes used as the P01 proposal payload and N06 action.
    pub fn action_bytes(&self, scope: &ProductScope) -> Outcome<Vec<u8>> {
        id(self.slot)?;
        if self.restore.is_some() && self.expected_current.is_none() {
            return Err(fault(FaultCode::BadArguments));
        }
        document(scope, [
            ("schema", text("syneqis-adaptation-selection-plan/v1")),
            ("slot", text(self.slot)),
            ("candidate_sha256", hash(self.candidate)),
            ("assessment_sha256", hash(self.assessment)),
            ("expected_current_sha256", optional_hash(self.expected_current)),
            ("restore_sha256", optional_hash(self.restore)),
        ])
    }
}

pub(crate) struct Assessment {
    pub candidate: RawDigest,
    pub passed: bool,
}

impl Assessment {
    pub(crate) fn parse(bytes: &[u8], expected: RawDigest) -> Outcome<Self> {
        if bytes.len() > MAX_REPORT_BYTES {
            return Err(fault(FaultCode::Limit));
        }
        if RawDigest::of(bytes) != expected {
            return Err(fault(FaultCode::Conflict));
        }
        let report = object(bytes)?;
        if report.len() != 7
            || read_text(&report, "schema")? != "syneqis-adaptation-assessment/v1"
        {
            return Err(fault(FaultCode::Shape));
        }
        let candidate = RawDigest::from_hex(read_text(&report, "candidate_sha256")?)?;
        id(read_text(&report, "evaluator")?)?;
        RawDigest::from_hex(read_text(&report, "suite_sha256")?)?;
        let count = |key| match report.get(key) {
            Some(Value::Integer(number)) if (0..=100_000).contains(number) => Ok(*number),
            _ => Err(fault(FaultCode::Shape)),
        };
        let cases = count("cases")?;
        let passed = count("passed")?;
        let regressions = count("blocking_regressions")?;
        if cases == 0 || passed > cases || regressions > cases {
            return Err(fault(FaultCode::Shape));
        }
        Ok(Self {
            candidate,
            passed: cases == passed && regressions == 0,
        })
    }
}

pub(crate) fn fault(code: FaultCode) -> Fault {
    Fault { code, locus: None }
}

pub(crate) fn id(value: &str) -> Outcome<()> {
    Id::try_from_text(value).map(|_| ())
}

fn object(bytes: &[u8]) -> Outcome<BTreeMap<String, Value>> {
    match WireV1::parse_strict(bytes, &Limits::hard())? {
        Value::Object(object) => Ok(object),
        _ => Err(fault(FaultCode::Shape)),
    }
}

fn read_text<'a>(object: &'a BTreeMap<String, Value>, key: &str) -> Outcome<&'a str> {
    match object.get(key) {
        Some(Value::Text(value)) => Ok(value),
        _ => Err(fault(FaultCode::Shape)),
    }
}

pub(crate) fn text(value: &str) -> Value {
    Value::Text(value.to_owned())
}

pub(crate) fn optional_hash(value: Option<RawDigest>) -> Value {
    value.map(hash).unwrap_or(Value::Null)
}

pub(crate) fn hash(digest: RawDigest) -> Value {
    let mut hex = String::with_capacity(64);
    for byte in digest.as_bytes() {
        write!(&mut hex, "{byte:02x}").expect("writing to a String");
    }
    Value::Text(hex)
}

pub(crate) fn document<const N: usize>(
    scope: &ProductScope,
    entries: [(&str, Value); N],
) -> Outcome<Vec<u8>> {
    let workspace = scope.workspace.as_ref().ok_or_else(|| fault(FaultCode::Scope))?;
    let fields = entries
        .into_iter()
        .chain([
            ("source_system", text(scope.source_system.as_str())),
            ("tenant", text(scope.tenant.as_str())),
            ("workspace", text(workspace.as_str())),
        ])
        .map(|(key, value)| (key.to_owned(), value))
        .collect();
    WireV1::canonical_wire(&Value::Object(fields), &Limits::hard())
}
