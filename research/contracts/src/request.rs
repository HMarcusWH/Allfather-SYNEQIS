use super::{check, document::*, wire, Error, Hash, Inputs, Result};
use syneqis_wire::Value;

#[derive(Debug)]
pub struct PinnedObject {
    pub format: String,
    pub source: String,
    pub revision: String,
    pub raw: Hash,
}
impl PinnedObject {
    fn read(value: &Value, inputs: &Inputs) -> Result<Self> {
        let raw = inputs.descriptor(value)?;
        let fields = object(value)?;
        Ok(Self {
            raw,
            format: id(&fields["format"])?.into(),
            source: id(&fields["source"])?.into(),
            revision: id(&fields["revision"])?.into(),
        })
    }
}
#[derive(Debug, Eq, PartialEq)]
pub struct Budget {
    pub steps: u64,
    pub wall_ms: u64,
    pub memory_bytes: u64,
    pub output_bytes: u64,
}
impl Budget {
    pub(crate) fn read(value: &Value) -> Result<Self> {
        let fields = closed(value, &["wall_ms", "steps", "memory_bytes", "output_bytes"])?;
        let count = |k: &str| -> Result<u64> {
            let n = number(&fields[k])?;
            check(n >= i64::from(k != "steps"), Error::Shape)?;
            Ok(n as u64)
        };
        Ok(Self {
            steps: count("steps")?,
            wall_ms: count("wall_ms")?,
            memory_bytes: count("memory_bytes")?,
            output_bytes: count("output_bytes")?,
        })
    }
}
#[derive(Debug)]
pub struct ResearchRequest {
    pub service: String,
    pub operation: String,
    pub service_release: String,
    pub operation_revision: String,
    pub target: PinnedObject,
    pub input: PinnedObject,
    pub policy: PinnedObject,
    pub model: PinnedObject,
    pub budget: Budget,
    pub assumptions_wire: Hash,
}
impl ResearchRequest {
    /// Decode the pinned request, validate all supplied bytes and derive its canonical wire identity.
    /// Catalogue eligibility and checker evidence are evaluated separately by `compare`.
    pub fn from_wire(
        bytes: &[u8],
        payloads: &std::collections::BTreeMap<Hash, Vec<u8>>,
        limits: &syneqis_wire::Limits,
    ) -> Result<(Self, Hash)> {
        super::check_budget(&[bytes], payloads, limits)?;
        Self::read(
            bytes,
            &Inputs {
                blobs: payloads,
                limits,
            },
        )
    }

    pub(crate) fn read(bytes: &[u8], inputs: &Inputs) -> Result<(Self, Hash)> {
        let limits = inputs.limits;
        let value = parse(bytes, limits)?;
        let q = closed(
            &value,
            &[
                "type",
                "service",
                "operation",
                "revision",
                "target",
                "input",
                "policy",
                "budget",
            ],
        )?;
        check(text(&q["type"])? == "r00.request.v1", Error::Shape)?;
        let policy = PinnedObject::read(&q["policy"], inputs)?;
        check(policy.format == "r00.policy.v1", Error::Shape)?;
        let policy_bytes = inputs.payload(&policy.raw)?;
        let policy_value = parse(policy_bytes, limits)?;
        check(
            canonical(&policy_value, limits)? == policy_bytes,
            Error::Binding,
        )?;
        let p = closed(
            &policy_value,
            &[
                "type",
                "model",
                "operation_revision",
                "declared_input",
                "assumptions",
            ],
        )?;
        check(
            text(&p["type"])? == "r00.policy.v1"
                && wire(&p["declared_input"], limits)? == wire(&q["input"], limits)?,
            Error::Binding,
        )?;
        array(&p["assumptions"])?;
        Ok((
            Self {
                service: id(&q["service"])?.into(),
                service_release: id(&q["revision"])?.into(),
                operation: id(&q["operation"])?.into(),
                operation_revision: id(&p["operation_revision"])?.into(),
                input: PinnedObject::read(&q["input"], inputs)?,
                target: PinnedObject::read(&q["target"], inputs)?,
                policy,
                model: PinnedObject::read(&p["model"], inputs)?,
                budget: Budget::read(&q["budget"])?,
                assumptions_wire: wire(&p["assumptions"], limits)?,
            },
            wire(&value, limits)?,
        ))
    }
}
