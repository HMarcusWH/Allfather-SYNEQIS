use crate::error::fault;
use crate::{ApiD8370A14211C, FaultCode, Limits, Outcome, WireV1};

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

impl Limits {
    /// Maximum resource limits supported by the v1 decoder and checked documents.
    pub const fn hard() -> Self { HARD }
}

fn fields(limits: &Limits) -> [u64; 9] {
    [
        limits.bundle_bytes,
        limits.object_bytes,
        u64::from(limits.members),
        u64::from(limits.depth),
        u64::from(limits.string_bytes),
        u64::from(limits.path_bytes),
        u64::from(limits.array_items),
        u64::from(limits.object_keys),
        u64::from(limits.component_bytes),
    ]
}

fn relationships(limits: &Limits) -> bool {
    limits.object_bytes <= limits.bundle_bytes && limits.component_bytes <= limits.path_bytes
}

impl ApiD8370A14211C for WireV1 {
    fn validate_limits(limits: &Limits, maximum: &Limits) -> Outcome<()> {
        let fields_valid = fields(limits)
            .into_iter()
            .zip(fields(maximum))
            .zip(fields(&HARD))
            .all(|((actual, cap), hard)| actual > 0 && actual <= cap && cap <= hard);
        if fields_valid && relationships(limits) && relationships(maximum) {
            Ok(())
        } else {
            Err(fault(FaultCode::Limit))
        }
    }
}
