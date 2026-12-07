use crate::validation::decode;
use crate::{Api33523201A30C, ContractKind, HandoffTrust, HandoffTrustTag, Limits, Outcome, WireV1};

impl Api33523201A30C for WireV1 {
    fn parse_handoff_trust(bytes: &[u8], limits: &Limits) -> Outcome<HandoffTrust> {
        decode::<HandoffTrustTag>(ContractKind::Trust, bytes, limits)
    }
}
