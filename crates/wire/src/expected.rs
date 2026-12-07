use crate::validation::decode;
use crate::{Api2F36A02CCBFC, ContractKind, ExpectedSet, ExpectedSetTag, Limits, Outcome, WireV1};

impl Api2F36A02CCBFC for WireV1 {
    fn parse_expected_set(bytes: &[u8], limits: &Limits) -> Outcome<ExpectedSet> {
        decode::<ExpectedSetTag>(ContractKind::ExpectedSet, bytes, limits)
    }
}
