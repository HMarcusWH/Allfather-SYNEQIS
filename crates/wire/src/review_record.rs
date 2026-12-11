use crate::validation::decode;
use crate::{ApiCD41B0ECA059, ContractKind, Review, ReviewRecordTag, Limits, Outcome, WireV1};

impl ApiCD41B0ECA059 for WireV1 {
    fn parse_review(bytes: &[u8], limits: &Limits) -> Outcome<Review> {
        decode::<ReviewRecordTag>(ContractKind::Review, bytes, limits)
    }
}
