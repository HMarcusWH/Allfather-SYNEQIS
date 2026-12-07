use crate::validation::decode;
use crate::{ApiCFC2C520AA51, ContractKind, Receipt, VerificationReceiptTag, Limits, Outcome, WireV1};

impl ApiCFC2C520AA51 for WireV1 {
    fn parse_receipt(bytes: &[u8], limits: &Limits) -> Outcome<Receipt> {
        decode::<VerificationReceiptTag>(ContractKind::Receipt, bytes, limits)
    }
}
