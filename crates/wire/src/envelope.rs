use crate::validation::decode;
use crate::{Api9BED3F24B465, ContractKind, Envelope, EvidenceEnvelopeTag, Limits, Outcome, WireV1};

impl Api9BED3F24B465 for WireV1 {
    fn parse_envelope(bytes: &[u8], limits: &Limits) -> Outcome<Envelope> {
        decode::<EvidenceEnvelopeTag>(ContractKind::Envelope, bytes, limits)
    }
}
