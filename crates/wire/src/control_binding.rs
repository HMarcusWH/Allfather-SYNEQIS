use crate::validation::decode;
use crate::{ApiCFF996034661, ContractKind, Binding, ControlEvidenceBindingTag, Limits, Outcome, WireV1};

impl ApiCFF996034661 for WireV1 {
    fn parse_binding(bytes: &[u8], limits: &Limits) -> Outcome<Binding> {
        decode::<ControlEvidenceBindingTag>(ContractKind::Binding, bytes, limits)
    }
}
