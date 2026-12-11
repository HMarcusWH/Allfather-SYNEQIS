use crate::*;

pub(crate) fn fault(code: FaultCode) -> Fault {
    Fault { code, locus: None }
}

impl Api31BCBBF825E7 for ProducerV1 {
    fn public_error(code: FaultCode, locus: Option<RelativeMemberPath>) -> Fault {
        Fault { code, locus }
    }
}
