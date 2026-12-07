use crate::{ApiD66DF820FFC5, VerifierV1};
use syneqis_wire::{Fault, FaultCode, RelativeMemberPath};

impl ApiD66DF820FFC5 for VerifierV1 {
    fn public_error(code: FaultCode, locus: Option<RelativeMemberPath>) -> Fault {
        Fault { code, locus }
    }
}

pub(crate) fn fault(code: FaultCode) -> Fault {
    VerifierV1::public_error(code, None)
}

pub(crate) fn shape() -> Fault {
    fault(FaultCode::Shape)
}
