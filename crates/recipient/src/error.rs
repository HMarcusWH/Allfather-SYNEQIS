use crate::{Api2E2B01AFB605, RecipientV1};
use syneqis_wire::{Api3FE6F4A7AF20, Fault, FaultCode, RelativeMemberPath, WireV1};

pub(crate) fn fault(code: FaultCode) -> Fault {
    RecipientV1::public_error(code, None)
}

impl Api2E2B01AFB605 for RecipientV1 {
    fn public_error(code: FaultCode, locus: Option<RelativeMemberPath>) -> Fault {
        WireV1::public_error(code, locus)
    }
}
