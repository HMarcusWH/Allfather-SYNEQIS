use crate::{Api1CD53763C8C4, ExportV1};
use syneqis_wire::{Fault, FaultCode, RelativeMemberPath};

pub(crate) fn fault(code: FaultCode) -> Fault {
    ExportV1::public_error(code, None)
}

impl Api1CD53763C8C4 for ExportV1 {
    fn public_error(code: FaultCode, locus: Option<RelativeMemberPath>) -> Fault {
        Fault { code, locus }
    }
}
