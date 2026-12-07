use crate::{Api3FE6F4A7AF20, Fault, FaultCode, RelativeMemberPath, WireV1};

pub(crate) type Detailed<T> = Result<T, &'static str>;

pub(crate) fn fault(code: FaultCode) -> Fault {
    WireV1::public_error(code, None)
}

pub(crate) fn wire_fault(diagnostic: &'static str) -> Fault {
    let code = match diagnostic {
        "POLICY_LIMIT" | "DOCUMENT_LIMIT" | "DEPTH_LIMIT" | "OBJECT_LIMIT" | "ARRAY_LIMIT"
        | "STRING_LIMIT" => FaultCode::Limit,
        "INTEGER_DOMAIN" => FaultCode::OutOfRange,
        "DUPLICATE_KEY" => FaultCode::Duplicate,
        "KEY_DOMAIN" => FaultCode::Shape,
        _ => FaultCode::Encoding,
    };
    fault(code)
}

impl Api3FE6F4A7AF20 for WireV1 {
    fn public_error(code: FaultCode, locus: Option<RelativeMemberPath>) -> Fault {
        Fault { code, locus }
    }
}
