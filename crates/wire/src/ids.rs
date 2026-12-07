use crate::error::fault;
use crate::{ApiB4CD883AE10B, FaultCode, Id, Outcome, ValidatedText, WireV1};

impl ApiB4CD883AE10B for WireV1 {
    fn parse_id(text: &str) -> Outcome<Id> {
        Id::try_from_text(text)
    }
}

impl ValidatedText for Id {
    fn try_from_text(input: &str) -> Outcome<Self> {
        let bytes = input.as_bytes();
        if bytes.is_empty()
            || bytes.len() > 128
            || !bytes[0].is_ascii_alphanumeric()
            || !bytes[1..]
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
        {
            return Err(fault(FaultCode::Shape));
        }
        Ok(Id(input.to_owned()))
    }
}
