use crate::error::fault;
use crate::{ApiD7A5190CCB1B, FaultCode, Outcome, Timestamp, ValidatedText, WireV1};

fn decimal(bytes: &[u8]) -> Option<u16> {
    bytes.iter().try_fold(0u16, |number, byte| {
        byte.is_ascii_digit()
            .then(|| number * 10 + u16::from(byte - b'0'))
    })
}

pub(crate) fn valid_timestamp(text: &str) -> bool {
    let b = text.as_bytes();
    if b.len() != 24
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'.'
        || b[23] != b'Z'
    {
        return false;
    }
    let (Some(year), Some(month), Some(day)) =
        (decimal(&b[..4]), decimal(&b[5..7]), decimal(&b[8..10]))
    else {
        return false;
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    year >= 1
        && (1..=days).contains(&day)
        && matches!(decimal(&b[11..13]), Some(0..=23))
        && matches!(decimal(&b[14..16]), Some(0..=59))
        && matches!(decimal(&b[17..19]), Some(0..=59))
        && decimal(&b[20..23]).is_some()
}

impl Timestamp {
    pub fn is_expired_at(&self, as_of: &Self) -> bool {
        as_of.as_str() >= self.as_str()
    }
}

impl ApiD7A5190CCB1B for WireV1 {
    fn parse_timestamp(text: &str) -> Outcome<Timestamp> {
        Timestamp::try_from_text(text)
    }
}

impl ValidatedText for Timestamp {
    fn try_from_text(input: &str) -> Outcome<Self> {
        if !valid_timestamp(input) {
            return Err(fault(FaultCode::Shape));
        }
        Ok(Timestamp(input.to_owned()))
    }
}
