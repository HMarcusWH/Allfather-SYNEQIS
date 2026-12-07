use std::fmt::Write;

use crate::canonical_value::{
    check_array_count, check_container, check_text_length, parse_json, scalar_text, NumberMode,
    Output, Parsed,
};
use crate::error::{wire_fault, Detailed};
use crate::limits::HARD;
use crate::wire_digest::digest;
use crate::{ApiFBD8261435E0, B01Ts, B02Php, Digest, DigestProfile, NativeValue, Outcome};

#[derive(Clone, Copy)]
enum Profile {
    Php,
    TypeScript,
}

impl Profile {
    fn decode(self, bytes: &[u8]) -> Outcome<NativeValue> {
        let mode = match self {
            Self::Php => NumberMode::Php,
            Self::TypeScript => NumberMode::TypeScript,
        };
        parse_json(bytes, &HARD, mode)
            .and_then(|value| self.to_native(value))
            .map_err(wire_fault)
    }

    fn to_native(self, value: Parsed) -> Detailed<NativeValue> {
        match value {
            Parsed::Null => Ok(NativeValue::Null),
            Parsed::Bool(value) => Ok(NativeValue::Bool(value)),
            Parsed::Integer(value) => Ok(NativeValue::Integer(value)),
            Parsed::Float(value) => Ok(NativeValue::FiniteFloat(value)),
            Parsed::Text(units) => {
                let text = scalar_text(&units)?;
                check_text_length(&text, &HARD)?;
                Ok(NativeValue::Text(text))
            }
            Parsed::Array(elements) => {
                check_array_count(elements.len(), &HARD)?;
                elements.into_iter().map(|value| self.to_native(value)).collect::<Detailed<_>>().map(NativeValue::Array)
            }
            Parsed::Object(pairs) => pairs.into_iter().map(|(key, value)| {
                let key = scalar_text(&key)?;
                if matches!(self, Self::Php) && key.starts_with('\0') {
                    return Err("KEY_DOMAIN");
                }
                check_text_length(&key, &HARD)?;
                Ok((key, Some(self.to_native(value)?)))
            }).collect::<Detailed<_>>().map(NativeValue::Object),
        }
    }

    fn canonicalize(self, value: &NativeValue) -> Outcome<Vec<u8>> {
        let mut out = Output::new(&HARD);
        self.write(value, 0, &mut out).map_err(wire_fault)?;
        out.finish().map_err(wire_fault)
    }

    fn canonical_digest(self, value: &NativeValue) -> Outcome<Digest> {
        let bytes = self.canonicalize(value)?;
        Ok(digest(DigestProfile::NativeCanonical, &[&bytes]))
    }

    fn chain_digest(self, predecessor: &str, value: &NativeValue) -> Outcome<Digest> {
        check_text_length(predecessor, &HARD).map_err(wire_fault)?;
        let bytes = self.canonicalize(value)?;
        Ok(digest(DigestProfile::NativeChain, &[predecessor.as_bytes(), b"\0", &bytes]))
    }

    fn write(self, value: &NativeValue, depth: u32, out: &mut Output) -> Detailed<()> {
        let php = matches!(self, Self::Php);
        match value {
            NativeValue::Null => out.write(b"null"),
            NativeValue::Bool(value) => out.write(if *value { b"true" } else { b"false" }),
            NativeValue::Integer(value) if php => out.write(value.to_string().as_bytes()),
            NativeValue::Integer(value) => out.write(self.float_text(*value as f64)?.as_bytes()),
            NativeValue::FiniteFloat(value) => out.write(self.float_text(*value)?.as_bytes()),
            NativeValue::Text(value) => {
                check_text_length(value, &HARD)?;
                out.quoted(value, php);
            }
            NativeValue::Array(values) => {
                check_container(depth, values.len(), false, &HARD)?;
                out.write(b"[");
                for (index, value) in values.iter().enumerate() {
                    if index > 0 {
                        out.write(b",");
                    }
                    self.write(value, depth + 1, out)?;
                }
                out.write(b"]");
            }
            NativeValue::Object(values) => {
                check_container(depth, values.len(), true, &HARD)?;
                let mut entries: Vec<_> = values.iter().collect();
                if !php {
                    entries.sort_by(|(left, _), (right, _)| left.encode_utf16().cmp(right.encode_utf16()));
                }
                out.write(b"{");
                let mut emitted = false;
                for (key, value) in entries {
                    check_text_length(key, &HARD)?;
                    if let Some(value) = value {
                        if emitted {
                            out.write(b",");
                        }
                        out.quoted(key, php);
                        out.write(b":");
                        self.write(value, depth + 1, out)?;
                        emitted = true;
                    }
                }
                out.write(b"}");
            }
        }
        Ok(())
    }

    fn float_text(self, value: f64) -> Detailed<String> {
        if !value.is_finite() {
            return Err("INTEGER_DOMAIN");
        }
        if value == 0.0 {
            return Ok("0".into());
        }
        let php = matches!(self, Self::Php);
        let magnitude = value.abs();
        if php && magnitude < 1e15 && value.fract() == 0.0 {
            return Ok((value as i64).to_string());
        }

        let (digits, exponent) = shortest_decimal(magnitude);
        let fixed = match self {
            Self::Php => -4..=16,
            Self::TypeScript => -6..=20,
        };
        let mut text = String::new();
        if value.is_sign_negative() {
            text.push('-');
        }
        if fixed.contains(&exponent) {
            let point = exponent + 1;
            if point <= 0 {
                text.push_str("0.");
                text.extend(std::iter::repeat_n('0', (-point) as usize));
                text.push_str(&digits);
            } else {
                let point = point as usize;
                if point >= digits.len() {
                    text.push_str(&digits);
                    text.extend(std::iter::repeat_n('0', point - digits.len()));
                } else {
                    text.push_str(&digits[..point]);
                    text.push('.');
                    text.push_str(&digits[point..]);
                }
            }
        } else {
            text.push_str(&digits[..1]);
            if digits.len() > 1 {
                text.push('.');
                text.push_str(&digits[1..]);
            } else if php {
                text.push_str(".0");
            }
            write!(text, "e{exponent:+}").expect("writing to String is infallible");
        }
        Ok(text)
    }
}

// A finite positive binary64 is significand × 2^exponent. For a negative
// exponent, multiply by 5^(-exponent) and carry the same exponent in base 10.
// Base-billion limbs keep all intermediate products within u64.
fn exact_decimal(value: f64) -> (String, i32) {
    const BASE: u64 = 1_000_000_000;
    let bits = value.to_bits();
    let biased = ((bits >> 52) & 0x7ff) as i32;
    let trailing = bits & ((1u64 << 52) - 1);
    let (significand, exponent) = if biased == 0 {
        (trailing, -1074)
    } else {
        ((1u64 << 52) | trailing, biased - 1075)
    };
    let mut limbs = vec![significand % BASE];
    if significand >= BASE {
        limbs.push(significand / BASE);
    }
    let (factor, chunk, scale) = if exponent < 0 { (5u64, 13, exponent) } else { (2u64, 31, 0) };
    let mut power = exponent.unsigned_abs();
    while power != 0 {
        let step = power.min(chunk);
        let multiplier = factor.pow(step);
        let mut carry = 0;
        for limb in &mut limbs {
            let product = *limb * multiplier + carry;
            *limb = product % BASE;
            carry = product / BASE;
        }
        while carry != 0 {
            limbs.push(carry % BASE);
            carry /= BASE;
        }
        power -= step;
    }
    let mut decimal = limbs.pop().expect("at least one limb").to_string();
    for limb in limbs.into_iter().rev() {
        write!(decimal, "{limb:09}").expect("writing to String is infallible");
    }
    (decimal, scale)
}

fn shortest_decimal(value: f64) -> (String, i32) {
    let (exact, scale) = exact_decimal(value);
    let digits = exact.as_bytes();
    let mut lower = 0u64;
    for length in 1..=digits.len().min(17) {
        lower = lower * 10 + u64::from(digits[length - 1] - b'0');
        let power = scale + (digits.len() - length) as i32;
        let rest = &digits[length..];
        let prefer_upper = match rest.split_first() {
            Some((&first, remaining)) => {
                first > b'5' || (first == b'5' && (lower % 2 != 0 || remaining.iter().any(|&digit| digit != b'0')))
            }
            None => false,
        };
        // These two grid points bracket the exact magnitude. Each farther
        // coefficient on the same side is outside the rounding interval if
        // the nearer one fails. Compare the nearer coefficient first, using
        // the exact decimal tail to resolve even an exact halfway tie.
        let choices = if prefer_upper { [lower + 1, lower] } else { [lower, lower + 1] };
        for coefficient in choices {
            let token = format!("{coefficient}e{power}");
            if token.parse::<f64>() == Ok(value) {
                let mut selected = coefficient.to_string();
                let exponent = power + selected.len() as i32 - 1;
                selected.truncate(selected.trim_end_matches('0').len());
                return (selected, exponent);
            }
        }
    }
    unreachable!("every finite binary64 has a round-trip decimal of at most 17 digits")
}

impl B02Php {
    pub fn decode_native_json(bytes: &[u8]) -> Outcome<NativeValue> {
        Profile::Php.decode(bytes)
    }
}

impl B01Ts {
    pub fn decode_native_json(bytes: &[u8]) -> Outcome<NativeValue> {
        Profile::TypeScript.decode(bytes)
    }
}

impl ApiFBD8261435E0 for B02Php {
    fn canonicalize(value: &NativeValue) -> Outcome<Vec<u8>> {
        Profile::Php.canonicalize(value)
    }

    fn canonical_digest(value: &NativeValue) -> Outcome<Digest> {
        Profile::Php.canonical_digest(value)
    }

    fn chain_digest(predecessor: &str, value: &NativeValue) -> Outcome<Digest> {
        Profile::Php.chain_digest(predecessor, value)
    }
}

impl ApiFBD8261435E0 for B01Ts {
    fn canonicalize(value: &NativeValue) -> Outcome<Vec<u8>> {
        Profile::TypeScript.canonicalize(value)
    }

    fn canonical_digest(value: &NativeValue) -> Outcome<Digest> {
        Profile::TypeScript.canonical_digest(value)
    }

    fn chain_digest(predecessor: &str, value: &NativeValue) -> Outcome<Digest> {
        Profile::TypeScript.chain_digest(predecessor, value)
    }
}
