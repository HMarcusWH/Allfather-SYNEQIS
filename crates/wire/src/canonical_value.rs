use std::collections::BTreeSet;

use crate::error::{wire_fault, Detailed};
use crate::limits::HARD;
use crate::wire_digest::digest;
use crate::{ApiC3938B54D1E7, ApiD8370A14211C, Digest, DigestProfile, Limits, Outcome, Value, WireV1};

const SAFE_INTEGER: i64 = 9_007_199_254_740_991;
const SYNTAX: &str = "JSON_SYNTAX";

#[derive(Clone, Copy)]
pub(crate) enum NumberMode {
    Wire,
    Php,
    TypeScript,
}

// UTF-16 units preserve decoded name equality even when a string has an unmatched
// surrogate. Scalar validation follows object-closure checks and the EOF check.
pub(crate) enum Parsed {
    Null,
    Bool(bool),
    Integer(i64),
    Float(f64),
    Text(Vec<u16>),
    Array(Vec<Parsed>),
    Object(Vec<(Vec<u16>, Parsed)>),
}

pub(crate) fn parse_json(bytes: &[u8], limits: &Limits, mode: NumberMode) -> Detailed<Parsed> {
    if bytes.len() as u64 > limits.object_bytes {
        return Err("DOCUMENT_LIMIT");
    }
    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        return Err("UTF8_BOM");
    }
    let input = std::str::from_utf8(bytes).map_err(|_| "UTF8")?;
    check_lexical_depth(bytes, limits.depth)?;

    let mut parser = Parser { input, pos: 0, limits, mode };
    let value = parser.value()?;
    parser.whitespace();
    if parser.pos != input.len() {
        return Err(SYNTAX);
    }
    Ok(value)
}

fn check_lexical_depth(bytes: &[u8], maximum: u32) -> Detailed<()> {
    let mut depth = 0u32;
    let mut quoted = false;
    let mut escaped = false;
    for &byte in bytes {
        if quoted {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                quoted = false;
            }
        } else {
            match byte {
                b'"' => quoted = true,
                b'[' | b'{' => {
                    depth += 1;
                    if depth > maximum {
                        return Err("DEPTH_LIMIT");
                    }
                }
                b']' | b'}' => depth = depth.checked_sub(1).ok_or("JSON_DELIMITER")?,
                _ => {}
            }
        }
    }
    Ok(())
}

struct Parser<'a> {
    input: &'a str,
    pos: usize,
    limits: &'a Limits,
    mode: NumberMode,
}

impl Parser<'_> {
    fn current(&self) -> Option<u8> {
        self.input.as_bytes().get(self.pos).copied()
    }

    fn eat(&mut self, byte: u8) -> bool {
        if self.current() == Some(byte) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn whitespace(&mut self) {
        while matches!(self.current(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn literal(&mut self, text: &str, value: Parsed) -> Detailed<Parsed> {
        if self.input[self.pos..].starts_with(text) {
            self.pos += text.len();
            Ok(value)
        } else {
            Err(SYNTAX)
        }
    }

    fn value(&mut self) -> Detailed<Parsed> {
        self.whitespace();
        if matches!(self.mode, NumberMode::Wire)
            && ["NaN", "Infinity", "-Infinity"]
                .iter()
                .any(|token| self.input[self.pos..].starts_with(token))
        {
            return Err("INTEGER_DOMAIN");
        }
        match self.current() {
            Some(b'n') => self.literal("null", Parsed::Null),
            Some(b't') => self.literal("true", Parsed::Bool(true)),
            Some(b'f') => self.literal("false", Parsed::Bool(false)),
            Some(b'"') => self.text().map(Parsed::Text),
            Some(b'[') => self.array(),
            Some(b'{') => self.object(),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(SYNTAX),
        }
    }

    fn array(&mut self) -> Detailed<Parsed> {
        self.pos += 1;
        self.whitespace();
        let mut elements = Vec::new();
        if !self.eat(b']') {
            loop {
                elements.push(self.value()?);
                self.whitespace();
                if self.eat(b']') {
                    break;
                }
                if !self.eat(b',') {
                    return Err(SYNTAX);
                }
            }
        }
        Ok(Parsed::Array(elements))
    }

    fn object(&mut self) -> Detailed<Parsed> {
        self.pos += 1;
        self.whitespace();
        let mut pairs = Vec::new();
        if !self.eat(b'}') {
            loop {
                self.whitespace();
                let key = self.text()?;
                self.whitespace();
                if !self.eat(b':') {
                    return Err(SYNTAX);
                }
                pairs.push((key, self.value()?));
                self.whitespace();
                if self.eat(b'}') {
                    break;
                }
                if !self.eat(b',') {
                    return Err(SYNTAX);
                }
            }
        }
        if pairs.len() > self.limits.object_keys as usize {
            return Err("OBJECT_LIMIT");
        }
        let mut names = BTreeSet::new();
        for (key, _) in &pairs {
            if !names.insert(key.as_slice()) {
                return Err("DUPLICATE_KEY");
            }
        }
        Ok(Parsed::Object(pairs))
    }

    fn text(&mut self) -> Detailed<Vec<u16>> {
        if !self.eat(b'"') {
            return Err(SYNTAX);
        }
        let mut units = Vec::new();
        loop {
            match self.current().ok_or(SYNTAX)? {
                b'"' => {
                    self.pos += 1;
                    return Ok(units);
                }
                b'\\' => {
                    self.pos += 1;
                    units.push(self.escape()?);
                }
                0..=0x1f => return Err(SYNTAX),
                0x20..=0x7f => {
                    units.push(u16::from(self.current().ok_or(SYNTAX)?));
                    self.pos += 1;
                }
                _ => {
                    let scalar = self.input[self.pos..].chars().next().ok_or(SYNTAX)?;
                    units.extend_from_slice(scalar.encode_utf16(&mut [0; 2]));
                    self.pos += scalar.len_utf8();
                }
            }
        }
    }

    fn escape(&mut self) -> Detailed<u16> {
        let byte = self.current().ok_or(SYNTAX)?;
        self.pos += 1;
        match byte {
            b'"' | b'\\' | b'/' => Ok(u16::from(byte)),
            b'b' => Ok(8),
            b'f' => Ok(12),
            b'n' => Ok(10),
            b'r' => Ok(13),
            b't' => Ok(9),
            b'u' => {
                let mut code = 0u16;
                for _ in 0..4 {
                    let digit = char::from(self.current().ok_or(SYNTAX)?).to_digit(16).ok_or(SYNTAX)?;
                    self.pos += 1;
                    code = (code << 4) | digit as u16;
                }
                Ok(code)
            }
            _ => Err(SYNTAX),
        }
    }

    fn digits(&mut self) {
        while matches!(self.current(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
    }

    fn number(&mut self) -> Detailed<Parsed> {
        let start = self.pos;
        self.eat(b'-');
        match self.current() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => self.digits(),
            _ => return Err(SYNTAX),
        }
        let integer_end = self.pos;
        if self.eat(b'.') {
            let digits_start = self.pos;
            self.digits();
            if self.pos == digits_start {
                self.pos = integer_end;
            }
        }
        if matches!(self.current(), Some(b'e' | b'E')) {
            let exponent_start = self.pos;
            self.pos += 1;
            if matches!(self.current(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let digits_start = self.pos;
            self.digits();
            if self.pos == digits_start {
                self.pos = exponent_start;
            }
        }
        let token = &self.input[start..self.pos];
        let bare = self.pos == integer_end;
        match self.mode {
            NumberMode::Wire => {
                if !bare || token == "-0" || token.len() > 17 {
                    return Err("INTEGER_DOMAIN");
                }
                let integer = token.parse::<i64>().map_err(|_| "INTEGER_DOMAIN")?;
                safe_integer(integer)?;
                Ok(Parsed::Integer(integer))
            }
            NumberMode::Php | NumberMode::TypeScript => {
                if matches!(self.mode, NumberMode::Php) && bare {
                    if let Ok(integer) = token.parse::<i64>() {
                        return Ok(Parsed::Integer(integer));
                    }
                }
                let number = token.parse::<f64>().map_err(|_| "INTEGER_DOMAIN")?;
                if number.is_finite() {
                    Ok(Parsed::Float(number))
                } else {
                    Err("INTEGER_DOMAIN")
                }
            }
        }
    }
}

pub(crate) fn scalar_text(units: &[u16]) -> Detailed<String> {
    String::from_utf16(units).map_err(|_| "UNICODE_SCALAR")
}

pub(crate) fn check_text_length(text: &str, limits: &Limits) -> Detailed<()> {
    if text.len() > limits.string_bytes as usize {
        Err("STRING_LIMIT")
    } else {
        Ok(())
    }
}

pub(crate) fn check_array_count(count: usize, limits: &Limits) -> Detailed<()> {
    if count > limits.array_items as usize {
        Err("ARRAY_LIMIT")
    } else {
        Ok(())
    }
}

pub(crate) fn check_container(depth: u32, count: usize, object: bool, limits: &Limits) -> Detailed<()> {
    if depth >= limits.depth {
        return Err("DEPTH_LIMIT");
    }
    if object {
        if count > limits.object_keys as usize {
            return Err("OBJECT_LIMIT");
        }
        Ok(())
    } else {
        check_array_count(count, limits)
    }
}

fn strict_value(value: Parsed, limits: &Limits) -> Detailed<Value> {
    match value {
        Parsed::Null => Ok(Value::Null),
        Parsed::Bool(value) => Ok(Value::Bool(value)),
        Parsed::Integer(value) => Ok(Value::Integer(value)),
        Parsed::Float(_) => Err("INTEGER_DOMAIN"),
        Parsed::Text(units) => {
            let text = scalar_text(&units)?;
            check_text_length(&text, limits)?;
            Ok(Value::Text(text))
        }
        Parsed::Array(elements) => {
            check_array_count(elements.len(), limits)?;
            elements.into_iter().map(|value| strict_value(value, limits)).collect::<Detailed<_>>().map(Value::Array)
        }
        Parsed::Object(pairs) => pairs.into_iter().map(|(key, value)| {
            if key.iter().any(|&unit| unit > 0x7f) {
                return Err("KEY_DOMAIN");
            }
            let key = scalar_text(&key)?;
            check_text_length(&key, limits)?;
            Ok((key, strict_value(value, limits)?))
        }).collect::<Detailed<_>>().map(Value::Object),
    }
}

fn safe_integer(value: i64) -> Detailed<()> {
    if (-SAFE_INTEGER..=SAFE_INTEGER).contains(&value) {
        Ok(())
    } else {
        Err("INTEGER_DOMAIN")
    }
}

pub(crate) struct Output {
    bytes: Vec<u8>,
    cap: usize,
    exceeded: bool,
}

impl Output {
    pub(crate) fn new(limits: &Limits) -> Self {
        Self { bytes: Vec::new(), cap: limits.object_bytes as usize, exceeded: false }
    }

    pub(crate) fn write(&mut self, bytes: &[u8]) {
        if !self.exceeded && bytes.len() <= self.cap - self.bytes.len() {
            self.bytes.extend_from_slice(bytes);
        } else {
            self.exceeded = true;
        }
    }

    pub(crate) fn quoted(&mut self, text: &str, escape_separators: bool) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        self.write(b"\"");
        for scalar in text.chars() {
            match scalar {
                '"' => self.write(b"\\\""),
                '\\' => self.write(b"\\\\"),
                '\u{8}' => self.write(b"\\b"),
                '\t' => self.write(b"\\t"),
                '\n' => self.write(b"\\n"),
                '\u{c}' => self.write(b"\\f"),
                '\r' => self.write(b"\\r"),
                '\u{0}'..='\u{1f}' => {
                    let code = scalar as usize;
                    self.write(&[b'\\', b'u', b'0', b'0', HEX[code >> 4], HEX[code & 15]]);
                }
                '\u{2028}' if escape_separators => self.write(b"\\u2028"),
                '\u{2029}' if escape_separators => self.write(b"\\u2029"),
                _ => self.write(scalar.encode_utf8(&mut [0; 4]).as_bytes()),
            }
        }
        self.write(b"\"");
    }

    pub(crate) fn finish(self) -> Detailed<Vec<u8>> {
        if self.exceeded {
            Err("DOCUMENT_LIMIT")
        } else {
            Ok(self.bytes)
        }
    }
}

fn write_value(value: &Value, limits: &Limits, depth: u32, out: &mut Output) -> Detailed<()> {
    match value {
        Value::Null => out.write(b"null"),
        Value::Bool(value) => out.write(if *value { b"true" } else { b"false" }),
        Value::Integer(value) => {
            safe_integer(*value)?;
            out.write(value.to_string().as_bytes());
        }
        Value::Text(value) => {
            check_text_length(value, limits)?;
            out.quoted(value, false);
        }
        Value::Array(values) => {
            check_container(depth, values.len(), false, limits)?;
            out.write(b"[");
            for (index, value) in values.iter().enumerate() {
                if index > 0 {
                    out.write(b",");
                }
                write_value(value, limits, depth + 1, out)?;
            }
            out.write(b"]");
        }
        Value::Object(pairs) => {
            check_container(depth, pairs.len(), true, limits)?;
            out.write(b"{");
            for (index, (key, value)) in pairs.iter().enumerate() {
                if !key.is_ascii() {
                    return Err("KEY_DOMAIN");
                }
                check_text_length(key, limits)?;
                if index > 0 {
                    out.write(b",");
                }
                out.quoted(key, false);
                out.write(b":");
                write_value(value, limits, depth + 1, out)?;
            }
            out.write(b"}");
        }
    }
    Ok(())
}

impl WireV1 {
    pub fn parse_strict_detailed(bytes: &[u8], limits: &Limits) -> Detailed<Value> {
        Self::validate_limits(limits, &HARD).map_err(|_| "POLICY_LIMIT")?;
        strict_value(parse_json(bytes, limits, NumberMode::Wire)?, limits)
    }

    pub fn canonical_wire_detailed(value: &Value, limits: &Limits) -> Detailed<Vec<u8>> {
        Self::validate_limits(limits, &HARD).map_err(|_| "POLICY_LIMIT")?;
        let mut out = Output::new(limits);
        write_value(value, limits, 0, &mut out)?;
        out.finish()
    }
}

impl ApiC3938B54D1E7 for WireV1 {
    fn parse_strict(bytes: &[u8], limits: &Limits) -> Outcome<Value> {
        Self::parse_strict_detailed(bytes, limits).map_err(wire_fault)
    }

    fn canonical_wire(value: &Value, limits: &Limits) -> Outcome<Vec<u8>> {
        Self::canonical_wire_detailed(value, limits).map_err(wire_fault)
    }

    fn digest_wire_value(value: &Value, limits: &Limits) -> Outcome<Digest> {
        let bytes = Self::canonical_wire(value, limits)?;
        Ok(digest(DigestProfile::Wire, &[&bytes]))
    }
}
