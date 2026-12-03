use std::fmt;

use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use crate::{ContractError, ErrorCode};

pub const MAX_DOCUMENT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_JSON_DEPTH: usize = 32;
pub const MAX_SAFE_INTEGER: u64 = (1_u64 << 53) - 1;

/// Parse the restricted Phase 0 JSON profile without losing duplicate names.
///
/// The allocation-free scanner validates the complete input, including the
/// depth limit, before Serde allocates a document tree or decoded strings.
/// Maximum input size is checked before scanning. Serde retains its own default
/// recursion guard as an additional bound.
pub fn parse_strict(input: &[u8]) -> Result<Value, ContractError> {
    if input.len() > MAX_DOCUMENT_BYTES {
        return Err(ErrorCode::DocumentSize.into());
    }
    if input.starts_with(b"\xef\xbb\xbf") {
        return Err(ErrorCode::BomForbidden.into());
    }
    std::str::from_utf8(input).map_err(|_| ContractError::new(ErrorCode::InvalidJson))?;
    Scanner { input, position: 0 }.document()?;

    let mut failure = None;
    let mut deserializer = serde_json::Deserializer::from_slice(input);
    let value = StrictSeed {
        failure: &mut failure,
    }
    .deserialize(&mut deserializer)
    .map_err(|_| ContractError::new(failure.unwrap_or(ErrorCode::InvalidJson)))?;
    deserializer
        .end()
        .map_err(|_| ContractError::new(ErrorCode::InvalidJson))?;
    Ok(value)
}

/// A no-allocation lexical/structural preflight. String decoding and duplicate
/// detection deliberately remain with the subsequent Serde visitor.
struct Scanner<'a> {
    input: &'a [u8],
    position: usize,
}

impl Scanner<'_> {
    fn document(mut self) -> Result<(), ContractError> {
        self.value(1)?;
        self.whitespace();
        if self.position != self.input.len() {
            return Err(ErrorCode::InvalidJson.into());
        }
        Ok(())
    }

    fn peek(&self) -> Option<u8> {
        self.input.get(self.position).copied()
    }

    fn whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.position += 1;
        }
    }

    fn byte(&mut self, expected: u8) -> Result<(), ContractError> {
        if self.peek() != Some(expected) {
            return Err(ErrorCode::InvalidJson.into());
        }
        self.position += 1;
        Ok(())
    }

    fn value(&mut self, depth: usize) -> Result<(), ContractError> {
        if depth > MAX_JSON_DEPTH {
            return Err(ErrorCode::DocumentDepth.into());
        }
        self.whitespace();
        match self.peek() {
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => self.string(false),
            Some(b't') => self.literal(b"true"),
            Some(b'f') => self.literal(b"false"),
            Some(b'n') => self.literal(b"null"),
            Some(b'N' | b'I') => Err(ErrorCode::NonfiniteForbidden.into()),
            Some(b'-') if self.input[self.position..].starts_with(b"-Infinity") => {
                Err(ErrorCode::NonfiniteForbidden.into())
            }
            Some(b'-' | b'0'..=b'9') => self.integer(),
            _ => Err(ErrorCode::InvalidJson.into()),
        }
    }

    fn literal(&mut self, literal: &[u8]) -> Result<(), ContractError> {
        if !self.input[self.position..].starts_with(literal) {
            return Err(ErrorCode::InvalidJson.into());
        }
        self.position += literal.len();
        Ok(())
    }

    fn object(&mut self, depth: usize) -> Result<(), ContractError> {
        self.position += 1;
        self.whitespace();
        if self.peek() == Some(b'}') {
            self.position += 1;
            return Ok(());
        }
        loop {
            self.string(true)?;
            self.whitespace();
            self.byte(b':')?;
            self.value(depth + 1)?;
            self.whitespace();
            match self.peek() {
                Some(b'}') => {
                    self.position += 1;
                    return Ok(());
                }
                Some(b',') => {
                    self.position += 1;
                    self.whitespace();
                }
                _ => return Err(ErrorCode::InvalidJson.into()),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<(), ContractError> {
        self.position += 1;
        self.whitespace();
        if self.peek() == Some(b']') {
            self.position += 1;
            return Ok(());
        }
        loop {
            self.value(depth + 1)?;
            self.whitespace();
            match self.peek() {
                Some(b']') => {
                    self.position += 1;
                    return Ok(());
                }
                Some(b',') => self.position += 1,
                _ => return Err(ErrorCode::InvalidJson.into()),
            }
        }
    }

    fn integer(&mut self) -> Result<(), ContractError> {
        let negative = self.peek() == Some(b'-');
        if negative {
            self.position += 1;
        }
        let first = self.peek().ok_or(ErrorCode::InvalidJson)?;
        if !first.is_ascii_digit() {
            return Err(ErrorCode::InvalidJson.into());
        }
        let mut magnitude = 0_u64;
        if first == b'0' {
            self.position += 1;
            if matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(ErrorCode::InvalidJson.into());
            }
        } else {
            while let Some(byte @ b'0'..=b'9') = self.peek() {
                magnitude = magnitude * 10 + u64::from(byte - b'0');
                if magnitude > MAX_SAFE_INTEGER {
                    return Err(ErrorCode::IntegerRange.into());
                }
                self.position += 1;
            }
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(ErrorCode::FloatForbidden.into());
        }
        if negative && magnitude == 0 {
            return Err(ErrorCode::NoncanonicalInteger.into());
        }
        Ok(())
    }

    fn hex_quad(&mut self) -> Result<u16, ContractError> {
        let mut value = 0_u16;
        for _ in 0..4 {
            let digit = match self.peek() {
                Some(byte @ b'0'..=b'9') => byte - b'0',
                Some(byte @ b'a'..=b'f') => byte - b'a' + 10,
                Some(byte @ b'A'..=b'F') => byte - b'A' + 10,
                _ => return Err(ErrorCode::InvalidJson.into()),
            };
            self.position += 1;
            value = value * 16 + u16::from(digit);
        }
        Ok(value)
    }

    fn string(&mut self, member: bool) -> Result<(), ContractError> {
        self.byte(b'"')?;
        loop {
            let byte = self.peek().ok_or(ErrorCode::InvalidJson)?;
            self.position += 1;
            match byte {
                b'"' => return Ok(()),
                b'\\' => {
                    let escape = self.peek().ok_or(ErrorCode::InvalidJson)?;
                    self.position += 1;
                    match escape {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                        b'u' => {
                            let scalar = self.hex_quad()?;
                            if (0xd800..=0xdbff).contains(&scalar) {
                                if !self.input[self.position..].starts_with(b"\\u") {
                                    return Err(ErrorCode::UnicodeScalarRequired.into());
                                }
                                self.position += 2;
                                let low = self.hex_quad()?;
                                if !(0xdc00..=0xdfff).contains(&low) {
                                    return Err(ErrorCode::UnicodeScalarRequired.into());
                                }
                            } else if (0xdc00..=0xdfff).contains(&scalar) {
                                return Err(ErrorCode::UnicodeScalarRequired.into());
                            }
                            if member && scalar > 0x7f {
                                return Err(ErrorCode::AsciiMemberRequired.into());
                            }
                        }
                        _ => return Err(ErrorCode::InvalidJson.into()),
                    }
                }
                0x00..=0x1f => return Err(ErrorCode::InvalidJson.into()),
                0x80..=0xff if member => return Err(ErrorCode::AsciiMemberRequired.into()),
                _ => {}
            }
        }
    }
}

struct StrictSeed<'a> {
    failure: &'a mut Option<ErrorCode>,
}

impl<'de> DeserializeSeed<'de> for StrictSeed<'_> {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictVisitor {
            failure: self.failure,
        })
    }
}

struct StrictVisitor<'a> {
    failure: &'a mut Option<ErrorCode>,
}

impl<'de> Visitor<'de> for StrictVisitor<'_> {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("restricted JSON")
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(Value::Number(Number::from(value)))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(Value::Number(Number::from(value)))
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element_seed(StrictSeed {
            failure: &mut *self.failure,
        })? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A>(self, mut mapping: A) -> Result<Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut values = Map::new();
        while let Some(key) = mapping.next_key::<String>()? {
            if values.contains_key(&key) {
                *self.failure = Some(ErrorCode::DuplicateMember);
                return Err(serde::de::Error::custom("duplicate member"));
            }
            let value = mapping.next_value_seed(StrictSeed {
                failure: &mut *self.failure,
            })?;
            values.insert(key, value);
        }
        Ok(Value::Object(values))
    }
}
