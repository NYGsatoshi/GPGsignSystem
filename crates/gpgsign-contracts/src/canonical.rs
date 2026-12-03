use gpgsign_domain::{ContentDigest, DigestDomain};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{ContractError, ErrorCode, MAX_DOCUMENT_BYTES, MAX_JSON_DEPTH, MAX_SAFE_INTEGER};

/// Canonical UTF-8 for the restricted RFC 8785-compatible project profile.
///
/// This is intentionally not a general JCS implementation: floating-point
/// values and non-ASCII object keys are rejected. The exact output size and
/// nesting limit are checked before allocating the output buffer.
pub fn canonicalize(value: &Value) -> Result<Vec<u8>, ContractError> {
    let mut length = 0;
    measure(value, 1, &mut length)?;
    let mut output = Vec::with_capacity(length);
    encode(value, &mut output);
    debug_assert_eq!(output.len(), length);
    Ok(output)
}

/// A content commitment with an explicit domain, never a signature or approval.
pub fn digest(value: &Value, domain: DigestDomain) -> Result<ContentDigest, ContractError> {
    Ok(digest_canonical(&canonicalize(value)?, domain))
}

pub(crate) fn digest_canonical(bytes: &[u8], domain: DigestDomain) -> ContentDigest {
    let mut hasher = Sha256::new();
    hasher.update(domain.prefix());
    hasher.update(bytes);
    ContentDigest::from_sha256(hasher.finalize().into())
}

fn add(length: &mut usize, amount: usize) -> Result<(), ContractError> {
    *length = length.checked_add(amount).ok_or(ErrorCode::DocumentSize)?;
    if *length > MAX_DOCUMENT_BYTES {
        return Err(ErrorCode::DocumentSize.into());
    }
    Ok(())
}

fn measure_string(value: &str, length: &mut usize) -> Result<(), ContractError> {
    if value.len() > MAX_DOCUMENT_BYTES {
        return Err(ErrorCode::DocumentSize.into());
    }
    add(length, 2)?;
    for byte in value.bytes() {
        let size = match byte {
            b'"' | b'\\' | b'\x08' | b'\x0c' | b'\n' | b'\r' | b'\t' => 2,
            0x00..=0x1f => 6,
            _ => 1,
        };
        add(length, size)?;
    }
    Ok(())
}

fn measure(value: &Value, depth: usize, length: &mut usize) -> Result<(), ContractError> {
    if depth > MAX_JSON_DEPTH {
        return Err(ErrorCode::DocumentDepth.into());
    }
    match value {
        Value::Null => add(length, 4),
        Value::Bool(false) => add(length, 5),
        Value::Bool(true) => add(length, 4),
        Value::String(value) => measure_string(value, length),
        Value::Number(number) => {
            let safe = number
                .as_i64()
                .is_some_and(|value| value.unsigned_abs() <= MAX_SAFE_INTEGER)
                || number
                    .as_u64()
                    .is_some_and(|value| value <= MAX_SAFE_INTEGER);
            if !safe {
                return Err(if number.is_f64() {
                    ErrorCode::UnsupportedJsonType
                } else {
                    ErrorCode::IntegerRange
                }
                .into());
            }
            add(length, number.to_string().len())
        }
        Value::Array(values) => {
            add(length, 2)?;
            add(length, values.len().saturating_sub(1))?;
            for value in values {
                measure(value, depth + 1, length)?;
            }
            Ok(())
        }
        Value::Object(values) => {
            add(length, 2)?;
            add(length, values.len().saturating_sub(1))?;
            for (key, value) in values {
                if !key.is_ascii() {
                    return Err(ErrorCode::AsciiMemberRequired.into());
                }
                measure_string(key, length)?;
                add(length, 1)?;
                measure(value, depth + 1, length)?;
            }
            Ok(())
        }
    }
}

fn encode_string(value: &str, output: &mut Vec<u8>) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    output.push(b'"');
    for byte in value.bytes() {
        match byte {
            b'"' => output.extend_from_slice(b"\\\""),
            b'\\' => output.extend_from_slice(b"\\\\"),
            b'\x08' => output.extend_from_slice(b"\\b"),
            b'\x0c' => output.extend_from_slice(b"\\f"),
            b'\n' => output.extend_from_slice(b"\\n"),
            b'\r' => output.extend_from_slice(b"\\r"),
            b'\t' => output.extend_from_slice(b"\\t"),
            0x00..=0x1f => output.extend_from_slice(&[
                b'\\',
                b'u',
                b'0',
                b'0',
                HEX[usize::from(byte >> 4)],
                HEX[usize::from(byte & 0xf)],
            ]),
            _ => output.push(byte),
        }
    }
    output.push(b'"');
}

fn encode(value: &Value, output: &mut Vec<u8>) {
    match value {
        Value::Null => output.extend_from_slice(b"null"),
        Value::Bool(false) => output.extend_from_slice(b"false"),
        Value::Bool(true) => output.extend_from_slice(b"true"),
        Value::Number(number) => output.extend_from_slice(number.to_string().as_bytes()),
        Value::String(value) => encode_string(value, output),
        Value::Array(values) => {
            output.push(b'[');
            for (index, value) in values.iter().enumerate() {
                if index > 0 {
                    output.push(b',');
                }
                encode(value, output);
            }
            output.push(b']');
        }
        Value::Object(values) => {
            // Explicit sorting also works when another crate enables Serde's
            // preserve_order feature through Cargo feature unification.
            let mut members: Vec<_> = values.iter().collect();
            members.sort_unstable_by(|left, right| left.0.cmp(right.0));
            output.push(b'{');
            for (index, (key, value)) in members.into_iter().enumerate() {
                if index > 0 {
                    output.push(b',');
                }
                encode_string(key, output);
                output.push(b':');
                encode(value, output);
            }
            output.push(b'}');
        }
    }
}
