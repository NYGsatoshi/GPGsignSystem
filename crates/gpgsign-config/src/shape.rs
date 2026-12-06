use gpgsign_domain::{ConfigAlias, UuidId};
use serde_json::{Map, Value};

use crate::{ConfigError, Result};

pub(crate) const MODES: &[&str] = &[
    "Automatic",
    "ManualApproval",
    "ManualPublication",
    "FullyManual",
    "SignOnly",
    "MonitorOnly",
    "Disabled",
];
pub(crate) const ENROLLMENTS: &[&str] = &[
    "Explicit",
    "PatternDiscovery",
    "PatternAutoEnrollment",
    "ManualImport",
];

pub(crate) fn require(condition: bool, code: &'static str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(ConfigError::new(code))
    }
}

pub(crate) fn object<'a>(
    value: &'a Value,
    allowed: &[&str],
    required: &[&str],
) -> Result<&'a Map<String, Value>> {
    let value = value
        .as_object()
        .ok_or(ConfigError::new("SCHEMA_INVALID"))?;
    require(
        value.keys().all(|key| allowed.contains(&key.as_str()))
            && required.iter().all(|key| value.contains_key(*key)),
        "SCHEMA_INVALID",
    )?;
    Ok(value)
}

pub(crate) fn string(value: &Value, minimum: usize, maximum: usize) -> Result<&str> {
    let text = value.as_str().ok_or(ConfigError::new("SCHEMA_INVALID"))?;
    require(
        text.len() <= maximum * 4 && (minimum..=maximum).contains(&text.chars().count()),
        "SCHEMA_INVALID",
    )?;
    Ok(text)
}

pub(crate) fn boolean(value: &Value) -> Result<bool> {
    value.as_bool().ok_or(ConfigError::new("SCHEMA_INVALID"))
}

pub(crate) fn integer(value: &Value, minimum: u64, maximum: u64) -> Result<u64> {
    let number = value.as_u64().ok_or(ConfigError::new("SCHEMA_INVALID"))?;
    require((minimum..=maximum).contains(&number), "SCHEMA_INVALID")?;
    Ok(number)
}

pub(crate) fn array(value: &Value, minimum: usize, maximum: usize) -> Result<&Vec<Value>> {
    let values = value.as_array().ok_or(ConfigError::new("SCHEMA_INVALID"))?;
    require(
        (minimum..=maximum).contains(&values.len()),
        "SCHEMA_INVALID",
    )?;
    Ok(values)
}

pub(crate) fn choice<'a>(value: &'a Value, choices: &[&str]) -> Result<&'a str> {
    let value = value.as_str().ok_or(ConfigError::new("SCHEMA_INVALID"))?;
    require(choices.contains(&value), "SCHEMA_INVALID")?;
    Ok(value)
}

pub(crate) fn alias(value: &Value) -> Result<&str> {
    let value = string(value, 1, 64)?;
    ConfigAlias::new(value).map_err(|_| ConfigError::new("SCHEMA_INVALID"))?;
    Ok(value)
}

pub(crate) fn uuid(value: &Value) -> Result<&str> {
    let value = string(value, 36, 36)?;
    UuidId::parse(value).map_err(|_| ConfigError::new("SCHEMA_INVALID"))?;
    Ok(value)
}

pub(crate) fn person(value: &Value) -> Result<()> {
    let value = object(value, &["name", "email"], &["name", "email"])?;
    let name = string(&value["name"], 1, 256)?;
    let email = string(&value["email"], 3, 254)?;
    let forbidden = |character: char| {
        matches!(character, '<' | '>') || character <= '\u{1f}' || character == '\u{7f}'
    };
    require(
        !name.chars().any(forbidden)
            && !email
                .chars()
                .any(|character| forbidden(character) || character == ' ')
            && email
                .char_indices()
                .any(|(index, character)| character == '@' && index > 0 && index + 1 < email.len()),
        "SCHEMA_INVALID",
    )
}

pub(crate) fn fingerprint(value: &Value) -> Result<&str> {
    let value = string(value, 40, 64)?;
    require(
        matches!(value.len(), 40 | 64) && value.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "SCHEMA_INVALID",
    )?;
    Ok(value)
}

pub(crate) fn seconds(value: &Value) -> Result<u64> {
    let value = string(value, 2, 12)?;
    let bytes = value.as_bytes();
    require(
        bytes[0].is_ascii_digit()
            && bytes[0] != b'0'
            && bytes[..bytes.len() - 1].iter().all(u8::is_ascii_digit),
        "DURATION_INVALID",
    )?;
    let multiplier = match bytes[bytes.len() - 1] {
        b's' => 1,
        b'm' => 60,
        b'h' => 3600,
        b'd' => 86400,
        _ => return Err(ConfigError::new("DURATION_INVALID")),
    };
    // The digit check proves this byte offset is a UTF-8 boundary.
    let number = value[..value.len() - 1]
        .parse::<u64>()
        .map_err(|_| ConfigError::new("DURATION_INVALID"))?;
    number
        .checked_mul(multiplier)
        .ok_or(ConfigError::new("DURATION_INVALID"))
}

pub(crate) fn duration(value: &Value, minimum: u64, maximum: u64) -> Result<u64> {
    let seconds = seconds(value)?;
    require((minimum..=maximum).contains(&seconds), "DURATION_RANGE")?;
    Ok(seconds)
}
