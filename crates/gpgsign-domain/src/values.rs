use std::fmt;
use std::str::FromStr;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::DomainError;
use crate::serde_support::validated_string;

pub const MAX_SAFE_INTEGER: u64 = (1_u64 << 53) - 1;
pub const MAX_GIT_BYTES: usize = 1_048_576;
pub const MAX_GIT_BYTES_BASE64: usize = MAX_GIT_BYTES.div_ceil(3) * 4;

/// Case-sensitive configuration alias, following config.schema.json exactly.
/// An alias is not a durable ID, and uniqueness requires collection context.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConfigAlias(String);

impl ConfigAlias {
    pub fn new(value: &str) -> Result<Self, DomainError> {
        if value.is_empty()
            || value.len() > 64
            || !value.as_bytes()[0].is_ascii_lowercase()
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(DomainError::InvalidConfigAlias);
        }
        Ok(Self(value.to_owned()))
    }

    pub fn parse(value: &str) -> Result<Self, DomainError> {
        Self::new(value)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for ConfigAlias {
    type Err = DomainError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

impl fmt::Display for ConfigAlias {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl Serialize for ConfigAlias {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ConfigAlias {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        validated_string(deserializer, Self::new, DomainError::InvalidConfigAlias)
    }
}

/// Canonical public OpenPGP fingerprint for the v1 40-hex profile. Syntax alone
/// does not establish provider availability, trust or primary/subkey binding.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublicFingerprint(String);

impl PublicFingerprint {
    pub fn parse(value: &str) -> Result<Self, DomainError> {
        if value.len() != 40
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'A'..=b'F').contains(&byte))
        {
            return Err(DomainError::InvalidFingerprint);
        }
        Ok(Self(value.to_owned()))
    }

    /// Configuration ingestion may explicitly normalize ASCII hex case. Plans
    /// and ordinary deserialization require the already canonical form.
    pub fn from_config(value: &str) -> Result<Self, DomainError> {
        if value.len() != 40 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(DomainError::InvalidFingerprint);
        }
        Ok(Self(value.to_ascii_uppercase()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for PublicFingerprint {
    type Err = DomainError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

impl fmt::Display for PublicFingerprint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl Serialize for PublicFingerprint {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for PublicFingerprint {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        validated_string(deserializer, Self::parse, DomainError::InvalidFingerprint)
    }
}

/// Opaque Git metadata. Debug omits its contents, and no text conversion is
/// provided. This is not a secret-storage or secure-erasure wrapper.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct GitBytes(Vec<u8>);

impl GitBytes {
    pub fn from_bytes(value: &[u8]) -> Result<Self, DomainError> {
        if value.len() > MAX_GIT_BYTES {
            return Err(DomainError::MetadataSize);
        }
        Ok(Self(value.to_vec()))
    }

    pub fn from_base64(value: &str) -> Result<Self, DomainError> {
        if value.len() > MAX_GIT_BYTES_BASE64 {
            return Err(DomainError::MetadataSize);
        }
        if !value.len().is_multiple_of(4) {
            return Err(DomainError::InvalidBase64);
        }
        let padding = usize::from(value.ends_with('=')) + usize::from(value.ends_with("=="));
        let decoded_len = (value.len() / 4)
            .checked_mul(3)
            .and_then(|length| length.checked_sub(padding))
            .ok_or(DomainError::InvalidBase64)?;
        if decoded_len > MAX_GIT_BYTES {
            return Err(DomainError::MetadataSize);
        }
        let bytes = STANDARD
            .decode(value)
            .map_err(|_| DomainError::InvalidBase64)?;
        if bytes.len() != decoded_len || STANDARD.encode(&bytes) != value {
            return Err(DomainError::InvalidBase64);
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    pub fn to_base64(&self) -> String {
        STANDARD.encode(&self.0)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for GitBytes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GitBytes")
            .field("len", &self.len())
            .finish_non_exhaustive()
    }
}

impl Serialize for GitBytes {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_base64())
    }
}

impl<'de> Deserialize<'de> for GitBytes {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        validated_string(deserializer, Self::from_base64, DomainError::InvalidBase64)
    }
}

macro_rules! safe_integers {
    ($($name:ident),+ $(,)?) => {
        $(
            /// Nonnegative safe53 integer with checked construction.
            #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
            pub struct $name(u64);

            impl $name {
                pub const fn new(value: u64) -> Result<Self, DomainError> {
                    if value <= MAX_SAFE_INTEGER {
                        Ok(Self(value))
                    } else {
                        Err(DomainError::IntegerRange)
                    }
                }

                pub const fn as_u64(self) -> u64 {
                    self.0
                }
            }

            impl TryFrom<u64> for $name {
                type Error = DomainError;

                fn try_from(value: u64) -> Result<Self, Self::Error> {
                    Self::new(value)
                }
            }

            impl Serialize for $name {
                fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
                where
                    S: Serializer,
                {
                    serializer.serialize_u64(self.0)
                }
            }

            impl<'de> Deserialize<'de> for $name {
                fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
                where
                    D: Deserializer<'de>,
                {
                    let value = u64::deserialize(deserializer)
                        .map_err(|_| D::Error::custom(DomainError::IntegerRange))?;
                    Self::new(value).map_err(D::Error::custom)
                }
            }
        )+
    };
}

safe_integers!(UtcSeconds, RowVersion);

impl UtcSeconds {
    pub const fn checked_add(self, seconds: u64) -> Result<Self, DomainError> {
        match self.0.checked_add(seconds) {
            Some(value) if value <= MAX_SAFE_INTEGER => Ok(Self(value)),
            _ => Err(DomainError::ArithmeticOverflow),
        }
    }

    pub const fn checked_sub(self, seconds: u64) -> Result<Self, DomainError> {
        match self.0.checked_sub(seconds) {
            Some(value) => Ok(Self(value)),
            None => Err(DomainError::ArithmeticOverflow),
        }
    }
}

impl RowVersion {
    pub const fn next(self) -> Result<Self, DomainError> {
        if self.0 == MAX_SAFE_INTEGER {
            Err(DomainError::VersionExhausted)
        } else {
            Ok(Self(self.0 + 1))
        }
    }
}
