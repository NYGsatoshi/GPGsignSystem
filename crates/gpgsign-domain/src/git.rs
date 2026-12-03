use std::fmt;
use std::str::FromStr;

use serde::de::Error as _;
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::DomainError;
use crate::serde_support::{lower_hex, validated_object, validated_string};

pub const MAX_HEAD_REF_BYTES: usize = 1_024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum GitObjectFormat {
    Sha1,
    Sha256,
}

impl GitObjectFormat {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
        }
    }

    pub const fn hex_len(self) -> usize {
        match self {
            Self::Sha1 => 40,
            Self::Sha256 => 64,
        }
    }

    /// Representation support does not enable the deferred SHA-256 execution
    /// profile. Adapters must call this before any Git operation.
    pub const fn require_v1(self) -> Result<(), DomainError> {
        match self {
            Self::Sha1 => Ok(()),
            Self::Sha256 => Err(DomainError::UnsupportedObjectFormat),
        }
    }
}

impl FromStr for GitObjectFormat {
    type Err = DomainError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "sha1" => Ok(Self::Sha1),
            "sha256" => Ok(Self::Sha256),
            _ => Err(DomainError::UnsupportedObjectFormat),
        }
    }
}

impl fmt::Display for GitObjectFormat {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for GitObjectFormat {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        validated_string(
            deserializer,
            Self::from_str,
            DomainError::UnsupportedObjectFormat,
        )
    }
}

/// A typed, nonzero object name, without any assertion of existence or type.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct GitOid {
    algorithm: GitObjectFormat,
    hex: String,
}

impl GitOid {
    pub fn new(algorithm: GitObjectFormat, hex: &str) -> Result<Self, DomainError> {
        if !lower_hex(hex, algorithm.hex_len()) || hex.bytes().all(|byte| byte == b'0') {
            return Err(DomainError::InvalidGitOid);
        }
        Ok(Self {
            algorithm,
            hex: hex.to_owned(),
        })
    }

    pub fn sha1(hex: &str) -> Result<Self, DomainError> {
        Self::new(GitObjectFormat::Sha1, hex)
    }

    pub fn sha256(hex: &str) -> Result<Self, DomainError> {
        Self::new(GitObjectFormat::Sha256, hex)
    }

    pub const fn algorithm(&self) -> GitObjectFormat {
        self.algorithm
    }

    pub fn hex(&self) -> &str {
        &self.hex
    }

    pub fn as_str(&self) -> &str {
        self.hex()
    }

    pub const fn require_v1(&self) -> Result<(), DomainError> {
        self.algorithm.require_v1()
    }
}

impl fmt::Display for GitOid {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Display retains the format; Git argument construction uses hex().
        write!(formatter, "{}:{}", self.algorithm, self.hex)
    }
}

impl<'de> Deserialize<'de> for GitOid {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct OidHex(String);

        impl OidHex {
            fn parse(value: &str) -> Result<Self, DomainError> {
                if !lower_hex(value, 40) && !lower_hex(value, 64) {
                    return Err(DomainError::InvalidGitOid);
                }
                Ok(Self(value.to_owned()))
            }
        }

        impl<'de> Deserialize<'de> for OidHex {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                validated_string(deserializer, Self::parse, DomainError::InvalidGitOid)
            }
        }

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            algorithm: GitObjectFormat,
            hex: OidHex,
        }

        let wire: Wire = validated_object(deserializer, DomainError::InvalidGitOid)?;
        Self::new(wire.algorithm, &wire.hex.0).map_err(D::Error::custom)
    }
}

/// Full head-ref syntax. No case, Unicode or slash normalization occurs.
/// Protected/default/base names and namespace collisions require registration
/// context and are not implied by this primitive's successful construction.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HeadRef(String);

impl HeadRef {
    pub fn new(value: &str) -> Result<Self, DomainError> {
        if value.len() > MAX_HEAD_REF_BYTES
            || !value.starts_with("refs/heads/")
            || value.len() <= "refs/heads/".len()
            || value.ends_with(['/', '.'])
            || value.contains("..")
            || value.contains("@{")
            || value.bytes().any(|byte| {
                byte <= b' '
                    || byte == 0x7f
                    || matches!(byte, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
            })
            || value
                .split('/')
                .any(|part| part.is_empty() || part.starts_with('.') || part.ends_with(".lock"))
        {
            return Err(DomainError::InvalidHeadRef);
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

impl FromStr for HeadRef {
    type Err = DomainError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

impl TryFrom<&str> for HeadRef {
    type Error = DomainError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl fmt::Display for HeadRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl Serialize for HeadRef {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for HeadRef {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        validated_string(deserializer, Self::new, DomainError::InvalidHeadRef)
    }
}

/// An explicit destination expectation. An absent target is never represented
/// by a zero OID, omitted expectation or nullable OID in the wire contract.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ExpectedDestination(Option<GitOid>);

impl ExpectedDestination {
    pub const fn absent() -> Self {
        Self(None)
    }

    pub fn present(oid: GitOid) -> Self {
        Self(Some(oid))
    }

    pub fn oid(&self) -> Option<&GitOid> {
        self.0.as_ref()
    }

    pub const fn is_absent(&self) -> bool {
        self.0.is_none()
    }

    pub fn require_v1(&self) -> Result<(), DomainError> {
        match self.oid() {
            None => Ok(()),
            Some(oid) => oid.require_v1(),
        }
    }
}

impl Serialize for ExpectedDestination {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut record = serializer
            .serialize_struct("ExpectedDestination", if self.is_absent() { 1 } else { 2 })?;
        match self.oid() {
            None => record.serialize_field("kind", "absent")?,
            Some(oid) => {
                record.serialize_field("kind", "present")?;
                record.serialize_field("oid", oid)?;
            }
        }
        record.end()
    }
}

impl<'de> Deserialize<'de> for ExpectedDestination {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        enum Kind {
            Absent,
            Present,
        }

        impl Kind {
            fn parse(value: &str) -> Result<Self, DomainError> {
                match value {
                    "absent" => Ok(Self::Absent),
                    "present" => Ok(Self::Present),
                    _ => Err(DomainError::InvalidExpectation),
                }
            }
        }

        impl<'de> Deserialize<'de> for Kind {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                validated_string(deserializer, Self::parse, DomainError::InvalidExpectation)
            }
        }

        fn present_oid<'de, D>(deserializer: D) -> Result<Option<GitOid>, D::Error>
        where
            D: Deserializer<'de>,
        {
            GitOid::deserialize(deserializer).map(Some)
        }

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            kind: Kind,
            #[serde(default, deserialize_with = "present_oid")]
            oid: Option<GitOid>,
        }

        let wire: Wire = validated_object(deserializer, DomainError::InvalidExpectation)?;
        match (wire.kind, wire.oid) {
            (Kind::Absent, None) => Ok(Self::absent()),
            (Kind::Present, Some(oid)) => Ok(Self::present(oid)),
            _ => Err(D::Error::custom(DomainError::InvalidExpectation)),
        }
    }
}
