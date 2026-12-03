use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::DomainError;
use crate::serde_support::validated_string;

/// Canonical non-nil UUID syntax. This does not generate an identifier or claim
/// that the identifier resolves to any registered record.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UuidId(String);

impl UuidId {
    pub fn parse(value: &str) -> Result<Self, DomainError> {
        if value.len() != 36
            || !value.bytes().enumerate().all(|(index, byte)| {
                if matches!(index, 8 | 13 | 18 | 23) {
                    byte == b'-'
                } else {
                    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
                }
            })
        {
            return Err(DomainError::InvalidUuid);
        }
        if value == "00000000-0000-0000-0000-000000000000" {
            return Err(DomainError::NilUuid);
        }
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for UuidId {
    type Err = DomainError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

impl TryFrom<&str> for UuidId {
    type Error = DomainError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl fmt::Display for UuidId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl Serialize for UuidId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for UuidId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        validated_string(deserializer, Self::parse, DomainError::InvalidUuid)
    }
}

macro_rules! identifiers {
    ($($name:ident),+ $(,)?) => {
        $(
            /// A distinct record identifier. Parsing grants no authority.
            #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
            #[serde(transparent)]
            pub struct $name(UuidId);

            impl $name {
                pub fn parse(value: &str) -> Result<Self, DomainError> {
                    UuidId::parse(value).map(Self)
                }

                pub fn as_str(&self) -> &str {
                    self.0.as_str()
                }

                pub fn as_uuid(&self) -> &UuidId {
                    &self.0
                }
            }

            impl FromStr for $name {
                type Err = DomainError;

                fn from_str(value: &str) -> Result<Self, Self::Err> {
                    Self::parse(value)
                }
            }

            impl TryFrom<&str> for $name {
                type Error = DomainError;

                fn try_from(value: &str) -> Result<Self, Self::Error> {
                    Self::parse(value)
                }
            }

            impl fmt::Display for $name {
                fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                    formatter.write_str(self.as_str())
                }
            }
        )+
    };
}

identifiers!(
    RepositoryId,
    EndpointId,
    BindingId,
    EpochId,
    PlanId,
    JobId,
    ApprovalId,
    IntentId,
    PolicyRevisionId,
    EndpointRevisionId,
    SigningProfileId,
    SigningProfileRevisionId,
    IdentityProfileId,
    IdentityProfileRevisionId,
    CredentialProfileId,
    OperationId,
    AuditEventId,
);
