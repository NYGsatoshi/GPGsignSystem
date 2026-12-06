use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::DomainError;
use crate::serde_support::{lower_hex, validated_string};

/// The complete Phase 0 v1 domain registry. The hash implementation lives in the
/// contracts layer and must hash `prefix()` followed by canonical UTF-8 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DigestDomain {
    SigningPlan,
    Publication,
    Verification,
    VerifierProfile,
    EffectivePolicy,
    Configuration,
    CommitTransform,
    OperationIntent,
    AuditEvent,
    IpcRequest,
}

impl DigestDomain {
    pub const ALL: [Self; 10] = [
        Self::SigningPlan,
        Self::Publication,
        Self::Verification,
        Self::VerifierProfile,
        Self::EffectivePolicy,
        Self::Configuration,
        Self::CommitTransform,
        Self::OperationIntent,
        Self::AuditEvent,
        Self::IpcRequest,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SigningPlan => "signing-plan",
            Self::Publication => "publication",
            Self::Verification => "verification",
            Self::VerifierProfile => "verifier-profile",
            Self::EffectivePolicy => "effective-policy",
            Self::Configuration => "configuration",
            Self::CommitTransform => "commit-transform",
            Self::OperationIntent => "operation-intent",
            Self::AuditEvent => "audit-event",
            Self::IpcRequest => "ipc-request",
        }
    }

    pub const fn prefix(self) -> &'static [u8] {
        match self {
            Self::SigningPlan => b"GPGsignSystem\0signing-plan\0v1\0",
            Self::Publication => b"GPGsignSystem\0publication\0v1\0",
            Self::Verification => b"GPGsignSystem\0verification\0v1\0",
            Self::VerifierProfile => b"GPGsignSystem\0verifier-profile\0v1\0",
            Self::EffectivePolicy => b"GPGsignSystem\0effective-policy\0v1\0",
            Self::Configuration => b"GPGsignSystem\0configuration\0v1\0",
            Self::CommitTransform => b"GPGsignSystem\0commit-transform\0v1\0",
            Self::OperationIntent => b"GPGsignSystem\0operation-intent\0v1\0",
            Self::AuditEvent => b"GPGsignSystem\0audit-event\0v1\0",
            Self::IpcRequest => b"GPGsignSystem\0ipc-request\0v1\0",
        }
    }
}

impl FromStr for DigestDomain {
    type Err = DomainError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|domain| domain.as_str() == value)
            .ok_or(DomainError::InvalidDigestDomain)
    }
}

impl fmt::Display for DigestDomain {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl Serialize for DigestDomain {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for DigestDomain {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        validated_string(
            deserializer,
            Self::from_str,
            DomainError::InvalidDigestDomain,
        )
    }
}

/// Syntactically valid digest text; it makes no claim about the hashed artifact.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContentDigest(String);

impl ContentDigest {
    pub fn parse(value: &str) -> Result<Self, DomainError> {
        if value.len() != 71
            || !value
                .strip_prefix("sha256:")
                .is_some_and(|hex| lower_hex(hex, 64))
        {
            return Err(DomainError::InvalidDigest);
        }
        Ok(Self(value.to_owned()))
    }

    /// Format bytes returned by an established SHA-256 implementation. This
    /// method does not hash data or verify that the correct domain was used.
    pub fn from_sha256(bytes: [u8; 32]) -> Self {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut value = String::with_capacity(71);
        value.push_str("sha256:");
        for byte in bytes {
            value.push(char::from(HEX[usize::from(byte >> 4)]));
            value.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        Self(value)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn hex(&self) -> &str {
        &self.0[7..]
    }
}

impl FromStr for ContentDigest {
    type Err = DomainError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

impl fmt::Display for ContentDigest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl Serialize for ContentDigest {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ContentDigest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        validated_string(deserializer, Self::parse, DomainError::InvalidDigest)
    }
}

macro_rules! digest_types {
    ($($name:ident => $domain:ident),+ $(,)?) => {
        $(
            /// Digest role, kept distinct to prevent accidental substitution.
            /// Parsing and explicit conversion establish syntax only; callers
            /// must recompute canonical bytes with `DOMAIN` before trusting it.
            #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
            #[serde(transparent)]
            pub struct $name(ContentDigest);

            impl $name {
                pub const DOMAIN: DigestDomain = DigestDomain::$domain;

                pub fn parse(value: &str) -> Result<Self, DomainError> {
                    ContentDigest::parse(value).map(Self)
                }

                pub fn from_content(value: ContentDigest) -> Self {
                    Self(value)
                }

                pub fn as_content(&self) -> &ContentDigest {
                    &self.0
                }

                pub fn into_content(self) -> ContentDigest {
                    self.0
                }

                pub fn as_str(&self) -> &str {
                    self.0.as_str()
                }
            }

            impl FromStr for $name {
                type Err = DomainError;

                fn from_str(value: &str) -> Result<Self, Self::Err> {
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

digest_types!(
    PlanDigest => SigningPlan,
    PublicationDigest => Publication,
    VerificationDigest => Verification,
    VerifierProfileDigest => VerifierProfile,
    PolicyDigest => EffectivePolicy,
    ConfigurationDigest => Configuration,
    TransformDigest => CommitTransform,
    OperationIntentDigest => OperationIntent,
    AuditDigest => AuditEvent,
    IpcRequestDigest => IpcRequest,
);
