use std::fmt;

/// A bounded reason without caller-supplied text or secret-bearing context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DomainError {
    InvalidUuid,
    NilUuid,
    InvalidGitOid,
    UnsupportedObjectFormat,
    InvalidHeadRef,
    InvalidDigest,
    InvalidDigestDomain,
    InvalidFingerprint,
    InvalidBase64,
    MetadataSize,
    IntegerRange,
    ArithmeticOverflow,
    VersionExhausted,
    InvalidConfigAlias,
    InvalidEndpoint,
    EndpointSize,
    InvalidExpectation,
}

impl DomainError {
    /// Stable reason for callers; do not classify errors by their prose.
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidUuid => "UUID_INVALID",
            Self::NilUuid => "UUID_NIL",
            Self::InvalidGitOid => "OID_INVALID",
            Self::UnsupportedObjectFormat => "OBJECT_FORMAT_UNSUPPORTED",
            Self::InvalidHeadRef => "REF_INVALID",
            Self::InvalidDigest => "DIGEST_INVALID",
            Self::InvalidDigestDomain => "DIGEST_DOMAIN_INVALID",
            Self::InvalidFingerprint => "FINGERPRINT_INVALID",
            Self::InvalidBase64 => "BASE64_INVALID",
            Self::MetadataSize => "METADATA_SIZE",
            Self::IntegerRange => "INTEGER_RANGE",
            Self::ArithmeticOverflow => "ARITHMETIC_OVERFLOW",
            Self::VersionExhausted => "VERSION_EXHAUSTED",
            Self::InvalidConfigAlias => "CONFIG_ALIAS_INVALID",
            Self::InvalidEndpoint => "ENDPOINT_INVALID",
            Self::EndpointSize => "ENDPOINT_SIZE",
            Self::InvalidExpectation => "EXPECTATION_INVALID",
        }
    }
}

impl fmt::Display for DomainError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl std::error::Error for DomainError {}
