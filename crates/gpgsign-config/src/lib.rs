//! Immutable offline configuration and effective-policy document checks.
//!
//! JSON is the only supported input syntax in this increment. These values are
//! not activated configuration, authenticated enrollment, independent consent,
//! a verified key/profile, or authority to sign or publish. No filesystem,
//! registry, credential, database or process is consulted by these APIs.

mod casefold;
mod configuration;
mod endpoint_observation;
mod error;
mod limits;
mod mapping;
mod policy;
mod public_key;
mod registry_history;
mod resolution;
mod revision_history;
mod rotation;
mod shape;

pub use endpoint_observation::{EndpointObservation, EndpointRole, check_endpoint_observation};
pub use error::{ConfigError, Result};
pub use public_key::{PublicKeyMatch, check_public_key_listing};
pub use registry_history::validate_staged_registry;
pub use resolution::{ResolvedPolicy, ValidatedResolutionContext, resolve_policy};
pub use revision_history::{
    MAX_REVISION_HISTORY_BYTES, MAX_REVISION_HISTORY_POLICIES, validate_revision_history,
};

pub use rotation::check_signing_rotation;

use std::fmt;

use gpgsign_contracts::{canonicalize, digest, parse_strict};
use gpgsign_domain::{ConfigurationDigest, DigestDomain, PolicyDigest};
use serde_json::Value;

pub const MAX_CONFIG_BYTES: usize = 1024 * 1024;

/// Normalized, immutable document data. Construction grants no live authority.
#[derive(Clone)]
pub struct ValidatedConfiguration {
    document: Value,
    canonical: Vec<u8>,
    digest: ConfigurationDigest,
}

impl ValidatedConfiguration {
    pub fn from_json(input: &[u8]) -> Result<Self> {
        let value = parse(input)?;
        configuration::validate(&value)?;
        let document = configuration::normalize(value)?;
        configuration::validate(&document)?;
        let canonical = canonicalize(&document)?;
        if canonical.len() > MAX_CONFIG_BYTES {
            return Err(ConfigError::new("DOCUMENT_SIZE"));
        }
        let digest =
            ConfigurationDigest::from_content(digest(&document, DigestDomain::Configuration)?);
        Ok(Self {
            document,
            canonical,
            digest,
        })
    }

    /// Reconstruct an immutable configuration from a stored canonical record.
    /// A valid digest-shaped string or a semantically equivalent noncanonical
    /// document is insufficient. This checks consistency, not trusted origin.
    pub fn from_canonical_record(
        input: &[u8],
        expected_digest: &ConfigurationDigest,
    ) -> Result<Self> {
        let checked = Self::from_json(input)?;
        if checked.canonical_bytes() != input || checked.digest() != expected_digest {
            return Err(ConfigError::new("CONFIGURATION_RECORD_MISMATCH"));
        }
        Ok(checked)
    }

    pub fn document(&self) -> &Value {
        &self.document
    }
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.canonical
    }
    pub fn digest(&self) -> &ConfigurationDigest {
        &self.digest
    }
}

impl fmt::Debug for ValidatedConfiguration {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ValidatedConfiguration")
            .field("bytes", &self.canonical.len())
            .field("digest", &self.digest)
            .finish_non_exhaustive()
    }
}

/// An internally consistent policy document. Enrollment, revision and scope
/// fields remain checked claims supplied by the caller, never authorization.
#[derive(Clone)]
pub struct ValidatedEffectivePolicy {
    document: Value,
    canonical: Vec<u8>,
    digest: PolicyDigest,
}

impl ValidatedEffectivePolicy {
    pub fn from_json(input: &[u8]) -> Result<Self> {
        let document = parse(input)?;
        policy::validate(&document)?;
        let canonical = canonicalize(&document)?;
        if canonical.len() > MAX_CONFIG_BYTES {
            return Err(ConfigError::new("DOCUMENT_SIZE"));
        }
        let digest = PolicyDigest::from_content(digest(&document, DigestDomain::EffectivePolicy)?);
        Ok(Self {
            document,
            canonical,
            digest,
        })
    }

    pub fn document(&self) -> &Value {
        &self.document
    }
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.canonical
    }
    pub fn digest(&self) -> &PolicyDigest {
        &self.digest
    }
}

impl fmt::Debug for ValidatedEffectivePolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ValidatedEffectivePolicy")
            .field("bytes", &self.canonical.len())
            .field("digest", &self.digest)
            .finish_non_exhaustive()
    }
}

fn parse(input: &[u8]) -> Result<Value> {
    if input.len() > MAX_CONFIG_BYTES {
        return Err(ConfigError::new("DOCUMENT_SIZE"));
    }
    Ok(parse_strict(input)?)
}
