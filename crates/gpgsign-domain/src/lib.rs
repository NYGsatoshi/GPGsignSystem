//! Bounded, immutable vocabulary for the signing gateway's contracts.
//!
//! These values establish representation invariants only. Parsing an identifier,
//! endpoint, fingerprint or digest does not establish enrollment, trust, a valid
//! signature, human review or permission to execute an operation. Applications
//! must impose their document/frame limits before asking a serializer to decode
//! input; these constructors bound their own copies and decoded allocations.
//!
//! No private-key, passphrase, signing or authorization capability is exposed.
//!
//! Different ID and digest roles cannot be substituted implicitly:
//!
//! ```compile_fail
//! use gpgsign_domain::{EndpointId, RepositoryId};
//! let endpoint = EndpointId::parse("00000000-0000-0000-0000-000000000001").unwrap();
//! let repository: RepositoryId = endpoint;
//! ```
//!
//! ```compile_fail
//! use gpgsign_domain::{PlanDigest, PublicationDigest};
//! let plan = PlanDigest::parse(&format!("sha256:{}", "a".repeat(64))).unwrap();
//! let publication: PublicationDigest = plan;
//! ```

mod digest;
mod endpoint;
mod error;
mod git;
mod ids;
mod serde_support;
mod values;

pub use digest::*;
pub use endpoint::{EndpointIdentity, EndpointLocator, EndpointTransport, MAX_ENDPOINT_BYTES};
pub use error::DomainError;
pub use git::{ExpectedDestination, GitObjectFormat, GitOid, HeadRef, MAX_HEAD_REF_BYTES};
pub use ids::*;
pub use values::{
    ConfigAlias, GitBytes, MAX_GIT_BYTES, MAX_GIT_BYTES_BASE64, MAX_SAFE_INTEGER,
    PublicFingerprint, RowVersion, UtcSeconds,
};
