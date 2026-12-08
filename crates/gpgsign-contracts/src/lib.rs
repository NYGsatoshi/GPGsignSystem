//! Immutable contract data and restricted canonical JSON.
//!
//! Validation here checks representation and document consistency. It does not
//! authenticate an actor, approve an operation, inspect a Git repository, or
//! verify a cryptographic signature. In particular, caller-provided evidence
//! never becomes a verified-signature or authorized-operation capability.

mod canonical;
mod error;
mod intent;
mod model;
mod parser;
mod validation;

pub use canonical::{canonicalize, digest};
pub use error::{ContractError, ErrorCode};
pub use intent::ValidatedOperationIntent;
pub use gpgsign_domain::DigestDomain;
pub use model::*;
pub use parser::{MAX_DOCUMENT_BYTES, MAX_JSON_DEPTH, MAX_SAFE_INTEGER, parse_strict};
pub use validation::{
    ValidatedPublicationDocument, ValidatedSigningPlan, ValidatedTransformDocument,
    ValidatedVerificationDocument, ValidatedVerifierProfile, dco_message,
};
