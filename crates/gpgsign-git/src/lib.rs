//! Git diagnostics and unsigned preflight for explicitly trusted managed stores.
//!
//! The host must provide a private application directory. Windows owner/DACL
//! admission is a separate, still-unqualified daemon gate; these diagnostics do
//! not grant signing/publication or arbitrary repository enrollment authority.

mod armor;
mod engine;
mod error;
mod limits;
mod object;
mod openpgp;
mod openpgp_status;
mod paths;
mod plan_verification;
mod preflight;
mod process;
mod public_packets;
mod recovery_pins;
mod remote_heads;
mod signed_commit;
mod store;
mod verification_evidence;

pub use engine::{GitEngine, RefObservation, Snapshot, SourceGrowth};
pub use error::{GitError, Result};
pub use limits::GitLimits;
pub use object::{Commit, LinearRange};
pub use openpgp::{OpenPgpVerifier, PublicKeyring, VerifiedDetached};
pub use plan_verification::{
    CommitCandidate, HistoricalKeyAssessment, HistoricalKeyDisposition, HistoricalPlanBatch,
    HistoryVerificationRequest, KeyedHistoricalPlanBatch, KeyedHistoryVerificationRequest,
    PlanContinuationRequest, PlanVerificationRequest, ReverifiedPlanHistory, VerifiedPlanBatch,
    VerifiedPlanContinuation, VerifiedPlanEntry,
};
pub use process::TrustedGit;
pub use recovery_pins::{RecoveryPin, RecoveryPurpose, RetainedPlanHistory};
pub use remote_heads::{
    EndpointHeadObservation, ExactRemoteHead, PlanHeadComparison, RemoteHeadAdvertisement,
    RemoteHeadComparison, compare_plan_remote_heads, compare_resolved_plan_remote_heads,
    parse_exact_remote_head, parse_remote_heads,
};
pub use signed_commit::{CommitVerificationRequest, VerifiedCommit};
pub use store::ManagedStore;
pub use verification_evidence::{
    NativeContinuationEvidence, NativeVerificationEvidence, NativeVerifierProfile,
};
