use std::fmt;

/// Bounded diagnostics: subprocess output and filesystem paths are never error text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GitError {
    InvalidInput,
    Io,
    UntrustedExecutable,
    ExecutableChanged,
    Permission,
    StoreExists,
    InvalidStore,
    InvalidConfig,
    ForbiddenRepositoryState,
    StoreBusy,
    UnsupportedObjectFormat,
    UnsupportedAdapter,
    Timeout,
    OutputLimit,
    ProcessFailed,
    MissingObject,
    WrongObjectType,
    InvalidObject,
    InvalidRef,
    SymbolicRef,
    MissingRef,
    RecoveryPinMissing,
    RecoveryPinMismatch,
    HistoryNotLinear,
    BaseNotAncestor,
    NoChanges,
    InvalidSelection,
    BudgetExceeded,
    SourceChanged,
    CommitMetadataMismatch,
    PlanPolicyMismatch,
    PlanWindowInvalid,
    VerificationEvidenceMismatch,
    KeyAssessmentInvalid,
    KeyRevoked,
    OpenPgpInvalidArmor,
    OpenPgpInvalidPacket,
    OpenPgpProfileMismatch,
    OpenPgpSignatureRejected,
    OpenPgpStatusInvalid,
}

impl GitError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidInput => "GIT_INVALID_INPUT",
            Self::Io => "GIT_IO",
            Self::UntrustedExecutable => "GIT_UNTRUSTED_EXECUTABLE",
            Self::ExecutableChanged => "GIT_EXECUTABLE_CHANGED",
            Self::Permission => "GIT_PERMISSION",
            Self::StoreExists => "GIT_STORE_EXISTS",
            Self::InvalidStore => "GIT_INVALID_STORE",
            Self::InvalidConfig => "GIT_INVALID_CONFIG",
            Self::ForbiddenRepositoryState => "GIT_FORBIDDEN_REPOSITORY_STATE",
            Self::StoreBusy => "GIT_STORE_BUSY",
            Self::UnsupportedObjectFormat => "GIT_OBJECT_FORMAT_UNSUPPORTED",
            Self::UnsupportedAdapter => "GIT_ADAPTER_UNSUPPORTED",
            Self::Timeout => "GIT_TIMEOUT",
            Self::OutputLimit => "GIT_OUTPUT_LIMIT",
            Self::ProcessFailed => "GIT_PROCESS_FAILED",
            Self::MissingObject => "GIT_OBJECT_MISSING",
            Self::WrongObjectType => "GIT_OBJECT_TYPE_MISMATCH",
            Self::InvalidObject => "GIT_OBJECT_INVALID",
            Self::InvalidRef => "GIT_REF_INVALID",
            Self::SymbolicRef => "GIT_SYMBOLIC_REF",
            Self::MissingRef => "GIT_REF_MISSING",
            Self::RecoveryPinMissing => "GIT_RECOVERY_PIN_MISSING",
            Self::RecoveryPinMismatch => "GIT_RECOVERY_PIN_MISMATCH",
            Self::HistoryNotLinear => "GIT_HISTORY_NOT_LINEAR",
            Self::BaseNotAncestor => "GIT_BASE_NOT_ANCESTOR",
            Self::NoChanges => "GIT_NO_CHANGES",
            Self::InvalidSelection => "GIT_SELECTION_INVALID",
            Self::BudgetExceeded => "GIT_BUDGET_EXCEEDED",
            Self::SourceChanged => "GIT_SOURCE_CHANGED",
            Self::CommitMetadataMismatch => "GIT_COMMIT_METADATA_MISMATCH",
            Self::PlanPolicyMismatch => "GIT_PLAN_POLICY_MISMATCH",
            Self::PlanWindowInvalid => "GIT_PLAN_WINDOW_INVALID",
            Self::VerificationEvidenceMismatch => "GIT_VERIFICATION_EVIDENCE_MISMATCH",
            Self::KeyAssessmentInvalid => "GIT_KEY_ASSESSMENT_INVALID",
            Self::KeyRevoked => "GIT_KEY_REVOKED",
            Self::OpenPgpInvalidArmor => "OPENPGP_INVALID_ARMOR",
            Self::OpenPgpInvalidPacket => "OPENPGP_INVALID_PACKET",
            Self::OpenPgpProfileMismatch => "OPENPGP_PROFILE_MISMATCH",
            Self::OpenPgpSignatureRejected => "OPENPGP_SIGNATURE_REJECTED",
            Self::OpenPgpStatusInvalid => "OPENPGP_STATUS_INVALID",
        }
    }
}

impl fmt::Display for GitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for GitError {}

impl From<std::io::Error> for GitError {
    fn from(_: std::io::Error) -> Self {
        Self::Io
    }
}

pub type Result<T> = std::result::Result<T, GitError>;
