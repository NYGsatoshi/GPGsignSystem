use std::fmt;

/// Stable diagnostics which never contain a database path, SQL text, or caller data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorCode {
    InvalidInput,
    AlreadyExists,
    NotFound,
    Busy,
    UnsafePath,
    PermissionDenied,
    Io,
    Sqlite,
    UnsupportedSqlite,
    UnsupportedSchema,
    SchemaMismatch,
    UnsupportedState,
    CorruptState,
    AuditMismatch,
    CheckpointMismatch,
    StaleRevision,
    IdempotencyConflict,
    RevisionExhausted,
    RecoveryRequired,
    BudgetExceeded,
    ApprovalMismatch,
    ApprovalInactive,
    RevocationMismatch,
}

impl ErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidInput => "INVALID_INPUT",
            Self::AlreadyExists => "ALREADY_EXISTS",
            Self::NotFound => "NOT_FOUND",
            Self::Busy => "STATE_BUSY",
            Self::UnsafePath => "UNSAFE_PATH",
            Self::PermissionDenied => "PERMISSION_DENIED",
            Self::Io => "STATE_IO",
            Self::Sqlite => "SQLITE_ERROR",
            Self::UnsupportedSqlite => "UNSUPPORTED_SQLITE",
            Self::UnsupportedSchema => "UNSUPPORTED_SCHEMA",
            Self::SchemaMismatch => "SCHEMA_MISMATCH",
            Self::UnsupportedState => "UNSUPPORTED_STATE",
            Self::CorruptState => "CORRUPT_STATE",
            Self::AuditMismatch => "AUDIT_MISMATCH",
            Self::CheckpointMismatch => "CHECKPOINT_MISMATCH",
            Self::StaleRevision => "STALE_REVISION",
            Self::IdempotencyConflict => "IDEMPOTENCY_CONFLICT",
            Self::RevisionExhausted => "REVISION_EXHAUSTED",
            Self::RecoveryRequired => "STATE_RECOVERY_REQUIRED",
            Self::BudgetExceeded => "STATE_BUDGET_EXCEEDED",
            Self::ApprovalMismatch => "APPROVAL_MISMATCH",
            Self::ApprovalInactive => "APPROVAL_INACTIVE",
            Self::RevocationMismatch => "REVOCATION_MISMATCH",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateError(ErrorCode);

impl StateError {
    pub const fn code(self) -> ErrorCode {
        self.0
    }
}

impl From<ErrorCode> for StateError {
    fn from(value: ErrorCode) -> Self {
        Self(value)
    }
}

impl fmt::Display for StateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0.as_str())
    }
}

impl std::error::Error for StateError {}

impl From<std::io::Error> for StateError {
    fn from(value: std::io::Error) -> Self {
        match value.kind() {
            std::io::ErrorKind::AlreadyExists => ErrorCode::AlreadyExists,
            std::io::ErrorKind::NotFound => ErrorCode::NotFound,
            std::io::ErrorKind::PermissionDenied => ErrorCode::PermissionDenied,
            _ => ErrorCode::Io,
        }
        .into()
    }
}

impl From<rusqlite::Error> for StateError {
    fn from(value: rusqlite::Error) -> Self {
        match value.sqlite_error_code() {
            Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
                ErrorCode::Busy
            }
            Some(rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase) => {
                ErrorCode::CorruptState
            }
            Some(rusqlite::ErrorCode::TooBig) => ErrorCode::BudgetExceeded,
            _ => ErrorCode::Sqlite,
        }
        .into()
    }
}

pub type Result<T> = std::result::Result<T, StateError>;
