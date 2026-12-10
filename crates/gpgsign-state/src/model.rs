use std::fmt;

use gpgsign_domain::{
    AuditDigest, ConfigurationDigest, ContentDigest, IpcRequestDigest, MAX_SAFE_INTEGER,
    OperationId, RowVersion, UtcSeconds,
};

use crate::{ErrorCode, Result};

pub(crate) const GENESIS_HASH: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";

/// A bounded identifier supplied by the trusted daemon host. Construction does
/// not authenticate an OS actor or establish independent human consent.
#[derive(Clone, PartialEq, Eq)]
pub struct ActorId(String);

impl ActorId {
    pub fn new(value: &str) -> Result<Self> {
        if value.is_empty()
            || value.len() > 800
            || value.chars().count() > 200
            || value.contains('\0')
        {
            return Err(ErrorCode::InvalidInput.into());
        }
        Ok(Self(value.to_owned()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ActorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ActorId(..)")
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct PauseRequest {
    operation_id: OperationId,
    expected_revision: RowVersion,
    reason: String,
}

impl PauseRequest {
    pub fn new(
        operation_id: OperationId,
        expected_revision: RowVersion,
        reason: &str,
    ) -> Result<Self> {
        if reason.len() > 2048 || reason.chars().count() > 512 {
            return Err(ErrorCode::InvalidInput.into());
        }
        Ok(Self {
            operation_id,
            expected_revision,
            reason: reason.to_owned(),
        })
    }
    pub fn operation_id(&self) -> &OperationId {
        &self.operation_id
    }
    pub fn expected_revision(&self) -> RowVersion {
        self.expected_revision
    }
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

impl fmt::Debug for PauseRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PauseRequest(..)")
    }
}

/// A stored projection, never an execution or configuration-validation token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlSnapshot {
    pub(crate) state_revision: RowVersion,
    pub(crate) paused: bool,
    pub(crate) active_configuration_digest: Option<ConfigurationDigest>,
}

impl ControlSnapshot {
    pub fn state_revision(&self) -> RowVersion {
        self.state_revision
    }
    pub fn paused(&self) -> bool {
        self.paused
    }
    pub fn active_configuration_digest(&self) -> Option<&ConfigurationDigest> {
        self.active_configuration_digest.as_ref()
    }
}

/// The original semantic operation result, independent of IPC correlation IDs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MutationReceipt {
    pub(crate) operation_id: OperationId,
    pub(crate) state_revision: RowVersion,
    pub(crate) request_digest: IpcRequestDigest,
    pub(crate) canonical_response: Vec<u8>,
    pub(crate) created_at: UtcSeconds,
}

impl MutationReceipt {
    pub fn operation_id(&self) -> &OperationId {
        &self.operation_id
    }
    pub fn state_revision(&self) -> RowVersion {
        self.state_revision
    }
    pub fn request_digest(&self) -> &IpcRequestDigest {
        &self.request_digest
    }
    pub fn canonical_response(&self) -> &[u8] {
        &self.canonical_response
    }
    pub fn created_at(&self) -> UtcSeconds {
        self.created_at
    }
}

/// A caller-retained audit anchor. This value is not authenticated by its
/// constructor; the host must store it independently of the database.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditCheckpoint {
    pub(crate) sequence: u64,
    pub(crate) event_hash: AuditDigest,
}

impl AuditCheckpoint {
    pub fn new(sequence: u64, event_hash: AuditDigest) -> Result<Self> {
        if sequence > MAX_SAFE_INTEGER || (sequence == 0) != (event_hash.as_str() == GENESIS_HASH) {
            return Err(ErrorCode::InvalidInput.into());
        }
        Ok(Self {
            sequence,
            event_hash,
        })
    }
    pub fn genesis() -> Self {
        Self {
            sequence: 0,
            event_hash: AuditDigest::from_content(ContentDigest::from_sha256([0; 32])),
        }
    }
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    pub fn event_hash(&self) -> &AuditDigest {
        &self.event_hash
    }
}

/// Exact staged-catalog checkpoint retained independently by the trusted host.
/// This is a digest, not a signature, registration credential or approval.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagingCheckpoint(ContentDigest);

impl StagingCheckpoint {
    pub fn parse(value: &str) -> Result<Self> {
        ContentDigest::parse(value)
            .map(Self)
            .map_err(|_| ErrorCode::InvalidInput.into())
    }
    pub fn digest(&self) -> &ContentDigest {
        &self.0
    }
    pub(crate) fn from_content(value: ContentDigest) -> Self {
        Self(value)
    }
}

/// Settings read back from the actual writer connection, plus build identities.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeReport {
    pub(crate) storage_version: u32,
    pub(crate) staging_migration_digest: Option<ContentDigest>,
    pub(crate) mapping_migration_digest: Option<ContentDigest>,
    pub(crate) pin_migration_digest: Option<ContentDigest>,
    pub(crate) evidence_migration_digest: Option<ContentDigest>,
    pub(crate) intent_migration_digest: Option<ContentDigest>,
    pub(crate) revocation_migration_digest: Option<ContentDigest>,
    pub(crate) renewal_migration_digest: Option<ContentDigest>,
    pub(crate) sqlite_version: String,
    pub(crate) sqlite_source_id: String,
    pub(crate) migration_digest: ContentDigest,
    pub(crate) schema_digest: ContentDigest,
    pub(crate) foreign_keys: bool,
    pub(crate) recursive_triggers: bool,
    pub(crate) trusted_schema: bool,
    pub(crate) defensive: bool,
    pub(crate) writable_schema: bool,
    pub(crate) extension_loading: bool,
    pub(crate) journal_mode: String,
    pub(crate) synchronous: u32,
    pub(crate) busy_timeout_ms: u32,
}

impl RuntimeReport {
    pub fn storage_version(&self) -> u32 {
        self.storage_version
    }
    pub fn staging_migration_digest(&self) -> Option<&ContentDigest> {
        self.staging_migration_digest.as_ref()
    }
    pub fn mapping_migration_digest(&self) -> Option<&ContentDigest> {
        self.mapping_migration_digest.as_ref()
    }
    pub fn pin_migration_digest(&self) -> Option<&ContentDigest> {
        self.pin_migration_digest.as_ref()
    }
    pub fn evidence_migration_digest(&self) -> Option<&ContentDigest> {
        self.evidence_migration_digest.as_ref()
    }
    pub fn intent_migration_digest(&self) -> Option<&ContentDigest> {
        self.intent_migration_digest.as_ref()
    }
    pub fn revocation_migration_digest(&self) -> Option<&ContentDigest> {
        self.revocation_migration_digest.as_ref()
    }
    pub fn renewal_migration_digest(&self) -> Option<&ContentDigest> {
        self.renewal_migration_digest.as_ref()
    }
    pub fn sqlite_version(&self) -> &str {
        &self.sqlite_version
    }
    pub fn sqlite_source_id(&self) -> &str {
        &self.sqlite_source_id
    }
    pub fn migration_digest(&self) -> &ContentDigest {
        &self.migration_digest
    }
    pub fn schema_digest(&self) -> &ContentDigest {
        &self.schema_digest
    }
    pub fn foreign_keys(&self) -> bool {
        self.foreign_keys
    }
    pub fn recursive_triggers(&self) -> bool {
        self.recursive_triggers
    }
    pub fn trusted_schema(&self) -> bool {
        self.trusted_schema
    }
    pub fn defensive(&self) -> bool {
        self.defensive
    }
    pub fn writable_schema(&self) -> bool {
        self.writable_schema
    }
    pub fn extension_loading(&self) -> bool {
        self.extension_loading
    }
    pub fn journal_mode(&self) -> &str {
        &self.journal_mode
    }
    pub fn synchronous(&self) -> u32 {
        self.synchronous
    }
    pub fn busy_timeout_ms(&self) -> u32 {
        self.busy_timeout_ms
    }
}
