//! Daemon-owned SQLite state for a deliberately narrow, paused-only increment.
//!
//! The trusted host supplies a private local directory and authenticated actor
//! context. This library does not authenticate users, qualify Windows DACLs or
//! filesystem locality, authorize a signing operation, or implement live IPC.
//! CLI and GUI clients must not open the live state for writes.

mod approval;
mod audit;
mod checkpoint;
mod database;
mod error;
mod evidence_staging;
mod filesystem;
mod intent_staging;
mod mapping;
mod model;
mod pin_staging;
mod staging;

pub use approval::{
    ApprovalActorKind, ApprovalDecision, ApprovalGate, ApprovalProjection, ApprovalRecord,
    ApprovalRecordContext, ApprovalRevocation, IntentTarget, PlanRevocation, PublicationTarget,
    RevocationSnapshot,
};
pub use checkpoint::{
    AnchoredMappingStore, CheckpointHead, CheckpointPhase, MappingStateCheckpoint,
    PreparedMappingStore, TransactionCheckpoint,
};
pub use error::{ErrorCode, Result, StateError};
pub use evidence_staging::{
    EvidenceCatalogCheckpoint, StagedVerificationBatch, StagedVerifiedMapping,
};
pub use intent_staging::{
    InitialIntentCheckpoint, InitialRevocation, InitialRevocationCheckpoint, StagedInitialIntent,
    StagedInitialRevocations,
};
pub use mapping::{MappingCandidate, MappingCheckpoint, MappingRecipe, MappingReplayHistory};
pub use model::{
    ActorId, AuditCheckpoint, ControlSnapshot, MutationReceipt, PauseRequest, RuntimeReport,
    StagingCheckpoint,
};

pub use pin_staging::{
    PinOwnershipClaim, RecoveryPinCheckpoint, RecoveryPinClaim, RecoveryPinPurpose,
    expected_recovery_pin_claims,
};

pub const DATABASE_FILE_NAME: &str = "state.sqlite3";
pub const LOCK_FILE_NAME: &str = "instance.lock";

use database::StorageProfile;
use gpgsign_config::{ResolvedPolicy, ValidatedConfiguration, ValidatedResolutionContext};
use gpgsign_contracts::ValidatedSigningPlan;
use gpgsign_domain::{
    BindingId, ConfigurationDigest, OperationId, PlanId, PolicyRevisionId, UtcSeconds,
};
use rusqlite::{Connection, TransactionBehavior};
use std::{fmt, path::Path};

/// One instance owns its writer connection and the process-lifetime instance
/// lock. Fields intentionally drop the SQLite handle before the lock.
pub struct StateStore {
    connection: Connection,
    files: filesystem::Files,
    runtime: RuntimeReport,
    blocked: bool,
    profile: StorageProfile,
}

impl fmt::Debug for StateStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StateStore")
            .field("runtime", &self.runtime)
            .finish_non_exhaustive()
    }
}

impl StateStore {
    /// Create a new paused, unconfigured store. An existing database is never
    /// overwritten or repaired. Creation failure may retain a partial file for
    /// diagnosis; retry must not silently adopt it.
    pub fn create(root: impl AsRef<Path>) -> Result<Self> {
        Self::create_profile(root.as_ref(), StorageProfile::V1)
    }

    /// Explicitly create a new v2 staging store. Never upgrade an existing
    /// file. Stored documents grant no enrollment, approval or dispatch rights.
    pub fn create_staging(root: impl AsRef<Path>) -> Result<Self> {
        Self::create_profile(root.as_ref(), StorageProfile::StagingV2)
    }

    /// Fresh-only paused store for replay recipes. No existing file is upgraded.
    pub fn create_mapping_staging(root: impl AsRef<Path>) -> Result<Self> {
        Self::create_profile(root.as_ref(), StorageProfile::MappingStagingV3)
    }

    fn create_profile(root: &Path, profile: StorageProfile) -> Result<Self> {
        database::check_build()?;
        let files = filesystem::Files::create(root)?;
        let connection = database::open_writer(&files.database_path())?;
        database::initialize(&connection)?;
        if profile.has_staging() {
            database::initialize_staging(&connection)?;
        }
        if profile.has_mapping() {
            database::initialize_mapping(&connection)?;
        }
        if profile.has_pins() {
            database::initialize_pins(&connection)?;
        }
        if profile.has_evidence() {
            database::initialize_evidence(&connection)?;
        }
        if profile.has_intents() {
            database::initialize_intents(&connection)?;
        }
        if profile.has_revocations() {
            database::initialize_revocations(&connection)?;
        }
        if profile.has_renewals() {
            database::initialize_renewals(&connection)?;
        }
        let runtime = database::validate_database(&connection, profile)?;
        Self::check_catalogs(&connection, profile, None, None)?;
        audit::verify(&connection, Some(&AuditCheckpoint::genesis()))?;
        database::bound_writes(&connection)?;
        files.validate()?;
        Ok(Self {
            connection,
            files,
            runtime,
            blocked: false,
            profile,
        })
    }

    /// Verify an existing store through a configured read-only preflight before
    /// opening a writer. Unknown schema/state is refused without migration,
    /// journal-mode conversion, repair or downgrade. SQLite's WAL reader may
    /// still access/create shared-memory sidecars.
    ///
    /// `None` verifies internal consistency only. A nonzero checkpoint must be
    /// retained independently to detect loss/replacement of its audited prefix.
    pub fn open(root: impl AsRef<Path>, checkpoint: Option<&AuditCheckpoint>) -> Result<Self> {
        Self::open_profile(
            root.as_ref(),
            checkpoint,
            StorageProfile::V1,
            None,
            None,
            false,
        )
    }

    /// Explicit v2 open, with full staging reconstruction before writer admission.
    /// A v1 store is refused, never silently migrated.
    pub fn open_staging(
        root: impl AsRef<Path>,
        checkpoint: Option<&AuditCheckpoint>,
    ) -> Result<Self> {
        Self::open_profile(
            root.as_ref(),
            checkpoint,
            StorageProfile::StagingV2,
            None,
            None,
            false,
        )
    }

    /// Reopen only the exact independently checkpointed staging catalog.
    /// Append operations change the checkpoint; a stale anchor is rejected.
    pub fn open_staging_checked(
        root: impl AsRef<Path>,
        audit_checkpoint: Option<&AuditCheckpoint>,
        staging_checkpoint: &StagingCheckpoint,
    ) -> Result<Self> {
        Self::open_profile(
            root.as_ref(),
            audit_checkpoint,
            StorageProfile::StagingV2,
            Some(staging_checkpoint),
            None,
            false,
        )
    }

    /// Reopen v3 only against the independently retained combined checkpoint.
    /// Recomputed data is not authenticated or cryptographically verified.
    pub fn open_mapping_staging_checked(
        root: impl AsRef<Path>,
        audit_checkpoint: Option<&AuditCheckpoint>,
        checkpoint: &MappingCheckpoint,
    ) -> Result<Self> {
        Self::open_profile(
            root.as_ref(),
            audit_checkpoint,
            StorageProfile::MappingStagingV3,
            None,
            Some(checkpoint),
            false,
        )
    }

    /// Require the exact audit head as well as the exact mapping catalog.
    /// Unlike the legacy audit-prefix check, an unexpected later event fails.
    pub fn open_mapping_staging_exact(
        root: impl AsRef<Path>,
        checkpoint: &MappingStateCheckpoint,
    ) -> Result<Self> {
        if checkpoint.pins().is_some() {
            return Err(ErrorCode::UnsupportedSchema.into());
        }
        Self::open_profile(
            root.as_ref(),
            Some(checkpoint.audit()),
            StorageProfile::MappingStagingV3,
            None,
            Some(checkpoint.mapping()),
            true,
        )
    }

    fn check_catalogs(
        connection: &Connection,
        profile: StorageProfile,
        staging_checkpoint: Option<&StagingCheckpoint>,
        mapping_checkpoint: Option<&MappingCheckpoint>,
    ) -> Result<()> {
        if profile.has_staging() {
            let catalog = staging::load(connection)?;
            if staging_checkpoint.is_some_and(|expected| expected != &catalog.checkpoint) {
                return Err(ErrorCode::CheckpointMismatch.into());
            }
            if profile.has_mapping() {
                let mapped = mapping::load(connection, &catalog)?;
                if mapping_checkpoint.is_some_and(|expected| expected != &mapped.checkpoint) {
                    return Err(ErrorCode::CheckpointMismatch.into());
                }
                if profile.has_intents() {
                    intent_staging::load(connection, &catalog, &mapped, profile)?;
                }
                if profile.has_pins() {
                    let pins = pin_staging::load(connection, &mapped)?;
                    if profile.has_evidence() {
                        evidence_staging::load(connection, &mapped, &pins)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn open_profile(
        root: &Path,
        checkpoint: Option<&AuditCheckpoint>,
        profile: StorageProfile,
        staging_checkpoint: Option<&StagingCheckpoint>,
        mapping_checkpoint: Option<&MappingCheckpoint>,
        exact_audit: bool,
    ) -> Result<Self> {
        database::check_build()?;
        let files = filesystem::Files::open(root)?;
        {
            let reader = database::open_reader(&files.database_path())?;
            database::validate_database(&reader, profile)?;
            Self::check_catalogs(&reader, profile, staging_checkpoint, mapping_checkpoint)?;
            let head = audit::verify(&reader, checkpoint)?;
            if exact_audit && checkpoint != Some(&head) {
                return Err(ErrorCode::CheckpointMismatch.into());
            }
        }
        files.validate()?;
        let connection = database::open_writer(&files.database_path())?;
        let runtime = database::validate_database(&connection, profile)?;
        Self::check_catalogs(&connection, profile, staging_checkpoint, mapping_checkpoint)?;
        let head = audit::verify(&connection, checkpoint)?;
        if exact_audit && checkpoint != Some(&head) {
            return Err(ErrorCode::CheckpointMismatch.into());
        }
        database::bound_writes(&connection)?;
        files.validate()?;
        Ok(Self {
            connection,
            files,
            runtime,
            blocked: false,
            profile,
        })
    }

    pub fn runtime(&self) -> &RuntimeReport {
        &self.runtime
    }

    pub fn control(&self) -> Result<ControlSnapshot> {
        self.require_usable()?;
        self.files.validate()?;
        audit::verify(&self.connection, None)?;
        audit::control(&self.connection)
    }

    pub fn verify_audit(&self, checkpoint: Option<&AuditCheckpoint>) -> Result<AuditCheckpoint> {
        self.require_usable()?;
        self.files.validate()?;
        audit::verify(&self.connection, checkpoint)
    }

    pub fn receipt(
        &self,
        actor: &ActorId,
        operation_id: &OperationId,
    ) -> Result<Option<MutationReceipt>> {
        self.require_usable()?;
        self.files.validate()?;
        audit::verify(&self.connection, None)?;
        audit::receipt(&self.connection, actor, operation_id)
    }

    /// Atomically persist a global pause, one receipt and one audit event.
    /// Replays return the original semantic result before checking today's CAS.
    /// A fresh operation advances the revision even when already paused.
    pub fn pause(
        &mut self,
        actor: &ActorId,
        request: &PauseRequest,
        now: UtcSeconds,
    ) -> Result<MutationReceipt> {
        self.require_usable()?;
        self.files.validate()?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let outcome = (|| {
            if self.profile.has_staging() {
                database::validate_database(&transaction, self.profile)?;
                Self::check_catalogs(&transaction, self.profile, None, None)?;
            }
            Self::pause_operation(&transaction, actor, request, now)
        })();
        match outcome {
            Ok((receipt, true)) => {
                if transaction.commit().is_err() || !self.connection.is_autocommit() {
                    // COMMIT I/O failure can be ambiguous. Never reuse this
                    // handle or report an accepted receipt; close and reopen
                    // through full admission, then query the same operation ID.
                    self.blocked = true;
                    return Err(ErrorCode::RecoveryRequired.into());
                }
                Ok(receipt)
            }
            other => {
                if transaction.rollback().is_err() || !self.connection.is_autocommit() {
                    self.blocked = true;
                    return Err(ErrorCode::RecoveryRequired.into());
                }
                other.map(|(receipt, _)| receipt)
            }
        }
    }

    // Shared by ordinary pause and prepared-checkpoint transactions. The
    // caller owns an immediate transaction and validates the supported state.
    fn pause_operation(
        connection: &Connection,
        actor: &ActorId,
        request: &PauseRequest,
        now: UtcSeconds,
    ) -> Result<(MutationReceipt, bool)> {
        let head = audit::verify(connection, None)?;
        let request_digest = audit::request_digest(request)?;
        if let Some(receipt) = audit::receipt(connection, actor, request.operation_id())? {
            if receipt.request_digest != request_digest {
                return Err(ErrorCode::IdempotencyConflict.into());
            }
            return Ok((receipt, false));
        }
        let control = audit::control(connection)?;
        if control.state_revision != request.expected_revision() {
            return Err(ErrorCode::StaleRevision.into());
        }
        let revision = control
            .state_revision
            .next()
            .map_err(|_| ErrorCode::RevisionExhausted)?;
        if head.sequence() >= audit::MAX_AUDIT_EVENTS {
            return Err(ErrorCode::BudgetExceeded.into());
        }
        let receipt = audit::append_pause(
            connection,
            actor,
            request,
            now,
            revision,
            &head,
            request_digest,
        )?;
        Ok((receipt, true))
    }

    /// Store normalized configuration as inert, content-addressed data.
    /// Returns true for insertion, false for an exact replay.
    pub fn stage_configuration(
        &mut self,
        configuration: &ValidatedConfiguration,
        now: UtcSeconds,
    ) -> Result<bool> {
        self.stage_mutation(|connection| {
            staging::insert_configuration(connection, configuration, now)
        })
    }

    /// Resolve against the already staged configuration and retain the exact
    /// context plus derived digest. All supplied claims remain untrusted.
    pub fn stage_resolution(
        &mut self,
        context: &ValidatedResolutionContext,
        now: UtcSeconds,
    ) -> Result<bool> {
        self.stage_mutation(|connection| staging::insert_resolution(connection, context, now))
    }

    pub fn staged_configuration(
        &self,
        digest: &ConfigurationDigest,
    ) -> Result<Option<ValidatedConfiguration>> {
        Ok(self.read_staging()?.configurations.remove(digest))
    }

    pub fn staged_resolution(&self, revision: &PolicyRevisionId) -> Result<Option<ResolvedPolicy>> {
        Ok(self
            .read_staging()?
            .resolutions
            .into_iter()
            .find(|resolution| {
                resolution.context().document()["policy_revision_id"].as_str()
                    == Some(revision.as_str())
            }))
    }

    /// Compute the exact validated catalog checkpoint. The caller must retain
    /// it independently; deriving it again from a restored DB is not proof.
    pub fn staging_checkpoint(&self) -> Result<StagingCheckpoint> {
        Ok(self.read_staging()?.checkpoint)
    }

    /// Persist an exact untrusted recipe; identical replay is a no-op.
    /// No signature, approval, remote observation or durable mapping is issued.
    pub fn stage_mapping_recipe(
        &mut self,
        plan: &ValidatedSigningPlan,
        candidates: &[MappingCandidate],
        now: UtcSeconds,
    ) -> Result<bool> {
        self.require_mapping()?;
        self.stage_mutation(|connection| mapping::insert(connection, plan, candidates, now))
    }

    pub fn staged_mapping_recipe(&self, plan_id: &PlanId) -> Result<Option<MappingRecipe>> {
        Ok(self
            .read_mapping()?
            .records
            .into_iter()
            .find(|recipe| &recipe.plan().document().plan_id == plan_id))
    }

    /// Reconstruct the complete binding history from one checked catalog.
    /// The expected checkpoint must be retained independently. The owned
    /// result releases all database queries before native verification.
    pub fn mapping_replay_history(
        &self,
        binding: &BindingId,
        checkpoint: &MappingCheckpoint,
    ) -> Result<MappingReplayHistory> {
        self.require_mapping()?;
        database::validate_database(&self.connection, self.profile)?;
        audit::verify(&self.connection, None)?;
        let staged = staging::load(&self.connection)?;
        let catalog = mapping::load(&self.connection, &staged)?;
        if self.profile.has_pins() {
            let pins = pin_staging::load(&self.connection, &catalog)?;
            if self.profile.has_evidence() {
                evidence_staging::load(&self.connection, &catalog, &pins)?;
            }
        }
        mapping::history(catalog, staged, binding, checkpoint)
    }

    /// Keep this independently. It covers the entire v2 and v3 catalog.
    pub fn mapping_checkpoint(&self) -> Result<MappingCheckpoint> {
        Ok(self.read_mapping()?.checkpoint)
    }

    /// Read the paired catalog and audit head from one SQLite read transaction.
    /// These bytes alone do not authenticate a restored database.
    pub fn mapping_state_checkpoint(&self) -> Result<MappingStateCheckpoint> {
        self.require_mapping()?;
        let transaction = self.connection.unchecked_transaction()?;
        let checkpoint = Self::read_mapping_state(&transaction, self.profile)?;
        transaction.rollback()?;
        Ok(checkpoint)
    }

    fn read_mapping_state(
        connection: &Connection,
        profile: StorageProfile,
    ) -> Result<MappingStateCheckpoint> {
        if !profile.has_mapping() {
            return Err(ErrorCode::UnsupportedSchema.into());
        }
        database::validate_database(connection, profile)?;
        let audit = audit::verify(connection, None)?;
        let staged = staging::load(connection)?;
        let mapped = mapping::load(connection, &staged)?;
        let (pins, evidence) = if profile.has_pins() {
            let pins = pin_staging::load(connection, &mapped)?;
            let evidence = if profile.has_evidence() {
                Some(evidence_staging::load(connection, &mapped, &pins)?.checkpoint)
            } else {
                None
            };
            (Some(pins.checkpoint), evidence)
        } else {
            (None, None)
        };
        let (intents, revocations) = if profile.has_intents() {
            let catalog =
                intent_staging::load(connection, &staged, &mapped, profile)?;
            (Some(catalog.checkpoint), catalog.revocation_checkpoint)
        } else {
            (None, None)
        };
        Ok(MappingStateCheckpoint::new(audit, mapped.checkpoint)
            .with_pins(pins)
            .with_evidence(evidence)
            .with_intents(intents)
            .with_revocations(revocations)
            .with_renewals(profile.has_renewals()))
    }

    /// All persisted non-authorizing pin claims in one checked v4 catalog.
    pub fn staged_pin_ownership(&self) -> Result<Vec<PinOwnershipClaim>> {
        self.require_mapping()?;
        if !self.profile.has_pins() {
            return Err(ErrorCode::UnsupportedSchema.into());
        }
        database::validate_database(&self.connection, self.profile)?;
        audit::verify(&self.connection, None)?;
        let staged = staging::load(&self.connection)?;
        let mapped = mapping::load(&self.connection, &staged)?;
        let pins = pin_staging::load(&self.connection, &mapped)?;
        if self.profile.has_evidence() {
            evidence_staging::load(&self.connection, &mapped, &pins)?;
        }
        if self.profile.has_intents() {
            intent_staging::load(
                &self.connection,
                &staged,
                &mapped,
                self.profile,
            )?;
        }
        Ok(pins.records)
    }

    /// Structurally revalidated historical aggregate claims. Actual current
    /// signatures, pins, trusted time and live authority are not implied.
    pub fn staged_verification_batches(&self) -> Result<Vec<StagedVerificationBatch>> {
        self.require_mapping()?;
        if !self.profile.has_evidence() {
            return Err(ErrorCode::UnsupportedSchema.into());
        }
        let transaction = self.connection.unchecked_transaction()?;
        database::validate_database(&transaction, self.profile)?;
        audit::verify(&transaction, None)?;
        let staged = staging::load(&transaction)?;
        let mapped = mapping::load(&transaction, &staged)?;
        let pins = pin_staging::load(&transaction, &mapped)?;
        let catalog = evidence_staging::load(&transaction, &mapped, &pins)?;
        if self.profile.has_intents() {
            intent_staging::load(
                &transaction,
                &staged,
                &mapped,
                self.profile,
            )?;
        }
        transaction.rollback()?;
        Ok(catalog.records)
    }

    /// Retained, structurally checked initial signing proposals, not permissions.
    pub fn staged_initial_intents(&self) -> Result<Vec<StagedInitialIntent>> {
        self.require_mapping()?;
        if !self.profile.has_intents() {
            return Err(ErrorCode::UnsupportedSchema.into());
        }
        let transaction = self.connection.unchecked_transaction()?;
        database::validate_database(&transaction, self.profile)?;
        audit::verify(&transaction, None)?;
        let staged = staging::load(&transaction)?;
        let mapped = mapping::load(&transaction, &staged)?;
        let pins = pin_staging::load(&transaction, &mapped)?;
        evidence_staging::load(&transaction, &mapped, &pins)?;
        let catalog = intent_staging::load(
            &transaction,
            &staged,
            &mapped,
            self.profile,
        )?;
        transaction.rollback()?;
        Ok(catalog.records)
    }

    fn require_mapping(&self) -> Result<()> {
        self.require_staging()?;
        if !self.profile.has_mapping() {
            return Err(ErrorCode::UnsupportedSchema.into());
        }
        Ok(())
    }

    fn read_mapping(&self) -> Result<mapping::Catalog> {
        self.require_mapping()?;
        database::validate_database(&self.connection, self.profile)?;
        audit::verify(&self.connection, None)?;
        let staged = staging::load(&self.connection)?;
        let mapped = mapping::load(&self.connection, &staged)?;
        if self.profile.has_pins() {
            let pins = pin_staging::load(&self.connection, &mapped)?;
            if self.profile.has_evidence() {
                evidence_staging::load(&self.connection, &mapped, &pins)?;
            }
        }
        if self.profile.has_intents() {
            intent_staging::load(
                &self.connection,
                &staged,
                &mapped,
                self.profile,
            )?;
        }
        Ok(mapped)
    }

    fn require_staging(&self) -> Result<()> {
        self.require_usable()?;
        if !self.profile.has_staging() {
            return Err(ErrorCode::UnsupportedSchema.into());
        }
        self.files.validate()?;
        Ok(())
    }

    fn read_staging(&self) -> Result<staging::Catalog> {
        self.require_staging()?;
        database::validate_database(&self.connection, self.profile)?;
        audit::verify(&self.connection, None)?;
        let staged = staging::load(&self.connection)?;
        if self.profile.has_mapping() {
            let mapped = mapping::load(&self.connection, &staged)?;
            if self.profile.has_intents() {
                intent_staging::load(
                    &self.connection,
                    &staged,
                    &mapped,
                    self.profile,
                )?;
            }
            if self.profile.has_pins() {
                let pins = pin_staging::load(&self.connection, &mapped)?;
                if self.profile.has_evidence() {
                    evidence_staging::load(&self.connection, &mapped, &pins)?;
                }
            }
        }
        Ok(staged)
    }

    fn stage_mutation(
        &mut self,
        operation: impl FnOnce(&Connection) -> Result<bool>,
    ) -> Result<bool> {
        self.require_staging()?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let outcome = (|| {
            database::validate_database(&transaction, self.profile)?;
            audit::verify(&transaction, None)?;
            Self::check_catalogs(&transaction, self.profile, None, None)?;
            let changed = operation(&transaction)?;
            Self::check_catalogs(&transaction, self.profile, None, None)?;
            Ok(changed)
        })();
        if matches!(outcome, Ok(true)) {
            if transaction.commit().is_err() || !self.connection.is_autocommit() {
                self.blocked = true;
                return Err(ErrorCode::RecoveryRequired.into());
            }
        } else if transaction.rollback().is_err() || !self.connection.is_autocommit() {
            self.blocked = true;
            return Err(ErrorCode::RecoveryRequired.into());
        }
        outcome
    }

    fn require_usable(&self) -> Result<()> {
        if self.blocked || !self.connection.is_autocommit() {
            return Err(ErrorCode::RecoveryRequired.into());
        }
        Ok(())
    }
}
