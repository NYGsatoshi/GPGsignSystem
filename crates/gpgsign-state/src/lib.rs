//! Daemon-owned SQLite state for a deliberately narrow, paused-only increment.
//!
//! The trusted host supplies a private local directory and authenticated actor
//! context. This library does not authenticate users, qualify Windows DACLs or
//! filesystem locality, authorize a signing operation, or implement live IPC.
//! CLI and GUI clients must not open the live state for writes.

mod audit;
mod database;
mod error;
mod filesystem;
mod model;

pub use error::{ErrorCode, Result, StateError};
pub use model::{
    ActorId, AuditCheckpoint, ControlSnapshot, MutationReceipt, PauseRequest, RuntimeReport,
};

pub const DATABASE_FILE_NAME: &str = "state.sqlite3";
pub const LOCK_FILE_NAME: &str = "instance.lock";

use gpgsign_domain::{OperationId, UtcSeconds};
use rusqlite::{Connection, TransactionBehavior};
use std::{fmt, path::Path};

/// One instance owns its writer connection and the process-lifetime instance
/// lock. Fields intentionally drop the SQLite handle before the lock.
pub struct StateStore {
    connection: Connection,
    files: filesystem::Files,
    runtime: RuntimeReport,
    blocked: bool,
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
        database::check_build()?;
        let files = filesystem::Files::create(root.as_ref())?;
        let connection = database::open_writer(&files.database_path())?;
        database::initialize(&connection)?;
        let runtime = database::validate_database(&connection)?;
        audit::verify(&connection, Some(&AuditCheckpoint::genesis()))?;
        database::bound_writes(&connection)?;
        files.validate()?;
        Ok(Self {
            connection,
            files,
            runtime,
            blocked: false,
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
        database::check_build()?;
        let files = filesystem::Files::open(root.as_ref())?;
        {
            let reader = database::open_reader(&files.database_path())?;
            database::validate_database(&reader)?;
            audit::verify(&reader, checkpoint)?;
        }
        files.validate()?;
        let connection = database::open_writer(&files.database_path())?;
        let runtime = database::validate_database(&connection)?;
        audit::verify(&connection, checkpoint)?;
        database::bound_writes(&connection)?;
        files.validate()?;
        Ok(Self {
            connection,
            files,
            runtime,
            blocked: false,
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
            let head = audit::verify(&transaction, None)?;
            let request_digest = audit::request_digest(request)?;
            if let Some(receipt) = audit::receipt(&transaction, actor, request.operation_id())? {
                if receipt.request_digest != request_digest {
                    return Err(ErrorCode::IdempotencyConflict.into());
                }
                return Ok((receipt, false));
            }
            let control = audit::control(&transaction)?;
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
                &transaction,
                actor,
                request,
                now,
                revision,
                &head,
                request_digest,
            )?;
            Ok((receipt, true))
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

    fn require_usable(&self) -> Result<()> {
        if self.blocked || !self.connection.is_autocommit() {
            return Err(ErrorCode::RecoveryRequired.into());
        }
        Ok(())
    }
}
