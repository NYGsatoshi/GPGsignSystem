//! Fresh-only prepared checkpoint journal for paused SQLite mutations.
//! Only exact precomputed old/new states are recoverable. No signing,
//! publishing, live intent ownership, or arbitrary repair is permitted.

use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use gpgsign_config::{ValidatedConfiguration, ValidatedResolutionContext};
use gpgsign_contracts::{ValidatedOperationIntent, ValidatedSigningPlan};
use gpgsign_domain::{AuditDigest, BindingId, ContentDigest, PlanId, UtcSeconds, UuidId};
use rusqlite::{Connection, TransactionBehavior};
use sha2::{Digest, Sha256};

use crate::{
    ActorId, ApprovalRecord, AuditCheckpoint, ErrorCode, EvidenceCatalogCheckpoint,
    InitialIntentCheckpoint, InitialRevocation, InitialRevocationCheckpoint, LOCK_FILE_NAME,
    MappingCandidate, MappingCheckpoint, MappingStateCheckpoint, MutationReceipt, PauseRequest,
    RecoveryPinCheckpoint, RecoveryPinClaim, Result, StateStore, database,
    database::StorageProfile, evidence_staging, filesystem, intent_staging, mapping, pin_staging,
    staging,
};

use super::{
    MAX_RECORD_BYTES, absent, candidate_root, check_journal_lock, check_state_transition, separate,
    sync_directory, zero,
};

// Genesis plus 2047 two-record attempts. Always reserve the result slot.
const MAX_TX_RECORDS: u64 = 4095;
const MARKER: &str = "GPGsignSystem prepared checkpoint journal v1";
const PIN_MARKER: &str = "GPGsignSystem prepared checkpoint journal v2";
const EVIDENCE_MARKER: &str = "GPGsignSystem prepared checkpoint journal v3";
const INTENT_MARKER: &str = "GPGsignSystem prepared checkpoint journal v4";
const REVOCATION_MARKER: &str = "GPGsignSystem prepared checkpoint journal v5";
const RENEWAL_MARKER: &str = "GPGsignSystem prepared checkpoint journal v6";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CheckpointPhase {
    Genesis,
    Prepared,
    Committed,
    Aborted,
}

impl CheckpointPhase {
    fn as_str(self) -> &'static str {
        match self {
            Self::Genesis => "genesis",
            Self::Prepared => "prepared",
            Self::Committed => "committed",
            Self::Aborted => "aborted",
        }
    }

    fn parse(value: &str) -> Result<Self> {
        match value {
            "genesis" => Ok(Self::Genesis),
            "prepared" => Ok(Self::Prepared),
            "committed" => Ok(Self::Committed),
            "aborted" => Ok(Self::Aborted),
            _ => Err(ErrorCode::CorruptState.into()),
        }
    }
}

/// One immutable journal record. Only a settled head can be returned by an
/// admitted store. Its digest is not an authorization or signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransactionCheckpoint {
    id: UuidId,
    sequence: u64,
    previous: ContentDigest,
    phase: CheckpointPhase,
    state: MappingStateCheckpoint,
    digest: ContentDigest,
}

impl TransactionCheckpoint {
    pub fn id(&self) -> &UuidId {
        &self.id
    }

    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    pub fn phase(&self) -> CheckpointPhase {
        self.phase
    }

    pub fn state(&self) -> &MappingStateCheckpoint {
        &self.state
    }

    pub fn digest(&self) -> &ContentDigest {
        &self.digest
    }

    fn new(
        id: &UuidId,
        sequence: u64,
        previous: ContentDigest,
        phase: CheckpointPhase,
        state: MappingStateCheckpoint,
    ) -> Self {
        let mut record = Self {
            id: id.clone(),
            sequence,
            previous,
            phase,
            state,
            digest: zero(),
        };
        let mut hash = Sha256::new();
        if record.state.has_renewals() {
            hash.update(b"GPGsignSystem\0prepared-checkpoint\0v6\0");
        } else if record.state.revocations().is_some() {
            hash.update(b"GPGsignSystem\0prepared-checkpoint\0v5\0");
        } else if record.state.intents().is_some() {
            hash.update(b"GPGsignSystem\0prepared-checkpoint\0v4\0");
        } else if record.state.evidence().is_some() {
            hash.update(b"GPGsignSystem\0prepared-checkpoint\0v3\0");
        } else if record.state.pins().is_some() {
            hash.update(b"GPGsignSystem\0prepared-checkpoint\0v2\0");
        } else {
            hash.update(b"GPGsignSystem\0prepared-checkpoint\0v1\0");
        }
        hash.update(record.payload().as_bytes());
        record.digest = ContentDigest::from_sha256(hash.finalize().into());
        record
    }

    fn payload(&self) -> String {
        let marker = if self.state.has_renewals() {
            RENEWAL_MARKER
        } else if self.state.revocations().is_some() {
            REVOCATION_MARKER
        } else if self.state.intents().is_some() {
            INTENT_MARKER
        } else if self.state.evidence().is_some() {
            EVIDENCE_MARKER
        } else if self.state.pins().is_some() {
            PIN_MARKER
        } else {
            MARKER
        };
        let mut payload = format!(
            "{marker}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
            self.id,
            self.sequence,
            self.previous,
            self.phase.as_str(),
            self.state.audit().sequence(),
            self.state.audit().event_hash(),
            self.state.mapping().digest(),
        );
        if let Some(pins) = self.state.pins() {
            payload.push_str(pins.digest().as_str());
            payload.push('\n');
        }
        if let Some(evidence) = self.state.evidence() {
            payload.push_str(evidence.digest().as_str());
            payload.push('\n');
        }
        if let Some(intents) = self.state.intents() {
            payload.push_str(intents.digest().as_str());
            payload.push('\n');
        }
        if let Some(revocations) = self.state.revocations() {
            payload.push_str(revocations.digest().as_str());
            payload.push('\n');
        }
        payload
    }

    fn bytes(&self) -> Vec<u8> {
        format!("{}{}\n", self.payload(), self.digest).into_bytes()
    }

    fn parse(bytes: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(bytes).map_err(|_| ErrorCode::CorruptState)?;
        let mut fields = text.split_terminator('\n');
        let mut field = || fields.next().ok_or(ErrorCode::CorruptState);
        let (has_pins, has_evidence, has_intents, has_revocations, has_renewals) = match field()? {
            MARKER => (false, false, false, false, false),
            PIN_MARKER => (true, false, false, false, false),
            EVIDENCE_MARKER => (true, true, false, false, false),
            INTENT_MARKER => (true, true, true, false, false),
            REVOCATION_MARKER => (true, true, true, true, false),
            RENEWAL_MARKER => (true, true, true, true, true),
            _ => return Err(ErrorCode::CorruptState.into()),
        };
        let id = UuidId::parse(field()?).map_err(|_| ErrorCode::CorruptState)?;
        let sequence = field()?.parse().map_err(|_| ErrorCode::CorruptState)?;
        let previous = ContentDigest::parse(field()?).map_err(|_| ErrorCode::CorruptState)?;
        let phase = CheckpointPhase::parse(field()?)?;
        let audit_sequence = field()?.parse().map_err(|_| ErrorCode::CorruptState)?;
        let audit_digest = AuditDigest::parse(field()?).map_err(|_| ErrorCode::CorruptState)?;
        let audit = AuditCheckpoint::new(audit_sequence, audit_digest)
            .map_err(|_| ErrorCode::CorruptState)?;
        let mapping = MappingCheckpoint::parse(field()?).map_err(|_| ErrorCode::CorruptState)?;
        let pins = if has_pins {
            Some(RecoveryPinCheckpoint::parse(field()?).map_err(|_| ErrorCode::CorruptState)?)
        } else {
            None
        };
        let evidence = if has_evidence {
            Some(EvidenceCatalogCheckpoint::parse(field()?).map_err(|_| ErrorCode::CorruptState)?)
        } else {
            None
        };
        let intents = if has_intents {
            Some(InitialIntentCheckpoint::parse(field()?).map_err(|_| ErrorCode::CorruptState)?)
        } else {
            None
        };
        let revocations = if has_revocations {
            Some(
                InitialRevocationCheckpoint::parse(field()?)
                    .map_err(|_| ErrorCode::CorruptState)?,
            )
        } else {
            None
        };
        let record = Self::new(
            &id,
            sequence,
            previous,
            phase,
            MappingStateCheckpoint::new(audit, mapping)
                .with_pins(pins)
                .with_evidence(evidence)
                .with_intents(intents)
                .with_revocations(revocations)
                .with_renewals(has_renewals),
        );
        // Re-encode the complete payload AND checksum; no trailing or
        // alternate representations can be admitted.
        if record.bytes() != bytes {
            return Err(ErrorCode::CorruptState.into());
        }
        Ok(record)
    }
}

fn name(sequence: u64) -> String {
    format!("{sequence:08}.tx-checkpoint")
}

fn validate_next(records: &[TransactionCheckpoint], next: &TransactionCheckpoint) -> Result<()> {
    if next.sequence == 0 || next.sequence > MAX_TX_RECORDS {
        return Err(ErrorCode::BudgetExceeded.into());
    }
    let Some(last) = records.last() else {
        if next.sequence != 1
            || next.phase != CheckpointPhase::Genesis
            || next.previous != zero()
            || next.state.audit() != &AuditCheckpoint::genesis()
        {
            return Err(ErrorCode::CorruptState.into());
        }
        return Ok(());
    };
    if next.id != last.id || next.sequence != last.sequence + 1 || next.previous != last.digest {
        return Err(ErrorCode::CorruptState.into());
    }
    match (last.phase, next.phase) {
        (CheckpointPhase::Prepared, CheckpointPhase::Committed) => {
            if next.state != last.state {
                return Err(ErrorCode::CorruptState.into());
            }
        }
        (CheckpointPhase::Prepared, CheckpointPhase::Aborted) => {
            let before = records
                .get(records.len() - 2)
                .ok_or(ErrorCode::CorruptState)?;
            if next.state != before.state {
                return Err(ErrorCode::CorruptState.into());
            }
        }
        (
            CheckpointPhase::Genesis | CheckpointPhase::Committed | CheckpointPhase::Aborted,
            CheckpointPhase::Prepared,
        ) => {
            if next.sequence >= MAX_TX_RECORDS {
                return Err(ErrorCode::BudgetExceeded.into());
            }
            check_state_transition(&last.state, &next.state)?;
        }
        _ => return Err(ErrorCode::CorruptState.into()),
    }
    Ok(())
}

struct TransactionJournal {
    root: PathBuf,
    lock: filesystem::InstanceLock,
    records: Vec<TransactionCheckpoint>,
}

impl TransactionJournal {
    fn create(root: &Path, id: &UuidId, state: MappingStateCheckpoint) -> Result<Self> {
        #[cfg(unix)]
        let mut builder = fs::DirBuilder::new();
        #[cfg(not(unix))]
        let builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(root)?;
        filesystem::check_private_dir(root)?;
        let root = fs::canonicalize(root)?;
        sync_directory(root.parent().ok_or(ErrorCode::UnsafePath)?)?;
        let lock = filesystem::open_lock(&root, true)?;
        lock.sync_all()?;
        let genesis = TransactionCheckpoint::new(id, 1, zero(), CheckpointPhase::Genesis, state);
        validate_next(&[], &genesis)?;
        let journal = Self {
            root,
            lock,
            records: vec![genesis],
        };
        journal.write(journal.last())?;
        journal.check()?;
        Ok(journal)
    }

    fn open(root: &Path, id: &UuidId) -> Result<Self> {
        filesystem::check_ancestors(root)?;
        filesystem::check_private_dir(root)?;
        let root = fs::canonicalize(root)?;
        let lock = filesystem::open_lock(&root, false)?;
        let records = Self::read(&root, &lock, id)?;
        Ok(Self {
            root,
            lock,
            records,
        })
    }

    fn read(
        root: &Path,
        lock: &filesystem::InstanceLock,
        id: &UuidId,
    ) -> Result<Vec<TransactionCheckpoint>> {
        check_journal_lock(root, lock)?;
        let mut sequences = BTreeSet::new();
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            if entry.file_name() == LOCK_FILE_NAME {
                continue;
            }
            let filename = entry.file_name();
            let filename = filename.to_str().ok_or(ErrorCode::UnsafePath)?;
            let sequence: u64 = filename
                .strip_suffix(".tx-checkpoint")
                .ok_or(ErrorCode::UnsafePath)?
                .parse()
                .map_err(|_| ErrorCode::CorruptState)?;
            if sequence == 0 || sequence > MAX_TX_RECORDS || name(sequence) != filename {
                return Err(ErrorCode::CorruptState.into());
            }
            if !sequences.insert(sequence) || sequences.len() as u64 > MAX_TX_RECORDS {
                return Err(ErrorCode::BudgetExceeded.into());
            }
        }
        let mut records = Vec::new();
        for sequence in sequences {
            let path = root.join(name(sequence));
            filesystem::check_file_metadata(&fs::symlink_metadata(&path)?, MAX_RECORD_BYTES)?;
            let mut bytes = Vec::new();
            File::open(path)?
                .take(MAX_RECORD_BYTES + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 > MAX_RECORD_BYTES {
                return Err(ErrorCode::BudgetExceeded.into());
            }
            let record = TransactionCheckpoint::parse(&bytes)?;
            if record.id() != id || record.sequence() != sequence {
                return Err(ErrorCode::CheckpointMismatch.into());
            }
            validate_next(&records, &record)?;
            records.push(record);
        }
        if records.is_empty() {
            return Err(ErrorCode::RecoveryRequired.into());
        }
        Ok(records)
    }

    fn last(&self) -> &TransactionCheckpoint {
        self.records.last().expect("validated journal genesis")
    }

    fn pending(&self) -> bool {
        self.last().phase == CheckpointPhase::Prepared
    }

    fn check(&self) -> Result<()> {
        if Self::read(&self.root, &self.lock, self.last().id())? != self.records {
            return Err(ErrorCode::CheckpointMismatch.into());
        }
        Ok(())
    }

    fn write(&self, record: &TransactionCheckpoint) -> Result<()> {
        let mut file = filesystem::private_new_file(&self.root.join(name(record.sequence)))?;
        file.write_all(&record.bytes())?;
        file.sync_all()?;
        sync_directory(&self.root)?;
        Ok(())
    }

    fn append(&mut self, phase: CheckpointPhase, state: MappingStateCheckpoint) -> Result<()> {
        self.check()?;
        let last = self.last();
        let next = TransactionCheckpoint::new(
            last.id(),
            last.sequence + 1,
            last.digest.clone(),
            phase,
            state,
        );
        validate_next(&self.records, &next)?;
        self.write(&next)?;
        self.records.push(next);
        self.check()?;
        Ok(())
    }

    fn require_slots(&self) -> Result<()> {
        if self.pending() {
            return Err(ErrorCode::RecoveryRequired.into());
        }
        if self.last().sequence + 2 > MAX_TX_RECORDS {
            return Err(ErrorCode::BudgetExceeded.into());
        }
        Ok(())
    }

    // Never choose a state from the database and construct a new intent.
    // The complete prepared target has already been persisted independently.
    fn settle(&mut self, actual: MappingStateCheckpoint) -> Result<CheckpointPhase> {
        if !self.pending() {
            return Err(ErrorCode::RecoveryRequired.into());
        }
        let before = &self.records[self.records.len() - 2].state;
        let phase = if actual == self.last().state {
            CheckpointPhase::Committed
        } else if &actual == before {
            CheckpointPhase::Aborted
        } else {
            return Err(ErrorCode::CheckpointMismatch.into());
        };
        self.append(phase, actual)?;
        Ok(phase)
    }
}

impl StateStore {
    // One instance lock spans both preflight and writer admission. The
    // read-only snapshot must match one of the two independently journaled
    // states, and the writer must match the SAME selected snapshot.
    fn open_prepared_mapping(
        root: &Path,
        before: &MappingStateCheckpoint,
        after: Option<&MappingStateCheckpoint>,
        profile: StorageProfile,
    ) -> Result<(Self, MappingStateCheckpoint)> {
        database::check_build()?;
        let files = filesystem::Files::open(root)?;
        let observed = {
            let reader = database::open_reader(&files.database_path())?;
            let transaction = reader.unchecked_transaction()?;
            let observed = Self::read_mapping_state(&transaction, profile)?;
            if &observed != before && after != Some(&observed) {
                return Err(ErrorCode::CheckpointMismatch.into());
            }
            transaction.rollback()?;
            observed
        };
        files.validate()?;
        let connection = database::open_writer(&files.database_path())?;
        let runtime = database::validate_database(&connection, profile)?;
        {
            let transaction = connection.unchecked_transaction()?;
            if Self::read_mapping_state(&transaction, profile)? != observed {
                return Err(ErrorCode::CheckpointMismatch.into());
            }
            transaction.rollback()?;
        }
        database::bound_writes(&connection)?;
        files.validate()?;
        Ok((
            Self {
                connection,
                files,
                runtime,
                blocked: false,
                profile,
            },
            observed,
        ))
    }
}

fn existing_roots(state: &Path, journal: &Path) -> Result<(PathBuf, PathBuf)> {
    let state = candidate_root(state)?;
    let journal = candidate_root(journal)?;
    filesystem::check_ancestors(&state)?;
    filesystem::check_ancestors(&journal)?;
    let state = fs::canonicalize(state)?;
    let journal = fs::canonicalize(journal)?;
    separate(&state, &journal)?;
    Ok((state, journal))
}

// Private, synchronous test seam. Public mutations always use a no-op
// observer. No external work or callback supplied by a host runs in SQL.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Boundary {
    BeforePrepare,
    Prepared,
    DatabaseCommitted,
    ResultRecorded,
}

/// Fresh-only paused store with a separate write-ahead checkpoint journal.
/// Unlike the original journal, it can explicitly settle one interrupted
/// attempt against the exact precomputed before/after pair. It never replays
/// SQL during recovery, changes an existing journal record or admits live jobs.
pub struct PreparedMappingStore {
    state: StateStore,
    journal: TransactionJournal,
    blocked: bool,
}

impl std::fmt::Debug for PreparedMappingStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedMappingStore")
            .field("blocked", &self.blocked)
            .finish_non_exhaustive()
    }
}

impl PreparedMappingStore {
    pub fn create(
        state_root: impl AsRef<Path>,
        journal_root: impl AsRef<Path>,
        id: &UuidId,
    ) -> Result<Self> {
        Self::create_profile(
            state_root.as_ref(),
            journal_root.as_ref(),
            id,
            StorageProfile::MappingStagingV3,
        )
    }

    /// Fresh-only v4 paused catalog. The original v3 entry points never adopt it.
    pub fn create_pin_staging(
        state_root: impl AsRef<Path>,
        journal_root: impl AsRef<Path>,
        id: &UuidId,
    ) -> Result<Self> {
        Self::create_profile(
            state_root.as_ref(),
            journal_root.as_ref(),
            id,
            StorageProfile::PinStagingV4,
        )
    }

    /// Fresh-only v5 catalog, with native aggregate evidence staging.
    pub fn create_evidence_staging(
        state_root: impl AsRef<Path>,
        journal_root: impl AsRef<Path>,
        id: &UuidId,
    ) -> Result<Self> {
        Self::create_profile(
            state_root.as_ref(),
            journal_root.as_ref(),
            id,
            StorageProfile::EvidenceStagingV5,
        )
    }

    /// Fresh-only v6 diagnostic intent catalog with an independent journal.
    pub fn create_intent_staging(
        state_root: impl AsRef<Path>,
        journal_root: impl AsRef<Path>,
        id: &UuidId,
    ) -> Result<Self> {
        Self::create_profile(
            state_root.as_ref(),
            journal_root.as_ref(),
            id,
            StorageProfile::IntentStagingV6,
        )
    }

    pub fn create_revocation_staging(
        state_root: impl AsRef<Path>,
        journal_root: impl AsRef<Path>,
        id: &UuidId,
    ) -> Result<Self> {
        Self::create_profile(
            state_root.as_ref(),
            journal_root.as_ref(),
            id,
            StorageProfile::RevocationStagingV7,
        )
    }

    pub fn create_renewal_staging(
        state_root: impl AsRef<Path>,
        journal_root: impl AsRef<Path>,
        id: &UuidId,
    ) -> Result<Self> {
        Self::create_profile(
            state_root.as_ref(),
            journal_root.as_ref(),
            id,
            StorageProfile::RenewalStagingV8,
        )
    }

    fn create_profile(
        state_root: &Path,
        journal_root: &Path,
        id: &UuidId,
        profile: StorageProfile,
    ) -> Result<Self> {
        let state_root = candidate_root(state_root)?;
        let journal_root = candidate_root(journal_root)?;
        separate(&state_root, &journal_root)?;
        absent(&state_root)?;
        absent(&journal_root)?;
        let state = StateStore::create_profile(&state_root, profile)?;
        let journal =
            TransactionJournal::create(&journal_root, id, state.mapping_state_checkpoint()?)?;
        Ok(Self {
            state,
            journal,
            blocked: false,
        })
    }

    /// Ordinary open is exact and never settles a pending attempt.
    pub fn open(
        state_root: impl AsRef<Path>,
        journal_root: impl AsRef<Path>,
        id: &UuidId,
        expected: Option<&ContentDigest>,
    ) -> Result<Self> {
        Self::open_profile(
            state_root.as_ref(),
            journal_root.as_ref(),
            id,
            expected,
            StorageProfile::MappingStagingV3,
        )
    }

    pub fn open_pin_staging(
        state_root: impl AsRef<Path>,
        journal_root: impl AsRef<Path>,
        id: &UuidId,
        expected: &ContentDigest,
    ) -> Result<Self> {
        Self::open_profile(
            state_root.as_ref(),
            journal_root.as_ref(),
            id,
            Some(expected),
            StorageProfile::PinStagingV4,
        )
    }

    /// Exact externally anchored open; no older reader adopts this profile.
    pub fn open_evidence_staging(
        state_root: impl AsRef<Path>,
        journal_root: impl AsRef<Path>,
        id: &UuidId,
        expected: &ContentDigest,
    ) -> Result<Self> {
        Self::open_profile(
            state_root.as_ref(),
            journal_root.as_ref(),
            id,
            Some(expected),
            StorageProfile::EvidenceStagingV5,
        )
    }

    pub fn open_intent_staging(
        state_root: impl AsRef<Path>,
        journal_root: impl AsRef<Path>,
        id: &UuidId,
        expected: &ContentDigest,
    ) -> Result<Self> {
        Self::open_profile(
            state_root.as_ref(),
            journal_root.as_ref(),
            id,
            Some(expected),
            StorageProfile::IntentStagingV6,
        )
    }

    pub fn open_revocation_staging(
        state_root: impl AsRef<Path>,
        journal_root: impl AsRef<Path>,
        id: &UuidId,
        expected: &ContentDigest,
    ) -> Result<Self> {
        Self::open_profile(
            state_root.as_ref(),
            journal_root.as_ref(),
            id,
            Some(expected),
            StorageProfile::RevocationStagingV7,
        )
    }

    pub fn open_renewal_staging(
        state_root: impl AsRef<Path>,
        journal_root: impl AsRef<Path>,
        id: &UuidId,
        expected: &ContentDigest,
    ) -> Result<Self> {
        Self::open_profile(
            state_root.as_ref(),
            journal_root.as_ref(),
            id,
            Some(expected),
            StorageProfile::RenewalStagingV8,
        )
    }

    fn open_profile(
        state_root: &Path,
        journal_root: &Path,
        id: &UuidId,
        expected: Option<&ContentDigest>,
        profile: StorageProfile,
    ) -> Result<Self> {
        let (state_root, journal_root) = existing_roots(state_root, journal_root)?;
        let journal = TransactionJournal::open(&journal_root, id)?;
        if journal.last().state().pins().is_some() != profile.has_pins()
            || journal.last().state().evidence().is_some() != profile.has_evidence()
            || journal.last().state().intents().is_some() != profile.has_intents()
            || journal.last().state().revocations().is_some() != profile.has_revocations()
            || journal.last().state().has_renewals() != profile.has_renewals()
        {
            return Err(ErrorCode::UnsupportedSchema.into());
        }
        if journal.pending() {
            return Err(ErrorCode::RecoveryRequired.into());
        }
        if expected.is_some_and(|digest| digest != journal.last().digest()) {
            return Err(ErrorCode::CheckpointMismatch.into());
        }
        let (state, _) =
            StateStore::open_prepared_mapping(&state_root, journal.last().state(), None, profile)?;
        let store = Self {
            state,
            journal,
            blocked: false,
        };
        store.check()?;
        Ok(store)
    }

    /// Explicitly resolve at most one attempt directly following the
    /// independently retained settled head. An already recorded result for
    /// that same attempt is returned idempotently without writes. Any third
    /// database state, torn journal, or older external anchor blocks.
    pub fn recover(
        state_root: impl AsRef<Path>,
        journal_root: impl AsRef<Path>,
        id: &UuidId,
        expected_before: &ContentDigest,
    ) -> Result<(Self, CheckpointPhase)> {
        Self::recover_profile(
            state_root.as_ref(),
            journal_root.as_ref(),
            id,
            expected_before,
            StorageProfile::MappingStagingV3,
        )
    }

    pub fn recover_pin_staging(
        state_root: impl AsRef<Path>,
        journal_root: impl AsRef<Path>,
        id: &UuidId,
        expected_before: &ContentDigest,
    ) -> Result<(Self, CheckpointPhase)> {
        Self::recover_profile(
            state_root.as_ref(),
            journal_root.as_ref(),
            id,
            expected_before,
            StorageProfile::PinStagingV4,
        )
    }

    pub fn recover_evidence_staging(
        state_root: impl AsRef<Path>,
        journal_root: impl AsRef<Path>,
        id: &UuidId,
        expected_before: &ContentDigest,
    ) -> Result<(Self, CheckpointPhase)> {
        Self::recover_profile(
            state_root.as_ref(),
            journal_root.as_ref(),
            id,
            expected_before,
            StorageProfile::EvidenceStagingV5,
        )
    }

    pub fn recover_intent_staging(
        state_root: impl AsRef<Path>,
        journal_root: impl AsRef<Path>,
        id: &UuidId,
        expected_before: &ContentDigest,
    ) -> Result<(Self, CheckpointPhase)> {
        Self::recover_profile(
            state_root.as_ref(),
            journal_root.as_ref(),
            id,
            expected_before,
            StorageProfile::IntentStagingV6,
        )
    }

    pub fn recover_revocation_staging(
        state_root: impl AsRef<Path>,
        journal_root: impl AsRef<Path>,
        id: &UuidId,
        expected_before: &ContentDigest,
    ) -> Result<(Self, CheckpointPhase)> {
        Self::recover_profile(
            state_root.as_ref(),
            journal_root.as_ref(),
            id,
            expected_before,
            StorageProfile::RevocationStagingV7,
        )
    }

    pub fn recover_renewal_staging(
        state_root: impl AsRef<Path>,
        journal_root: impl AsRef<Path>,
        id: &UuidId,
        expected_before: &ContentDigest,
    ) -> Result<(Self, CheckpointPhase)> {
        Self::recover_profile(
            state_root.as_ref(),
            journal_root.as_ref(),
            id,
            expected_before,
            StorageProfile::RenewalStagingV8,
        )
    }

    fn recover_profile(
        state_root: &Path,
        journal_root: &Path,
        id: &UuidId,
        expected_before: &ContentDigest,
        profile: StorageProfile,
    ) -> Result<(Self, CheckpointPhase)> {
        let (state_root, journal_root) = existing_roots(state_root, journal_root)?;
        let mut journal = TransactionJournal::open(&journal_root, id)?;
        if journal.last().state().pins().is_some() != profile.has_pins()
            || journal.last().state().evidence().is_some() != profile.has_evidence()
            || journal.last().state().intents().is_some() != profile.has_intents()
            || journal.last().state().revocations().is_some() != profile.has_revocations()
            || journal.last().state().has_renewals() != profile.has_renewals()
        {
            return Err(ErrorCode::UnsupportedSchema.into());
        }
        let state;
        let phase;
        if journal.pending() {
            let before = &journal.records[journal.records.len() - 2];
            if before.digest() != expected_before {
                return Err(ErrorCode::CheckpointMismatch.into());
            }
            let (opened, observed) = StateStore::open_prepared_mapping(
                &state_root,
                before.state(),
                Some(journal.last().state()),
                profile,
            )?;
            phase = journal
                .settle(observed)
                .map_err(|_| ErrorCode::RecoveryRequired)?;
            state = opened;
        } else {
            // An interruption after the result was durable but before the
            // caller updated its external head is also recognizable.
            if journal.records.len() < 3 {
                return Err(ErrorCode::NotFound.into());
            }
            let before = &journal.records[journal.records.len() - 3];
            if before.digest() != expected_before {
                return Err(ErrorCode::CheckpointMismatch.into());
            }
            phase = journal.last().phase();
            (state, _) = StateStore::open_prepared_mapping(
                &state_root,
                journal.last().state(),
                None,
                profile,
            )?;
        }
        let store = Self {
            state,
            journal,
            blocked: false,
        };
        store.check()?;
        Ok((store, phase))
    }

    fn check(&self) -> Result<()> {
        if self.blocked || self.journal.pending() {
            return Err(ErrorCode::RecoveryRequired.into());
        }
        self.journal.check()?;
        if &self.state.mapping_state_checkpoint()? != self.journal.last().state() {
            return Err(ErrorCode::CheckpointMismatch.into());
        }
        Ok(())
    }

    pub fn head(&self) -> Result<&TransactionCheckpoint> {
        self.check()?;
        Ok(self.journal.last())
    }

    pub fn state(&self) -> Result<&StateStore> {
        self.check()?;
        Ok(&self.state)
    }

    fn apply<T>(&mut self, operation: impl FnOnce(&Connection) -> Result<(T, bool)>) -> Result<T> {
        self.apply_inner(operation, |_| {})
    }

    fn apply_inner<T>(
        &mut self,
        operation: impl FnOnce(&Connection) -> Result<(T, bool)>,
        mut boundary: impl FnMut(Boundary),
    ) -> Result<T> {
        self.check()?;
        self.journal.require_slots()?;
        self.state.require_mapping()?;
        let before = self.journal.last().state.clone();
        let profile = self.state.profile;
        let transaction = self
            .state
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let outcome = (|| {
            if StateStore::read_mapping_state(&transaction, profile)? != before {
                return Err(ErrorCode::CheckpointMismatch.into());
            }
            let (value, changed) = operation(&transaction)?;
            let target = StateStore::read_mapping_state(&transaction, profile)?;
            if changed {
                check_state_transition(&before, &target)?;
            } else if target != before {
                return Err(ErrorCode::CorruptState.into());
            }
            Ok((value, changed, target))
        })();
        match outcome {
            Ok((value, true, target)) => {
                boundary(Boundary::BeforePrepare);
                // The exact post-mutation pair is computed inside the same
                // SQLite transaction, before it can become committed.
                if self
                    .journal
                    .append(CheckpointPhase::Prepared, target.clone())
                    .is_err()
                {
                    let _ = transaction.rollback();
                    self.blocked = true;
                    return Err(ErrorCode::RecoveryRequired.into());
                }
                boundary(Boundary::Prepared);
                if transaction.commit().is_err() || !self.state.connection.is_autocommit() {
                    self.blocked = true;
                    return Err(ErrorCode::RecoveryRequired.into());
                }
                boundary(Boundary::DatabaseCommitted);
                if self.state.mapping_state_checkpoint().ok().as_ref() != Some(&target)
                    || self.journal.settle(target).ok() != Some(CheckpointPhase::Committed)
                {
                    self.blocked = true;
                    return Err(ErrorCode::RecoveryRequired.into());
                }
                boundary(Boundary::ResultRecorded);
                Ok(value)
            }
            other => {
                if transaction.rollback().is_err()
                    || !self.state.connection.is_autocommit()
                    || self.check().is_err()
                {
                    self.blocked = true;
                    return Err(ErrorCode::RecoveryRequired.into());
                }
                other.map(|(value, _, _)| value)
            }
        }
    }

    pub fn stage_configuration(
        &mut self,
        configuration: &ValidatedConfiguration,
        now: UtcSeconds,
    ) -> Result<bool> {
        self.apply(|connection| {
            let changed = staging::insert_configuration(connection, configuration, now)?;
            Ok((changed, changed))
        })
    }

    pub fn stage_resolution(
        &mut self,
        context: &ValidatedResolutionContext,
        now: UtcSeconds,
    ) -> Result<bool> {
        self.apply(|connection| {
            let changed = staging::insert_resolution(connection, context, now)?;
            Ok((changed, changed))
        })
    }

    pub fn stage_mapping_recipe(
        &mut self,
        plan: &ValidatedSigningPlan,
        candidates: &[MappingCandidate],
        now: UtcSeconds,
    ) -> Result<bool> {
        self.apply(|connection| {
            let changed = mapping::insert(connection, plan, candidates, now)?;
            Ok((changed, changed))
        })
    }

    /// Record complete, exact staged ownership claims for a binding.
    /// The caller-supplied inventory is not trusted Git evidence by itself.
    /// Native recovery orchestration must observe actual refs first.
    pub fn stage_pin_ownership(
        &mut self,
        expected_head: &ContentDigest,
        binding: &BindingId,
        store_id: &UuidId,
        pins: &[RecoveryPinClaim],
        now: UtcSeconds,
    ) -> Result<bool> {
        if !self.state.profile.has_pins() {
            return Err(ErrorCode::UnsupportedSchema.into());
        }
        if self.head()?.digest() != expected_head {
            return Err(ErrorCode::CheckpointMismatch.into());
        }
        self.apply(|connection| {
            let changed = pin_staging::insert(connection, binding, store_id, pins, now)?;
            Ok((changed, changed))
        })
    }

    /// Accept only the opaque native result, never arbitrary success
    /// documents. The host still supplies time/store admission and must
    /// freshly reconcile real pins before calling this local mutation.
    pub fn stage_native_verification(
        &mut self,
        expected_head: &ContentDigest,
        store_id: &UuidId,
        evidence: &gpgsign_git::NativeVerificationEvidence,
    ) -> Result<bool> {
        if !self.state.profile.has_evidence() {
            return Err(ErrorCode::UnsupportedSchema.into());
        }
        if self.head()?.digest() != expected_head {
            return Err(ErrorCode::CheckpointMismatch.into());
        }
        self.apply(|connection| {
            let changed = evidence_staging::insert(connection, store_id, evidence)?;
            Ok((changed, changed))
        })
    }

    /// Retain a checked first-step proposal and claimed approval atomically.
    /// This never creates an operational intent, invokes a signer or grants authority.
    pub fn stage_initial_intent(
        &mut self,
        expected_head: &ContentDigest,
        plan: &ValidatedSigningPlan,
        approval: &ApprovalRecord,
        intent: &ValidatedOperationIntent,
        now: UtcSeconds,
    ) -> Result<bool> {
        if !self.state.profile.has_intents() {
            return Err(ErrorCode::UnsupportedSchema.into());
        }
        if self.head()?.digest() != expected_head {
            return Err(ErrorCode::CheckpointMismatch.into());
        }
        let profile = self.state.profile;
        self.apply(|connection| {
            let changed =
                intent_staging::insert(connection, profile, None, plan, approval, intent, now)?;
            Ok((changed, changed))
        })
    }

    /// Append a fresh, separately reviewed diagnostic plan after expiry or
    /// approval revocation. No caller-supplied approval establishes authority.
    pub fn stage_renewal_intent(
        &mut self,
        expected_head: &ContentDigest,
        predecessor: &PlanId,
        plan: &ValidatedSigningPlan,
        approval: &ApprovalRecord,
        intent: &ValidatedOperationIntent,
        now: UtcSeconds,
    ) -> Result<bool> {
        let profile = self.state.profile;
        if !profile.has_renewals() {
            return Err(ErrorCode::UnsupportedSchema.into());
        }
        if self.head()?.digest() != expected_head {
            return Err(ErrorCode::CheckpointMismatch.into());
        }
        self.apply(|connection| {
            let changed = intent_staging::insert(
                connection,
                profile,
                Some(predecessor),
                plan,
                approval,
                intent,
                now,
            )?;
            Ok((changed, changed))
        })
    }

    /// Append a diagnostic revocation; no authenticated actor is established.
    pub fn stage_initial_revocation(
        &mut self,
        expected_head: &ContentDigest,
        plan_id: &PlanId,
        revocation: &InitialRevocation,
    ) -> Result<bool> {
        if !self.state.profile.has_revocations() {
            return Err(ErrorCode::UnsupportedSchema.into());
        }
        if self.head()?.digest() != expected_head {
            return Err(ErrorCode::CheckpointMismatch.into());
        }
        let profile = self.state.profile;
        self.apply(|connection| {
            let changed =
                intent_staging::insert_revocation(connection, profile, plan_id, revocation)?;
            Ok((changed, changed))
        })
    }

    pub fn pause(
        &mut self,
        actor: &ActorId,
        request: &PauseRequest,
        now: UtcSeconds,
    ) -> Result<MutationReceipt> {
        self.apply(|connection| StateStore::pause_operation(connection, actor, request, now))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpgsign_domain::{OperationId, RowVersion};
    use std::process::Command;

    fn id() -> UuidId {
        UuidId::parse("00000000-0000-4000-8000-000000000091").unwrap()
    }

    fn pause() -> (ActorId, PauseRequest, UtcSeconds) {
        (
            ActorId::new("synthetic-checkpoint-owner").unwrap(),
            PauseRequest::new(
                OperationId::parse("00000000-0000-4000-8000-000000000092").unwrap(),
                RowVersion::new(0).unwrap(),
                "prepared checkpoint test",
            )
            .unwrap(),
            UtcSeconds::new(10).unwrap(),
        )
    }

    #[test]
    fn prepared_checkpoint_crash_child() {
        let Ok(mode) = std::env::var("GPGSIGN_TEST_PREPARED_BOUNDARY") else {
            return;
        };
        let boundary = match mode.as_str() {
            "before" => Boundary::BeforePrepare,
            "prepared" => Boundary::Prepared,
            "database" => Boundary::DatabaseCommitted,
            "result" => Boundary::ResultRecorded,
            _ => panic!("invalid fixture boundary"),
        };
        let root = PathBuf::from(std::env::var_os("GPGSIGN_TEST_PREPARED_DB").unwrap());
        let journal = PathBuf::from(std::env::var_os("GPGSIGN_TEST_PREPARED_JOURNAL").unwrap());
        let expected =
            ContentDigest::parse(&std::env::var("GPGSIGN_TEST_PREPARED_HEAD").unwrap()).unwrap();
        let mut store = PreparedMappingStore::open(root, journal, &id(), Some(&expected)).unwrap();
        let (actor, request, now) = pause();
        store
            .apply_inner(
                |connection| StateStore::pause_operation(connection, &actor, &request, now),
                |observed| {
                    if observed == boundary {
                        // Real process termination without dropping SQLite/journal
                        // handles, at the actual implementation's boundary.
                        std::process::exit(73);
                    }
                },
            )
            .unwrap();
        panic!("fixture did not reach requested boundary");
    }

    fn crash(mode: &str, root: &Path, journal: &Path, expected: &ContentDigest) {
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "checkpoint::transaction::tests::prepared_checkpoint_crash_child",
                "--nocapture",
            ])
            .env("GPGSIGN_TEST_PREPARED_BOUNDARY", mode)
            .env("GPGSIGN_TEST_PREPARED_DB", root)
            .env("GPGSIGN_TEST_PREPARED_JOURNAL", journal)
            .env("GPGSIGN_TEST_PREPARED_HEAD", expected.as_str())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(73));
    }

    #[test]
    fn actual_process_exit_at_all_prepared_checkpoint_boundaries() {
        for mode in ["before", "prepared", "database", "result"] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("state");
            let journal = dir.path().join("journal");
            let store = PreparedMappingStore::create(&root, &journal, &id()).unwrap();
            let initial = store.head().unwrap().clone();
            drop(store);
            crash(mode, &root, &journal, initial.digest());
            if mode == "before" {
                let store =
                    PreparedMappingStore::open(&root, &journal, &id(), Some(initial.digest()))
                        .unwrap();
                assert_eq!(store.head().unwrap(), &initial);
                assert_eq!(fs::read_dir(&journal).unwrap().count(), 2);
                continue;
            }
            let expected_error = if mode == "result" {
                ErrorCode::CheckpointMismatch
            } else {
                ErrorCode::RecoveryRequired
            };
            assert_eq!(
                PreparedMappingStore::open(&root, &journal, &id(), Some(initial.digest()))
                    .unwrap_err()
                    .code(),
                expected_error
            );
            let (store, phase) =
                PreparedMappingStore::recover(&root, &journal, &id(), initial.digest()).unwrap();
            let aborted = mode == "prepared";
            assert_eq!(
                phase,
                if aborted {
                    CheckpointPhase::Aborted
                } else {
                    CheckpointPhase::Committed
                }
            );
            let settled = store.head().unwrap().clone();
            assert_eq!(settled.sequence(), 3);
            assert_eq!(
                settled.state().audit().sequence(),
                if aborted { 0 } else { 1 }
            );
            assert_eq!(settled.state().mapping(), initial.state().mapping());
            let (actor, request, now) = pause();
            assert_eq!(
                store
                    .state()
                    .unwrap()
                    .receipt(&actor, request.operation_id())
                    .unwrap()
                    .is_some(),
                !aborted
            );
            drop(store);
            // An already durable result is idempotently recognized.
            let (mut store, again) =
                PreparedMappingStore::recover(&root, &journal, &id(), initial.digest()).unwrap();
            assert_eq!(again, phase);
            assert_eq!(store.head().unwrap(), &settled);
            assert_eq!(fs::read_dir(&journal).unwrap().count(), 4);
            store.pause(&actor, &request, now).unwrap();
            assert_eq!(
                store.head().unwrap().sequence(),
                if aborted { 5 } else { 3 }
            );
            assert!(store.state().unwrap().control().unwrap().paused());
        }
    }

    #[test]
    fn prepared_recovery_refuses_third_state_and_torn_intent() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("state");
        let journal = dir.path().join("journal");
        let store = PreparedMappingStore::create(&root, &journal, &id()).unwrap();
        let initial = store.head().unwrap().clone();
        drop(store);
        crash("prepared", &root, &journal, initial.digest());
        let intent = journal.join(name(2));
        let bytes = fs::read(&intent).unwrap();
        fs::write(&intent, &bytes[..bytes.len() - 1]).unwrap();
        assert_eq!(
            PreparedMappingStore::recover(&root, &journal, &id(), initial.digest())
                .unwrap_err()
                .code(),
            ErrorCode::CorruptState
        );
        fs::write(&intent, bytes).unwrap();
        // Offline test-only writer introduces a DIFFERENT valid audit event.
        // Recovery must never infer it was the prepared mutation.
        let mut bare = StateStore::open_mapping_staging_exact(&root, initial.state()).unwrap();
        let (actor, request, _) = pause();
        bare.pause(&actor, &request, UtcSeconds::new(11).unwrap())
            .unwrap();
        drop(bare);
        assert_eq!(
            PreparedMappingStore::recover(&root, &journal, &id(), initial.digest())
                .unwrap_err()
                .code(),
            ErrorCode::CheckpointMismatch
        );
        assert_eq!(fs::read_dir(&journal).unwrap().count(), 3);
    }
}
