//! Independent append-only exact checkpoints for paused mapping staging.
//! The host must protect the separate root. This is not trusted enrollment,
//! a monotonic hardware counter, power-loss qualification or authorization.

mod transaction;

pub use transaction::{CheckpointPhase, PreparedMappingStore, TransactionCheckpoint};

use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use gpgsign_config::{ValidatedConfiguration, ValidatedResolutionContext};
use gpgsign_contracts::ValidatedSigningPlan;
use gpgsign_domain::{AuditDigest, ContentDigest, UtcSeconds, UuidId};
use sha2::{Digest, Sha256};

use crate::{
    ActorId, AuditCheckpoint, ErrorCode, EvidenceCatalogCheckpoint, InitialIntentCheckpoint,
    InitialRevocationCheckpoint, LOCK_FILE_NAME, MappingCandidate, MappingCheckpoint,
    MutationReceipt, PauseRequest, RecoveryPinCheckpoint, Result, StateStore, filesystem,
};

const MAX_RECORDS: u64 = 4096;
const MAX_RECORD_BYTES: u64 = 1024;
const MARKER: &str = "GPGsignSystem checkpoint journal v1";

/// Exact combined v3 state, not merely an audit-prefix checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MappingStateCheckpoint {
    audit: AuditCheckpoint,
    mapping: MappingCheckpoint,
    pins: Option<RecoveryPinCheckpoint>,
    evidence: Option<EvidenceCatalogCheckpoint>,
    intents: Option<InitialIntentCheckpoint>,
    revocations: Option<InitialRevocationCheckpoint>,
    renewals: bool,
}

impl MappingStateCheckpoint {
    pub(crate) fn new(audit: AuditCheckpoint, mapping: MappingCheckpoint) -> Self {
        Self {
            audit,
            mapping,
            pins: None,
            evidence: None,
            intents: None,
            revocations: None,
            renewals: false,
        }
    }

    pub(crate) fn with_pins(mut self, pins: Option<RecoveryPinCheckpoint>) -> Self {
        self.pins = pins;
        self
    }

    pub(crate) fn with_evidence(mut self, evidence: Option<EvidenceCatalogCheckpoint>) -> Self {
        self.evidence = evidence;
        self
    }

    pub(crate) fn with_intents(mut self, intents: Option<InitialIntentCheckpoint>) -> Self {
        self.intents = intents;
        self
    }

    pub(crate) fn with_revocations(
        mut self,
        revocations: Option<InitialRevocationCheckpoint>,
    ) -> Self {
        self.revocations = revocations;
        self
    }

    pub(crate) fn with_renewals(mut self, renewals: bool) -> Self {
        self.renewals = renewals;
        self
    }

    pub fn has_renewals(&self) -> bool {
        self.renewals
    }

    pub fn revocations(&self) -> Option<&InitialRevocationCheckpoint> {
        self.revocations.as_ref()
    }

    pub fn intents(&self) -> Option<&InitialIntentCheckpoint> {
        self.intents.as_ref()
    }

    pub fn evidence(&self) -> Option<&EvidenceCatalogCheckpoint> {
        self.evidence.as_ref()
    }

    pub fn pins(&self) -> Option<&RecoveryPinCheckpoint> {
        self.pins.as_ref()
    }

    pub fn audit(&self) -> &AuditCheckpoint {
        &self.audit
    }

    pub fn mapping(&self) -> &MappingCheckpoint {
        &self.mapping
    }
}

/// The latest observed independent journal record. Its digest is not a
/// signature; the host may retain it separately to detect journal rollback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointHead {
    id: UuidId,
    generation: u64,
    previous: ContentDigest,
    state: MappingStateCheckpoint,
    digest: ContentDigest,
}

impl CheckpointHead {
    pub fn id(&self) -> &UuidId {
        &self.id
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn state(&self) -> &MappingStateCheckpoint {
        &self.state
    }

    pub fn digest(&self) -> &ContentDigest {
        &self.digest
    }

    fn new(
        id: &UuidId,
        generation: u64,
        previous: ContentDigest,
        state: MappingStateCheckpoint,
    ) -> Self {
        let mut record = Self {
            id: id.clone(),
            generation,
            previous,
            state,
            digest: zero(),
        };
        let mut hash = Sha256::new();
        hash.update(b"GPGsignSystem\0checkpoint-journal\0v1\0");
        hash.update(record.payload().as_bytes());
        record.digest = ContentDigest::from_sha256(hash.finalize().into());
        record
    }

    fn payload(&self) -> String {
        format!(
            "{MARKER}\n{}\n{}\n{}\n{}\n{}\n{}\n",
            self.id,
            self.generation,
            self.previous,
            self.state.audit.sequence(),
            self.state.audit.event_hash(),
            self.state.mapping.digest()
        )
    }

    fn bytes(&self) -> Vec<u8> {
        format!("{}{}\n", self.payload(), self.digest).into_bytes()
    }

    fn parse(bytes: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(bytes).map_err(|_| ErrorCode::CorruptState)?;
        let mut fields = text.split_terminator('\n');
        let mut field = || fields.next().ok_or(ErrorCode::CorruptState);
        if field()? != MARKER {
            return Err(ErrorCode::CorruptState.into());
        }
        let id = UuidId::parse(field()?).map_err(|_| ErrorCode::CorruptState)?;
        let generation = field()?.parse().map_err(|_| ErrorCode::CorruptState)?;
        let previous = ContentDigest::parse(field()?).map_err(|_| ErrorCode::CorruptState)?;
        let sequence = field()?.parse().map_err(|_| ErrorCode::CorruptState)?;
        let audit = AuditDigest::parse(field()?).map_err(|_| ErrorCode::CorruptState)?;
        let mapping = MappingCheckpoint::parse(field()?).map_err(|_| ErrorCode::CorruptState)?;
        let audit = AuditCheckpoint::new(sequence, audit).map_err(|_| ErrorCode::CorruptState)?;
        let record = Self::new(
            &id,
            generation,
            previous,
            MappingStateCheckpoint::new(audit, mapping),
        );
        if record.bytes() != bytes {
            return Err(ErrorCode::CorruptState.into());
        }
        Ok(record)
    }
}

fn zero() -> ContentDigest {
    ContentDigest::from_sha256([0; 32])
}

fn name(generation: u64) -> String {
    format!("{generation:08}.checkpoint")
}

fn check_transition(prior: &CheckpointHead, next: &CheckpointHead) -> Result<()> {
    if next.id != prior.id
        || next.generation != prior.generation + 1
        || next.previous != prior.digest
    {
        return Err(ErrorCode::CorruptState.into());
    }
    check_state_transition(&prior.state, &next.state)
}

fn check_state_transition(
    prior: &MappingStateCheckpoint,
    next: &MappingStateCheckpoint,
) -> Result<()> {
    if next.pins().is_some() != prior.pins().is_some()
        || next.evidence().is_some() != prior.evidence().is_some()
        || next.intents().is_some() != prior.intents().is_some()
        || next.revocations().is_some() != prior.revocations().is_some()
        || next.has_renewals() != prior.has_renewals()
    {
        return Err(ErrorCode::CorruptState.into());
    }
    let old_audit = prior.audit();
    let new_audit = next.audit();
    let changes = usize::from(next.mapping() != prior.mapping())
        + usize::from(next.pins() != prior.pins())
        + usize::from(next.evidence() != prior.evidence())
        + usize::from(next.intents() != prior.intents())
        + usize::from(next.revocations() != prior.revocations());
    if new_audit.sequence() == old_audit.sequence() {
        if new_audit != old_audit || changes != 1 {
            return Err(ErrorCode::CorruptState.into());
        }
    } else if new_audit.sequence() != old_audit.sequence() + 1
        || new_audit.event_hash() == old_audit.event_hash()
        || changes != 0
    {
        return Err(ErrorCode::CorruptState.into());
    }
    Ok(())
}

fn absent(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(ErrorCode::AlreadyExists.into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn candidate_root(path: &Path) -> Result<PathBuf> {
    filesystem::validate_spelling(path)?;
    let parent = path.parent().ok_or(ErrorCode::InvalidInput)?;
    filesystem::check_ancestors(parent)?;
    Ok(fs::canonicalize(parent)?.join(path.file_name().ok_or(ErrorCode::InvalidInput)?))
}

fn separate(state: &Path, journal: &Path) -> Result<()> {
    if state.starts_with(journal) || journal.starts_with(state) {
        return Err(ErrorCode::UnsafePath.into());
    }
    Ok(())
}

fn sync_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn check_journal_lock(root: &Path, lock: &filesystem::InstanceLock) -> Result<()> {
    filesystem::check_ancestors(root)?;
    filesystem::check_private_dir(root)?;
    let held = lock.metadata()?;
    let named = fs::symlink_metadata(root.join(LOCK_FILE_NAME))?;
    filesystem::check_file_metadata(&held, 0)?;
    filesystem::check_file_metadata(&named, 0)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if held.dev() != named.dev() || held.ino() != named.ino() {
            return Err(ErrorCode::UnsafePath.into());
        }
    }
    Ok(())
}

struct Journal {
    root: PathBuf,
    lock: filesystem::InstanceLock,
    head: CheckpointHead,
}

impl Journal {
    fn create(root: &Path, id: &UuidId, state: MappingStateCheckpoint) -> Result<Self> {
        if state.audit() != &AuditCheckpoint::genesis() {
            return Err(ErrorCode::InvalidInput.into());
        }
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
        let journal = Self {
            root,
            lock,
            head: CheckpointHead::new(id, 1, zero(), state),
        };
        journal.write(&journal.head)?;
        journal.check()?;
        Ok(journal)
    }

    fn open(root: &Path, id: &UuidId, expected: Option<&ContentDigest>) -> Result<Self> {
        filesystem::check_ancestors(root)?;
        filesystem::check_private_dir(root)?;
        let root = fs::canonicalize(root)?;
        let lock = filesystem::open_lock(&root, false)?;
        let head = Self::read(&root, &lock, id)?;
        if expected.is_some_and(|digest| digest != head.digest()) {
            return Err(ErrorCode::CheckpointMismatch.into());
        }
        Ok(Self { root, lock, head })
    }

    fn read(root: &Path, lock: &filesystem::InstanceLock, id: &UuidId) -> Result<CheckpointHead> {
        check_journal_lock(root, lock)?;
        let mut generations = BTreeSet::new();
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            if entry.file_name() == LOCK_FILE_NAME {
                continue;
            }
            let filename = entry.file_name();
            let filename = filename.to_str().ok_or(ErrorCode::UnsafePath)?;
            let generation: u64 = filename
                .strip_suffix(".checkpoint")
                .ok_or(ErrorCode::UnsafePath)?
                .parse()
                .map_err(|_| ErrorCode::CorruptState)?;
            if generation == 0 || generation > MAX_RECORDS || name(generation) != filename {
                return Err(ErrorCode::CorruptState.into());
            }
            if !generations.insert(generation) || generations.len() as u64 > MAX_RECORDS {
                return Err(ErrorCode::BudgetExceeded.into());
            }
        }
        let mut prior = None;
        for generation in generations {
            let path = root.join(name(generation));
            filesystem::check_file_metadata(&fs::symlink_metadata(&path)?, MAX_RECORD_BYTES)?;
            let mut bytes = Vec::new();
            File::open(path)?
                .take(MAX_RECORD_BYTES + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 > MAX_RECORD_BYTES {
                return Err(ErrorCode::BudgetExceeded.into());
            }
            let record = CheckpointHead::parse(&bytes)?;
            if record.id != *id || record.generation != generation {
                return Err(ErrorCode::CheckpointMismatch.into());
            }
            if let Some(prior) = &prior {
                check_transition(prior, &record)?;
            } else if generation != 1
                || record.previous != zero()
                || record.state.audit() != &AuditCheckpoint::genesis()
            {
                return Err(ErrorCode::CorruptState.into());
            }
            prior = Some(record);
        }
        prior.ok_or_else(|| ErrorCode::RecoveryRequired.into())
    }

    fn check(&self) -> Result<()> {
        if Self::read(&self.root, &self.lock, self.head.id())? != self.head {
            return Err(ErrorCode::CheckpointMismatch.into());
        }
        Ok(())
    }

    fn write(&self, record: &CheckpointHead) -> Result<()> {
        let mut file = filesystem::private_new_file(&self.root.join(name(record.generation)))?;
        file.write_all(&record.bytes())?;
        file.sync_all()?;
        sync_directory(&self.root)?;
        Ok(())
    }

    fn append(&mut self, state: MappingStateCheckpoint) -> Result<()> {
        self.check()?;
        if self.head.generation >= MAX_RECORDS {
            return Err(ErrorCode::BudgetExceeded.into());
        }
        let next = CheckpointHead::new(
            self.head.id(),
            self.head.generation + 1,
            self.head.digest.clone(),
            state,
        );
        check_transition(&self.head, &next)?;
        self.write(&next)?;
        if Self::read(&self.root, &self.lock, self.head.id())? != next {
            return Err(ErrorCode::CheckpointMismatch.into());
        }
        self.head = next;
        Ok(())
    }
}

/// Own both paused-state and independent journal locks. Only the scoped
/// mutations below may advance the journal. There is no adopt/re-anchor API.
/// On a crash between SQLite commit and journal append, reopening fails
/// closed rather than promoting the unanchored state. The host must protect
/// both roots independently; rollback of both together is not detected
/// without a separately retained expected journal digest.
pub struct AnchoredMappingStore {
    state: StateStore,
    journal: Journal,
    blocked: bool,
}

impl std::fmt::Debug for AnchoredMappingStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AnchoredMappingStore")
            .field("blocked", &self.blocked)
            .finish_non_exhaustive()
    }
}

impl AnchoredMappingStore {
    /// Fresh-only creation. Neither existing root may be adopted or replaced.
    /// Failed initialization leaves artifacts for explicit investigation.
    pub fn create(
        state_root: impl AsRef<Path>,
        journal_root: impl AsRef<Path>,
        id: &UuidId,
    ) -> Result<Self> {
        let state_root = candidate_root(state_root.as_ref())?;
        let journal_root = candidate_root(journal_root.as_ref())?;
        separate(&state_root, &journal_root)?;
        absent(&state_root)?;
        absent(&journal_root)?;
        let state = StateStore::create_mapping_staging(&state_root)?;
        let checkpoint = state.mapping_state_checkpoint()?;
        let journal = Journal::create(&journal_root, id, checkpoint)?;
        Ok(Self {
            state,
            journal,
            blocked: false,
        })
    }

    /// Check all journal records before SQLite writer admission. Optional
    /// expected digest is an exact externally retained journal head, not
    /// an audit prefix. No automatic repair or journal fallback is allowed.
    pub fn open(
        state_root: impl AsRef<Path>,
        journal_root: impl AsRef<Path>,
        id: &UuidId,
        expected: Option<&ContentDigest>,
    ) -> Result<Self> {
        let state_root = candidate_root(state_root.as_ref())?;
        let journal_root = candidate_root(journal_root.as_ref())?;
        separate(&state_root, &journal_root)?;
        let journal = Journal::open(&journal_root, id, expected)?;
        let state = StateStore::open_mapping_staging_exact(&state_root, journal.head.state())?;
        let store = Self {
            state,
            journal,
            blocked: false,
        };
        store.check()?;
        Ok(store)
    }

    fn check(&self) -> Result<()> {
        if self.blocked {
            return Err(ErrorCode::RecoveryRequired.into());
        }
        self.journal.check()?;
        if &self.state.mapping_state_checkpoint()? != self.journal.head.state() {
            return Err(ErrorCode::CheckpointMismatch.into());
        }
        Ok(())
    }

    pub fn head(&self) -> Result<&CheckpointHead> {
        self.check()?;
        Ok(&self.journal.head)
    }

    /// Read-only access to the exact checked paused state.
    pub fn state(&self) -> Result<&StateStore> {
        self.check()?;
        Ok(&self.state)
    }

    fn apply<T>(&mut self, operation: impl FnOnce(&mut StateStore) -> Result<T>) -> Result<T> {
        self.check()?;
        // Refuse before any database mutation if no journal slot remains.
        if self.journal.head.generation >= MAX_RECORDS {
            return Err(ErrorCode::BudgetExceeded.into());
        }
        let outcome = operation(&mut self.state);
        let after = match self.state.mapping_state_checkpoint() {
            Ok(checkpoint) => checkpoint,
            Err(_) => {
                self.blocked = true;
                return Err(ErrorCode::RecoveryRequired.into());
            }
        };
        if &after == self.journal.head.state() {
            if self.journal.check().is_err() {
                self.blocked = true;
                return Err(ErrorCode::RecoveryRequired.into());
            }
            return outcome;
        }
        if outcome.is_err() || self.journal.append(after).is_err() {
            self.blocked = true;
            return Err(ErrorCode::RecoveryRequired.into());
        }
        outcome
    }

    pub fn stage_configuration(
        &mut self,
        configuration: &ValidatedConfiguration,
        now: UtcSeconds,
    ) -> Result<bool> {
        self.apply(|state| state.stage_configuration(configuration, now))
    }

    pub fn stage_resolution(
        &mut self,
        context: &ValidatedResolutionContext,
        now: UtcSeconds,
    ) -> Result<bool> {
        self.apply(|state| state.stage_resolution(context, now))
    }

    pub fn stage_mapping_recipe(
        &mut self,
        plan: &ValidatedSigningPlan,
        candidates: &[MappingCandidate],
        now: UtcSeconds,
    ) -> Result<bool> {
        self.apply(|state| state.stage_mapping_recipe(plan, candidates, now))
    }

    pub fn pause(
        &mut self,
        actor: &ActorId,
        request: &PauseRequest,
        now: UtcSeconds,
    ) -> Result<MutationReceipt> {
        self.apply(|state| state.pause(actor, request, now))
    }
}
