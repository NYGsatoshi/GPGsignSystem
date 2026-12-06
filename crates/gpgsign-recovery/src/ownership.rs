//! Native retain/record orchestration for the paused v4 ownership catalog.
//! Stable store identity, exclusive host custody and key admission are
//! still supplied by the trusted host. Never release or delete a ref here.

use std::collections::BTreeSet;
use std::fmt;

use gpgsign_domain::{BindingId, ContentDigest, UtcSeconds, UuidId};
use gpgsign_git::{
    GitEngine, GitError, KeyedHistoryVerificationRequest, ManagedStore, NativeVerificationEvidence,
    OpenPgpVerifier, RecoveryPin, RecoveryPurpose,
};
use gpgsign_state::{
    ErrorCode, MappingReplayHistory, PreparedMappingStore, RecoveryPinClaim, RecoveryPinPurpose,
    StagedVerificationBatch, StateError, TransactionCheckpoint, expected_recovery_pin_claims,
};

use crate::{
    HistoricalPublicKey, RetainedStagedHistory, candidate_pairs, keyed_batches,
    reverify_and_retain_keyed_staged_history, reverify_retained_keyed_staged_history,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinOwnershipError {
    Git(GitError),
    State(StateError),
    MissingRecordedPins,
    UnexpectedPins,
    UnrecordedHistory,
    UnrecordedVerification,
    StoreIdentityConflict,
}

impl From<GitError> for PinOwnershipError {
    fn from(value: GitError) -> Self {
        Self::Git(value)
    }
}

impl From<StateError> for PinOwnershipError {
    fn from(value: StateError) -> Self {
        Self::State(value)
    }
}

impl fmt::Display for PinOwnershipError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Git(error) => error.fmt(f),
            Self::State(error) => error.fmt(f),
            Self::MissingRecordedPins => f.write_str("RECORDED_PIN_MISSING"),
            Self::UnexpectedPins => f.write_str("UNOWNED_RECOVERY_PIN"),
            Self::UnrecordedHistory => f.write_str("HISTORY_PIN_OWNERSHIP_MISSING"),
            Self::UnrecordedVerification => f.write_str("AGGREGATE_VERIFICATION_MISSING"),
            Self::StoreIdentityConflict => f.write_str("RECOVERY_STORE_IDENTITY_CONFLICT"),
        }
    }
}

impl std::error::Error for PinOwnershipError {}

type Result<T> = std::result::Result<T, PinOwnershipError>;

/// Exact expected journal head and host-selected stable managed store ID.
/// The ID alone does not authenticate a directory or its owner.
pub struct PinOwnershipRequest<'a> {
    pub expected_head: &'a ContentDigest,
    pub binding: &'a BindingId,
    pub store_id: &'a UuidId,
    pub keys: &'a [HistoricalPublicKey<'a>],
    pub now: UtcSeconds,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinReconciliation {
    checkpoint: ContentDigest,
    store_id: UuidId,
    owned: Vec<RecoveryPinClaim>,
    missing: Vec<RecoveryPinClaim>,
    orphans: Vec<RecoveryPinClaim>,
}

impl PinReconciliation {
    pub fn checkpoint(&self) -> &ContentDigest {
        &self.checkpoint
    }

    pub fn store_id(&self) -> &UuidId {
        &self.store_id
    }

    pub fn owned(&self) -> &[RecoveryPinClaim] {
        &self.owned
    }

    pub fn missing(&self) -> &[RecoveryPinClaim] {
        &self.missing
    }

    pub fn orphans(&self) -> &[RecoveryPinClaim] {
        &self.orphans
    }

    pub fn is_consistent(&self) -> bool {
        self.missing.is_empty() && self.orphans.is_empty()
    }
}

#[derive(Debug, Clone)]
pub struct RecordedRecoveryHistory {
    checkpoint: TransactionCheckpoint,
    retained: RetainedStagedHistory,
}

impl RecordedRecoveryHistory {
    pub fn checkpoint(&self) -> &TransactionCheckpoint {
        &self.checkpoint
    }

    pub fn retained(&self) -> &RetainedStagedHistory {
        &self.retained
    }
}

fn pin_claim(pin: &RecoveryPin) -> Result<RecoveryPinClaim> {
    let purpose = match pin.purpose() {
        RecoveryPurpose::Base => RecoveryPinPurpose::Base,
        RecoveryPurpose::Source => RecoveryPinPurpose::Source,
        RecoveryPurpose::Signed => RecoveryPinPurpose::Signed,
        RecoveryPurpose::Evidence => RecoveryPinPurpose::Evidence,
    };
    let claim = RecoveryPinClaim::new(pin.plan_id().clone(), purpose, pin.oid().clone())?;
    if claim.reference() != pin.reference() {
        return Err(GitError::RecoveryPinMismatch.into());
    }
    Ok(claim)
}

fn claim_set(pins: &[RecoveryPin]) -> Result<BTreeSet<RecoveryPinClaim>> {
    let set = pins
        .iter()
        .map(pin_claim)
        .collect::<Result<BTreeSet<_>>>()?;
    if set.len() != pins.len() {
        return Err(GitError::RecoveryPinMismatch.into());
    }
    Ok(set)
}

async fn observe(engine: &GitEngine, store: &ManagedStore) -> Result<BTreeSet<RecoveryPinClaim>> {
    claim_set(&engine.list_recovery_pins(store).await?)
}

/// Reconcile both directions without creating, adopting or deleting a ref.
/// A structurally malformed ref is an error, not an ignored orphan.
pub async fn inspect_pin_ownership(
    engine: &GitEngine,
    store: &ManagedStore,
    state: &PreparedMappingStore,
    store_id: &UuidId,
) -> Result<PinReconciliation> {
    let checkpoint = state.head()?.digest().clone();
    let owned: BTreeSet<_> = state
        .state()?
        .staged_pin_ownership()?
        .into_iter()
        .filter(|record| record.store_id() == store_id)
        .flat_map(|record| record.pins().to_vec())
        .collect();
    let actual = observe(engine, store).await?;
    if state.head()?.digest() != &checkpoint {
        return Err(StateError::from(ErrorCode::CheckpointMismatch).into());
    }
    let missing = owned.difference(&actual).cloned().collect();
    let orphans = actual.difference(&owned).cloned().collect();
    Ok(PinReconciliation {
        checkpoint,
        store_id: store_id.clone(),
        owned: owned.into_iter().collect(),
        missing,
        orphans,
    })
}

fn snapshot(
    state: &PreparedMappingStore,
    request: &PinOwnershipRequest<'_>,
) -> Result<MappingReplayHistory> {
    let head = state.head()?;
    if head.state().pins().is_none() {
        return Err(StateError::from(ErrorCode::UnsupportedSchema).into());
    }
    if head.digest() != request.expected_head {
        return Err(StateError::from(ErrorCode::CheckpointMismatch).into());
    }
    let store = state.state()?;
    for record in store.staged_pin_ownership()? {
        if record.binding_id() == request.binding && record.store_id() != request.store_id {
            return Err(PinOwnershipError::StoreIdentityConflict);
        }
    }
    Ok(store.mapping_replay_history(request.binding, head.state().mapping())?)
}

fn require_no_missing(report: &PinReconciliation) -> Result<()> {
    if !report.missing().is_empty() {
        return Err(PinOwnershipError::MissingRecordedPins);
    }
    Ok(())
}

/// Explicitly retain exact native history then record the observed claims
/// with the prepared SQLite checkpoint protocol. Existing missing recorded
/// refs or unrelated orphan refs block. An orphan belonging to the exact
/// requested history may be recorded only after the full fresh recheck.
/// No SQL transaction spans a native process await. If recording fails,
/// leave protective refs in place; recovery never removes them.
pub async fn retain_and_record_keyed_history(
    engine: &GitEngine,
    store: &ManagedStore,
    verifier: &OpenPgpVerifier,
    state: &mut PreparedMappingStore,
    request: PinOwnershipRequest<'_>,
) -> Result<RecordedRecoveryHistory> {
    let snapshot = snapshot(state, &request)?;
    let planned: BTreeSet<_> = expected_recovery_pin_claims(&snapshot)?
        .into_iter()
        .collect();
    let before = inspect_pin_ownership(engine, store, state, request.store_id).await?;
    require_no_missing(&before)?;
    if before.orphans().iter().any(|pin| !planned.contains(pin)) {
        return Err(PinOwnershipError::UnexpectedPins);
    }
    let retained = reverify_and_retain_keyed_staged_history(
        engine,
        store,
        verifier,
        &snapshot,
        request.keys,
        request.now,
    )
    .await?;
    let checked = claim_set(retained.retained().pins())?;
    if checked != planned {
        return Err(GitError::RecoveryPinMismatch.into());
    }
    let mut expected = planned.clone();
    expected.extend(before.owned().iter().cloned());
    if observe(engine, store).await? != expected {
        return Err(GitError::RecoveryPinMismatch.into());
    }
    let pins: Vec<_> = checked.into_iter().collect();
    state.stage_pin_ownership(
        request.expected_head,
        request.binding,
        request.store_id,
        &pins,
        request.now,
    )?;
    let report = inspect_pin_ownership(engine, store, state, request.store_id).await?;
    require_no_missing(&report)?;
    if !report.orphans().is_empty() {
        return Err(PinOwnershipError::UnexpectedPins);
    }
    Ok(RecordedRecoveryHistory {
        checkpoint: state.head()?.clone(),
        retained,
    })
}

/// Reopen-side diagnostic: no missing or unowned refs, complete recorded
/// coverage of the requested history, and fresh native verification.
/// This never repairs, records, signs or publishes.
pub async fn reverify_recorded_keyed_history(
    engine: &GitEngine,
    store: &ManagedStore,
    verifier: &OpenPgpVerifier,
    state: &PreparedMappingStore,
    request: PinOwnershipRequest<'_>,
) -> Result<RecordedRecoveryHistory> {
    let snapshot = snapshot(state, &request)?;
    let planned: BTreeSet<_> = expected_recovery_pin_claims(&snapshot)?
        .into_iter()
        .collect();
    let before = inspect_pin_ownership(engine, store, state, request.store_id).await?;
    require_no_missing(&before)?;
    if !before.orphans().is_empty() {
        return Err(PinOwnershipError::UnexpectedPins);
    }
    let owned: BTreeSet<_> = before.owned().iter().cloned().collect();
    if !planned.is_subset(&owned) {
        return Err(PinOwnershipError::UnrecordedHistory);
    }
    let retained = reverify_retained_keyed_staged_history(
        engine,
        store,
        verifier,
        &snapshot,
        request.keys,
        request.now,
    )
    .await?;
    if claim_set(retained.retained().pins())? != planned
        || observe(engine, store).await? != owned
        || state.head()?.digest() != request.expected_head
    {
        return Err(GitError::RecoveryPinMismatch.into());
    }
    Ok(RecordedRecoveryHistory {
        checkpoint: state.head()?.clone(),
        retained,
    })
}

/// Native evidence and the exact settled v5 journal head after recording.
/// This result has no live authorization or mapping-reuse capability.
#[derive(Clone, Debug)]
pub struct RecordedVerificationBatch {
    checkpoint: TransactionCheckpoint,
    evidence: NativeVerificationEvidence,
}

impl RecordedVerificationBatch {
    pub fn checkpoint(&self) -> &TransactionCheckpoint {
        &self.checkpoint
    }

    pub fn evidence(&self) -> &NativeVerificationEvidence {
        &self.evidence
    }
}

fn initial_evidence_snapshot(
    state: &PreparedMappingStore,
    request: &PinOwnershipRequest<'_>,
) -> Result<MappingReplayHistory> {
    if state.head()?.state().evidence().is_none() {
        return Err(StateError::from(ErrorCode::UnsupportedSchema).into());
    }
    let snapshot = snapshot(state, request)?;
    if snapshot.records().len() != 1 {
        return Err(GitError::UnsupportedAdapter.into());
    }
    Ok(snapshot)
}

fn require_owned_history(
    snapshot: &MappingReplayHistory,
    report: &PinReconciliation,
) -> Result<()> {
    require_no_missing(report)?;
    if !report.orphans().is_empty() {
        return Err(PinOwnershipError::UnexpectedPins);
    }
    let owned: BTreeSet<_> = report.owned().iter().cloned().collect();
    let planned: BTreeSet<_> = expected_recovery_pin_claims(snapshot)?
        .into_iter()
        .collect();
    if !planned.is_subset(&owned) {
        return Err(PinOwnershipError::UnrecordedHistory);
    }
    Ok(())
}

/// Record one active initial-plan aggregate only after actual keyed native
/// evidence generation against retained refs. All persisted ownership is
/// reconciled, and an exact pre-existing journal head is required. No SQL
/// transaction crosses a native await; the host's exclusive custody remains
/// a prerequisite. A failure never deletes or repairs a ref.
pub async fn verify_and_record_initial_mapping(
    engine: &GitEngine,
    store: &ManagedStore,
    verifier: &OpenPgpVerifier,
    state: &mut PreparedMappingStore,
    request: PinOwnershipRequest<'_>,
) -> Result<RecordedVerificationBatch> {
    let snapshot = initial_evidence_snapshot(state, &request)?;
    let before = inspect_pin_ownership(engine, store, state, request.store_id).await?;
    require_owned_history(&snapshot, &before)?;
    let pairs = candidate_pairs(&snapshot);
    let batches = keyed_batches(&snapshot, &pairs, request.keys)?;
    let evidence = engine
        .verify_retained_initial_evidence(
            store,
            verifier,
            KeyedHistoryVerificationRequest {
                batches: &batches,
                now: request.now,
            },
        )
        .await?;
    if inspect_pin_ownership(engine, store, state, request.store_id).await? != before {
        return Err(GitError::RecoveryPinMismatch.into());
    }
    state.stage_native_verification(request.expected_head, request.store_id, &evidence)?;
    let after = inspect_pin_ownership(engine, store, state, request.store_id).await?;
    require_owned_history(&snapshot, &after)?;
    if after.owned() != before.owned() {
        return Err(GitError::RecoveryPinMismatch.into());
    }
    Ok(RecordedVerificationBatch {
        checkpoint: state.head()?.clone(),
        evidence,
    })
}

/// Read-only revalidation of a persisted initial aggregate. An expired
/// original plan may be rechecked but never yields a new successful wire
/// verification document. The original public profile remains historical;
/// no authorization or current profile equivalence is inferred.
pub async fn reverify_persisted_initial_mapping(
    engine: &GitEngine,
    store: &ManagedStore,
    verifier: &OpenPgpVerifier,
    state: &PreparedMappingStore,
    request: PinOwnershipRequest<'_>,
) -> Result<StagedVerificationBatch> {
    let snapshot = initial_evidence_snapshot(state, &request)?;
    let plan_id = &snapshot.records()[0].plan().document().plan_id;
    let recorded = state
        .state()?
        .staged_verification_batches()?
        .into_iter()
        .find(|batch| batch.plan_id() == plan_id)
        .ok_or(PinOwnershipError::UnrecordedVerification)?;
    if recorded.store_id() != request.store_id {
        return Err(PinOwnershipError::StoreIdentityConflict);
    }
    let verified = reverify_recorded_keyed_history(engine, store, verifier, state, request).await?;
    let batches = verified.retained().retained().history().batches();
    if batches.len() != 1 || batches[0].results().len() != recorded.mappings().len() {
        return Err(GitError::VerificationEvidenceMismatch.into());
    }
    for (entry, mapping) in batches[0].results().iter().zip(recorded.mappings()) {
        if &entry.transform().document().source_oid != mapping.source_oid()
            || entry.transform().digest() != mapping.transform_digest()
            || entry.commit().unsigned_oid() != mapping.unsigned_oid()
            || entry.commit().signed_oid() != mapping.signed_oid()
            || entry.commit().tree_oid() != mapping.tree_oid()
            || entry.commit().parent_oid() != mapping.parent_oid()
        {
            return Err(GitError::VerificationEvidenceMismatch.into());
        }
    }
    Ok(recorded)
}
