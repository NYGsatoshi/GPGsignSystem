//! Recheck owned, checkpoint-matched replay inputs against actual Git objects.
//! Staged pin claims may be recorded after native checks; no live mapping,
//! approval, publication or signing capability exists.

mod ownership;

pub use ownership::{
    PinOwnershipError, PinOwnershipRequest, PinReconciliation, RecordedRecoveryHistory,
    RecordedVerificationBatch, inspect_pin_ownership, retain_and_record_keyed_history,
    reverify_persisted_initial_mapping, reverify_persisted_mapping_history,
    reverify_recorded_keyed_history, verify_and_record_initial_mapping,
    verify_and_record_mapping_continuation,
};

use std::collections::BTreeSet;

use gpgsign_domain::UtcSeconds;
use gpgsign_git::{
    CommitCandidate, GitEngine, GitError, HistoricalKeyAssessment, HistoricalPlanBatch,
    HistoryVerificationRequest, KeyedHistoricalPlanBatch, KeyedHistoryVerificationRequest,
    ManagedStore, OpenPgpVerifier, PublicKeyring, Result, RetainedPlanHistory,
    ReverifiedPlanHistory,
};
use gpgsign_state::{MappingCheckpoint, MappingReplayHistory};

/// Successful historical diagnostic evidence bound to the exact catalog
/// checkpoint, not evidence that a prior publication or approval occurred.
#[derive(Debug, Clone)]
pub struct ReverifiedStagedHistory {
    checkpoint: MappingCheckpoint,
    history: ReverifiedPlanHistory,
}

impl ReverifiedStagedHistory {
    pub fn checkpoint(&self) -> &MappingCheckpoint {
        &self.checkpoint
    }

    pub fn history(&self) -> &ReverifiedPlanHistory {
        &self.history
    }
}

/// A checked snapshot and observed private recovery pins. This is not a
/// persisted recovery_pin record or evidence of past publication.
#[derive(Debug, Clone)]
pub struct RetainedStagedHistory {
    checkpoint: MappingCheckpoint,
    retained: RetainedPlanHistory,
}

impl RetainedStagedHistory {
    pub fn checkpoint(&self) -> &MappingCheckpoint {
        &self.checkpoint
    }

    pub fn retained(&self) -> &RetainedPlanHistory {
        &self.retained
    }
}

/// Recheck a complete owned snapshot. No SQLite transaction or handle is
/// borrowed across the native process awaits. The host must independently
/// retain the expected checkpoint and admit the current public export, policy
/// and time; this API does not establish those facts.
pub async fn reverify_staged_history(
    engine: &GitEngine,
    store: &ManagedStore,
    verifier: &OpenPgpVerifier,
    snapshot: &MappingReplayHistory,
    keyring: &PublicKeyring,
    now: UtcSeconds,
) -> Result<ReverifiedStagedHistory> {
    let pairs = candidate_pairs(snapshot);
    let batches = plan_batches(snapshot, &pairs);
    let history = engine
        .reverify_plan_history(store, verifier, request(snapshot, &batches, keyring, now))
        .await?;
    check_transforms(snapshot, &history)?;
    Ok(ReverifiedStagedHistory {
        checkpoint: snapshot.checkpoint().clone(),
        history,
    })
}

/// An exact public export and explicit current assessment supplied by the
/// host. The assessment is not authenticated by this library.
pub struct HistoricalPublicKey<'a> {
    pub assessment: &'a HistoricalKeyAssessment,
    pub keyring: &'a PublicKeyring,
}

/// Read-only replay across a narrow signing-key rotation. Resolve each stored
/// policy revision separately; no implicit fallback to the current key.
pub async fn reverify_keyed_staged_history(
    engine: &GitEngine,
    store: &ManagedStore,
    verifier: &OpenPgpVerifier,
    snapshot: &MappingReplayHistory,
    keys: &[HistoricalPublicKey<'_>],
    now: UtcSeconds,
) -> Result<ReverifiedStagedHistory> {
    let pairs = candidate_pairs(snapshot);
    let batches = keyed_batches(snapshot, &pairs, keys)?;
    let history = engine
        .reverify_keyed_plan_history(
            store,
            verifier,
            KeyedHistoryVerificationRequest {
                batches: &batches,
                now,
            },
        )
        .await?;
    check_transforms(snapshot, &history)?;
    Ok(ReverifiedStagedHistory {
        checkpoint: snapshot.checkpoint().clone(),
        history,
    })
}

/// Explicit retention after complete native revalidation. Only the Git
/// adapter's generated private refs are created; no SQLite writes occur.
pub async fn reverify_and_retain_staged_history(
    engine: &GitEngine,
    store: &ManagedStore,
    verifier: &OpenPgpVerifier,
    snapshot: &MappingReplayHistory,
    keyring: &PublicKeyring,
    now: UtcSeconds,
) -> Result<RetainedStagedHistory> {
    let pairs = candidate_pairs(snapshot);
    let batches = plan_batches(snapshot, &pairs);
    let retained = engine
        .reverify_and_retain_plan_history(
            store,
            verifier,
            request(snapshot, &batches, keyring, now),
        )
        .await?;
    check_transforms(snapshot, retained.history())?;
    Ok(RetainedStagedHistory {
        checkpoint: snapshot.checkpoint().clone(),
        retained,
    })
}

/// Reopen-side diagnostic: missing or inconsistent pins block revalidation.
/// This path never creates or repairs a missing ref.
pub async fn reverify_retained_staged_history(
    engine: &GitEngine,
    store: &ManagedStore,
    verifier: &OpenPgpVerifier,
    snapshot: &MappingReplayHistory,
    keyring: &PublicKeyring,
    now: UtcSeconds,
) -> Result<RetainedStagedHistory> {
    let pairs = candidate_pairs(snapshot);
    let batches = plan_batches(snapshot, &pairs);
    let retained = engine
        .reverify_retained_plan_history(store, verifier, request(snapshot, &batches, keyring, now))
        .await?;
    check_transforms(snapshot, retained.history())?;
    Ok(RetainedStagedHistory {
        checkpoint: snapshot.checkpoint().clone(),
        retained,
    })
}

/// Explicitly retain a fully checked rotated history. No database ownership
/// record or authorization is created by this diagnostic.
pub async fn reverify_and_retain_keyed_staged_history(
    engine: &GitEngine,
    store: &ManagedStore,
    verifier: &OpenPgpVerifier,
    snapshot: &MappingReplayHistory,
    keys: &[HistoricalPublicKey<'_>],
    now: UtcSeconds,
) -> Result<RetainedStagedHistory> {
    let pairs = candidate_pairs(snapshot);
    let batches = keyed_batches(snapshot, &pairs, keys)?;
    let retained = engine
        .reverify_and_retain_keyed_plan_history(
            store,
            verifier,
            KeyedHistoryVerificationRequest {
                batches: &batches,
                now,
            },
        )
        .await?;
    check_transforms(snapshot, retained.history())?;
    Ok(RetainedStagedHistory {
        checkpoint: snapshot.checkpoint().clone(),
        retained,
    })
}

/// Checked recovery across the retained key revisions. Never repair a
/// missing pin or fall back to a previously successful key assessment.
pub async fn reverify_retained_keyed_staged_history(
    engine: &GitEngine,
    store: &ManagedStore,
    verifier: &OpenPgpVerifier,
    snapshot: &MappingReplayHistory,
    keys: &[HistoricalPublicKey<'_>],
    now: UtcSeconds,
) -> Result<RetainedStagedHistory> {
    let pairs = candidate_pairs(snapshot);
    let batches = keyed_batches(snapshot, &pairs, keys)?;
    let retained = engine
        .reverify_retained_keyed_plan_history(
            store,
            verifier,
            KeyedHistoryVerificationRequest {
                batches: &batches,
                now,
            },
        )
        .await?;
    check_transforms(snapshot, retained.history())?;
    Ok(RetainedStagedHistory {
        checkpoint: snapshot.checkpoint().clone(),
        retained,
    })
}

fn keyed_batches<'a>(
    snapshot: &'a MappingReplayHistory,
    pairs: &'a [Vec<CommitCandidate>],
    keys: &[HistoricalPublicKey<'a>],
) -> Result<Vec<KeyedHistoricalPlanBatch<'a>>> {
    if keys.is_empty() || keys.len() > snapshot.records().len() {
        return Err(GitError::KeyAssessmentInvalid);
    }
    let mut used = BTreeSet::new();
    let mut batches = Vec::with_capacity(snapshot.records().len());
    for (record, candidates) in snapshot.records().iter().zip(pairs) {
        let plan = record.plan();
        let policy = snapshot
            .policy_for(&plan.document().plan_id)
            .ok_or(GitError::PlanPolicyMismatch)?;
        let revision = &plan.document().signing.profile_revision_id;
        let mut matches = keys
            .iter()
            .filter(|key| &key.assessment.profile_revision_id == revision);
        let key = matches.next().ok_or(GitError::KeyAssessmentInvalid)?;
        if matches.next().is_some() {
            return Err(GitError::KeyAssessmentInvalid);
        }
        used.insert(revision);
        batches.push(KeyedHistoricalPlanBatch {
            plan,
            candidates,
            policy,
            keyring: key.keyring,
            assessment: key.assessment,
        });
    }
    if used.len() != keys.len() {
        return Err(GitError::KeyAssessmentInvalid);
    }
    Ok(batches)
}

fn candidate_pairs(snapshot: &MappingReplayHistory) -> Vec<Vec<CommitCandidate>> {
    snapshot
        .records()
        .iter()
        .map(|record| {
            record
                .candidates()
                .iter()
                .map(|candidate| CommitCandidate {
                    unsigned_oid: candidate.unsigned_oid.clone(),
                    signed_oid: candidate.signed_oid.clone(),
                })
                .collect()
        })
        .collect()
}

fn plan_batches<'a>(
    snapshot: &'a MappingReplayHistory,
    pairs: &'a [Vec<CommitCandidate>],
) -> Vec<HistoricalPlanBatch<'a>> {
    snapshot
        .records()
        .iter()
        .zip(pairs)
        .map(|(record, candidates)| HistoricalPlanBatch {
            plan: record.plan(),
            candidates,
        })
        .collect()
}

fn request<'a>(
    snapshot: &'a MappingReplayHistory,
    batches: &'a [HistoricalPlanBatch<'a>],
    keyring: &'a PublicKeyring,
    now: UtcSeconds,
) -> HistoryVerificationRequest<'a> {
    HistoryVerificationRequest {
        batches,
        policy: snapshot.policy(),
        keyring,
        now,
    }
}

fn check_transforms(
    snapshot: &MappingReplayHistory,
    history: &ReverifiedPlanHistory,
) -> Result<()> {
    if history.batches().len() != snapshot.records().len() {
        return Err(GitError::CommitMetadataMismatch);
    }
    for (batch, record) in history.batches().iter().zip(snapshot.records()) {
        if batch.plan_digest() != record.plan().digest()
            || batch.results().len() != record.transforms().len()
        {
            return Err(GitError::CommitMetadataMismatch);
        }
        for (entry, expected) in batch.results().iter().zip(record.transforms()) {
            if entry.transform().digest() != expected.digest()
                || entry.transform().canonical_bytes() != expected.canonical_bytes()
            {
                return Err(GitError::CommitMetadataMismatch);
            }
        }
    }
    Ok(())
}
