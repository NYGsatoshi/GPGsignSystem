//! Recheck owned, checkpoint-matched replay inputs against actual Git objects.
//! No database mutation, approval, publication or signing capability exists.

use gpgsign_domain::UtcSeconds;
use gpgsign_git::{
    CommitCandidate, GitEngine, GitError, HistoricalPlanBatch, HistoryVerificationRequest,
    ManagedStore, OpenPgpVerifier, PublicKeyring, Result, ReverifiedPlanHistory,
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
    let pairs: Vec<Vec<_>> = snapshot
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
        .collect();
    let batches: Vec<_> = snapshot
        .records()
        .iter()
        .zip(&pairs)
        .map(|(record, candidates)| HistoricalPlanBatch {
            plan: record.plan(),
            candidates,
        })
        .collect();
    let history = engine
        .reverify_plan_history(
            store,
            verifier,
            HistoryVerificationRequest {
                batches: &batches,
                policy: snapshot.policy(),
                keyring,
                now,
            },
        )
        .await?;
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
    Ok(ReverifiedStagedHistory {
        checkpoint: snapshot.checkpoint().clone(),
        history,
    })
}
