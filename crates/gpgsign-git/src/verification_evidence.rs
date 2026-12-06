//! Native-derived public verification profiles and active aggregate evidence.
//! These values describe the qualified diagnostic, not trusted enrollment,
//! approval, a live mapping record or a publication permit.

use gpgsign_contracts::{ValidatedVerificationDocument, ValidatedVerifierProfile};
use gpgsign_domain::ContentDigest;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::{
    GitError, PlanVerificationRequest, PublicKeyring, Result, ReverifiedPlanHistory,
    VerifiedPlanBatch,
};

pub(crate) struct ArtifactSnapshot {
    pub(crate) version: String,
    pub(crate) digest: ContentDigest,
    pub(crate) config: Vec<u8>,
}

fn hash(bytes: &[u8]) -> ContentDigest {
    ContentDigest::from_sha256(Sha256::digest(bytes).into())
}

/// Exact public profile document and referenced public artifacts. There is
/// no public constructor or deserializer; only the native adapter builds it.
/// Logical path roles describe the compiled isolated configuration rather
/// than disclosing machine-specific installation or home directories.
#[derive(Debug, Clone)]
pub struct NativeVerifierProfile {
    document: ValidatedVerifierProfile,
    git_config: Vec<u8>,
    gpg_config: Vec<u8>,
    public_keyring: Vec<u8>,
}

impl NativeVerifierProfile {
    pub(crate) fn new(
        git: ArtifactSnapshot,
        gpg: ArtifactSnapshot,
        keyring: &PublicKeyring,
    ) -> Result<Self> {
        if &hash(keyring.public_bytes()) != keyring.digest() {
            return Err(GitError::VerificationEvidenceMismatch);
        }
        let document = ValidatedVerifierProfile::from_value(json!({
            "contract_version": 1,
            "git": {"executable_digest": git.digest, "version": git.version},
            "gpg": {"executable_digest": gpg.digest, "version": gpg.version},
            "git_config_digest": hash(&git.config),
            "gpg_config_digest": hash(&gpg.config),
            "public_keyring_digest": keyring.digest(),
            "verification_rules_version": 1,
        }))
        .map_err(|_| GitError::VerificationEvidenceMismatch)?;
        Ok(Self {
            document,
            git_config: git.config,
            gpg_config: gpg.config,
            public_keyring: keyring.public_bytes().to_vec(),
        })
    }

    pub(crate) fn same_snapshot(&self, other: &Self) -> bool {
        self.document.canonical_bytes() == other.document.canonical_bytes()
            && self.git_config == other.git_config
            && self.gpg_config == other.gpg_config
            && self.public_keyring == other.public_keyring
    }

    pub fn document(&self) -> &ValidatedVerifierProfile {
        &self.document
    }

    pub fn git_config_bytes(&self) -> &[u8] {
        &self.git_config
    }

    pub fn gpg_config_bytes(&self) -> &[u8] {
        &self.gpg_config
    }

    pub fn public_keyring_bytes(&self) -> &[u8] {
        &self.public_keyring
    }
}

/// Opaque native-produced aggregate evidence. The contained wire document
/// is structurally validated, but reading its bytes alone is never proof
/// of native provenance, current authorization or prior publication.
#[derive(Debug, Clone)]
pub struct NativeVerificationEvidence {
    profile: NativeVerifierProfile,
    verification: ValidatedVerificationDocument,
    batch: VerifiedPlanBatch,
}

/// One active continuation aggregate and its complete fresh historical recheck.
/// Earlier batches remain diagnostics even when their original plans expired;
/// no new canonical verification documents are issued for those predecessors.
#[derive(Debug, Clone)]
pub struct NativeContinuationEvidence {
    evidence: NativeVerificationEvidence,
    history: ReverifiedPlanHistory,
}

impl NativeContinuationEvidence {
    pub(crate) fn new(
        evidence: NativeVerificationEvidence,
        history: ReverifiedPlanHistory,
    ) -> Self {
        Self { evidence, history }
    }

    pub fn evidence(&self) -> &NativeVerificationEvidence {
        &self.evidence
    }

    pub fn history(&self) -> &ReverifiedPlanHistory {
        &self.history
    }
}

impl NativeVerificationEvidence {
    pub(crate) fn from_batch(
        request: &PlanVerificationRequest<'_>,
        profile: NativeVerifierProfile,
        batch: VerifiedPlanBatch,
    ) -> Result<Self> {
        let plan = request.plan.document();
        let mismatch = GitError::VerificationEvidenceMismatch;
        if batch.plan_digest() != request.plan.digest()
            || batch.verified_at() != request.now
            || batch.results().len() != plan.commits.len()
            || batch.results().len() != request.candidates.len()
            || &profile.document.document().public_keyring_digest != request.keyring.digest()
        {
            return Err(mismatch);
        }
        let mut results = Vec::with_capacity(batch.results().len());
        let mut parent = &plan.destination_anchor_oid;
        for (index, entry) in batch.results().iter().enumerate() {
            let commit = entry.commit();
            let signature = commit.signature();
            let candidate = &request.candidates[index];
            let transform = request
                .plan
                .resolve_transform(index, parent)
                .map_err(|_| mismatch)?;
            if entry.transform().canonical_bytes() != transform.canonical_bytes()
                || commit.unsigned_oid() != &candidate.unsigned_oid
                || commit.signed_oid() != &candidate.signed_oid
                || commit.parent_oid() != parent
                || commit.tree_oid() != &plan.commits[index].tree_oid
                || commit.configuration_digest() != request.policy.configuration_digest()
                || commit.policy_digest() != &plan.policy.digest
                || commit.context_digest() != batch.context_digest()
                || signature.primary() != &plan.signing.primary_fingerprint
                || signature.signer() != &plan.signing.signing_fingerprint
                || signature.keyring_digest() != &profile.document.document().public_keyring_digest
                || signature.executable_digest()
                    != &profile.document.document().gpg.executable_digest
            {
                return Err(mismatch);
            }
            results.push(json!({
                "source_oid": entry.transform().document().source_oid,
                "signed_oid": commit.signed_oid(),
                "tree_oid": commit.tree_oid(),
                "signed_parent_oid": commit.parent_oid(),
                "format": "openpgp",
                "primary_fingerprint": signature.primary(),
                "signing_fingerprint": signature.signer(),
                "signature_status": "valid",
                "metadata_status": "match",
            }));
            parent = commit.signed_oid();
        }
        let verification = ValidatedVerificationDocument::from_value(
            json!({
                "contract_version": 1,
                "plan_id": plan.plan_id,
                "signing_plan_digest": request.plan.digest(),
                "verifier_profile_digest": profile.document.digest(),
                "verified_at": batch.verified_at(),
                "results": results,
            }),
            request.plan,
            &profile.document,
        )
        .map_err(|_| mismatch)?;
        Ok(Self {
            profile,
            verification,
            batch,
        })
    }

    pub fn profile(&self) -> &NativeVerifierProfile {
        &self.profile
    }

    pub fn verification(&self) -> &ValidatedVerificationDocument {
        &self.verification
    }

    pub fn batch(&self) -> &VerifiedPlanBatch {
        &self.batch
    }
}
