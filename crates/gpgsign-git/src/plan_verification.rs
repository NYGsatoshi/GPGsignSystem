//! Plan-bound diagnostic verification. No operation authorization is issued.

use gpgsign_config::ResolvedPolicy;
use gpgsign_contracts::{
    AuthorizationScope, CommitAction, DcoMode, MessagePolicy, PlannedCommit, ValidatedSigningPlan,
    ValidatedTransformDocument,
};
use gpgsign_domain::{ContentDigest, EndpointLocator, GitOid, PlanDigest, UtcSeconds};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{Commit, GitError, GitLimits, PublicKeyring, Result, VerifiedCommit};

/// One candidate pair, ordered exactly as the selected plan entries.
#[derive(Clone, Debug)]
pub struct CommitCandidate {
    pub unsigned_oid: GitOid,
    pub signed_oid: GitOid,
}

/// All facts are selected by the host. The plan and policy are still
/// non-authorizing documents; this is not an approval or trusted registration.
pub struct PlanVerificationRequest<'a> {
    pub plan: &'a ValidatedSigningPlan,
    pub policy: &'a ResolvedPolicy,
    pub keyring: &'a PublicKeyring,
    pub candidates: &'a [CommitCandidate],
    pub now: UtcSeconds,
}

/// Recheck a complete initial batch and its immediate continuation together.
/// Both plans use the same policy, public keyring and supplied time. Nothing
/// about the remote destination or prior publication is inferred.
pub struct PlanContinuationRequest<'a> {
    pub initial: PlanVerificationRequest<'a>,
    pub next_plan: &'a ValidatedSigningPlan,
    pub next_candidates: &'a [CommitCandidate],
}

impl<'a> PlanContinuationRequest<'a> {
    pub(crate) fn next(&self) -> PlanVerificationRequest<'a> {
        PlanVerificationRequest {
            plan: self.next_plan,
            policy: self.initial.policy,
            keyring: self.initial.keyring,
            candidates: self.next_candidates,
            now: self.initial.now,
        }
    }
}

/// Two diagnostic batches checked under one managed-store operation.
/// This is not durable mapping evidence or a publication/dispatch permit.
#[derive(Debug, Clone)]
pub struct VerifiedPlanContinuation {
    initial: VerifiedPlanBatch,
    continuation: VerifiedPlanBatch,
}

impl VerifiedPlanContinuation {
    pub(crate) fn new(initial: VerifiedPlanBatch, continuation: VerifiedPlanBatch) -> Self {
        Self {
            initial,
            continuation,
        }
    }

    pub fn initial(&self) -> &VerifiedPlanBatch {
        &self.initial
    }

    pub fn continuation(&self) -> &VerifiedPlanBatch {
        &self.continuation
    }
}

/// One retained, untrusted batch in a proposed historical chain.
pub struct HistoricalPlanBatch<'a> {
    pub plan: &'a ValidatedSigningPlan,
    pub candidates: &'a [CommitCandidate],
}

/// Present-time cryptographic recheck of a complete proposed chain from its
/// fixed base. Historical plan expiry is not renewed or used as authorization.
pub struct HistoryVerificationRequest<'a> {
    pub batches: &'a [HistoricalPlanBatch<'a>],
    pub policy: &'a ResolvedPolicy,
    pub keyring: &'a PublicKeyring,
    pub now: UtcSeconds,
}

impl<'a> HistoryVerificationRequest<'a> {
    pub(crate) fn batch(&self, batch: &HistoricalPlanBatch<'a>) -> PlanVerificationRequest<'a> {
        PlanVerificationRequest {
            plan: batch.plan,
            policy: self.policy,
            keyring: self.keyring,
            candidates: batch.candidates,
            now: self.now,
        }
    }
}

/// Historical diagnostic evidence only. No assertion of prior approval,
/// publication, current enrollment, or original signing time is made.
#[derive(Debug, Clone)]
pub struct ReverifiedPlanHistory {
    batches: Vec<VerifiedPlanBatch>,
}

impl ReverifiedPlanHistory {
    pub(crate) fn new(batches: Vec<VerifiedPlanBatch>) -> Self {
        Self { batches }
    }

    pub fn batches(&self) -> &[VerifiedPlanBatch] {
        &self.batches
    }
}

/// A diagnostic result from actual source/output objects and cryptography.
/// It has no public constructor or deserializer and is not a dispatch permit.
#[derive(Debug, Clone)]
pub struct VerifiedPlanBatch {
    plan_digest: PlanDigest,
    context_digest: ContentDigest,
    verified_at: UtcSeconds,
    results: Vec<VerifiedPlanEntry>,
}

#[derive(Debug, Clone)]
pub struct VerifiedPlanEntry {
    transform: ValidatedTransformDocument,
    commit: VerifiedCommit,
}

impl VerifiedPlanBatch {
    pub(crate) fn new(
        request: &PlanVerificationRequest<'_>,
        results: Vec<VerifiedPlanEntry>,
    ) -> Self {
        Self {
            plan_digest: request.plan.digest().clone(),
            context_digest: ContentDigest::from_sha256(
                Sha256::digest(request.policy.context().canonical_bytes()).into(),
            ),
            verified_at: request.now,
            results,
        }
    }

    pub fn plan_digest(&self) -> &PlanDigest {
        &self.plan_digest
    }

    pub fn context_digest(&self) -> &ContentDigest {
        &self.context_digest
    }

    pub fn verified_at(&self) -> UtcSeconds {
        self.verified_at
    }

    pub fn results(&self) -> &[VerifiedPlanEntry] {
        &self.results
    }
}

impl VerifiedPlanEntry {
    pub(crate) fn new(transform: ValidatedTransformDocument, commit: VerifiedCommit) -> Self {
        Self { transform, commit }
    }

    pub fn transform(&self) -> &ValidatedTransformDocument {
        &self.transform
    }

    pub fn commit(&self) -> &VerifiedCommit {
        &self.commit
    }
}

pub(crate) fn check_initial_plan(
    request: &PlanVerificationRequest<'_>,
    limits: &GitLimits,
) -> Result<()> {
    check_plan(request, limits, PlanWindow::Active)?;
    check_initial_anchor(request.plan)
}

fn check_initial_anchor(plan: &ValidatedSigningPlan) -> Result<()> {
    let plan = plan.document();
    if plan.base_oid != plan.source_anchor_oid
        || plan.base_oid != plan.destination_anchor_oid
        || !plan.destination.expected.is_absent()
    {
        return Err(GitError::UnsupportedAdapter);
    }
    Ok(())
}

pub(crate) fn check_continuation(
    request: &PlanContinuationRequest<'_>,
    next: &PlanVerificationRequest<'_>,
    limits: &GitLimits,
) -> Result<()> {
    check_initial_plan(&request.initial, limits)?;
    check_plan(next, limits, PlanWindow::Active)?;
    let initial = request.initial.plan.document();
    let continuation = next.plan.document();
    // A proposal is not proof of prior publication. The narrow diagnostic
    // profile nevertheless excludes an initial sign-only proposal.
    if initial.authorization.scope != AuthorizationScope::SignAndPublish {
        return Err(GitError::UnsupportedAdapter);
    }
    if initial.binding_id != continuation.binding_id
        || initial.history_epoch_id != continuation.history_epoch_id
        || initial.base_oid != continuation.base_oid
        || initial.plan_id == continuation.plan_id
        || initial.authorization.created_at > continuation.authorization.created_at
    {
        return Err(GitError::PlanPolicyMismatch);
    }
    let last = request
        .initial
        .candidates
        .last()
        .ok_or(GitError::InvalidSelection)?;
    if initial.selected_source_head_oid != continuation.source_anchor_oid
        || last.signed_oid != continuation.destination_anchor_oid
        || continuation.destination.expected.oid() != Some(&last.signed_oid)
    {
        return Err(GitError::CommitMetadataMismatch);
    }

    // Preserve the entire earlier observation, not only the processed prefix.
    let prior_suffix = &initial.eligible_source_oids[initial.commits.len()..];
    if !continuation.eligible_source_oids.starts_with(prior_suffix) {
        return Err(GitError::SourceChanged);
    }
    let configured = &request.initial.policy.policy().document()["limits"];
    let max_commits = configured["commitsPerPlan"]
        .as_u64()
        .ok_or(GitError::PlanPolicyMismatch)?;
    let max_plan = configured["planBytes"]
        .as_u64()
        .ok_or(GitError::PlanPolicyMismatch)?;
    let count = initial.commits.len() + continuation.eligible_source_oids.len();
    let bytes = request.initial.plan.canonical_bytes().len() + next.plan.canonical_bytes().len();
    if count > limits.max_commits || count as u64 > max_commits || bytes as u64 > max_plan {
        return Err(GitError::BudgetExceeded);
    }

    let mut source_oids = std::collections::BTreeSet::new();
    source_oids.insert(&initial.base_oid);
    for oid in initial.eligible_source_oids[..initial.commits.len()]
        .iter()
        .chain(&continuation.eligible_source_oids)
    {
        if !source_oids.insert(oid) {
            return Err(GitError::HistoryNotLinear);
        }
    }
    let mut signed_oids = std::collections::BTreeSet::new();
    for candidate in request.initial.candidates.iter().chain(next.candidates) {
        if source_oids.contains(&candidate.signed_oid) || !signed_oids.insert(&candidate.signed_oid)
        {
            return Err(GitError::CommitMetadataMismatch);
        }
    }
    Ok(())
}

/// All historical proposals are checked against the one caller-selected
/// policy. No untrusted prior record or anchor bypasses full revalidation.
pub(crate) fn check_history(
    request: &HistoryVerificationRequest<'_>,
    limits: &GitLimits,
) -> Result<()> {
    let first = request.batches.first().ok_or(GitError::InvalidSelection)?;
    if request.batches.len() > limits.max_commits {
        return Err(GitError::BudgetExceeded);
    }
    check_initial_anchor(first.plan)?;
    let fixed = first.plan.document();
    let mut plan_ids = std::collections::BTreeSet::new();
    let mut source_oids = std::collections::BTreeSet::from([&fixed.base_oid]);
    let mut signed_oids = std::collections::BTreeSet::new();
    let mut bytes = 0_usize;
    let mut previous: Option<&HistoricalPlanBatch<'_>> = None;
    for (index, batch) in request.batches.iter().enumerate() {
        check_plan(&request.batch(batch), limits, PlanWindow::Historical)?;
        let plan = batch.plan.document();
        if plan.authorization.scope != AuthorizationScope::SignAndPublish {
            return Err(GitError::UnsupportedAdapter);
        }
        if plan.binding_id != fixed.binding_id
            || plan.history_epoch_id != fixed.history_epoch_id
            || plan.base_oid != fixed.base_oid
            || !plan_ids.insert(&plan.plan_id)
        {
            return Err(GitError::PlanPolicyMismatch);
        }
        if let Some(prior) = previous {
            let old = prior.plan.document();
            let last = prior.candidates.last().ok_or(GitError::InvalidSelection)?;
            if old.authorization.created_at > plan.authorization.created_at {
                return Err(GitError::PlanPolicyMismatch);
            }
            if old.selected_source_head_oid != plan.source_anchor_oid
                || last.signed_oid != plan.destination_anchor_oid
                || plan.destination.expected.oid() != Some(&last.signed_oid)
            {
                return Err(GitError::CommitMetadataMismatch);
            }
            if !plan
                .eligible_source_oids
                .starts_with(&old.eligible_source_oids[old.commits.len()..])
            {
                return Err(GitError::SourceChanged);
            }
        }
        let count = if index + 1 == request.batches.len() {
            plan.eligible_source_oids.len()
        } else {
            plan.commits.len()
        };
        for oid in &plan.eligible_source_oids[..count] {
            if !source_oids.insert(oid) {
                return Err(GitError::HistoryNotLinear);
            }
        }
        for candidate in batch.candidates {
            if !signed_oids.insert(&candidate.signed_oid) {
                return Err(GitError::CommitMetadataMismatch);
            }
        }
        bytes = bytes
            .checked_add(batch.plan.canonical_bytes().len())
            .ok_or(GitError::BudgetExceeded)?;
        previous = Some(batch);
    }
    if !source_oids.is_disjoint(&signed_oids) {
        return Err(GitError::CommitMetadataMismatch);
    }
    let configured = &request.policy.policy().document()["limits"];
    let max_commits = configured["commitsPerPlan"]
        .as_u64()
        .ok_or(GitError::PlanPolicyMismatch)?;
    let max_plan = configured["planBytes"]
        .as_u64()
        .ok_or(GitError::PlanPolicyMismatch)?;
    let count = source_oids.len() - 1;
    if count > limits.max_commits || count as u64 > max_commits || bytes as u64 > max_plan {
        return Err(GitError::BudgetExceeded);
    }
    Ok(())
}

enum PlanWindow {
    Active,
    Historical,
}

// Common checks do not establish the anchors. Only the separate historical
// diagnostic API may admit an expired proposal, and never one from the future.
fn check_plan(
    request: &PlanVerificationRequest<'_>,
    limits: &GitLimits,
    window: PlanWindow,
) -> Result<()> {
    let plan = request.plan.document();
    let context = request.policy.context().document();
    let effective = request.policy.policy().document();
    let configured = &effective["limits"];
    let mismatch = GitError::PlanPolicyMismatch;
    if plan.policy.digest != *request.policy.policy().digest()
        || context["policy_revision_id"].as_str() != Some(plan.policy.revision_id.as_str())
        || context["binding_id"].as_str() != Some(plan.binding_id.as_str())
        || effective["mode"].as_str() != Some(plan.policy.mode.as_str())
        || effective["dco_mode"].as_str() != Some(plan.dco.mode.as_str())
        || effective["enrolled"].as_bool() != Some(true)
    {
        return Err(mismatch);
    }
    // Effects needing a credential registry, reuse disposition or independent
    // consent are outside both supported diagnostic profiles.
    if !matches!(plan.dco.mode, DcoMode::Disabled | DcoMode::Preserve)
        || plan.message_policy != MessagePolicy::Preserve
        || plan
            .commits
            .iter()
            .any(|entry| entry.action != CommitAction::Rebuild)
        || plan.source.credential_profile_id.is_some()
        || plan.destination.credential_profile_id.is_some()
    {
        return Err(GitError::UnsupportedAdapter);
    }
    let source = &context["source_endpoint"];
    let destination = &context["destination_endpoint"];
    for (snapshot, repository, endpoint, revision, identity, transport, head, role) in [
        (
            source,
            plan.source.repository_id.as_str(),
            plan.source.endpoint_id.as_str(),
            plan.source.endpoint_revision_id.as_str(),
            plan.source.endpoint_identity.as_str(),
            plan.source.transport,
            plan.source.head_ref.as_str(),
            "source_ref",
        ),
        (
            destination,
            plan.destination.repository_id.as_str(),
            plan.destination.endpoint_id.as_str(),
            plan.destination.endpoint_revision_id.as_str(),
            plan.destination.endpoint_identity.as_str(),
            plan.destination.transport,
            plan.destination.head_ref.as_str(),
            "destination_ref",
        ),
    ] {
        if snapshot["value"].get("credentialRef").is_some() {
            return Err(GitError::UnsupportedAdapter);
        }
        let locator = EndpointLocator::new(snapshot["value"]["url"].as_str().ok_or(mismatch)?)
            .map_err(|_| mismatch)?;
        if snapshot["repository_id"].as_str() != Some(repository)
            || snapshot["endpoint_id"].as_str() != Some(endpoint)
            || snapshot["revision_id"].as_str() != Some(revision)
            || context[role].as_str() != Some(head)
            || locator.canonical_identity() != identity
            || locator.transport() != transport
        {
            return Err(mismatch);
        }
    }
    let signer = &context["signing_profile"];
    let primary = signer["value"]["fingerprint"].as_str().ok_or(mismatch)?;
    let subkey = signer["value"]["signingSubkeyFingerprint"]
        .as_str()
        .unwrap_or(primary);
    let identity = &context["identity_profile"];
    if signer["profile_id"].as_str() != Some(plan.signing.profile_id.as_str())
        || signer["revision_id"].as_str() != Some(plan.signing.profile_revision_id.as_str())
        || primary != plan.signing.primary_fingerprint.as_str()
        || subkey != plan.signing.signing_fingerprint.as_str()
        || identity["profile_id"].as_str() != Some(plan.identity.profile_id.as_str())
        || identity["revision_id"].as_str() != Some(plan.identity.profile_revision_id.as_str())
        || identity["value"]["committer"]["name"].as_str() != Some(plan.identity.name.as_str())
        || identity["value"]["committer"]["email"].as_str() != Some(plan.identity.email.as_str())
    {
        return Err(mismatch);
    }
    if request.now < plan.authorization.created_at
        || (matches!(window, PlanWindow::Active) && request.now >= plan.authorization.expires_at)
        || plan.authorization.expires_at.as_u64() - plan.authorization.created_at.as_u64()
            > effective["approval_expiration_seconds"]
                .as_u64()
                .ok_or(mismatch)?
    {
        return Err(GitError::PlanWindowInvalid);
    }
    let max_commits = configured["commitsPerPlan"].as_u64().ok_or(mismatch)?;
    let max_plan = configured["planBytes"].as_u64().ok_or(mismatch)?;
    let max_message = configured["commitMessageBytes"].as_u64().ok_or(mismatch)?;
    if plan.eligible_source_oids.len() > limits.max_commits
        || plan.eligible_source_oids.len() as u64 > max_commits
        || request.plan.canonical_bytes().len() as u64 > max_plan
        || plan.commits.iter().any(|entry| {
            entry.source_message_b64.len() as u64 > max_message
                || entry.output_message_b64.len() as u64 > max_message
        })
    {
        return Err(GitError::BudgetExceeded);
    }
    if request.candidates.len() != plan.commits.len() {
        return Err(GitError::InvalidSelection);
    }
    let mut seen = std::collections::BTreeSet::new();
    for candidate in request.candidates {
        for oid in [&candidate.unsigned_oid, &candidate.signed_oid] {
            oid.require_v1()
                .map_err(|_| GitError::UnsupportedObjectFormat)?;
        }
        if !seen.insert(&candidate.signed_oid)
            || candidate.signed_oid == plan.base_oid
            || plan.eligible_source_oids.contains(&candidate.signed_oid)
        {
            return Err(GitError::CommitMetadataMismatch);
        }
    }
    Ok(())
}

fn author_known(author: &[u8], allowed: &Value) -> bool {
    // The commit parser already validated the name/email/date header. Match
    // the exact name and email bytes, not just the email or a normalized name.
    let mut parts = author.rsplitn(3, |byte| *byte == b' ');
    let _ = parts.next();
    let _ = parts.next();
    let Some(person) = parts.next() else {
        return false;
    };
    allowed.as_array().is_some_and(|entries| {
        entries.iter().any(
            |entry| match (entry["name"].as_str(), entry["email"].as_str()) {
                (Some(name), Some(email)) => person == format!("{name} <{email}>").as_bytes(),
                _ => false,
            },
        )
    })
}

pub(crate) fn check_source(
    source: &Commit,
    entry: &PlannedCommit,
    policy: &ResolvedPolicy,
) -> Result<()> {
    if source.oid() != &entry.source_oid
        || source.parents() != std::slice::from_ref(&entry.source_parent_oid)
        || source.tree() != &entry.tree_oid
        || source.author_bytes() != entry.source_author_b64.as_bytes()
        || source.message_bytes() != entry.source_message_b64.as_bytes()
    {
        return Err(GitError::CommitMetadataMismatch);
    }
    if policy.policy().document()["require_known_author"].as_bool() == Some(true)
        && !author_known(
            source.author_bytes(),
            &policy.context().document()["identity_profile"]["value"]["allowedAuthors"],
        )
    {
        return Err(GitError::PlanPolicyMismatch);
    }
    Ok(())
}

pub(crate) fn check_output(commit: &Commit, transform: &ValidatedTransformDocument) -> Result<()> {
    let expected = transform.document();
    let committer = format!(
        "{} <{}> {} {}",
        expected.identity.name,
        expected.identity.email,
        expected.committer_time.as_u64(),
        expected.committer_timezone,
    );
    if commit.tree() != &expected.tree_oid
        || commit.parents() != expected.parent_oids.as_slice()
        || commit.author_bytes() != expected.output_author_b64.as_bytes()
        || commit.committer_bytes() != committer.as_bytes()
        || commit.message_bytes() != expected.output_message_b64.as_bytes()
    {
        return Err(GitError::CommitMetadataMismatch);
    }
    Ok(())
}
