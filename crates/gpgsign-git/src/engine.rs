use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    path::Path,
};

use gpgsign_config::ResolvedPolicy;
use gpgsign_contracts::ValidatedSigningPlan;
use gpgsign_domain::{GitOid, HeadRef, PlanDigest, UtcSeconds};
use tokio::time::timeout;

use crate::{
    Commit, CommitVerificationRequest, GitError, GitLimits, HistoryVerificationRequest,
    KeyedHistoryVerificationRequest, LinearRange, ManagedStore, NativeContinuationEvidence,
    NativeVerificationEvidence, NativeVerifierProfile, OpenPgpVerifier, PlanContinuationRequest,
    PlanVerificationRequest, RecoveryPin, Result, RetainedPlanHistory, ReverifiedPlanHistory,
    TrustedGit, VerifiedCommit, VerifiedPlanBatch, VerifiedPlanContinuation,
    object::{EntryKind, parse_commit, parse_oid, parse_tree},
    paths::git_path,
    plan_verification::{
        VerifiedPlanEntry, check_active_plan, check_continuation, check_history,
        check_initial_plan, check_initial_preflight, check_keyed_history, check_output,
        check_source,
    },
    preflight::UnsignedPreflight,
    process::{Runner, args},
    recovery_pins::{RECOVERY_PREFIX, create_transaction, expected_pins, missing_pins},
    remote_heads::{ExactRemoteHead, RemoteHeadAdvertisement},
    signed_commit::check_preflight,
    store::validate_ref_target,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RefObservation {
    reference: HeadRef,
    oid: GitOid,
}

impl RefObservation {
    pub fn reference(&self) -> &HeadRef {
        &self.reference
    }
    pub fn oid(&self) -> &GitOid {
        &self.oid
    }
}

/// Reachability pin for exact observed bytes. This is not an approval or signature.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Snapshot {
    source_ref: HeadRef,
    head: GitOid,
    private_ref: String,
}

impl Snapshot {
    pub fn source_ref(&self) -> &HeadRef {
        &self.source_ref
    }
    pub fn head(&self) -> &GitOid {
        &self.head
    }
    pub fn private_ref(&self) -> &str {
        &self.private_ref
    }
}

/// Local object-graph evidence for one immutable signing plan. The latest
/// advertisement is still a caller-supplied observation, not authenticated
/// remote identity, freshness, approval, or a publication lease.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceGrowth {
    plan_digest: PlanDigest,
    selected_head: GitOid,
    prior_observed_head: GitOid,
    latest_observed_head: GitOid,
    appended: Vec<GitOid>,
}

impl SourceGrowth {
    pub fn plan_digest(&self) -> &PlanDigest {
        &self.plan_digest
    }

    pub fn selected_head(&self) -> &GitOid {
        &self.selected_head
    }

    pub fn prior_observed_head(&self) -> &GitOid {
        &self.prior_observed_head
    }

    pub fn latest_observed_head(&self) -> &GitOid {
        &self.latest_observed_head
    }

    /// New commits in oldest-first order. None is selected by the old plan.
    pub fn appended(&self) -> &[GitOid] {
        &self.appended
    }
}

/// Typed repository inspection, unsigned preflight and private retention refs.
/// Network transports, arbitrary repository enrollment, signing and publication
/// have no executable entry point in this crate.
#[derive(Clone)]
pub struct GitEngine {
    runner: Runner,
    limits: GitLimits,
}

impl GitEngine {
    pub fn new(git: TrustedGit, limits: GitLimits) -> Result<Self> {
        limits.validate()?;
        Ok(Self {
            runner: Runner::new(git, limits.clone()),
            limits,
        })
    }

    pub async fn create_store(&self, path: impl AsRef<Path>) -> Result<ManagedStore> {
        timeout(
            self.limits.operation_timeout,
            self.create_store_internal(path.as_ref()),
        )
        .await
        .map_err(|_| GitError::Timeout)?
    }

    async fn create_store_internal(&self, path: &Path) -> Result<ManagedStore> {
        let store = ManagedStore::prepare(path)?;
        let arguments = vec![
            OsString::from("init"),
            OsString::from("--bare"),
            OsString::from("--object-format=sha1"),
            OsString::from("--initial-branch=main"),
            OsString::from(format!(
                "--template={}",
                git_path(&store.path().join("empty"))?
            )),
            OsString::from("--"),
            OsString::from(git_path(store.git_dir())?),
        ];
        let output = self
            .runner
            .git(store.path(), None, &arguments, None, 4096)
            .await?;
        if !output.status.success() {
            return Err(GitError::ProcessFailed);
        }
        store.finish_initialization()?;
        store.validate(&self.limits)?;
        self.verify_store_format(&store).await?;
        Ok(store)
    }

    pub async fn open_store(&self, path: impl AsRef<Path>) -> Result<ManagedStore> {
        timeout(self.limits.operation_timeout, async {
            let store = ManagedStore::open(path.as_ref(), &self.limits)?;
            self.verify_store_format(&store).await?;
            self.refs_internal(&store).await?;
            Ok(store)
        })
        .await
        .map_err(|_| GitError::Timeout)?
    }

    pub async fn version(&self, store: &ManagedStore) -> Result<String> {
        let _operation = store
            .operation
            .try_lock()
            .map_err(|_| GitError::StoreBusy)?;
        self.version_internal(store).await
    }

    async fn version_internal(&self, store: &ManagedStore) -> Result<String> {
        let bytes = self
            .command(store, &args(&["--version"]), None, 256)
            .await?;
        let value = std::str::from_utf8(&bytes)
            .map_err(|_| GitError::ProcessFailed)?
            .trim();
        if !value.starts_with("git version ") || value.chars().any(char::is_control) {
            return Err(GitError::ProcessFailed);
        }
        Ok(value.to_owned())
    }

    pub async fn list_heads(&self, store: &ManagedStore) -> Result<Vec<RefObservation>> {
        let _operation = store
            .operation
            .try_lock()
            .map_err(|_| GitError::StoreBusy)?;
        timeout(self.limits.operation_timeout, async {
            store.validate(&self.limits)?;
            Ok(self
                .refs_internal(store)
                .await?
                .into_iter()
                .filter_map(|(reference, oid)| {
                    HeadRef::new(&reference)
                        .ok()
                        .map(|reference| RefObservation { reference, oid })
                })
                .collect())
        })
        .await
        .map_err(|_| GitError::Timeout)?
    }

    /// Observe all private recovery refs under the managed-store operation
    /// lock. The complete ref inventory is validated, including loose and
    /// packed refs. No ref or object is changed, and no ownership is implied.
    pub async fn list_recovery_pins(&self, store: &ManagedStore) -> Result<Vec<RecoveryPin>> {
        let _operation = store
            .operation
            .try_lock()
            .map_err(|_| GitError::StoreBusy)?;
        timeout(self.limits.operation_timeout, async {
            store.validate(&self.limits)?;
            self.refs_internal(store)
                .await?
                .into_keys()
                .filter(|reference| reference.starts_with(RECOVERY_PREFIX))
                .map(|reference| RecoveryPin::parse(&reference))
                .collect()
        })
        .await
        .map_err(|_| GitError::Timeout)?
    }

    pub async fn resolve_head(&self, store: &ManagedStore, reference: &HeadRef) -> Result<GitOid> {
        let _operation = store
            .operation
            .try_lock()
            .map_err(|_| GitError::StoreBusy)?;
        timeout(self.limits.operation_timeout, async {
            store.validate(&self.limits)?;
            self.resolve_internal(store, reference).await
        })
        .await
        .map_err(|_| GitError::Timeout)?
    }

    /// Parse exact metadata and validate the referenced tree/blob closure. Parent
    /// ancestry is a separate inspect_range check, not implied by this method.
    pub async fn read_commit(&self, store: &ManagedStore, oid: &GitOid) -> Result<Commit> {
        let _operation = store
            .operation
            .try_lock()
            .map_err(|_| GitError::StoreBusy)?;
        timeout(self.limits.operation_timeout, async {
            store.validate(&self.limits)?;
            let mut budget = ObjectBudget::default();
            let commit = self.commit_internal(store, oid, &mut budget).await?;
            self.validate_trees(store, vec![commit.tree.clone()], &mut budget)
                .await?;
            Ok(commit)
        })
        .await
        .map_err(|_| GitError::Timeout)?
    }

    /// Create only the unsigned first output of an active initial-binding plan.
    /// Recheck the complete observed source range, then compare the real Git
    /// object with the exact transform bytes. This is a diagnostic write to
    /// an isolated managed object store, not a signing/dispatch capability.
    /// No refs are created or moved. The returned object is unretained; a
    /// failed operation may leave an unreachable diagnostic object.
    pub async fn preflight_initial_entry(
        &self,
        store: &ManagedStore,
        plan: &ValidatedSigningPlan,
        policy: &ResolvedPolicy,
        now: UtcSeconds,
    ) -> Result<GitOid> {
        check_initial_preflight(plan, policy, now, &self.limits)?;
        let transform = plan
            .resolve_transform(0, &plan.document().destination_anchor_oid)
            .map_err(|_| GitError::CommitMetadataMismatch)?;
        let preflight = UnsignedPreflight::new(&transform, &self.limits)?;
        let _operation = store
            .operation
            .try_lock()
            .map_err(|_| GitError::StoreBusy)?;
        timeout(self.policy_deadline(policy)?, async {
            store.validate(&self.limits)?;
            let refs = self.refs_internal(store).await?;
            let mut budget = ObjectBudget::default();
            self.inspect_plan_source(store, plan, policy, &mut budget)
                .await?;
            store.validate_control(&self.limits)?;
            let output = self
                .runner
                .preflight(store.path(), store.git_dir(), &transform, &preflight)
                .await?;
            if !output.status.success() {
                return Err(GitError::ProcessFailed);
            }
            let oid = parse_oid(
                output
                    .stdout
                    .strip_suffix(b"\n")
                    .ok_or(GitError::InvalidObject)?,
            )?;
            let bytes = self
                .raw_object(
                    store,
                    &oid,
                    "commit",
                    self.limits.max_commit_bytes,
                    &mut budget,
                )
                .await?;
            if bytes != preflight.expected_bytes() {
                return Err(GitError::CommitMetadataMismatch);
            }
            let commit = parse_commit(oid.clone(), &bytes, &self.limits)?;
            if commit.source_signature_bytes().is_some() {
                return Err(GitError::CommitMetadataMismatch);
            }
            check_output(&commit, &transform)?;
            store.validate(&self.limits)?;
            if self.refs_internal(store).await? != refs {
                return Err(GitError::SourceChanged);
            }
            Ok(oid)
        })
        .await
        .map_err(|_| GitError::Timeout)?
    }

    /// Verify one signed managed commit against an exact unsigned preflight.
    /// The complete unsigned bytes must match; the signed object's tree is
    /// checked and its single parent must exist as a valid commit. This is
    /// diagnostic evidence, not plan approval or a publication permit.
    pub async fn verify_signed_commit(
        &self,
        store: &ManagedStore,
        verifier: &OpenPgpVerifier,
        request: CommitVerificationRequest<'_>,
    ) -> Result<VerifiedCommit> {
        let _operation = store
            .operation
            .try_lock()
            .map_err(|_| GitError::StoreBusy)?;
        timeout(self.limits.operation_timeout, async {
            store.validate(&self.limits)?;
            let mut budget = ObjectBudget::default();
            let unsigned = self
                .raw_object(
                    store,
                    request.unsigned_oid,
                    "commit",
                    self.limits.max_commit_bytes,
                    &mut budget,
                )
                .await?;
            let signed = self
                .raw_object(
                    store,
                    request.signed_oid,
                    "commit",
                    self.limits.max_commit_bytes,
                    &mut budget,
                )
                .await?;
            let checked = check_preflight(
                request.unsigned_oid,
                &unsigned,
                request.signed_oid,
                &signed,
                &self.limits,
            )?;
            self.commit_internal(store, &checked.commit.parents()[0], &mut budget)
                .await?;
            self.validate_trees(store, vec![checked.commit.tree().clone()], &mut budget)
                .await?;
            let signature = verifier
                .verify(
                    request.policy,
                    request.keyring,
                    &unsigned,
                    &checked.signature,
                    request.now,
                )
                .await?;
            Ok(VerifiedCommit::new(&request, &checked.commit, signature))
        })
        .await
        .map_err(|_| GitError::Timeout)?
    }

    /// Verify a bounded initial-binding batch against its exact plan and policy.
    /// No trusted registration, durable approval, or publication authority is
    /// inferred from these caller-selected inputs.
    pub async fn verify_plan_batch(
        &self,
        store: &ManagedStore,
        verifier: &OpenPgpVerifier,
        request: PlanVerificationRequest<'_>,
    ) -> Result<VerifiedPlanBatch> {
        check_initial_plan(&request, &self.limits)?;
        let _operation = store
            .operation
            .try_lock()
            .map_err(|_| GitError::StoreBusy)?;
        timeout(self.batch_deadline(&request)?, async {
            store.validate(&self.limits)?;
            let mut budget = ObjectBudget::default();
            self.verify_batch_internal(store, verifier, &request, &mut budget)
                .await
        })
        .await
        .map_err(|_| GitError::Timeout)?
    }

    /// Generate the Phase 0 aggregate verification document from actual
    /// native results, not caller-supplied profile or success strings.
    /// Only the active initial-plan profile is admitted. A past-plan
    /// diagnostic is deliberately not converted to an in-window record.
    pub async fn verify_plan_batch_evidence(
        &self,
        store: &ManagedStore,
        verifier: &OpenPgpVerifier,
        request: PlanVerificationRequest<'_>,
    ) -> Result<NativeVerificationEvidence> {
        check_initial_plan(&request, &self.limits)?;
        self.verify_evidence_internal(store, verifier, &request, false)
            .await
    }

    /// Active initial-plan evidence with current keyed assessment and all
    /// required recovery pins present throughout the locked operation.
    /// Never creates a missing pin or accepts an expired historical plan.
    pub async fn verify_retained_initial_evidence(
        &self,
        store: &ManagedStore,
        verifier: &OpenPgpVerifier,
        request: KeyedHistoryVerificationRequest<'_>,
    ) -> Result<NativeVerificationEvidence> {
        if request.batches.len() != 1 {
            return Err(GitError::UnsupportedAdapter);
        }
        let batches = check_keyed_history(&request, &self.limits)?;
        let batch = &batches[0];
        check_initial_plan(batch, &self.limits)?;
        self.verify_evidence_internal(store, verifier, batch, true)
            .await
    }

    /// Generate only the active newest aggregate after rechecking the complete
    /// retained keyed history. Expired predecessors remain historical results;
    /// their original wire records are neither recreated nor renewed. No pin
    /// is created, and host key/time inputs do not establish authorization.
    pub async fn verify_retained_continuation_evidence(
        &self,
        store: &ManagedStore,
        verifier: &OpenPgpVerifier,
        request: KeyedHistoryVerificationRequest<'_>,
    ) -> Result<NativeContinuationEvidence> {
        if request.batches.len() < 2 {
            return Err(GitError::UnsupportedAdapter);
        }
        let batches = check_keyed_history(&request, &self.limits)?;
        let first = batches.first().ok_or(GitError::InvalidSelection)?;
        let last = batches.last().ok_or(GitError::InvalidSelection)?;
        check_active_plan(last, &self.limits)?;
        let pins = expected_pins(&batches, self.limits.max_refs)?;
        let _operation = store
            .operation
            .try_lock()
            .map_err(|_| GitError::StoreBusy)?;
        // The accepted rotation profile preserves effective operation limits.
        timeout(self.batch_deadline(first)?, async {
            store.validate(&self.limits)?;
            let inventory = self.refs_internal(store).await?;
            if !missing_pins(&pins, &inventory)?.is_empty() {
                return Err(GitError::RecoveryPinMissing);
            }
            let before = self
                .capture_verifier_profile(store, verifier, last.keyring)
                .await?;
            let history = self
                .verify_history_internal(store, verifier, &batches)
                .await?;
            store.validate(&self.limits)?;
            let after = self
                .capture_verifier_profile(store, verifier, last.keyring)
                .await?;
            if !before.same_snapshot(&after) {
                return Err(GitError::VerificationEvidenceMismatch);
            }
            if self.refs_internal(store).await? != inventory {
                return Err(GitError::SourceChanged);
            }
            let batch = history
                .batches()
                .last()
                .ok_or(GitError::InvalidSelection)?
                .clone();
            let evidence = NativeVerificationEvidence::from_batch(last, before, batch)?;
            Ok(NativeContinuationEvidence::new(evidence, history))
        })
        .await
        .map_err(|_| GitError::Timeout)?
    }

    async fn verify_evidence_internal(
        &self,
        store: &ManagedStore,
        verifier: &OpenPgpVerifier,
        request: &PlanVerificationRequest<'_>,
        require_pins: bool,
    ) -> Result<NativeVerificationEvidence> {
        let _operation = store
            .operation
            .try_lock()
            .map_err(|_| GitError::StoreBusy)?;
        timeout(self.batch_deadline(request)?, async {
            store.validate(&self.limits)?;
            let inventory = if require_pins {
                let pins = expected_pins(std::slice::from_ref(request), self.limits.max_refs)?;
                let refs = self.refs_internal(store).await?;
                if !missing_pins(&pins, &refs)?.is_empty() {
                    return Err(GitError::RecoveryPinMissing);
                }
                Some(refs)
            } else {
                None
            };
            let before = self
                .capture_verifier_profile(store, verifier, request.keyring)
                .await?;
            let mut budget = ObjectBudget::default();
            let batch = self
                .verify_batch_internal(store, verifier, request, &mut budget)
                .await?;
            store.validate(&self.limits)?;
            let after = self
                .capture_verifier_profile(store, verifier, request.keyring)
                .await?;
            if !before.same_snapshot(&after) {
                return Err(GitError::VerificationEvidenceMismatch);
            }
            if let Some(inventory) = inventory
                && self.refs_internal(store).await? != inventory
            {
                return Err(GitError::SourceChanged);
            }
            NativeVerificationEvidence::from_batch(request, before, batch)
        })
        .await
        .map_err(|_| GitError::Timeout)?
    }

    async fn capture_verifier_profile(
        &self,
        store: &ManagedStore,
        verifier: &OpenPgpVerifier,
        keyring: &crate::PublicKeyring,
    ) -> Result<NativeVerifierProfile> {
        let git = self
            .runner
            .verification_artifact(self.version_internal(store).await?)?;
        let gpg = verifier.verification_artifact().await?;
        NativeVerifierProfile::new(git, gpg, keyring)
    }

    /// Recheck an initial batch and its immediate append-only continuation.
    /// Both batches share one store lock, deadline, object budget and provider.
    /// The caller's proposed existing destination is not a remote observation.
    pub async fn verify_plan_continuation(
        &self,
        store: &ManagedStore,
        verifier: &OpenPgpVerifier,
        request: PlanContinuationRequest<'_>,
    ) -> Result<VerifiedPlanContinuation> {
        let next = request.next();
        check_continuation(&request, &next, &self.limits)?;
        let _operation = store
            .operation
            .try_lock()
            .map_err(|_| GitError::StoreBusy)?;
        timeout(self.batch_deadline(&request.initial)?, async {
            store.validate(&self.limits)?;
            let mut budget = ObjectBudget::default();
            let initial = self
                .verify_batch_internal(store, verifier, &request.initial, &mut budget)
                .await?;
            // Only a successfully verified prior output can establish the
            // proposed destination anchor for the continuation.
            let last = initial.results().last().ok_or(GitError::InvalidSelection)?;
            if last.commit().signed_oid() != &next.plan.document().destination_anchor_oid {
                return Err(GitError::CommitMetadataMismatch);
            }
            let continuation = self
                .verify_batch_internal(store, verifier, &next, &mut budget)
                .await?;
            Ok(VerifiedPlanContinuation::new(initial, continuation))
        })
        .await
        .map_err(|_| GitError::Timeout)?
    }

    /// Reverify retained history from the fixed base at the supplied current
    /// time. Expiry of a historical proposal does not relax current key checks.
    /// A single operation lock and cumulative budget cover every batch.
    pub async fn reverify_plan_history(
        &self,
        store: &ManagedStore,
        verifier: &OpenPgpVerifier,
        request: HistoryVerificationRequest<'_>,
    ) -> Result<ReverifiedPlanHistory> {
        check_history(&request, &self.limits)?;
        let first = request.batch(&request.batches[0]);
        let _operation = store
            .operation
            .try_lock()
            .map_err(|_| GitError::StoreBusy)?;
        timeout(self.batch_deadline(&first)?, async {
            store.validate(&self.limits)?;
            self.verify_history_internal(store, verifier, &request.requests())
                .await
        })
        .await
        .map_err(|_| GitError::Timeout)?
    }

    /// Recheck a key-rotated historical chain using explicit, same-time
    /// assessments and the exact public export for each immutable revision.
    /// This separate read-only API does not admit trusted key status or consent.
    pub async fn reverify_keyed_plan_history(
        &self,
        store: &ManagedStore,
        verifier: &OpenPgpVerifier,
        request: KeyedHistoryVerificationRequest<'_>,
    ) -> Result<ReverifiedPlanHistory> {
        let batches = check_keyed_history(&request, &self.limits)?;
        let _operation = store
            .operation
            .try_lock()
            .map_err(|_| GitError::StoreBusy)?;
        // The rotation boundary preserves effective operation limits.
        timeout(self.batch_deadline(&batches[0])?, async {
            store.validate(&self.limits)?;
            self.verify_history_internal(store, verifier, &batches)
                .await
        })
        .await
        .map_err(|_| GitError::Timeout)?
    }

    /// Explicitly create missing private recovery refs only after all actual
    /// objects and signatures have passed. Existing refs are never rewritten.
    /// A timeout or I/O failure can leave owned pins; do not clean them up.
    pub async fn reverify_and_retain_plan_history(
        &self,
        store: &ManagedStore,
        verifier: &OpenPgpVerifier,
        request: HistoryVerificationRequest<'_>,
    ) -> Result<RetainedPlanHistory> {
        check_history(&request, &self.limits)?;
        self.history_with_pins(store, verifier, &request.requests(), true)
            .await
    }

    /// Checked recovery: require every expected pin before native verification.
    /// This path never repairs, overwrites or creates refs.
    pub async fn reverify_retained_plan_history(
        &self,
        store: &ManagedStore,
        verifier: &OpenPgpVerifier,
        request: HistoryVerificationRequest<'_>,
    ) -> Result<RetainedPlanHistory> {
        check_history(&request, &self.limits)?;
        self.history_with_pins(store, verifier, &request.requests(), false)
            .await
    }

    /// Retain a rotated history only after the full keyed profile and every
    /// actual signature pass. No implicit fallback to the single-key path.
    pub async fn reverify_and_retain_keyed_plan_history(
        &self,
        store: &ManagedStore,
        verifier: &OpenPgpVerifier,
        request: KeyedHistoryVerificationRequest<'_>,
    ) -> Result<RetainedPlanHistory> {
        let batches = check_keyed_history(&request, &self.limits)?;
        self.history_with_pins(store, verifier, &batches, true)
            .await
    }

    /// Read-only recovery of a retained rotated history. The supplied current
    /// key assessments remain mandatory and all expected refs must exist.
    pub async fn reverify_retained_keyed_plan_history(
        &self,
        store: &ManagedStore,
        verifier: &OpenPgpVerifier,
        request: KeyedHistoryVerificationRequest<'_>,
    ) -> Result<RetainedPlanHistory> {
        let batches = check_keyed_history(&request, &self.limits)?;
        self.history_with_pins(store, verifier, &batches, false)
            .await
    }

    // All callers must validate the complete historical profile first.
    // Ref creation and native verification share one operation lock and
    // deadline; neither a prior diagnostic nor a claimed pin skips either.
    async fn history_with_pins(
        &self,
        store: &ManagedStore,
        verifier: &OpenPgpVerifier,
        batches: &[PlanVerificationRequest<'_>],
        allow_create: bool,
    ) -> Result<RetainedPlanHistory> {
        let pins = expected_pins(batches, self.limits.max_refs)?;
        let first = batches.first().ok_or(GitError::InvalidSelection)?;
        let _operation = store
            .operation
            .try_lock()
            .map_err(|_| GitError::StoreBusy)?;
        timeout(self.batch_deadline(first)?, async {
            store.validate(&self.limits)?;
            let before = self.refs_internal(store).await?;
            let missing = missing_pins(&pins, &before)?;
            if !allow_create && !missing.is_empty() {
                return Err(GitError::RecoveryPinMissing);
            }
            if before.len() + missing.len() > self.limits.max_refs {
                return Err(GitError::BudgetExceeded);
            }
            let history = self
                .verify_history_internal(store, verifier, batches)
                .await?;
            // Do not derive writes from a changed inventory or accept a
            // substituted pin that appeared during native verification.
            let current = self.refs_internal(store).await?;
            if current != before {
                return Err(GitError::SourceChanged);
            }
            let created = missing.len();
            if created != 0 {
                let input = create_transaction(&pins, &current);
                self.command(
                    store,
                    &args(&[
                        "-c",
                        "core.fsync=objects,reference",
                        "-c",
                        "core.fsyncMethod=fsync",
                        "update-ref",
                        "--no-deref",
                        "--stdin",
                    ]),
                    Some(input.as_bytes()),
                    4096,
                )
                .await?;
            }
            let mut expected = before;
            for pin in &pins {
                expected.insert(pin.reference().to_owned(), pin.oid().clone());
            }
            let after = self.refs_internal(store).await?;
            if !missing_pins(&pins, &after)?.is_empty() {
                return Err(GitError::RecoveryPinMissing);
            }
            if after != expected {
                return Err(GitError::SourceChanged);
            }
            Ok(RetainedPlanHistory::new(history, pins, created))
        })
        .await
        .map_err(|_| GitError::Timeout)?
    }

    // The caller holds the store lock, checks the historical plan profile
    // and owns the whole-operation deadline.
    async fn verify_history_internal(
        &self,
        store: &ManagedStore,
        verifier: &OpenPgpVerifier,
        batches: &[PlanVerificationRequest<'_>],
    ) -> Result<ReverifiedPlanHistory> {
        let mut budget = ObjectBudget::default();
        let mut results: Vec<VerifiedPlanBatch> = Vec::with_capacity(batches.len());
        for batch in batches {
            if let Some(prior) = results.last() {
                let last = prior.results().last().ok_or(GitError::InvalidSelection)?;
                if last.commit().signed_oid() != &batch.plan.document().destination_anchor_oid {
                    return Err(GitError::CommitMetadataMismatch);
                }
            }
            results.push(
                self.verify_batch_internal(store, verifier, batch, &mut budget)
                    .await?,
            );
        }
        Ok(ReverifiedPlanHistory::new(results))
    }

    fn batch_deadline(&self, request: &PlanVerificationRequest<'_>) -> Result<std::time::Duration> {
        self.policy_deadline(request.policy)
    }

    fn policy_deadline(&self, policy: &ResolvedPolicy) -> Result<std::time::Duration> {
        let seconds = policy.policy().document()["limits"]["operationTimeoutSeconds"]
            .as_u64()
            .ok_or(GitError::PlanPolicyMismatch)?;
        Ok(self
            .limits
            .operation_timeout
            .min(std::time::Duration::from_secs(seconds)))
    }

    // Shared by preflight and verification: do not trust a selected prefix
    // without checking the complete observed source range and tree closure.
    async fn inspect_plan_source(
        &self,
        store: &ManagedStore,
        signing_plan: &ValidatedSigningPlan,
        policy: &ResolvedPolicy,
        budget: &mut ObjectBudget,
    ) -> Result<()> {
        let plan = signing_plan.document();
        let anchor = self
            .commit_internal(store, &plan.source_anchor_oid, budget)
            .await?;
        let mut trees = vec![anchor.tree().clone()];
        let mut parent = plan.source_anchor_oid.clone();
        // Inspect the entire observed source range, including the suffix
        // beyond the selected prefix, rather than trusting claimed OIDs.
        for (index, oid) in plan.eligible_source_oids.iter().enumerate() {
            let source = self.commit_internal(store, oid, budget).await?;
            if source.parents() != std::slice::from_ref(&parent) || oid == &plan.base_oid {
                return Err(GitError::HistoryNotLinear);
            }
            if let Some(entry) = plan.commits.get(index) {
                check_source(&source, entry, policy)?;
            }
            trees.push(source.tree().clone());
            parent = oid.clone();
        }
        self.validate_trees(store, trees, budget).await
    }

    // Only reachable after the caller has established the anchor profile.
    async fn verify_batch_internal(
        &self,
        store: &ManagedStore,
        verifier: &OpenPgpVerifier,
        request: &PlanVerificationRequest<'_>,
        budget: &mut ObjectBudget,
    ) -> Result<VerifiedPlanBatch> {
        let plan = request.plan.document();
        self.inspect_plan_source(store, request.plan, request.policy, budget)
            .await?;
        let mut parent = plan.destination_anchor_oid.clone();
        let mut results = Vec::with_capacity(request.candidates.len());
        for (index, candidate) in request.candidates.iter().enumerate() {
            let transform = request
                .plan
                .resolve_transform(index, &parent)
                .map_err(|_| GitError::CommitMetadataMismatch)?;
            let unsigned = self
                .raw_object(
                    store,
                    &candidate.unsigned_oid,
                    "commit",
                    self.limits.max_commit_bytes,
                    budget,
                )
                .await?;
            let signed = self
                .raw_object(
                    store,
                    &candidate.signed_oid,
                    "commit",
                    self.limits.max_commit_bytes,
                    budget,
                )
                .await?;
            let checked = check_preflight(
                &candidate.unsigned_oid,
                &unsigned,
                &candidate.signed_oid,
                &signed,
                &self.limits,
            )?;
            check_output(&checked.commit, &transform)?;
            // The exact output tree was already verified in the source
            // walk. The parent is the checked base or prior verified output.
            let signature = verifier
                .verify(
                    request.policy,
                    request.keyring,
                    &unsigned,
                    &checked.signature,
                    request.now,
                )
                .await?;
            let single = CommitVerificationRequest {
                unsigned_oid: &candidate.unsigned_oid,
                signed_oid: &candidate.signed_oid,
                policy: request.policy,
                keyring: request.keyring,
                now: request.now,
            };
            let commit = VerifiedCommit::new(&single, &checked.commit, signature);
            parent = candidate.signed_oid.clone();
            results.push(VerifiedPlanEntry::new(transform, commit));
        }
        Ok(VerifiedPlanBatch::new(request, results))
    }

    /// Validate every commit from observed head back to the fixed base, including
    /// commits beyond the selected prefix. No moving merge-base inference occurs.
    pub async fn inspect_range(
        &self,
        store: &ManagedStore,
        base: &GitOid,
        observed_head: &GitOid,
        selected_count: usize,
    ) -> Result<LinearRange> {
        let _operation = store
            .operation
            .try_lock()
            .map_err(|_| GitError::StoreBusy)?;
        self.check_range_input(base, observed_head, selected_count)?;
        timeout(self.limits.operation_timeout, async {
            store.validate(&self.limits)?;
            self.inspect_range_internal(store, base, observed_head, selected_count)
                .await
        })
        .await
        .map_err(|_| GitError::Timeout)?
    }

    /// Inspect only the exact pinned observation, not the current live head.
    /// The host must independently select the correct managed store and fixed
    /// base. A Snapshot is not persistent admission or a signing capability.
    /// Recheck the complete ref inventory around the bounded object walk;
    /// missing or retargeted pins are rejected without repair or replacement.
    pub async fn inspect_snapshot_range(
        &self,
        store: &ManagedStore,
        snapshot: &Snapshot,
        base: &GitOid,
        selected_count: usize,
    ) -> Result<LinearRange> {
        let _operation = store
            .operation
            .try_lock()
            .map_err(|_| GitError::StoreBusy)?;
        self.check_range_input(base, snapshot.head(), selected_count)?;
        timeout(self.limits.operation_timeout, async {
            store.validate(&self.limits)?;
            let before = self.refs_internal(store).await?;
            match before.get(snapshot.private_ref()) {
                None => return Err(GitError::MissingRef),
                Some(oid) if oid != snapshot.head() => {
                    return Err(GitError::VerificationEvidenceMismatch);
                }
                Some(_) => {}
            }
            let range = self
                .inspect_range_internal(store, base, snapshot.head(), selected_count)
                .await?;
            store.validate(&self.limits)?;
            if self.refs_internal(store).await? != before {
                return Err(GitError::SourceChanged);
            }
            Ok(range)
        })
        .await
        .map_err(|_| GitError::Timeout)?
    }

    fn check_range_input(
        &self,
        base: &GitOid,
        observed_head: &GitOid,
        selected_count: usize,
    ) -> Result<()> {
        if selected_count == 0 || selected_count > self.limits.max_commits {
            return Err(GitError::InvalidSelection);
        }
        base.require_v1()
            .map_err(|_| GitError::UnsupportedObjectFormat)?;
        observed_head
            .require_v1()
            .map_err(|_| GitError::UnsupportedObjectFormat)?;
        Ok(())
    }

    // Caller holds the store operation lock, has checked the input and store,
    // and owns the overall deadline. Both entry points share all object budgets.
    async fn inspect_range_internal(
        &self,
        store: &ManagedStore,
        base: &GitOid,
        observed_head: &GitOid,
        selected_count: usize,
    ) -> Result<LinearRange> {
        let mut budget = ObjectBudget::default();
        let base_commit = self.commit_internal(store, base, &mut budget).await?;
        if base == observed_head {
            return Err(GitError::NoChanges);
        }
        let mut current = observed_head.clone();
        let mut seen = BTreeSet::new();
        let mut commits = Vec::new();
        while &current != base {
            if commits.len() >= self.limits.max_commits {
                return Err(GitError::BudgetExceeded);
            }
            if !seen.insert(current.clone()) {
                return Err(GitError::InvalidObject);
            }
            let commit = self.commit_internal(store, &current, &mut budget).await?;
            match commit.parents.as_slice() {
                [parent] => current = parent.clone(),
                [] => return Err(GitError::BaseNotAncestor),
                _ => return Err(GitError::HistoryNotLinear),
            }
            commits.push(commit);
        }
        if selected_count > commits.len() {
            return Err(GitError::InvalidSelection);
        }
        let trees = std::iter::once(base_commit.tree)
            .chain(commits.iter().map(|commit| commit.tree.clone()))
            .collect();
        self.validate_trees(store, trees, &mut budget).await?;
        commits.reverse();
        Ok(LinearRange {
            base: base.clone(),
            observed_head: observed_head.clone(),
            commits,
            selected_count,
        })
    }

    /// Check whether a caller-supplied latest source advertisement preserves
    /// the plan's entire original observation, including its unselected
    /// suffix. Read and verify the complete current linear range under the
    /// existing store lock, object/tree limits and operation deadline.
    ///
    /// This diagnostic checks local ancestry and selected source metadata,
    /// not endpoint origin, observation freshness, policy admission, output
    /// verification, approval, or current dispatch eligibility. It never
    /// modifies the plan, selects an appended commit, or updates a ref.
    pub async fn inspect_plan_source_growth(
        &self,
        store: &ManagedStore,
        signing_plan: &ValidatedSigningPlan,
        latest: &ExactRemoteHead,
    ) -> Result<SourceGrowth> {
        let plan = signing_plan.document();
        if latest.reference() != &plan.source.head_ref {
            return Err(GitError::InvalidRef);
        }
        let RemoteHeadAdvertisement::Present(latest_oid) = latest.advertisement() else {
            // Not advertised does not prove deletion.
            return Err(GitError::MissingRef);
        };
        if plan.eligible_source_oids.len() > self.limits.max_commits {
            return Err(GitError::BudgetExceeded);
        }

        let range = self
            .inspect_range(
                store,
                &plan.source_anchor_oid,
                latest_oid,
                plan.commits.len(),
            )
            .await?;
        let eligible = range.eligible();
        let prior_count = plan.eligible_source_oids.len();
        if eligible.len() < prior_count
            || eligible
                .iter()
                .zip(&plan.eligible_source_oids)
                .any(|(actual, expected)| actual.oid() != expected)
            || eligible.iter().any(|commit| commit.oid() == &plan.base_oid)
        {
            return Err(GitError::SourceChanged);
        }
        for (actual, expected) in range.selected().iter().zip(&plan.commits) {
            if actual.oid() != &expected.source_oid
                || actual.parents() != std::slice::from_ref(&expected.source_parent_oid)
                || actual.tree() != &expected.tree_oid
                || actual.author_bytes() != expected.source_author_b64.as_bytes()
                || actual.message_bytes() != expected.source_message_b64.as_bytes()
            {
                return Err(GitError::CommitMetadataMismatch);
            }
        }

        Ok(SourceGrowth {
            plan_digest: signing_plan.digest().clone(),
            selected_head: plan.selected_source_head_oid.clone(),
            prior_observed_head: plan.observed_source_head_oid.clone(),
            latest_observed_head: latest_oid.clone(),
            appended: eligible[prior_count..]
                .iter()
                .map(|commit| commit.oid().clone())
                .collect(),
        })
    }

    /// Pin the exact current head inside this managed store. No objects are
    /// fetched, no source branch is modified, and no external ref is published.
    pub async fn capture_snapshot(
        &self,
        store: &ManagedStore,
        reference: &HeadRef,
    ) -> Result<Snapshot> {
        self.capture_snapshot_internal(store, reference, None).await
    }

    /// Retain only the exact advertised head already present at its named
    /// local managed-store ref. Do not silently substitute a different tip.
    /// The advertisement is caller-supplied data, not proof of endpoint
    /// origin, freshness, enrollment, approval or a successful remote fetch.
    pub async fn capture_advertised_snapshot(
        &self,
        store: &ManagedStore,
        observation: &ExactRemoteHead,
    ) -> Result<Snapshot> {
        let RemoteHeadAdvertisement::Present(oid) = observation.advertisement() else {
            // A missing advertisement is not proof of deletion or absence.
            return Err(GitError::MissingRef);
        };
        self.capture_snapshot_internal(store, observation.reference(), Some(oid))
            .await
    }

    async fn capture_snapshot_internal(
        &self,
        store: &ManagedStore,
        reference: &HeadRef,
        expected_head: Option<&GitOid>,
    ) -> Result<Snapshot> {
        let _operation = store
            .operation
            .try_lock()
            .map_err(|_| GitError::StoreBusy)?;
        timeout(self.limits.operation_timeout, async {
            store.validate(&self.limits)?;
            let before = self.refs_internal(store).await?;
            if before.len() >= self.limits.max_refs {
                return Err(GitError::BudgetExceeded);
            }
            let head = self.resolve_internal(store, reference).await?;
            if expected_head.is_some_and(|expected| expected != &head)
                || before.get(reference.as_str()) != Some(&head)
            {
                return Err(GitError::SourceChanged);
            }
            let mut budget = ObjectBudget::default();
            let commit = self.commit_internal(store, &head, &mut budget).await?;
            self.validate_trees(store, vec![commit.tree], &mut budget)
                .await?;
            if self.refs_internal(store).await? != before {
                return Err(GitError::SourceChanged);
            }
            let unique = tempfile::Builder::new()
                .prefix("snapshot-")
                .tempfile_in(store.path().join("temp"))?;
            let name = unique
                .path()
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or(GitError::InvalidInput)?;
            let private_ref = format!("refs/gpgsignsystem/snapshots/{name}");
            // The source is verified, never updated. Git checks its old OID
            // in the same transaction that creates the absent private ref.
            // Any pre-commit failure leaves no newly created snapshot ref.
            let input = format!(
                "start\noption no-deref\nverify {} {}\noption no-deref\ncreate {private_ref} {}\nprepare\ncommit\n",
                reference.as_str(),
                head.hex(),
                head.hex(),
            );
            self.command(
                store,
                &args(&["update-ref", "--no-deref", "--stdin"]),
                Some(input.as_bytes()),
                4096,
            )
            .await?;
            drop(unique);
            let mut expected = before;
            expected.insert(private_ref.clone(), head.clone());
            store.validate(&self.limits)?;
            if self.refs_internal(store).await? != expected {
                // A post-commit failure retains the exact original pin for
                // recovery; never overwrite it or silently retry.
                return Err(GitError::SourceChanged);
            }
            Ok(Snapshot {
                source_ref: reference.clone(),
                head,
                private_ref,
            })
        })
        .await
        .map_err(|_| GitError::Timeout)?
    }

    async fn verify_store_format(&self, store: &ManagedStore) -> Result<()> {
        let value = self
            .command(
                store,
                &args(&["rev-parse", "--show-object-format=storage"]),
                None,
                128,
            )
            .await?;
        if value != b"sha1\n" {
            return Err(GitError::UnsupportedObjectFormat);
        }
        let value = self
            .command(
                store,
                &args(&["rev-parse", "--is-bare-repository"]),
                None,
                128,
            )
            .await?;
        if value != b"true\n" {
            return Err(GitError::InvalidStore);
        }
        Ok(())
    }

    async fn resolve_internal(&self, store: &ManagedStore, reference: &HeadRef) -> Result<GitOid> {
        self.command(
            store,
            &args(&["check-ref-format", reference.as_str()]),
            None,
            128,
        )
        .await
        .map_err(|error| {
            if error == GitError::ProcessFailed {
                GitError::InvalidRef
            } else {
                error
            }
        })?;
        let oid = self
            .refs_internal(store)
            .await?
            .get(reference.as_str())
            .cloned()
            .ok_or(GitError::MissingRef)?;
        let (kind, _) = self.object_header(store, &oid).await?;
        if kind != "commit" {
            return Err(GitError::WrongObjectType);
        }
        Ok(oid)
    }

    async fn refs_internal(&self, store: &ManagedStore) -> Result<BTreeMap<String, GitOid>> {
        let count = format!("--count={}", self.limits.max_refs + 1);
        let value = self
            .command(
                store,
                &args(&[
                    "for-each-ref",
                    &count,
                    "--format=%(refname)%00%(objectname)%00%(symref)",
                ]),
                None,
                (self.limits.max_refs + 1) * 2200,
            )
            .await?;
        let mut result = BTreeMap::new();
        for line in value
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
        {
            if result.len() >= self.limits.max_refs {
                return Err(GitError::BudgetExceeded);
            }
            let parts: Vec<_> = line.split(|byte| *byte == 0).collect();
            if parts.len() != 3 {
                return Err(GitError::InvalidRef);
            }
            if !parts[2].is_empty() {
                return Err(GitError::SymbolicRef);
            }
            let reference = std::str::from_utf8(parts[0]).map_err(|_| GitError::InvalidRef)?;
            let oid = parse_oid(parts[1])?;
            validate_ref_target(reference, &oid)?;
            if result.insert(reference.to_owned(), oid).is_some() {
                return Err(GitError::InvalidRef);
            }
        }
        Ok(result)
    }

    async fn command(
        &self,
        store: &ManagedStore,
        arguments: &[OsString],
        input: Option<&[u8]>,
        output_limit: usize,
    ) -> Result<Vec<u8>> {
        store.validate_control(&self.limits)?;
        let output = self
            .runner
            .git(
                store.path(),
                Some(store.git_dir()),
                arguments,
                input,
                output_limit,
            )
            .await?;
        if !output.status.success() {
            return Err(GitError::ProcessFailed);
        }
        Ok(output.stdout)
    }

    async fn object_header(&self, store: &ManagedStore, oid: &GitOid) -> Result<(String, usize)> {
        oid.require_v1()
            .map_err(|_| GitError::UnsupportedObjectFormat)?;
        let input = format!("{}\n", oid.hex());
        let value = self
            .command(
                store,
                &args(&[
                    "cat-file",
                    "--batch-check=%(objectname) %(objecttype) %(objectsize)",
                ]),
                Some(input.as_bytes()),
                256,
            )
            .await?;
        let value = std::str::from_utf8(&value).map_err(|_| GitError::InvalidObject)?;
        if value == format!("{} missing\n", oid.hex()) {
            return Err(GitError::MissingObject);
        }
        let parts: Vec<_> = value.trim_end_matches('\n').split(' ').collect();
        if parts.len() != 3
            || parts[0] != oid.hex()
            || !["commit", "tree", "blob", "tag"].contains(&parts[1])
        {
            return Err(GitError::InvalidObject);
        }
        let size = parts[2]
            .parse::<usize>()
            .map_err(|_| GitError::BudgetExceeded)?;
        Ok((parts[1].to_owned(), size))
    }

    async fn raw_object(
        &self,
        store: &ManagedStore,
        oid: &GitOid,
        expected: &'static str,
        maximum: usize,
        budget: &mut ObjectBudget,
    ) -> Result<Vec<u8>> {
        let (kind, size) = self.object_header(store, oid).await?;
        if kind != expected {
            return Err(GitError::WrongObjectType);
        }
        if size > maximum {
            return Err(GitError::BudgetExceeded);
        }
        budget.bytes = budget
            .bytes
            .checked_add(size)
            .ok_or(GitError::BudgetExceeded)?;
        if budget.bytes > self.limits.max_range_bytes {
            return Err(GitError::BudgetExceeded);
        }
        let bytes = self
            .command(
                store,
                &args(&["cat-file", expected, oid.hex()]),
                None,
                maximum,
            )
            .await?;
        if bytes.len() != size {
            return Err(GitError::InvalidObject);
        }
        // cat-file alone is not a content-hash check on loose object filenames.
        let actual = self
            .command(
                store,
                &args(&["hash-object", "-t", expected, "--stdin"]),
                Some(&bytes),
                128,
            )
            .await?;
        if actual != format!("{}\n", oid.hex()).as_bytes() {
            return Err(GitError::InvalidObject);
        }
        Ok(bytes)
    }

    async fn commit_internal(
        &self,
        store: &ManagedStore,
        oid: &GitOid,
        budget: &mut ObjectBudget,
    ) -> Result<Commit> {
        let bytes = self
            .raw_object(store, oid, "commit", self.limits.max_commit_bytes, budget)
            .await?;
        parse_commit(oid.clone(), &bytes, &self.limits)
    }

    async fn validate_trees(
        &self,
        store: &ManagedStore,
        roots: Vec<GitOid>,
        budget: &mut ObjectBudget,
    ) -> Result<()> {
        let mut pending: Vec<_> = roots
            .into_iter()
            .map(|oid| (oid, EntryKind::Tree, 0))
            .collect();
        let mut seen = BTreeMap::new();
        while let Some((oid, kind, depth)) = pending.pop() {
            if depth > self.limits.max_tree_depth {
                return Err(GitError::BudgetExceeded);
            }
            if kind == EntryKind::Gitlink {
                continue;
            }
            if let Some(prior) = seen.insert(oid.clone(), kind) {
                if prior != kind {
                    return Err(GitError::WrongObjectType);
                }
                continue;
            }
            if kind == EntryKind::Blob {
                self.raw_object(store, &oid, "blob", self.limits.max_blob_bytes, budget)
                    .await?;
                continue;
            }
            let bytes = self
                .raw_object(store, &oid, "tree", self.limits.max_tree_bytes, budget)
                .await?;
            let entries = parse_tree(
                &bytes,
                self.limits.max_tree_entries.saturating_sub(budget.entries),
            )?;
            budget.entries += entries.len();
            pending.extend(
                entries
                    .into_iter()
                    .map(|entry| (entry.oid, entry.kind, depth + 1)),
            );
        }
        Ok(())
    }
}

#[derive(Default)]
struct ObjectBudget {
    bytes: usize,
    entries: usize,
}
