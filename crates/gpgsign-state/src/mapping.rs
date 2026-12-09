//! Inert replay recipes, not verified mappings or authorization.

use std::collections::{BTreeMap, BTreeSet};

use gpgsign_config::{ResolvedPolicy, check_signing_rotation};
use gpgsign_contracts::{
    AuthorizationScope, CommitAction, DcoMode, MessagePolicy, ValidatedSigningPlan,
    ValidatedTransformDocument, canonicalize, parse_strict,
};
use gpgsign_domain::{BindingId, ContentDigest, EndpointLocator, GitOid, PlanId, UtcSeconds};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{ErrorCode, Result, staging};

const MAX_BATCHES: usize = 128;
const MAX_RECORD_BYTES: usize = 1024 * 1024;
const MAX_CATALOG_BYTES: usize = 16 * 1024 * 1024;
const MAX_ENTRIES: usize = 4096;

/// Caller-provided object identifiers. Neither existence nor validity is implied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappingCandidate {
    pub unsigned_oid: GitOid,
    pub signed_oid: GitOid,
}

/// Exact catalog digest. Its constructor does not authenticate the checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappingCheckpoint(ContentDigest);

impl MappingCheckpoint {
    pub fn parse(value: &str) -> Result<Self> {
        ContentDigest::parse(value)
            .map(Self)
            .map_err(|_| ErrorCode::InvalidInput.into())
    }

    pub fn digest(&self) -> &ContentDigest {
        &self.0
    }
}

/// A reconstructed untrusted recipe. Use native verification before considering
/// any object a verified mapping. This type cannot dispatch an operation.
#[derive(Debug, Clone)]
pub struct MappingRecipe {
    plan: ValidatedSigningPlan,
    candidates: Vec<MappingCandidate>,
    transforms: Vec<ValidatedTransformDocument>,
    canonical_candidates: Vec<u8>,
    created_at: UtcSeconds,
}

impl MappingRecipe {
    pub fn plan(&self) -> &ValidatedSigningPlan {
        &self.plan
    }

    pub fn candidates(&self) -> &[MappingCandidate] {
        &self.candidates
    }

    pub fn transforms(&self) -> &[ValidatedTransformDocument] {
        &self.transforms
    }

    pub fn created_at(&self) -> UtcSeconds {
        self.created_at
    }
}

/// Owned, checkpoint-matched snapshot of the complete retained history of
/// one binding. Its recipes and resolved policy are still untrusted claims.
#[derive(Debug, Clone)]
pub struct MappingReplayHistory {
    checkpoint: MappingCheckpoint,
    policies: BTreeMap<String, ResolvedPolicy>,
    records: Vec<MappingRecipe>,
}

impl MappingReplayHistory {
    pub fn checkpoint(&self) -> &MappingCheckpoint {
        &self.checkpoint
    }

    /// The initial policy, retained for the original single-policy diagnostic.
    /// Use policy_for for each recipe when checking a rotated history.
    pub fn policy(&self) -> &ResolvedPolicy {
        self.policy_for(&self.records[0].plan.document().plan_id)
            .expect("reconstructed initial policy")
    }

    pub fn policy_for(&self, plan_id: &PlanId) -> Option<&ResolvedPolicy> {
        let record = self
            .records
            .iter()
            .find(|record| &record.plan.document().plan_id == plan_id)?;
        self.policies
            .get(record.plan.document().policy.revision_id.as_str())
    }

    pub fn records(&self) -> &[MappingRecipe] {
        &self.records
    }
}

pub(crate) fn history(
    catalog: Catalog,
    staged: staging::Catalog,
    binding: &BindingId,
    expected: &MappingCheckpoint,
) -> Result<MappingReplayHistory> {
    if &catalog.checkpoint != expected {
        return Err(ErrorCode::CheckpointMismatch.into());
    }
    let records: Vec<_> = catalog
        .records
        .into_iter()
        .filter(|record| &record.plan.document().binding_id == binding)
        .collect();
    if records.is_empty() {
        return Err(ErrorCode::NotFound.into());
    }
    let revisions: BTreeSet<_> = records
        .iter()
        .map(|record| record.plan.document().policy.revision_id.as_str())
        .collect();
    let mut policies = BTreeMap::new();
    for policy in staged.resolutions {
        let revision = policy.context().document()["policy_revision_id"]
            .as_str()
            .ok_or(ErrorCode::CorruptState)?;
        if revisions.contains(revision) {
            policies.insert(revision.to_owned(), policy);
        }
    }
    if policies.len() != revisions.len() {
        return Err(ErrorCode::CorruptState.into());
    }
    Ok(MappingReplayHistory {
        checkpoint: catalog.checkpoint,
        policies,
        records,
    })
}

pub(crate) struct Catalog {
    pub(crate) records: Vec<MappingRecipe>,
    pub(crate) checkpoint: MappingCheckpoint,
}

fn hash(bytes: &[u8]) -> ContentDigest {
    ContentDigest::from_sha256(Sha256::digest(bytes).into())
}

pub(crate) fn check_policy(plan: &ValidatedSigningPlan, resolved: &ResolvedPolicy) -> Result<()> {
    let data = plan.document();
    let context = resolved.context().document();
    let policy = resolved.policy().document();
    let invalid = ErrorCode::InvalidInput;
    if &data.policy.digest != resolved.policy().digest()
        || context["policy_revision_id"].as_str() != Some(data.policy.revision_id.as_str())
        || context["binding_id"].as_str() != Some(data.binding_id.as_str())
        || policy["mode"].as_str() != Some(data.policy.mode.as_str())
        || policy["dco_mode"].as_str() != Some(data.dco.mode.as_str())
        || policy["enrolled"].as_bool() != Some(true)
        || data.authorization.scope != AuthorizationScope::SignAndPublish
        || !matches!(data.dco.mode, DcoMode::Disabled | DcoMode::Preserve)
        || data.message_policy != MessagePolicy::Preserve
        || data.source.credential_profile_id.is_some()
        || data.destination.credential_profile_id.is_some()
        || data
            .commits
            .iter()
            .any(|entry| entry.action != CommitAction::Rebuild)
    {
        return Err(invalid.into());
    }
    for (role, repository, endpoint, revision, identity, transport, head) in [
        (
            "source",
            data.source.repository_id.as_str(),
            data.source.endpoint_id.as_str(),
            data.source.endpoint_revision_id.as_str(),
            data.source.endpoint_identity.as_str(),
            data.source.transport,
            data.source.head_ref.as_str(),
        ),
        (
            "destination",
            data.destination.repository_id.as_str(),
            data.destination.endpoint_id.as_str(),
            data.destination.endpoint_revision_id.as_str(),
            data.destination.endpoint_identity.as_str(),
            data.destination.transport,
            data.destination.head_ref.as_str(),
        ),
    ] {
        let snapshot = &context[format!("{role}_endpoint")];
        let locator = EndpointLocator::new(snapshot["value"]["url"].as_str().ok_or(invalid)?)
            .map_err(|_| invalid)?;
        if snapshot["value"].get("credentialRef").is_some()
            || snapshot["repository_id"].as_str() != Some(repository)
            || snapshot["endpoint_id"].as_str() != Some(endpoint)
            || snapshot["revision_id"].as_str() != Some(revision)
            || context[format!("{role}_ref")].as_str() != Some(head)
            || locator.canonical_identity() != identity
            || locator.transport() != transport
        {
            return Err(invalid.into());
        }
    }
    let signing = &context["signing_profile"];
    let primary = signing["value"]["fingerprint"].as_str().ok_or(invalid)?;
    let subkey = signing["value"]["signingSubkeyFingerprint"]
        .as_str()
        .unwrap_or(primary);
    let identity = &context["identity_profile"];
    if signing["profile_id"].as_str() != Some(data.signing.profile_id.as_str())
        || signing["revision_id"].as_str() != Some(data.signing.profile_revision_id.as_str())
        || primary != data.signing.primary_fingerprint.as_str()
        || subkey != data.signing.signing_fingerprint.as_str()
        || identity["profile_id"].as_str() != Some(data.identity.profile_id.as_str())
        || identity["revision_id"].as_str() != Some(data.identity.profile_revision_id.as_str())
        || identity["value"]["committer"]["name"].as_str() != Some(data.identity.name.as_str())
        || identity["value"]["committer"]["email"].as_str() != Some(data.identity.email.as_str())
    {
        return Err(invalid.into());
    }
    let limits = &policy["limits"];
    let max_commits = limits["commitsPerPlan"].as_u64().ok_or(invalid)?;
    let max_plan = limits["planBytes"].as_u64().ok_or(invalid)?;
    let max_message = limits["commitMessageBytes"].as_u64().ok_or(invalid)?;
    let max_window = policy["approval_expiration_seconds"]
        .as_u64()
        .ok_or(invalid)?;
    if data.eligible_source_oids.len() as u64 > max_commits
        || plan.canonical_bytes().len() as u64 > max_plan
        || data.commits.iter().any(|entry| {
            entry.source_message_b64.as_bytes().len() as u64 > max_message
                || entry.output_message_b64.as_bytes().len() as u64 > max_message
        })
        || data.authorization.expires_at.as_u64() - data.authorization.created_at.as_u64()
            > max_window
    {
        return Err(ErrorCode::BudgetExceeded.into());
    }
    Ok(())
}

fn build(
    plan: &ValidatedSigningPlan,
    candidates: &[MappingCandidate],
    created_at: UtcSeconds,
    staged: &staging::Catalog,
) -> Result<MappingRecipe> {
    let data = plan.document();
    let resolved = staged
        .resolutions
        .iter()
        .find(|policy| {
            policy.context().document()["policy_revision_id"].as_str()
                == Some(data.policy.revision_id.as_str())
        })
        .ok_or(ErrorCode::NotFound)?;
    check_policy(plan, resolved)?;
    if candidates.len() != data.commits.len() {
        return Err(ErrorCode::InvalidInput.into());
    }
    if plan.canonical_bytes().len() > MAX_RECORD_BYTES {
        return Err(ErrorCode::BudgetExceeded.into());
    }
    let mut transforms = Vec::with_capacity(candidates.len());
    let mut records = Vec::with_capacity(candidates.len());
    let mut parent = &data.destination_anchor_oid;
    let mut signed = BTreeSet::new();
    for (index, candidate) in candidates.iter().enumerate() {
        candidate
            .unsigned_oid
            .require_v1()
            .map_err(|_| ErrorCode::InvalidInput)?;
        candidate
            .signed_oid
            .require_v1()
            .map_err(|_| ErrorCode::InvalidInput)?;
        if candidate.unsigned_oid == candidate.signed_oid
            || candidate.signed_oid == *parent
            || !signed.insert(&candidate.signed_oid)
        {
            return Err(ErrorCode::InvalidInput.into());
        }
        let transform = plan.resolve_transform(index, parent)?;
        records.push(json!({
            "unsigned_oid": candidate.unsigned_oid,
            "signed_oid": candidate.signed_oid,
            "transform_digest": transform.digest(),
            "transform": parse_strict(transform.canonical_bytes())?,
        }));
        transforms.push(transform);
        parent = &candidate.signed_oid;
    }
    let canonical_candidates = canonicalize(&Value::Array(records))?;
    if plan.canonical_bytes().len() + canonical_candidates.len() > MAX_RECORD_BYTES {
        return Err(ErrorCode::BudgetExceeded.into());
    }
    Ok(MappingRecipe {
        plan: plan.clone(),
        candidates: candidates.to_vec(),
        transforms,
        canonical_candidates,
        created_at,
    })
}

fn check_append(
    records: &[MappingRecipe],
    recipe: &MappingRecipe,
    staged: &staging::Catalog,
) -> Result<()> {
    let data = recipe.plan.document();
    let mut sources = BTreeSet::from([&data.base_oid]);
    let mut signed = BTreeSet::new();
    let mut previous = None;
    for record in records {
        let old = record.plan.document();
        if old.plan_id == data.plan_id {
            return Err(ErrorCode::IdempotencyConflict.into());
        }
        if old.binding_id != data.binding_id {
            continue;
        }
        if old.history_epoch_id != data.history_epoch_id || old.base_oid != data.base_oid {
            return Err(ErrorCode::IdempotencyConflict.into());
        }
        for entry in &old.commits {
            sources.insert(&entry.source_oid);
        }
        for candidate in &record.candidates {
            signed.insert(&candidate.signed_oid);
        }
        previous = Some(record);
    }
    if let Some(previous) = previous {
        let old = previous.plan.document();
        let find_policy = |id: &str| {
            staged
                .resolutions
                .iter()
                .find(|policy| {
                    policy.context().document()["policy_revision_id"].as_str() == Some(id)
                })
                .ok_or(ErrorCode::CorruptState)
        };
        let changed = check_signing_rotation(
            find_policy(old.policy.revision_id.as_str())?,
            find_policy(data.policy.revision_id.as_str())?,
        )
        .map_err(|_| ErrorCode::IdempotencyConflict)?;
        if changed
            && records.iter().any(|record| {
                let prior = record.plan.document();
                prior.binding_id == data.binding_id
                    && prior.signing.primary_fingerprint == data.signing.primary_fingerprint
                    && prior.signing.signing_fingerprint == data.signing.signing_fingerprint
            })
        {
            return Err(ErrorCode::IdempotencyConflict.into());
        }
        let head = &previous
            .candidates
            .last()
            .ok_or(ErrorCode::CorruptState)?
            .signed_oid;
        if old.selected_source_head_oid != data.source_anchor_oid
            || head != &data.destination_anchor_oid
            || data.destination.expected.oid() != Some(head)
            || old.authorization.created_at > data.authorization.created_at
            || !data
                .eligible_source_oids
                .starts_with(&old.eligible_source_oids[old.commits.len()..])
        {
            return Err(ErrorCode::IdempotencyConflict.into());
        }
    } else if !data.destination.expected.is_absent()
        || data.source_anchor_oid != data.base_oid
        || data.destination_anchor_oid != data.base_oid
    {
        return Err(ErrorCode::InvalidInput.into());
    }
    for oid in &data.eligible_source_oids {
        if signed.contains(oid) || !sources.insert(oid) {
            return Err(ErrorCode::IdempotencyConflict.into());
        }
    }
    for candidate in &recipe.candidates {
        if sources.contains(&candidate.signed_oid) || !signed.insert(&candidate.signed_oid) {
            return Err(ErrorCode::IdempotencyConflict.into());
        }
    }
    Ok(())
}

fn parse_pairs(bytes: &[u8]) -> Result<Vec<MappingCandidate>> {
    let value = parse_strict(bytes)?;
    let records = value.as_array().ok_or(ErrorCode::CorruptState)?;
    if records.len() > 256 {
        return Err(ErrorCode::BudgetExceeded.into());
    }
    records
        .iter()
        .map(|entry| {
            Ok(MappingCandidate {
                unsigned_oid: serde_json::from_value(entry["unsigned_oid"].clone())
                    .map_err(|_| ErrorCode::CorruptState)?,
                signed_oid: serde_json::from_value(entry["signed_oid"].clone())
                    .map_err(|_| ErrorCode::CorruptState)?,
            })
        })
        .collect()
}

pub(crate) fn load(connection: &Connection, staged: &staging::Catalog) -> Result<Catalog> {
    let mut statement = connection.prepare(
        "SELECT position,plan_id,policy_id,plan_digest,plan_bytes,candidate_bytes,created_at FROM staged_mapping_recipe ORDER BY position",
    )?;
    let mut rows = statement.query([])?;
    let mut records = Vec::new();
    let mut manifest = Vec::new();
    let mut bytes = 0;
    let mut entries = 0;
    while let Some(row) = rows.next()? {
        if records.len() >= MAX_BATCHES {
            return Err(ErrorCode::BudgetExceeded.into());
        }
        let position: i64 = row.get(0)?;
        let plan_id: String = row.get(1)?;
        let policy_id: String = row.get(2)?;
        let plan_digest: String = row.get(3)?;
        let plan_bytes: Vec<u8> = row.get(4)?;
        let candidate_bytes: Vec<u8> = row.get(5)?;
        let created_at: i64 = row.get(6)?;
        bytes += plan_bytes.len() + candidate_bytes.len();
        if plan_bytes.len() + candidate_bytes.len() > MAX_RECORD_BYTES || bytes > MAX_CATALOG_BYTES
        {
            return Err(ErrorCode::BudgetExceeded.into());
        }
        let time = UtcSeconds::new(u64::try_from(created_at).map_err(|_| ErrorCode::CorruptState)?)
            .map_err(|_| ErrorCode::CorruptState)?;
        let plan = ValidatedSigningPlan::from_json(&plan_bytes)?;
        if position != records.len() as i64 + 1
            || plan.document().plan_id.as_str() != plan_id
            || plan.document().policy.revision_id.as_str() != policy_id
            || plan.digest().as_str() != plan_digest
            || plan.canonical_bytes() != plan_bytes
        {
            return Err(ErrorCode::CorruptState.into());
        }
        let candidates = parse_pairs(&candidate_bytes)?;
        entries += candidates.len();
        if entries > MAX_ENTRIES {
            return Err(ErrorCode::BudgetExceeded.into());
        }
        let recipe =
            build(&plan, &candidates, time, staged).map_err(|_| ErrorCode::CorruptState)?;
        if recipe.canonical_candidates != candidate_bytes {
            return Err(ErrorCode::CorruptState.into());
        }
        check_append(&records, &recipe, staged).map_err(|_| ErrorCode::CorruptState)?;
        manifest.push(json!([
            position,
            plan_digest,
            hash(&candidate_bytes),
            created_at
        ]));
        records.push(recipe);
    }
    let canonical = canonicalize(&json!({
        "contract_version": 1,
        "staging_checkpoint": staged.checkpoint.digest(),
        "recipes": manifest,
    }))?;
    let mut digest = Sha256::new();
    digest.update(b"GPGsignSystem\0mapping-staging-checkpoint\0v1\0");
    digest.update(canonical);
    Ok(Catalog {
        records,
        checkpoint: MappingCheckpoint(ContentDigest::from_sha256(digest.finalize().into())),
    })
}

pub(crate) fn insert(
    connection: &Connection,
    plan: &ValidatedSigningPlan,
    candidates: &[MappingCandidate],
    now: UtcSeconds,
) -> Result<bool> {
    let staged = staging::load(connection)?;
    let catalog = load(connection, &staged)?;
    let recipe = build(plan, candidates, now, &staged)?;
    if let Some(existing) = catalog
        .records
        .iter()
        .find(|record| record.plan.document().plan_id == plan.document().plan_id)
    {
        if existing.plan.canonical_bytes() != plan.canonical_bytes()
            || existing.canonical_candidates != recipe.canonical_candidates
        {
            return Err(ErrorCode::IdempotencyConflict.into());
        }
        return Ok(false);
    }
    if catalog.records.len() >= MAX_BATCHES {
        return Err(ErrorCode::BudgetExceeded.into());
    }
    check_append(&catalog.records, &recipe, &staged)?;
    connection.execute(
        "INSERT INTO staged_mapping_recipe VALUES (?1,?2,?3,?4,?5,?6,?7)",
        params![
            catalog.records.len() as i64 + 1,
            plan.document().plan_id.as_str(),
            plan.document().policy.revision_id.as_str(),
            plan.digest().as_str(),
            plan.canonical_bytes(),
            recipe.canonical_candidates,
            now.as_u64() as i64,
        ],
    )?;
    Ok(true)
}
