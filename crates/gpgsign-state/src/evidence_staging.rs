//! Immutable staged aggregate evidence and exact per-commit projections.
//! Only a native-produced result may enter the write API. On disk, records
//! are still claims bound to the independent checkpoint, never dispatch rights.

use std::collections::{BTreeMap, BTreeSet};

use gpgsign_contracts::{
    ValidatedVerificationDocument, ValidatedVerifierProfile, canonicalize, parse_strict,
};
use gpgsign_domain::{ContentDigest, GitOid, PlanId, TransformDigest, UuidId, VerificationDigest};
use gpgsign_git::{NativeVerificationEvidence, PublicKeyring};
use rusqlite::{Connection, params};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::{ErrorCode, MappingRecipe, PinOwnershipClaim, Result, mapping, pin_staging, staging};

const MAX_BATCHES: usize = 128;
const MAX_RECORD_BYTES: usize = 1835008;
const MAX_CATALOG_BYTES: usize = 32 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceCatalogCheckpoint(ContentDigest);

impl EvidenceCatalogCheckpoint {
    pub fn parse(value: &str) -> Result<Self> {
        ContentDigest::parse(value)
            .map(Self)
            .map_err(|_| ErrorCode::InvalidInput.into())
    }

    pub fn digest(&self) -> &ContentDigest {
        &self.0
    }
}

/// A stored mapping projection, not a reusable artifact or authorization token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedVerifiedMapping {
    source_oid: GitOid,
    unsigned_oid: GitOid,
    signed_oid: GitOid,
    tree_oid: GitOid,
    parent_oid: GitOid,
    transform_digest: TransformDigest,
    verification_digest: VerificationDigest,
}

impl StagedVerifiedMapping {
    pub fn source_oid(&self) -> &GitOid {
        &self.source_oid
    }

    pub fn unsigned_oid(&self) -> &GitOid {
        &self.unsigned_oid
    }

    pub fn signed_oid(&self) -> &GitOid {
        &self.signed_oid
    }

    pub fn tree_oid(&self) -> &GitOid {
        &self.tree_oid
    }

    pub fn parent_oid(&self) -> &GitOid {
        &self.parent_oid
    }

    pub fn transform_digest(&self) -> &TransformDigest {
        &self.transform_digest
    }

    pub fn verification_digest(&self) -> &VerificationDigest {
        &self.verification_digest
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Artifacts {
    profile: Vec<u8>,
    verification: Vec<u8>,
    git_config: Vec<u8>,
    gpg_config: Vec<u8>,
    public_keyring: Vec<u8>,
    mappings: Vec<u8>,
}

impl Artifacts {
    fn size(&self) -> usize {
        self.profile.len()
            + self.verification.len()
            + self.git_config.len()
            + self.gpg_config.len()
            + self.public_keyring.len()
            + self.mappings.len()
    }

    fn check_limits(&self) -> Result<()> {
        if self.size() > MAX_RECORD_BYTES
            || [
                (&self.profile, 16384),
                (&self.verification, 262144),
                (&self.git_config, 65536),
                (&self.gpg_config, 65536),
                (&self.public_keyring, 1048576),
                (&self.mappings, 262144),
            ]
            .iter()
            .any(|(bytes, maximum)| bytes.is_empty() || bytes.len() > *maximum)
        {
            return Err(ErrorCode::BudgetExceeded.into());
        }
        Ok(())
    }
}

/// An immutable, structurally reconstructed aggregate and its public artifacts.
/// Reading it does not recreate an opaque native-verification result.
#[derive(Clone, Debug)]
pub struct StagedVerificationBatch {
    store_id: UuidId,
    profile: ValidatedVerifierProfile,
    verification: ValidatedVerificationDocument,
    mappings: Vec<StagedVerifiedMapping>,
    artifacts: Artifacts,
}

impl StagedVerificationBatch {
    pub fn plan_id(&self) -> &PlanId {
        &self.verification.document().plan_id
    }

    pub fn store_id(&self) -> &UuidId {
        &self.store_id
    }

    pub fn profile(&self) -> &ValidatedVerifierProfile {
        &self.profile
    }

    pub fn verification(&self) -> &ValidatedVerificationDocument {
        &self.verification
    }

    pub fn mappings(&self) -> &[StagedVerifiedMapping] {
        &self.mappings
    }

    pub fn git_config_bytes(&self) -> &[u8] {
        &self.artifacts.git_config
    }

    pub fn gpg_config_bytes(&self) -> &[u8] {
        &self.artifacts.gpg_config
    }

    pub fn public_keyring_bytes(&self) -> &[u8] {
        &self.artifacts.public_keyring
    }
}

fn hash(bytes: &[u8]) -> ContentDigest {
    ContentDigest::from_sha256(Sha256::digest(bytes).into())
}

fn projections(
    recipe: &MappingRecipe,
    verification: &ValidatedVerificationDocument,
) -> Result<Vec<StagedVerifiedMapping>> {
    let results = &verification.document().results;
    // The complete mapping catalog has already reconstructed every anchor
    // and transform from the fixed base, including permitted key rotations.
    // A continuation uses those checked transforms, never a free parent OID.
    if results.len() != recipe.candidates().len() || results.len() != recipe.transforms().len() {
        return Err(ErrorCode::InvalidInput.into());
    }
    let mut mappings = Vec::with_capacity(results.len());
    for ((result, candidate), transform) in results
        .iter()
        .zip(recipe.candidates())
        .zip(recipe.transforms())
    {
        let data = transform.document();
        if result.signed_oid != candidate.signed_oid
            || result.source_oid != data.source_oid
            || result.tree_oid != data.tree_oid
            || data.parent_oids.as_slice() != std::slice::from_ref(&result.signed_parent_oid)
        {
            return Err(ErrorCode::InvalidInput.into());
        }
        mappings.push(StagedVerifiedMapping {
            source_oid: result.source_oid.clone(),
            unsigned_oid: candidate.unsigned_oid.clone(),
            signed_oid: result.signed_oid.clone(),
            tree_oid: result.tree_oid.clone(),
            parent_oid: result.signed_parent_oid.clone(),
            transform_digest: transform.digest().clone(),
            verification_digest: verification.digest().clone(),
        });
    }
    Ok(mappings)
}

fn mapping_bytes(mappings: &[StagedVerifiedMapping]) -> Result<Vec<u8>> {
    let values = mappings
        .iter()
        .map(|m| {
            json!([
                m.source_oid,
                m.unsigned_oid,
                m.signed_oid,
                m.tree_oid,
                m.parent_oid,
                m.transform_digest,
                m.verification_digest
            ])
        })
        .collect::<Vec<_>>();
    Ok(canonicalize(&json!(values))?)
}

fn validate(
    recipe: &MappingRecipe,
    pin: &PinOwnershipClaim,
    store_id: UuidId,
    artifacts: Artifacts,
) -> Result<StagedVerificationBatch> {
    artifacts.check_limits()?;
    if pin.plan_id() != &recipe.plan().document().plan_id || pin.store_id() != &store_id {
        return Err(ErrorCode::InvalidInput.into());
    }
    let profile = ValidatedVerifierProfile::from_json(&artifacts.profile)?;
    let verification =
        ValidatedVerificationDocument::from_json(&artifacts.verification, recipe.plan(), &profile)?;
    let p = profile.document();
    if profile.canonical_bytes() != artifacts.profile
        || verification.canonical_bytes() != artifacts.verification
        || verification.document().verified_at.as_u64() < pin.created_at().as_u64()
        || p.git_config_digest != hash(&artifacts.git_config)
        || p.gpg_config_digest != hash(&artifacts.gpg_config)
        || p.public_keyring_digest != hash(&artifacts.public_keyring)
    {
        return Err(ErrorCode::CorruptState.into());
    }
    for bytes in [&artifacts.git_config, &artifacts.gpg_config] {
        let value = parse_strict(bytes)?;
        if !value.is_object() || canonicalize(&value)? != *bytes {
            return Err(ErrorCode::CorruptState.into());
        }
    }
    // Refuse secret packets and malformed public exports even on reopen.
    PublicKeyring::from_export(&artifacts.public_keyring, &p.public_keyring_digest)
        .map_err(|_| ErrorCode::CorruptState)?;
    let mappings = projections(recipe, &verification)?;
    if artifacts.mappings != mapping_bytes(&mappings)? {
        return Err(ErrorCode::CorruptState.into());
    }
    Ok(StagedVerificationBatch {
        store_id,
        profile,
        verification,
        mappings,
        artifacts,
    })
}

pub(crate) struct Catalog {
    pub(crate) records: Vec<StagedVerificationBatch>,
    pub(crate) checkpoint: EvidenceCatalogCheckpoint,
}

pub(crate) fn load(
    connection: &Connection,
    mapped: &mapping::Catalog,
    pins: &pin_staging::Catalog,
) -> Result<Catalog> {
    let recipes: BTreeMap<_, _> = mapped
        .records
        .iter()
        .map(|recipe| (&recipe.plan().document().plan_id, recipe))
        .collect();
    let owned: BTreeMap<_, _> = pins
        .records
        .iter()
        .map(|pin| (pin.plan_id(), pin))
        .collect();
    let mut statement = connection.prepare(
        "SELECT plan_id,store_id,verification_digest,verified_at,profile_bytes,verification_bytes,git_config_bytes,gpg_config_bytes,public_keyring_bytes,mapping_bytes FROM staged_verification_batch ORDER BY plan_id",
    )?;
    let mut rows = statement.query([])?;
    let mut records = Vec::new();
    let mut manifest = Vec::new();
    let mut total = 0;
    while let Some(row) = rows.next()? {
        if records.len() >= MAX_BATCHES {
            return Err(ErrorCode::BudgetExceeded.into());
        }
        let plan = PlanId::parse(&row.get::<_, String>(0)?).map_err(|_| ErrorCode::CorruptState)?;
        let store =
            UuidId::parse(&row.get::<_, String>(1)?).map_err(|_| ErrorCode::CorruptState)?;
        let digest: String = row.get(2)?;
        let verified_at: i64 = row.get(3)?;
        let artifacts = Artifacts {
            profile: row.get(4)?,
            verification: row.get(5)?,
            git_config: row.get(6)?,
            gpg_config: row.get(7)?,
            public_keyring: row.get(8)?,
            mappings: row.get(9)?,
        };
        artifacts.check_limits()?;
        total += artifacts.size();
        if total > MAX_CATALOG_BYTES {
            return Err(ErrorCode::BudgetExceeded.into());
        }
        let recipe = recipes.get(&plan).ok_or(ErrorCode::CorruptState)?;
        let pin = owned.get(&plan).ok_or(ErrorCode::CorruptState)?;
        let record =
            validate(recipe, pin, store, artifacts).map_err(|_| ErrorCode::CorruptState)?;
        if record.verification.digest().as_str() != digest
            || record.verification.document().verified_at.as_u64() as i64 != verified_at
        {
            return Err(ErrorCode::CorruptState.into());
        }
        manifest.push(json!([
            record.plan_id(),
            record.store_id(),
            record.verification.digest(),
            record.profile.digest(),
            verified_at,
            hash(&record.artifacts.mappings)
        ]));
        records.push(record);
    }
    // Evidence follows each binding's exact recipe order, not the lexical
    // plan-ID order used by the catalog digest. An unevidenced tail is valid;
    // skipping a predecessor or backdating a successor is not.
    let by_plan: BTreeMap<_, _> = records
        .iter()
        .map(|record| (record.plan_id(), record))
        .collect();
    let mut previous = BTreeMap::new();
    let mut gaps = BTreeSet::new();
    for recipe in &mapped.records {
        let plan = recipe.plan().document();
        if let Some(record) = by_plan.get(&plan.plan_id) {
            if gaps.contains(&plan.binding_id) {
                return Err(ErrorCode::CorruptState.into());
            }
            let current = (
                record.store_id(),
                record.verification.document().verified_at,
            );
            if previous
                .insert(&plan.binding_id, current)
                .is_some_and(|prior| prior.0 != current.0 || prior.1 > current.1)
            {
                return Err(ErrorCode::CorruptState.into());
            }
        } else {
            gaps.insert(&plan.binding_id);
        }
    }
    let canonical = canonicalize(&json!({"contract_version": 1, "batches": manifest}))?;
    let mut digest = Sha256::new();
    digest.update(b"GPGsignSystem\0evidence-staging-checkpoint\0v1\0");
    digest.update(canonical);
    Ok(Catalog {
        records,
        checkpoint: EvidenceCatalogCheckpoint(ContentDigest::from_sha256(digest.finalize().into())),
    })
}

pub(crate) fn insert(
    connection: &Connection,
    store_id: &UuidId,
    evidence: &NativeVerificationEvidence,
) -> Result<bool> {
    let staged = staging::load(connection)?;
    let mapped = mapping::load(connection, &staged)?;
    let pins = pin_staging::load(connection, &mapped)?;
    let catalog = load(connection, &mapped, &pins)?;
    let verification = evidence.verification();
    let plan_id = &verification.document().plan_id;
    let recipe = mapped
        .records
        .iter()
        .find(|r| &r.plan().document().plan_id == plan_id)
        .ok_or(ErrorCode::NotFound)?;
    let pin = pins
        .records
        .iter()
        .find(|p| p.plan_id() == plan_id)
        .ok_or(ErrorCode::NotFound)?;
    let resolved = staged
        .resolutions
        .iter()
        .find(|r| {
            r.context().document()["policy_revision_id"].as_str()
                == Some(recipe.plan().document().policy.revision_id.as_str())
        })
        .ok_or(ErrorCode::CorruptState)?;
    let batch = evidence.batch();
    if batch.plan_digest() != recipe.plan().digest()
        || batch.verified_at() != verification.document().verified_at
        || batch.context_digest() != &hash(resolved.context().canonical_bytes())
        || batch.results().len() != recipe.transforms().len()
    {
        return Err(ErrorCode::InvalidInput.into());
    }
    for ((entry, transform), candidate) in batch
        .results()
        .iter()
        .zip(recipe.transforms())
        .zip(recipe.candidates())
    {
        if entry.transform().canonical_bytes() != transform.canonical_bytes()
            || entry.commit().unsigned_oid() != &candidate.unsigned_oid
            || entry.commit().signed_oid() != &candidate.signed_oid
            || entry.commit().configuration_digest() != resolved.configuration_digest()
        {
            return Err(ErrorCode::InvalidInput.into());
        }
    }
    let mappings = projections(recipe, verification)?;
    let profile = evidence.profile();
    let artifacts = Artifacts {
        profile: profile.document().canonical_bytes().to_vec(),
        verification: verification.canonical_bytes().to_vec(),
        git_config: profile.git_config_bytes().to_vec(),
        gpg_config: profile.gpg_config_bytes().to_vec(),
        public_keyring: profile.public_keyring_bytes().to_vec(),
        mappings: mapping_bytes(&mappings)?,
    };
    let record = validate(recipe, pin, store_id.clone(), artifacts)?;
    if let Some(existing) = catalog.records.iter().find(|r| r.plan_id() == plan_id) {
        if existing.store_id != record.store_id || existing.artifacts != record.artifacts {
            return Err(ErrorCode::IdempotencyConflict.into());
        }
        return Ok(false);
    }
    let bytes = &record.artifacts;
    connection.execute(
        "INSERT INTO staged_verification_batch VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
        params![
            plan_id.as_str(),
            store_id.as_str(),
            verification.digest().as_str(),
            verification.document().verified_at.as_u64() as i64,
            &bytes.profile,
            &bytes.verification,
            &bytes.git_config,
            &bytes.gpg_config,
            &bytes.public_keyring,
            &bytes.mappings
        ],
    )?;
    load(connection, &mapped, &pins)?;
    Ok(true)
}
