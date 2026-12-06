//! Fresh-only, non-authorizing ownership claims for exact staged recipes.
//! A host-supplied store ID and a row do not establish actual Git ownership.

use std::collections::{BTreeMap, BTreeSet};

use gpgsign_contracts::canonicalize;
use gpgsign_domain::{BindingId, ContentDigest, GitOid, PlanId, UtcSeconds, UuidId};
use rusqlite::{Connection, params};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::{ErrorCode, MappingRecipe, MappingReplayHistory, Result, mapping, staging};

const MAX_SETS: usize = 128;
const MAX_PINS: usize = 8448;
const MAX_PINS_PER_STORE: usize = 1024;
const MAX_RECORD_BYTES: usize = 1024 * 1024;
const MAX_TOTAL_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RecoveryPinPurpose {
    Base,
    Source,
    Signed,
    Evidence,
}

impl RecoveryPinPurpose {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Base => "base",
            Self::Source => "source",
            Self::Signed => "signed",
            Self::Evidence => "evidence",
        }
    }
}

/// A canonical expected ref, not evidence of a live ref.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RecoveryPinClaim {
    plan_id: PlanId,
    purpose: RecoveryPinPurpose,
    oid: GitOid,
}

impl RecoveryPinClaim {
    pub fn new(plan_id: PlanId, purpose: RecoveryPinPurpose, oid: GitOid) -> Result<Self> {
        oid.require_v1().map_err(|_| ErrorCode::InvalidInput)?;
        Ok(Self {
            plan_id,
            purpose,
            oid,
        })
    }

    pub fn plan_id(&self) -> &PlanId {
        &self.plan_id
    }

    pub fn purpose(&self) -> RecoveryPinPurpose {
        self.purpose
    }

    pub fn oid(&self) -> &GitOid {
        &self.oid
    }

    pub fn reference(&self) -> String {
        format!(
            "refs/gpgsignsystem/recovery/{}/{}/{}",
            self.plan_id,
            self.purpose.as_str(),
            self.oid.hex()
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryPinCheckpoint(ContentDigest);

impl RecoveryPinCheckpoint {
    pub fn parse(value: &str) -> Result<Self> {
        ContentDigest::parse(value)
            .map(Self)
            .map_err(|_| ErrorCode::InvalidInput.into())
    }

    pub fn digest(&self) -> &ContentDigest {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinOwnershipClaim {
    plan_id: PlanId,
    binding_id: BindingId,
    store_id: UuidId,
    pins: Vec<RecoveryPinClaim>,
    created_at: UtcSeconds,
}

impl PinOwnershipClaim {
    pub fn plan_id(&self) -> &PlanId {
        &self.plan_id
    }

    pub fn binding_id(&self) -> &BindingId {
        &self.binding_id
    }

    pub fn store_id(&self) -> &UuidId {
        &self.store_id
    }

    pub fn pins(&self) -> &[RecoveryPinClaim] {
        &self.pins
    }

    pub fn created_at(&self) -> UtcSeconds {
        self.created_at
    }
}

fn recipe_pins(recipe: &MappingRecipe) -> Result<Vec<RecoveryPinClaim>> {
    let plan = recipe.plan().document();
    let mut pins = BTreeSet::new();
    let mut add = |purpose, oid: &GitOid| -> Result<()> {
        let pin = RecoveryPinClaim::new(plan.plan_id.clone(), purpose, oid.clone())?;
        pins.insert(pin);
        Ok(())
    };
    add(RecoveryPinPurpose::Base, &plan.base_oid)?;
    add(RecoveryPinPurpose::Source, &plan.observed_source_head_oid)?;
    for candidate in recipe.candidates() {
        add(RecoveryPinPurpose::Signed, &candidate.signed_oid)?;
        add(RecoveryPinPurpose::Evidence, &candidate.unsigned_oid)?;
    }
    if pins.len() > MAX_PINS {
        return Err(ErrorCode::BudgetExceeded.into());
    }
    Ok(pins.into_iter().collect())
}

pub fn expected_recovery_pin_claims(
    snapshot: &MappingReplayHistory,
) -> Result<Vec<RecoveryPinClaim>> {
    let mut pins = BTreeSet::new();
    for recipe in snapshot.records() {
        pins.extend(recipe_pins(recipe)?);
        if pins.len() > MAX_PINS {
            return Err(ErrorCode::BudgetExceeded.into());
        }
    }
    Ok(pins.into_iter().collect())
}

fn canonical_pins(pins: &[RecoveryPinClaim]) -> Result<Vec<u8>> {
    let value = pins
        .iter()
        .map(|pin| json!([pin.purpose.as_str(), pin.oid.hex()]))
        .collect::<Vec<_>>();
    let bytes = canonicalize(&json!(value))?;
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(ErrorCode::BudgetExceeded.into());
    }
    Ok(bytes)
}

pub(crate) struct Catalog {
    pub(crate) records: Vec<PinOwnershipClaim>,
    pub(crate) checkpoint: RecoveryPinCheckpoint,
}

pub(crate) fn load(connection: &Connection, mapped: &mapping::Catalog) -> Result<Catalog> {
    let recipes: BTreeMap<_, _> = mapped
        .records
        .iter()
        .map(|recipe| (&recipe.plan().document().plan_id, recipe))
        .collect();
    let mut statement = connection.prepare(
        "SELECT plan_id,store_id,pin_bytes,created_at FROM staged_recovery_pin_set ORDER BY plan_id",
    )?;
    let mut rows = statement.query([])?;
    let mut records = Vec::new();
    let mut manifest = Vec::new();
    let mut count = 0;
    let mut per_store = BTreeMap::new();
    let mut total_bytes = 0;
    while let Some(row) = rows.next()? {
        if records.len() >= MAX_SETS {
            return Err(ErrorCode::BudgetExceeded.into());
        }
        let plan_id =
            PlanId::parse(&row.get::<_, String>(0)?).map_err(|_| ErrorCode::CorruptState)?;
        let store_id =
            UuidId::parse(&row.get::<_, String>(1)?).map_err(|_| ErrorCode::CorruptState)?;
        let bytes: Vec<u8> = row.get(2)?;
        let time: i64 = row.get(3)?;
        let created_at = UtcSeconds::new(u64::try_from(time).map_err(|_| ErrorCode::CorruptState)?)
            .map_err(|_| ErrorCode::CorruptState)?;
        let recipe = recipes.get(&plan_id).ok_or(ErrorCode::CorruptState)?;
        let pins = recipe_pins(recipe)?;
        count += pins.len();
        let store_count = per_store.entry(store_id.clone()).or_insert(0);
        *store_count += pins.len();
        if *store_count > MAX_PINS_PER_STORE {
            return Err(ErrorCode::BudgetExceeded.into());
        }
        total_bytes += bytes.len();
        if count > MAX_PINS || total_bytes > MAX_TOTAL_BYTES || bytes.len() > MAX_RECORD_BYTES {
            return Err(ErrorCode::BudgetExceeded.into());
        }
        if bytes != canonical_pins(&pins)? {
            return Err(ErrorCode::CorruptState.into());
        }
        manifest.push(json!([
            plan_id,
            store_id,
            ContentDigest::from_sha256(Sha256::digest(&bytes).into()),
            time
        ]));
        records.push(PinOwnershipClaim {
            plan_id,
            binding_id: recipe.plan().document().binding_id.clone(),
            store_id,
            pins,
            created_at,
        });
    }
    // For each binding, claims must be a contiguous owned prefix and use
    // exactly one stable store ID. A newer unretained recipe is permitted.
    let by_plan: BTreeMap<_, _> = records
        .iter()
        .map(|record| (&record.plan_id, record))
        .collect();
    let mut store_by_binding = BTreeMap::new();
    let mut gap = BTreeSet::new();
    for recipe in &mapped.records {
        let plan = recipe.plan().document();
        if let Some(record) = by_plan.get(&plan.plan_id) {
            if gap.contains(&plan.binding_id) {
                return Err(ErrorCode::CorruptState.into());
            }
            if store_by_binding
                .insert(&plan.binding_id, &record.store_id)
                .is_some_and(|previous| previous != &record.store_id)
            {
                return Err(ErrorCode::CorruptState.into());
            }
        } else {
            gap.insert(&plan.binding_id);
        }
    }
    let canonical = canonicalize(&json!({"contract_version": 1, "pin_sets": manifest}))?;
    let mut hash = Sha256::new();
    hash.update(b"GPGsignSystem\0pin-staging-checkpoint\0v1\0");
    hash.update(canonical);
    Ok(Catalog {
        records,
        checkpoint: RecoveryPinCheckpoint(ContentDigest::from_sha256(hash.finalize().into())),
    })
}

pub(crate) fn insert(
    connection: &Connection,
    binding: &BindingId,
    store_id: &UuidId,
    observed: &[RecoveryPinClaim],
    now: UtcSeconds,
) -> Result<bool> {
    if observed.is_empty() || observed.len() > MAX_PINS {
        return Err(ErrorCode::InvalidInput.into());
    }
    let staged = staging::load(connection)?;
    let mapped = mapping::load(connection, &staged)?;
    let catalog = load(connection, &mapped)?;
    let mut required = BTreeSet::new();
    let mut pending = Vec::new();
    for recipe in mapped
        .records
        .iter()
        .filter(|recipe| &recipe.plan().document().binding_id == binding)
    {
        let plan_id = &recipe.plan().document().plan_id;
        let pins = recipe_pins(recipe)?;
        required.extend(pins.iter().cloned());
        if let Some(existing) = catalog
            .records
            .iter()
            .find(|record| &record.plan_id == plan_id)
        {
            if &existing.store_id != store_id {
                return Err(ErrorCode::IdempotencyConflict.into());
            }
        } else {
            pending.push((plan_id, canonical_pins(&pins)?));
        }
    }
    if required.is_empty() {
        return Err(ErrorCode::NotFound.into());
    }
    let observed_set: BTreeSet<_> = observed.iter().cloned().collect();
    if required != observed_set || observed.len() != observed_set.len() {
        return Err(ErrorCode::InvalidInput.into());
    }
    for (plan_id, bytes) in &pending {
        connection.execute(
            "INSERT INTO staged_recovery_pin_set(plan_id,store_id,pin_bytes,created_at) VALUES(?1,?2,?3,?4)",
            params![plan_id.as_str(), store_id.as_str(), bytes, now.as_u64() as i64],
        )?;
    }
    load(connection, &mapped)?;
    Ok(!pending.is_empty())
}
