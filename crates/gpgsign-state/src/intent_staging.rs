//! Immutable, non-authorizing initial signing proposals in the v6 catalog.
//! The independently retained prepared checkpoint binds the complete catalog.
//! No operational approval, job, revocation or intent table is admitted.

use std::fmt;

use gpgsign_contracts::{
    OperationIntentKind, SigningMode, ValidatedOperationIntent, ValidatedSigningPlan, canonicalize,
    parse_strict,
};
use gpgsign_domain::{ApprovalId, ContentDigest, OperationIntentDigest, PlanId, UtcSeconds};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    ActorId, ApprovalActorKind, ApprovalDecision, ApprovalGate, ApprovalProjection, ApprovalRecord,
    ApprovalRecordContext, ErrorCode, IntentTarget, Result, RevocationSnapshot, mapping, staging,
};

const MAX_RECORDS: usize = 128;
const MAX_PLAN_BYTES: usize = 1024 * 1024;
const MAX_APPROVAL_BYTES: usize = 8192;
const MAX_INTENT_BYTES: usize = 2048;
const MAX_CATALOG_BYTES: usize = 16 * 1024 * 1024;

/// Digest of the full staged-intent catalog. Not an authentication token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InitialIntentCheckpoint(ContentDigest);

impl InitialIntentCheckpoint {
    pub fn parse(value: &str) -> Result<Self> {
        ContentDigest::parse(value)
            .map(Self)
            .map_err(|_| ErrorCode::InvalidInput.into())
    }

    pub fn digest(&self) -> &ContentDigest {
        &self.0
    }
}

/// Historical checked data. No current authorization or retained Git object
/// is implied, even when the independent checkpoint matches.
pub struct StagedInitialIntent {
    plan: ValidatedSigningPlan,
    approval: ApprovalRecord,
    intent: ValidatedOperationIntent,
    staged_at: UtcSeconds,
}

impl fmt::Debug for StagedInitialIntent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StagedInitialIntent(..)")
    }
}

impl StagedInitialIntent {
    pub fn plan(&self) -> &ValidatedSigningPlan {
        &self.plan
    }

    pub fn approval(&self) -> &ApprovalRecord {
        &self.approval
    }

    pub fn intent(&self) -> &ValidatedOperationIntent {
        &self.intent
    }

    pub fn staged_at(&self) -> UtcSeconds {
        self.staged_at
    }
}

fn hash(bytes: &[u8]) -> ContentDigest {
    ContentDigest::from_sha256(Sha256::digest(bytes).into())
}

fn field<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value[key].as_str().ok_or(ErrorCode::CorruptState.into())
}

fn time(value: u64) -> Result<UtcSeconds> {
    UtcSeconds::new(value).map_err(|_| ErrorCode::CorruptState.into())
}

fn evidence_time(value: &Value, key: &str) -> Result<UtcSeconds> {
    time(value[key].as_u64().ok_or(ErrorCode::CorruptState)?)
}

// Decode only the fixed positive manual combined-gate profile. All fields,
// including the fixed enums and nullable slots, are then compared against
// the exact evidence by ApprovalRecord::from_record.
fn approval_projection(bytes: &[u8]) -> Result<ApprovalProjection> {
    let value = parse_strict(bytes)?;
    let invalid = ErrorCode::CorruptState;
    Ok(ApprovalProjection {
        id: ApprovalId::parse(field(&value, "approval_id")?).map_err(|_| invalid)?,
        signing_plan_id: PlanId::parse(field(&value, "signing_plan_id")?).map_err(|_| invalid)?,
        publication_plan_id: None,
        gate: ApprovalGate::SignAndPublish,
        actor_kind: ApprovalActorKind::Human,
        actor_id: ActorId::new(field(&value, "actor_id")?)?,
        decision: ApprovalDecision::Approved,
        subject_digest: ContentDigest::parse(field(&value, "subject_digest")?)
            .map_err(|_| invalid)?,
        created_at: evidence_time(&value, "created_at")?,
        expires_at: evidence_time(&value, "expires_at")?,
    })
}

fn size(plan: &[u8], approval: &[u8], intent: &[u8]) -> Result<usize> {
    if plan.len() > MAX_PLAN_BYTES
        || approval.len() > MAX_APPROVAL_BYTES
        || intent.len() > MAX_INTENT_BYTES
    {
        return Err(ErrorCode::BudgetExceeded.into());
    }
    Ok(plan.len() + approval.len() + intent.len())
}

fn build(
    plan: &ValidatedSigningPlan,
    approval_bytes: &[u8],
    intent: &ValidatedOperationIntent,
    staged_at: UtcSeconds,
    staged: &staging::Catalog,
    mapped: &mapping::Catalog,
) -> Result<StagedInitialIntent> {
    size(
        plan.canonical_bytes(),
        approval_bytes,
        intent.canonical_bytes(),
    )?;
    let data = plan.document();
    let request = intent.document();
    // No later parent, adopted destination, retry, automatic grant or DCO
    // attestation is admitted by this diagnostic profile.
    if data.policy.mode != SigningMode::ManualApproval
        || data.destination.expected.oid().is_some()
        || data.source_anchor_oid != data.base_oid
        || data.destination_anchor_oid != data.base_oid
        || request.kind != OperationIntentKind::Sign
        || request.step_index != 0
        || request.attempt != 1
    {
        return Err(ErrorCode::InvalidInput.into());
    }
    let resolved = staged
        .resolutions
        .iter()
        .find(|policy| {
            policy.context().document()["policy_revision_id"].as_str()
                == Some(data.policy.revision_id.as_str())
        })
        .ok_or(ErrorCode::NotFound)?;
    mapping::check_policy(plan, resolved)?;
    // A plan ID cannot denote different bytes in the mapping catalog.
    if mapped.records.iter().any(|recipe| {
        recipe.plan().document().plan_id == data.plan_id
            && recipe.plan().canonical_bytes() != plan.canonical_bytes()
    }) {
        return Err(ErrorCode::IdempotencyConflict.into());
    }
    let approval = ApprovalRecord::from_record(
        approval_projection(approval_bytes)?,
        approval_bytes,
        &ApprovalRecordContext {
            plan,
            policy: resolved.policy(),
            publication: None,
            actor_attestor: None,
        },
    )?;
    // The supplied historical time and empty revocation snapshot establish
    // only consistency of this synthetic proposal. Never use this as live
    // dispatch admission or as proof that a revocation does not exist.
    approval.check_intent_at(
        intent,
        plan,
        IntentTarget::Sign(&data.destination_anchor_oid),
        RevocationSnapshot::default(),
        staged_at,
    )?;
    Ok(StagedInitialIntent {
        plan: plan.clone(),
        approval,
        intent: intent.clone(),
        staged_at,
    })
}

pub(crate) struct Catalog {
    pub(crate) records: Vec<StagedInitialIntent>,
    pub(crate) checkpoint: InitialIntentCheckpoint,
}

pub(crate) fn load(
    connection: &Connection,
    staged: &staging::Catalog,
    mapped: &mapping::Catalog,
) -> Result<Catalog> {
    let mut statement = connection.prepare(
        "SELECT plan_id,policy_id,binding_id,approval_id,job_id,intent_id,plan_digest,request_digest,plan_bytes,approval_bytes,request_bytes,staged_at FROM staged_initial_intent ORDER BY plan_id",
    )?;
    let mut rows = statement.query([])?;
    let mut records = Vec::new();
    let mut manifest = Vec::new();
    let mut bytes = 0;
    while let Some(row) = rows.next()? {
        if records.len() >= MAX_RECORDS {
            return Err(ErrorCode::BudgetExceeded.into());
        }
        let plan_bytes: Vec<u8> = row.get(8)?;
        let approval_bytes: Vec<u8> = row.get(9)?;
        let request_bytes: Vec<u8> = row.get(10)?;
        bytes += size(&plan_bytes, &approval_bytes, &request_bytes)?;
        if bytes > MAX_CATALOG_BYTES {
            return Err(ErrorCode::BudgetExceeded.into());
        }
        let staged_at =
            time(u64::try_from(row.get::<_, i64>(11)?).map_err(|_| ErrorCode::CorruptState)?)?;
        let plan = ValidatedSigningPlan::from_json(&plan_bytes)?;
        let request_digest = OperationIntentDigest::parse(&row.get::<_, String>(7)?)
            .map_err(|_| ErrorCode::CorruptState)?;
        let intent = ValidatedOperationIntent::from_persisted(&request_bytes, &request_digest)?;
        let bundle = build(&plan, &approval_bytes, &intent, staged_at, staged, mapped)
            .map_err(|_| ErrorCode::CorruptState)?;
        let data = plan.document();
        let request = intent.document();
        for (index, expected) in [
            (0, data.plan_id.as_str()),
            (1, data.policy.revision_id.as_str()),
            (2, data.binding_id.as_str()),
            (3, bundle.approval.projection().id.as_str()),
            (4, request.job_id.as_str()),
            (5, request.intent_id.as_str()),
            (6, plan.digest().as_str()),
        ] {
            if row.get::<_, String>(index)? != expected {
                return Err(ErrorCode::CorruptState.into());
            }
        }
        if plan.canonical_bytes() != plan_bytes {
            return Err(ErrorCode::CorruptState.into());
        }
        // Each independently checked projection is bound by the canonical
        // plan, approval evidence or intent digest. Include the original time.
        manifest.push(json!([
            plan.digest(),
            hash(&approval_bytes),
            intent.digest(),
            staged_at,
        ]));
        records.push(bundle);
    }
    let canonical = canonicalize(&json!({"contract_version": 1, "bundles": manifest}))?;
    let mut digest = Sha256::new();
    digest.update(b"GPGsignSystem\0initial-intent-staging-checkpoint\0v1\0");
    digest.update(canonical);
    Ok(Catalog {
        records,
        checkpoint: InitialIntentCheckpoint(ContentDigest::from_sha256(digest.finalize().into())),
    })
}

pub(crate) fn insert(
    connection: &Connection,
    plan: &ValidatedSigningPlan,
    approval: &ApprovalRecord,
    intent: &ValidatedOperationIntent,
    now: UtcSeconds,
) -> Result<bool> {
    let staged = staging::load(connection)?;
    let mapped = mapping::load(connection, &staged)?;
    let catalog = load(connection, &staged, &mapped)?;
    let data = plan.document();
    let request = intent.document();
    let projection = approval.projection();
    for existing in &catalog.records {
        let previous = existing.plan.document();
        let prior = existing.intent.document();
        if previous.plan_id == data.plan_id
            || previous.binding_id == data.binding_id
            || existing.approval.projection().id == projection.id
            || prior.job_id == request.job_id
            || prior.intent_id == request.intent_id
        {
            if existing.plan.canonical_bytes() == plan.canonical_bytes()
                && existing.approval.evidence_bytes() == approval.evidence_bytes()
                && existing.approval.projection() == projection
                && existing.intent.canonical_bytes() == intent.canonical_bytes()
            {
                // Exact replay never changes the original historical time.
                return Ok(false);
            }
            return Err(ErrorCode::IdempotencyConflict.into());
        }
    }
    if catalog.records.len() >= MAX_RECORDS {
        return Err(ErrorCode::BudgetExceeded.into());
    }
    let bundle = build(
        plan,
        approval.evidence_bytes(),
        intent,
        now,
        &staged,
        &mapped,
    )?;
    if bundle.approval.projection() != projection {
        return Err(ErrorCode::ApprovalMismatch.into());
    }
    connection.execute(
        "INSERT INTO staged_initial_intent VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
        params![
            data.plan_id.as_str(),
            data.policy.revision_id.as_str(),
            data.binding_id.as_str(),
            projection.id.as_str(),
            request.job_id.as_str(),
            request.intent_id.as_str(),
            plan.digest().as_str(),
            intent.digest().as_str(),
            plan.canonical_bytes(),
            approval.evidence_bytes(),
            intent.canonical_bytes(),
            now.as_u64() as i64,
        ],
    )?;
    Ok(true)
}
