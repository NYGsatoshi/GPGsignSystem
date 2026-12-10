//! Immutable, non-authorizing initial signing proposals in the v6 catalog.
//! The independently retained prepared checkpoint binds the complete catalog.
//! No operational approval, job, revocation or intent table is admitted.

use std::{collections::BTreeSet, fmt};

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
    ApprovalRecordContext, ApprovalRevocation, ErrorCode, IntentTarget, PlanRevocation, Result,
    RevocationSnapshot, database::StorageProfile, mapping, staging,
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

/// Independently anchored diagnostic revocation catalog digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InitialRevocationCheckpoint(ContentDigest);

impl InitialRevocationCheckpoint {
    pub fn parse(value: &str) -> Result<Self> {
        ContentDigest::parse(value)
            .map(Self)
            .map_err(|_| ErrorCode::InvalidInput.into())
    }

    pub fn digest(&self) -> &ContentDigest {
        &self.0
    }
}

/// Immutable typed revocation claim. Construction does not authenticate its actor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InitialRevocation {
    Approval(ApprovalRevocation),
    Plan(PlanRevocation),
}

impl InitialRevocation {
    fn kind(&self) -> &'static str {
        match self {
            Self::Approval(_) => "approval",
            Self::Plan(_) => "plan",
        }
    }

    fn fields(&self) -> (&str, &ActorId, &str, UtcSeconds) {
        match self {
            Self::Approval(record) => (
                record.approval_id.as_str(),
                &record.actor_id,
                &record.reason_code,
                record.revoked_at,
            ),
            Self::Plan(record) => (
                record.signing_plan_id.as_str(),
                &record.actor_id,
                &record.reason_code,
                record.revoked_at,
            ),
        }
    }
}

/// Snapshot of checked revocation claims at catalog read time.
/// Neither this historical snapshot nor an empty set is dispatch authority.
#[derive(Debug, Default)]
pub struct StagedInitialRevocations {
    approval: Option<ApprovalRevocation>,
    plan: Option<PlanRevocation>,
}

impl StagedInitialRevocations {
    pub fn approval(&self) -> Option<&ApprovalRevocation> {
        self.approval.as_ref()
    }

    pub fn plan(&self) -> Option<&PlanRevocation> {
        self.plan.as_ref()
    }

    fn snapshot(&self) -> RevocationSnapshot<'_> {
        RevocationSnapshot {
            approval: self.approval(),
            plan: self.plan(),
        }
    }
}

/// Historical checked data. No current authorization or retained Git object
/// is implied, even when the independent checkpoint matches.
pub struct StagedInitialIntent {
    plan: ValidatedSigningPlan,
    approval: ApprovalRecord,
    intent: ValidatedOperationIntent,
    staged_at: UtcSeconds,
    revocations: Option<StagedInitialRevocations>,
    predecessor: Option<PlanId>,
    superseded: bool,
    ancestor_plan_revoked: bool,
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

    pub fn predecessor(&self) -> Option<&PlanId> {
        self.predecessor.as_ref()
    }

    pub fn superseded(&self) -> bool {
        self.superseded
    }

    /// None means the v6 profile has no revocation catalog.
    pub fn revocations(&self) -> Option<&StagedInitialRevocations> {
        self.revocations.as_ref()
    }

    /// Diagnostic check of this retained snapshot at a supplied time.
    /// Read again from the anchored store for updated facts. No live approval,
    /// current policy or dispatch capability can be derived from this result.
    pub fn check_snapshot_at(&self, now: UtcSeconds) -> Result<()> {
        let revocations = self
            .revocations
            .as_ref()
            .ok_or(ErrorCode::UnsupportedSchema)?;
        if now < self.staged_at || self.superseded || self.ancestor_plan_revoked {
            return Err(ErrorCode::ApprovalInactive.into());
        }
        self.approval.check_intent_at(
            &self.intent,
            &self.plan,
            IntentTarget::Sign(&self.plan.document().destination_anchor_oid),
            revocations.snapshot(),
            now,
        )
    }

    fn validate_revocation(&self, revocation: &InitialRevocation) -> Result<()> {
        let (_, _, _, revoked_at) = revocation.fields();
        if revoked_at < self.staged_at {
            return Err(ErrorCode::RevocationMismatch.into());
        }
        let snapshot = match revocation {
            InitialRevocation::Approval(record) => RevocationSnapshot {
                approval: Some(record),
                plan: None,
            },
            InitialRevocation::Plan(record) => RevocationSnapshot {
                approval: None,
                plan: Some(record),
            },
        };
        self.approval.check_revocations(&self.plan, snapshot)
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
        revocations: None,
        predecessor: None,
        superseded: false,
        ancestor_plan_revoked: false,
    })
}

pub(crate) struct Catalog {
    pub(crate) records: Vec<StagedInitialIntent>,
    pub(crate) checkpoint: InitialIntentCheckpoint,
    pub(crate) revocation_checkpoint: Option<InitialRevocationCheckpoint>,
}

pub(crate) fn load(
    connection: &Connection,
    staged: &staging::Catalog,
    mapped: &mapping::Catalog,
    profile: StorageProfile,
) -> Result<Catalog> {
    let predecessor_column = if profile.has_renewals() {
        "predecessor_plan_id"
    } else {
        "NULL"
    };
    let mut statement = connection.prepare(&format!(
        "SELECT plan_id,policy_id,binding_id,approval_id,job_id,intent_id,plan_digest,request_digest,plan_bytes,approval_bytes,request_bytes,staged_at,{predecessor_column} FROM staged_initial_intent ORDER BY plan_id",
    ))?;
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
        let mut bundle = build(&plan, &approval_bytes, &intent, staged_at, staged, mapped)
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
        bundle.predecessor = row
            .get::<_, Option<String>>(12)?
            .map(|value| PlanId::parse(&value).map_err(|_| ErrorCode::CorruptState))
            .transpose()?;
        let mut entry = vec![
            json!(plan.digest()),
            json!(hash(&approval_bytes)),
            json!(intent.digest()),
            json!(staged_at),
        ];
        if profile.has_renewals() {
            entry.push(json!(bundle.predecessor));
        }
        manifest.push(Value::Array(entry));
        records.push(bundle);
    }
    let canonical = canonicalize(&json!({"contract_version": 1, "bundles": manifest}))?;
    let mut digest = Sha256::new();
    if profile.has_renewals() {
        digest.update(b"GPGsignSystem\0initial-intent-staging-checkpoint\0v2\0");
    } else {
        digest.update(b"GPGsignSystem\0initial-intent-staging-checkpoint\0v1\0");
    }
    digest.update(canonical);
    let revocation_checkpoint = if profile.has_revocations() {
        Some(load_revocations(connection, &mut records)?)
    } else {
        None
    };
    if profile.has_renewals() {
        validate_lineage(&mut records)?;
    }
    Ok(Catalog {
        records,
        checkpoint: InitialIntentCheckpoint(ContentDigest::from_sha256(digest.finalize().into())),
        revocation_checkpoint,
    })
}

// All fields except the plan identity and authorization timestamps must
// remain exact. A changed source range, policy, signer, message, route or
// committer time requires a different (not renewal) workflow.
fn validate_renewal(prior: &StagedInitialIntent, next: &StagedInitialIntent) -> Result<()> {
    let before = prior.plan.document();
    let after = next.plan.document();
    let created = after.authorization.created_at;
    let revocations = prior.revocations.as_ref().ok_or(ErrorCode::CorruptState)?;
    if before.plan_id == after.plan_id
        || created <= before.authorization.created_at
        || created < prior.staged_at
        || (created < prior.approval.projection().expires_at
            && !revocations
                .approval()
                .is_some_and(|fact| fact.revoked_at <= created))
    {
        return Err(ErrorCode::ApprovalMismatch.into());
    }
    let mut expected = parse_strict(prior.plan.canonical_bytes())?;
    expected["plan_id"] = json!(after.plan_id);
    expected["authorization"]["created_at"] = json!(created);
    expected["authorization"]["expires_at"] = json!(after.authorization.expires_at);
    if canonicalize(&expected)? != next.plan.canonical_bytes() {
        return Err(ErrorCode::ApprovalMismatch.into());
    }
    Ok(())
}

// Validate every link after loading both immutable catalogs. Strictly
// increasing plan creation times prove acyclicity; a bounded traversal
// derives ancestor plan revocation even if it was recorded after renewal.
fn validate_lineage(records: &mut [StagedInitialIntent]) -> Result<()> {
    let mut roots = BTreeSet::new();
    let mut predecessors = BTreeSet::new();
    for bundle in records.iter() {
        if let Some(id) = bundle.predecessor() {
            if !predecessors.insert(id.clone()) {
                return Err(ErrorCode::CorruptState.into());
            }
            let prior = records
                .iter()
                .find(|record| &record.plan.document().plan_id == id)
                .ok_or(ErrorCode::CorruptState)?;
            validate_renewal(prior, bundle).map_err(|_| ErrorCode::CorruptState)?;
        } else if !roots.insert(bundle.plan.document().binding_id.clone()) {
            return Err(ErrorCode::CorruptState.into());
        }
    }
    let flags: Vec<_> = records
        .iter()
        .map(|bundle| {
            let mut parent = bundle.predecessor();
            let mut revoked = false;
            for _ in 0..records.len() {
                let Some(id) = parent else {
                    return Ok(revoked);
                };
                let prior = records
                    .iter()
                    .find(|record| &record.plan.document().plan_id == id)
                    .ok_or(ErrorCode::CorruptState)?;
                revoked |= prior
                    .revocations()
                    .ok_or(ErrorCode::CorruptState)?
                    .plan()
                    .is_some();
                parent = prior.predecessor();
            }
            if parent.is_some() {
                Err(ErrorCode::CorruptState.into())
            } else {
                Ok(revoked)
            }
        })
        .collect::<Result<_>>()?;
    for (bundle, ancestor_revoked) in records.iter_mut().zip(flags) {
        bundle.superseded = predecessors.contains(&bundle.plan.document().plan_id);
        bundle.ancestor_plan_revoked = ancestor_revoked;
    }
    Ok(())
}

pub(crate) fn insert(
    connection: &Connection,
    profile: StorageProfile,
    predecessor: Option<&PlanId>,
    plan: &ValidatedSigningPlan,
    approval: &ApprovalRecord,
    intent: &ValidatedOperationIntent,
    now: UtcSeconds,
) -> Result<bool> {
    if predecessor.is_some() && !profile.has_renewals() {
        return Err(ErrorCode::UnsupportedSchema.into());
    }
    let staged = staging::load(connection)?;
    let mapped = mapping::load(connection, &staged)?;
    let catalog = load(connection, &staged, &mapped, profile)?;
    let data = plan.document();
    let request = intent.document();
    let projection = approval.projection();
    // Find exact identity before testing binding conflicts. A root may have
    // successors whose UUIDs sort earlier than its own.
    if let Some(existing) = catalog
        .records
        .iter()
        .find(|record| record.plan.document().plan_id == data.plan_id)
    {
        return if existing.predecessor() == predecessor
            && existing.plan.canonical_bytes() == plan.canonical_bytes()
            && existing.approval.evidence_bytes() == approval.evidence_bytes()
            && existing.approval.projection() == projection
            && existing.intent.canonical_bytes() == intent.canonical_bytes()
        {
            Ok(false)
        } else {
            Err(ErrorCode::IdempotencyConflict.into())
        };
    }
    for existing in &catalog.records {
        let prior = existing.intent.document();
        if (predecessor.is_none() && existing.plan.document().binding_id == data.binding_id)
            || existing.approval.projection().id == projection.id
            || prior.job_id == request.job_id
            || prior.intent_id == request.intent_id
        {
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
    if let Some(id) = predecessor {
        let prior = catalog
            .records
            .iter()
            .find(|record| &record.plan.document().plan_id == id)
            .ok_or(ErrorCode::NotFound)?;
        if prior.superseded {
            return Err(ErrorCode::IdempotencyConflict.into());
        }
        if prior.ancestor_plan_revoked
            || prior
                .revocations()
                .ok_or(ErrorCode::CorruptState)?
                .plan()
                .is_some()
            || mapped
                .records
                .iter()
                .any(|recipe| recipe.plan().document().binding_id == data.binding_id)
        {
            return Err(ErrorCode::ApprovalInactive.into());
        }
        validate_renewal(prior, &bundle)?;
    }
    // The previous migration's column order is preserved. V8 adds exactly
    // one field; bind the optional predecessor explicitly, never mutate a row.
    if profile.has_renewals() {
        connection.execute(
            "INSERT INTO staged_initial_intent VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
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
                predecessor.map(PlanId::as_str),
            ],
        )?;
    } else {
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
    }
    Ok(true)
}

fn load_revocations(
    connection: &Connection,
    records: &mut [StagedInitialIntent],
) -> Result<InitialRevocationCheckpoint> {
    for bundle in records.iter_mut() {
        bundle.revocations = Some(StagedInitialRevocations::default());
    }
    let mut statement = connection.prepare(
        "SELECT plan_id,kind,subject_id,actor_id,reason_code,revoked_at FROM staged_initial_revocation ORDER BY plan_id,kind",
    )?;
    let mut rows = statement.query([])?;
    let mut manifest = Vec::new();
    while let Some(row) = rows.next()? {
        if manifest.len() >= 2 * MAX_RECORDS {
            return Err(ErrorCode::BudgetExceeded.into());
        }
        let plan_id =
            PlanId::parse(&row.get::<_, String>(0)?).map_err(|_| ErrorCode::CorruptState)?;
        let kind: String = row.get(1)?;
        let subject: String = row.get(2)?;
        let actor = ActorId::new(&row.get::<_, String>(3)?).map_err(|_| ErrorCode::CorruptState)?;
        let reason: String = row.get(4)?;
        let revoked_at =
            time(u64::try_from(row.get::<_, i64>(5)?).map_err(|_| ErrorCode::CorruptState)?)?;
        let revocation = match kind.as_str() {
            "approval" => InitialRevocation::Approval(ApprovalRevocation {
                approval_id: ApprovalId::parse(&subject).map_err(|_| ErrorCode::CorruptState)?,
                actor_id: actor,
                reason_code: reason,
                revoked_at,
            }),
            "plan" => InitialRevocation::Plan(PlanRevocation {
                signing_plan_id: PlanId::parse(&subject).map_err(|_| ErrorCode::CorruptState)?,
                actor_id: actor,
                reason_code: reason,
                revoked_at,
            }),
            _ => return Err(ErrorCode::CorruptState.into()),
        };
        let bundle = records
            .iter_mut()
            .find(|bundle| bundle.plan.document().plan_id == plan_id)
            .ok_or(ErrorCode::CorruptState)?;
        bundle
            .validate_revocation(&revocation)
            .map_err(|_| ErrorCode::CorruptState)?;
        let (subject, actor, reason, revoked_at) = revocation.fields();
        manifest.push(json!([
            plan_id,
            kind,
            subject,
            actor.as_str(),
            reason,
            revoked_at
        ]));
        let state = bundle.revocations.as_mut().ok_or(ErrorCode::CorruptState)?;
        let replaced = match revocation {
            InitialRevocation::Approval(record) => state.approval.replace(record).is_some(),
            InitialRevocation::Plan(record) => state.plan.replace(record).is_some(),
        };
        if replaced {
            return Err(ErrorCode::CorruptState.into());
        }
    }
    let canonical = canonicalize(&json!({"contract_version": 1, "revocations": manifest}))?;
    let mut digest = Sha256::new();
    digest.update(b"GPGsignSystem\0initial-revocation-staging-checkpoint\0v1\0");
    digest.update(canonical);
    Ok(InitialRevocationCheckpoint(ContentDigest::from_sha256(
        digest.finalize().into(),
    )))
}

pub(crate) fn insert_revocation(
    connection: &Connection,
    profile: StorageProfile,
    plan_id: &PlanId,
    revocation: &InitialRevocation,
) -> Result<bool> {
    let staged = staging::load(connection)?;
    let mapped = mapping::load(connection, &staged)?;
    let catalog = load(connection, &staged, &mapped, profile)?;
    let bundle = catalog
        .records
        .iter()
        .find(|bundle| &bundle.plan.document().plan_id == plan_id)
        .ok_or(ErrorCode::NotFound)?;
    bundle.validate_revocation(revocation)?;
    let state = bundle.revocations.as_ref().ok_or(ErrorCode::CorruptState)?;
    let prior = match revocation {
        InitialRevocation::Approval(_) => state.approval.clone().map(InitialRevocation::Approval),
        InitialRevocation::Plan(_) => state.plan.clone().map(InitialRevocation::Plan),
    };
    if let Some(prior) = prior {
        return if &prior == revocation {
            Ok(false)
        } else {
            Err(ErrorCode::IdempotencyConflict.into())
        };
    }
    let (subject, actor, reason, revoked_at) = revocation.fields();
    connection.execute(
        "INSERT INTO staged_initial_revocation VALUES (?1,?2,?3,?4,?5,?6)",
        params![
            plan_id.as_str(),
            revocation.kind(),
            subject,
            actor.as_str(),
            reason,
            revoked_at.as_u64() as i64
        ],
    )?;
    Ok(true)
}
