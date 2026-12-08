//! Non-authorizing approval record and intent consistency checks.
//!
//! The evidence envelope is a candidate diagnostic storage profile, not a
//! live IPC request, authenticated identity or dispatch capability.

use std::fmt;

use gpgsign_config::ValidatedEffectivePolicy;
use gpgsign_contracts::{
    AuthorizationScope, DcoMode, OperationIntentKind, ValidatedOperationIntent,
    ValidatedPublicationDocument, ValidatedSigningPlan, canonicalize, parse_strict,
};
use gpgsign_domain::{
    ApprovalId, ContentDigest, GitBytes, GitOid, PlanDigest, PlanId, UtcSeconds, UuidId,
};
use serde_json::{Value, json};

use crate::{ActorId, ErrorCode, Result};

macro_rules! record_enum {
    ($name:ident { $($variant:ident => $wire:literal),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum $name {
            $($variant,)+
        }
        impl $name {
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $wire,)+
                }
            }
        }
    };
}

record_enum!(ApprovalGate {
    Sign => "sign",
    SignAndPublish => "sign_and_publish",
    Publish => "publish",
});
record_enum!(ApprovalActorKind {
    Human => "human",
    Policy => "policy",
});
record_enum!(ApprovalDecision {
    Approved => "approved",
    Rejected => "rejected",
});

/// SQL-column projection only. All IDs and digests are syntactic values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalProjection {
    pub id: ApprovalId,
    pub signing_plan_id: PlanId,
    pub publication_plan_id: Option<UuidId>,
    pub gate: ApprovalGate,
    pub actor_kind: ApprovalActorKind,
    pub actor_id: ActorId,
    pub decision: ApprovalDecision,
    pub subject_digest: ContentDigest,
    pub created_at: UtcSeconds,
    pub expires_at: UtcSeconds,
}

/// The local publication row ID and its checked document. Neither is proof of
/// native verification or of a current remote lease.
#[derive(Clone, Copy)]
pub struct PublicationTarget<'a> {
    pub id: &'a UuidId,
    pub document: &'a ValidatedPublicationDocument,
}

pub struct ApprovalRecordContext<'a> {
    pub plan: &'a ValidatedSigningPlan,
    pub policy: &'a ValidatedEffectivePolicy,
    pub publication: Option<PublicationTarget<'a>>,
    /// Identity claim for the actor in the row, to be obtained by a future
    /// authenticated host. Passing matching bytes here does not prove consent.
    pub actor_attestor: Option<&'a GitBytes>,
}

/// Checked historical record, deliberately not an authorization token.
#[derive(Clone)]
pub struct ApprovalRecord {
    projection: ApprovalProjection,
    evidence: Vec<u8>,
    plan_digest: PlanDigest,
}

impl fmt::Debug for ApprovalRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ApprovalRecord(..)")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalRevocation {
    pub approval_id: ApprovalId,
    pub actor_id: ActorId,
    pub reason_code: String,
    pub revoked_at: UtcSeconds,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanRevocation {
    pub signing_plan_id: PlanId,
    pub actor_id: ActorId,
    pub reason_code: String,
    pub revoked_at: UtcSeconds,
}

/// Caller-supplied snapshot, not proof that the store has no other revocations.
#[derive(Clone, Copy, Default)]
pub struct RevocationSnapshot<'a> {
    pub approval: Option<&'a ApprovalRevocation>,
    pub plan: Option<&'a PlanRevocation>,
}

/// Actual mapped parent or checked publication document. The future host must
/// establish the parent's retention and the publication row's authenticity.
pub enum IntentTarget<'a> {
    Sign(&'a GitOid),
    Publish(PublicationTarget<'a>),
}

impl ApprovalRecord {
    /// Check exact row projections and canonical evidence. This does not
    /// authenticate either the actor or the supplied plan/policy snapshots.
    pub fn from_record(
        projection: ApprovalProjection,
        evidence: &[u8],
        context: &ApprovalRecordContext<'_>,
    ) -> Result<Self> {
        let plan = context.plan.document();
        let policy = context.policy.document();
        let mismatch = ErrorCode::ApprovalMismatch;
        if projection.signing_plan_id != plan.plan_id
            || &plan.policy.digest != context.policy.digest()
            || policy["revision_id"].as_str() != Some(plan.policy.revision_id.as_str())
            || policy["binding_id"].as_str() != Some(plan.binding_id.as_str())
            || policy["source_endpoint_revision_id"].as_str()
                != Some(plan.source.endpoint_revision_id.as_str())
            || policy["destination_endpoint_revision_id"].as_str()
                != Some(plan.destination.endpoint_revision_id.as_str())
            || policy["signing_profile_revision_id"].as_str()
                != Some(plan.signing.profile_revision_id.as_str())
            || policy["identity_profile_revision_id"].as_str()
                != Some(plan.identity.profile_revision_id.as_str())
            || policy["mode"].as_str() != Some(plan.policy.mode.as_str())
            || policy["dco_mode"].as_str() != Some(plan.dco.mode.as_str())
            || policy["enrolled"].as_bool() != Some(true)
            || projection.created_at < plan.authorization.created_at
            || projection.expires_at > plan.authorization.expires_at
            || projection.expires_at <= projection.created_at
            || plan.authorization.expires_at.as_u64() - plan.authorization.created_at.as_u64()
                > policy["approval_expiration_seconds"]
                    .as_u64()
                    .ok_or(mismatch)?
        {
            return Err(mismatch.into());
        }

        let signing_gate = policy["signing_gate"].as_str().ok_or(mismatch)?;
        let publication_gate = policy["publication_gate"].as_str().ok_or(mismatch)?;
        let expected_actor = match projection.gate {
            ApprovalGate::Sign if plan.authorization.scope == AuthorizationScope::Sign => {
                actor_for_gate(signing_gate)?
            }
            ApprovalGate::SignAndPublish
                if plan.authorization.scope == AuthorizationScope::SignAndPublish =>
            {
                match (signing_gate, publication_gate) {
                    ("manual", "covered_by_signing_approval") => ApprovalActorKind::Human,
                    ("automatic", "automatic") => ApprovalActorKind::Policy,
                    _ => return Err(mismatch.into()),
                }
            }
            ApprovalGate::Publish => actor_for_gate(publication_gate)?,
            _ => return Err(mismatch.into()),
        };
        if projection.actor_kind != expected_actor {
            return Err(mismatch.into());
        }

        if projection.gate == ApprovalGate::Publish {
            let target = context.publication.ok_or(mismatch)?;
            let data = target.document.document();
            if projection.publication_plan_id.as_ref() != Some(target.id)
                || data.plan_id != plan.plan_id
                || &data.signing_plan_digest != context.plan.digest()
                || &projection.subject_digest != target.document.digest().as_content()
                || projection.created_at < data.created_at
                || projection.expires_at > data.expires_at
            {
                return Err(mismatch.into());
            }
        } else if context.publication.is_some()
            || projection.publication_plan_id.is_some()
            || &projection.subject_digest != context.plan.digest().as_content()
        {
            return Err(mismatch.into());
        }

        let value = parse_strict(evidence)?;
        let reason = value["reason"].as_str().ok_or(mismatch)?;
        if reason.len() > 2048 || reason.chars().count() > 512 || reason.contains('\0') {
            return Err(mismatch.into());
        }
        let attestation = if projection.decision == ApprovalDecision::Approved
            && projection.gate != ApprovalGate::Publish
            && plan.dco.mode == DcoMode::AttestOnApproval
        {
            let identity = plan.dco.attestor_identity_b64.as_ref().ok_or(mismatch)?;
            if projection.actor_kind != ApprovalActorKind::Human
                || context.actor_attestor != Some(identity)
            {
                return Err(mismatch.into());
            }
            json!({
                "accepted": true,
                "identity_b64": identity,
                "plan_digest": context.plan.digest(),
            })
        } else {
            Value::Null
        };
        // Compare every field with the retained row/plan rather than accepting
        // opaque evidence or trusting an asserted subject digest.
        let expected = json!({
            "contract_version": 1,
            "approval_id": projection.id,
            "signing_plan_id": projection.signing_plan_id,
            "publication_plan_id": projection.publication_plan_id,
            "gate": projection.gate.as_str(),
            "actor_kind": projection.actor_kind.as_str(),
            "actor_id": projection.actor_id.as_str(),
            "decision": projection.decision.as_str(),
            "subject_digest": projection.subject_digest,
            "created_at": projection.created_at,
            "expires_at": projection.expires_at,
            "policy_revision_id": plan.policy.revision_id,
            "policy_digest": context.policy.digest(),
            "reason": reason,
            "dco_attestation": attestation,
        });
        if canonicalize(&expected)? != evidence {
            return Err(mismatch.into());
        }
        Ok(Self {
            projection,
            evidence: evidence.to_vec(),
            plan_digest: context.plan.digest().clone(),
        })
    }

    pub fn projection(&self) -> &ApprovalProjection {
        &self.projection
    }

    pub fn evidence_bytes(&self) -> &[u8] {
        &self.evidence
    }

    /// Validate historical revocation linkage without requiring an active
    /// approval. The caller must independently check actor authority and
    /// the completeness/authenticity of the retained catalog.
    pub fn check_revocations(
        &self,
        plan: &ValidatedSigningPlan,
        revocations: RevocationSnapshot<'_>,
    ) -> Result<()> {
        if plan.digest() != &self.plan_digest {
            return Err(ErrorCode::ApprovalMismatch.into());
        }
        if revocations.approval.is_some_and(|record| {
            record.approval_id != self.projection.id
                || record.revoked_at < self.projection.created_at
                || !valid_reason_code(&record.reason_code)
        }) || revocations.plan.is_some_and(|record| {
            record.signing_plan_id != plan.document().plan_id
                || record.revoked_at < plan.document().authorization.created_at
                || !valid_reason_code(&record.reason_code)
        }) {
            return Err(ErrorCode::RevocationMismatch.into());
        }
        Ok(())
    }

    /// Check intent linkage and the approval's time window against a supplied
    /// time and supplied revocation snapshot. No execution permission results.
    /// A host must still check authenticated identity, current policy, pause,
    /// enrollment, key status, job version, retention and live dispatch guards.
    pub fn check_intent_at(
        &self,
        intent: &ValidatedOperationIntent,
        plan: &ValidatedSigningPlan,
        target: IntentTarget<'_>,
        revocations: RevocationSnapshot<'_>,
        now: UtcSeconds,
    ) -> Result<()> {
        self.check_revocations(plan, revocations)?;
        let row = &self.projection;
        let request = intent.document();
        // A present revocation always blocks, even with a regressed clock.
        if revocations.approval.is_some()
            || revocations.plan.is_some()
            || row.decision != ApprovalDecision::Approved
            || request.created_at < row.created_at
            || now < request.created_at
            || now >= row.expires_at
        {
            return Err(ErrorCode::ApprovalInactive.into());
        }
        if request.authorization_id != row.id || &request.signing_plan_digest != &self.plan_digest {
            return Err(ErrorCode::ApprovalMismatch.into());
        }
        match target {
            IntentTarget::Sign(parent)
                if request.kind == OperationIntentKind::Sign
                    && matches!(row.gate, ApprovalGate::Sign | ApprovalGate::SignAndPublish) =>
            {
                intent.check_signing_step(plan, parent)?;
            }
            IntentTarget::Publish(publication)
                if request.kind == OperationIntentKind::Publish
                    && matches!(
                        row.gate,
                        ApprovalGate::Publish | ApprovalGate::SignAndPublish
                    ) =>
            {
                if row.gate == ApprovalGate::Publish
                    && (row.publication_plan_id.as_ref() != Some(publication.id)
                        || &row.subject_digest != publication.document.digest().as_content())
                {
                    return Err(ErrorCode::ApprovalMismatch.into());
                }
                if now >= publication.document.document().expires_at {
                    return Err(ErrorCode::ApprovalInactive.into());
                }
                intent.check_publication(publication.document)?;
            }
            _ => return Err(ErrorCode::ApprovalMismatch.into()),
        }
        Ok(())
    }
}

fn actor_for_gate(gate: &str) -> Result<ApprovalActorKind> {
    match gate {
        "manual" => Ok(ApprovalActorKind::Human),
        "automatic" => Ok(ApprovalActorKind::Policy),
        _ => Err(ErrorCode::ApprovalMismatch.into()),
    }
}

fn valid_reason_code(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
}
