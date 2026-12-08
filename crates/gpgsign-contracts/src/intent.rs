//! Checked operation-intent bytes and target linkage. No live authority.

use gpgsign_domain::{DigestDomain, GitOid, OperationIntentDigest};
use serde_json::Value;

use crate::canonical::digest_canonical;
use crate::{
    CommitAction, ContractError, ErrorCode, MAX_SAFE_INTEGER, OperationIntentDocument,
    OperationIntentKind, ValidatedPublicationDocument, ValidatedSigningPlan,
    ValidatedTransformDocument, canonicalize, parse_strict,
};

/// An immutable v1 request and its domain-separated digest.
///
/// Validation does not resolve the job or approval ID, authenticate a peer,
/// prove that a predecessor is retained, or permit execution. Those checks
/// belong to the state transaction and the final dispatch fence.
#[derive(Clone, Debug)]
pub struct ValidatedOperationIntent {
    document: OperationIntentDocument,
    canonical: Vec<u8>,
    digest: OperationIntentDigest,
}

impl ValidatedOperationIntent {
    pub fn from_json(input: &[u8]) -> Result<Self, ContractError> {
        Self::from_value(parse_strict(input)?)
    }

    pub fn from_value(value: Value) -> Result<Self, ContractError> {
        let canonical = canonicalize(&value)?;
        let document: OperationIntentDocument =
            serde_json::from_value(value).map_err(|_| ErrorCode::SchemaInvalid)?;
        if document.contract_version != 1 || !(1..=MAX_SAFE_INTEGER).contains(&document.attempt) {
            return Err(ErrorCode::SchemaInvalid.into());
        }
        let valid_target = match document.kind {
            OperationIntentKind::Sign => {
                document.transform_digest.is_some() && document.publication_digest.is_none()
            }
            OperationIntentKind::Publish => {
                document.publication_digest.is_some()
                    && document.transform_digest.is_none()
                    && document.step_index == 0
            }
        };
        if !valid_target {
            return Err(ErrorCode::SchemaInvalid.into());
        }
        let digest = OperationIntentDigest::from_content(digest_canonical(
            &canonical,
            DigestDomain::OperationIntent,
        ));
        Ok(Self {
            document,
            canonical,
            digest,
        })
    }

    /// Load a persisted canonical request without normalizing corrupted bytes.
    /// The expected digest is a comparison value, not an authenticity anchor.
    pub fn from_persisted(
        input: &[u8],
        expected_digest: &OperationIntentDigest,
    ) -> Result<Self, ContractError> {
        let checked = Self::from_json(input)?;
        if checked.canonical_bytes() != input || checked.digest() != expected_digest {
            return Err(ErrorCode::IntentRecordMismatch.into());
        }
        Ok(checked)
    }

    pub fn document(&self) -> &OperationIntentDocument {
        &self.document
    }

    pub fn canonical_bytes(&self) -> &[u8] {
        &self.canonical
    }

    pub fn digest(&self) -> &OperationIntentDigest {
        &self.digest
    }

    /// Reconstruct the exact target of a signing step from the retained plan.
    /// The caller must independently establish the actual mapped parent, the
    /// job and approval linkage, the current time, and the dispatch guards.
    /// Reuse entries must not be sent to a signer.
    pub fn check_signing_step(
        &self,
        plan: &ValidatedSigningPlan,
        mapped_parent: &GitOid,
    ) -> Result<ValidatedTransformDocument, ContractError> {
        let request = &self.document;
        if request.kind != OperationIntentKind::Sign {
            return Err(ErrorCode::IntentTargetMismatch.into());
        }
        if &request.signing_plan_digest != plan.digest() {
            return Err(ErrorCode::SigningDigestMismatch.into());
        }
        let data = plan.document();
        if request.created_at < data.authorization.created_at
            || request.created_at >= data.authorization.expires_at
        {
            return Err(ErrorCode::ApprovalWindowInvalid.into());
        }
        let index = usize::from(request.step_index);
        let commit = data
            .commits
            .get(index)
            .ok_or(ErrorCode::CommitIndexInvalid)?;
        if commit.action != CommitAction::Rebuild {
            return Err(ErrorCode::IntentTargetMismatch.into());
        }
        let transform = plan.resolve_transform(index, mapped_parent)?;
        if request.transform_digest.as_ref() != Some(transform.digest()) {
            return Err(ErrorCode::IntentTargetMismatch.into());
        }
        Ok(transform)
    }

    /// Check linkage to an already checked publication envelope. That
    /// envelope is not itself native verification or permission to push.
    pub fn check_publication(
        &self,
        publication: &ValidatedPublicationDocument,
    ) -> Result<(), ContractError> {
        let request = &self.document;
        if request.kind != OperationIntentKind::Publish
            || request.publication_digest.as_ref() != Some(publication.digest())
        {
            return Err(ErrorCode::IntentTargetMismatch.into());
        }
        let data = publication.document();
        if request.signing_plan_digest != data.signing_plan_digest {
            return Err(ErrorCode::SigningDigestMismatch.into());
        }
        if request.created_at < data.created_at || request.created_at >= data.expires_at {
            return Err(ErrorCode::PublicationWindowInvalid.into());
        }
        Ok(())
    }

    /// Check only counter continuity and stable scope for a new attempt.
    /// This does NOT permit retries: the previous result must be conclusive,
    /// the new authorization must be current, and the target must be checked
    /// separately. An uncertain attempt retains its original request instead.
    pub fn check_retry_sequence(&self, previous: &Self) -> Result<(), ContractError> {
        let next = &self.document;
        let prior = &previous.document;
        if next.intent_id == prior.intent_id
            || next.job_id != prior.job_id
            || next.signing_plan_digest != prior.signing_plan_digest
            || next.kind != prior.kind
            || next.step_index != prior.step_index
            || prior.attempt.checked_add(1) != Some(next.attempt)
            || next.created_at < prior.created_at
        {
            return Err(ErrorCode::IntentRetryMismatch.into());
        }
        Ok(())
    }
}
