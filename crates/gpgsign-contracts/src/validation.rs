use gpgsign_domain::{
    DigestDomain, EndpointLocator, GitOid, PlanDigest, PublicationDigest, TransformDigest,
    VerificationDigest, VerifierProfileDigest,
};
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::canonical::digest_canonical;
use crate::model::*;
use crate::{ContractError, ErrorCode, canonicalize, parse_strict};

const MAX_COMMITS: usize = 256;
const MAX_METADATA_BYTES: usize = 1024 * 1024;

fn require(condition: bool, code: ErrorCode) -> Result<(), ContractError> {
    if condition { Ok(()) } else { Err(code.into()) }
}

fn prepare<T: DeserializeOwned>(value: Value) -> Result<(T, Vec<u8>), ContractError> {
    let bytes = canonicalize(&value)?;
    let document =
        serde_json::from_value(value).map_err(|_| ContractError::new(ErrorCode::SchemaInvalid))?;
    Ok((document, bytes))
}

fn version_one(value: u8) -> Result<(), ContractError> {
    require(value == 1, ErrorCode::SchemaInvalid)
}

fn bounded_text(value: &str, minimum: usize, maximum: usize) -> Result<(), ContractError> {
    require(
        (minimum..=maximum).contains(&value.chars().count()),
        ErrorCode::SchemaInvalid,
    )
}

fn oid_v1(oid: &GitOid) -> Result<(), ContractError> {
    oid.require_v1()
        .map_err(|_| ErrorCode::ObjectFormatUnsupported.into())
}

fn validate_identity(identity: &IdentitySnapshot) -> Result<(), ContractError> {
    bounded_text(&identity.name, 1, 256)?;
    bounded_text(&identity.email, 3, 254)?;
    let invalid = |character: char| {
        matches!(character, '<' | '>') || character <= '\u{1f}' || character == '\u{7f}'
    };
    require(
        !identity.name.chars().any(invalid)
            && !identity.email.chars().any(|c| invalid(c) || c == ' ')
            && identity
                .email
                .char_indices()
                .any(|(index, c)| c == '@' && index > 0 && index + 1 < identity.email.len()),
        ErrorCode::SchemaInvalid,
    )
}

fn validate_timezone(timezone: &str) -> Result<(), ContractError> {
    let bytes = timezone.as_bytes();
    require(
        bytes.len() == 5
            && matches!(bytes[0], b'+' | b'-')
            && bytes[1..].iter().all(u8::is_ascii_digit),
        ErrorCode::TimezoneInvalid,
    )?;
    let hour = (bytes[1] - b'0') * 10 + bytes[2] - b'0';
    let minute = (bytes[3] - b'0') * 10 + bytes[4] - b'0';
    require(
        hour <= 14 && minute < 60 && (hour != 14 || minute == 0),
        ErrorCode::TimezoneInvalid,
    )
}

fn validate_author(header: &[u8]) -> Result<(), ContractError> {
    require(
        !header.iter().any(|b| matches!(b, b'\n' | b'\r' | b'\0')),
        ErrorCode::AuthorHeaderInvalid,
    )?;
    let open = header.iter().position(|b| *b == b'<');
    let close = header.iter().position(|b| *b == b'>');
    let (Some(open), Some(close)) = (open, close) else {
        return Err(ErrorCode::AuthorHeaderInvalid.into());
    };
    require(
        open >= 2
            && header[open - 1] == b' '
            && close > open + 1
            && !header[open + 1..close]
                .iter()
                .any(|b| matches!(b, b'<' | b'>'))
            && !header[close + 1..].iter().any(|b| matches!(b, b'<' | b'>')),
        ErrorCode::AuthorHeaderInvalid,
    )?;
    let suffix = header[close + 1..]
        .strip_prefix(b" ")
        .ok_or(ErrorCode::AuthorHeaderInvalid)?;
    let space = suffix
        .iter()
        .position(|b| *b == b' ')
        .ok_or(ErrorCode::AuthorHeaderInvalid)?;
    let timestamp = suffix[..space]
        .strip_prefix(b"-")
        .unwrap_or(&suffix[..space]);
    let timezone = &suffix[space + 1..];
    require(
        !timestamp.is_empty()
            && timestamp.iter().all(u8::is_ascii_digit)
            && timezone.len() == 5
            && matches!(timezone[0], b'+' | b'-')
            && timezone[1..].iter().all(u8::is_ascii_digit),
        ErrorCode::AuthorHeaderInvalid,
    )
}

fn validate_attestor(identity: &[u8]) -> Result<(), ContractError> {
    require(
        !identity.iter().any(|b| matches!(b, b'\n' | b'\r' | b'\0')),
        ErrorCode::DcoIdentityInvalid,
    )?;
    let open = identity.iter().position(|b| *b == b'<');
    let close = identity.iter().position(|b| *b == b'>');
    let (Some(open), Some(close)) = (open, close) else {
        return Err(ErrorCode::DcoIdentityInvalid.into());
    };
    require(
        open >= 2
            && identity[open - 1] == b' '
            && close > open + 1
            && close == identity.len() - 1
            && !identity[open + 1..close]
                .iter()
                .any(|b| matches!(b, b'<' | b'>')),
        ErrorCode::DcoIdentityInvalid,
    )?;
    std::str::from_utf8(identity)
        .map_err(|_| ContractError::new(ErrorCode::DcoEncodingUnsupported))?;
    Ok(())
}

/// Compute proposed DCO bytes. This function creates no consent or attestation.
pub fn dco_message(source: &[u8], identity: &[u8]) -> Result<Vec<u8>, ContractError> {
    validate_attestor(identity)?;
    std::str::from_utf8(source)
        .map_err(|_| ContractError::new(ErrorCode::DcoEncodingUnsupported))?;
    const PREFIX: &[u8] = b"Signed-off-by: ";
    if source.split(|b| matches!(b, b'\n' | b'\r')).any(|line| {
        line.strip_prefix(PREFIX)
            .is_some_and(|existing| existing == identity)
    }) {
        return Err(ErrorCode::DcoAlreadyPresent.into());
    }
    let separator: &[u8] = if source.is_empty() || source.ends_with(b"\n\n") {
        b""
    } else if source.ends_with(b"\n") {
        b"\n"
    } else {
        b"\n\n"
    };
    let size = source
        .len()
        .checked_add(separator.len())
        .and_then(|size| size.checked_add(PREFIX.len()))
        .and_then(|size| size.checked_add(identity.len()))
        .and_then(|size| size.checked_add(1))
        .ok_or(ErrorCode::MetadataSize)?;
    require(size <= MAX_METADATA_BYTES, ErrorCode::MetadataSize)?;
    let mut result = Vec::with_capacity(size);
    result.extend_from_slice(source);
    result.extend_from_slice(separator);
    result.extend_from_slice(PREFIX);
    result.extend_from_slice(identity);
    result.push(b'\n');
    Ok(result)
}

fn validate_action(action: CommitAction, reuse_oid: Option<&GitOid>) -> Result<(), ContractError> {
    require(
        matches!(
            (action, reuse_oid),
            (CommitAction::Rebuild, None) | (CommitAction::Reuse, Some(_))
        ),
        ErrorCode::SchemaInvalid,
    )?;
    if let Some(oid) = reuse_oid {
        oid_v1(oid)?;
    }
    Ok(())
}

fn validate_destination(destination: &DestinationEndpoint) -> Result<(), ContractError> {
    validate_endpoint(&destination.endpoint_identity, destination.transport)?;
    if let Some(oid) = destination.expected.oid() {
        oid_v1(oid)?;
    }
    Ok(())
}

fn validate_endpoint(identity: &str, transport: Transport) -> Result<(), ContractError> {
    bounded_text(identity, 1, 4096)?;
    let locator = EndpointLocator::from_canonical_identity(identity)
        .map_err(|_| ContractError::new(ErrorCode::EndpointInvalid))?;
    require(locator.transport() == transport, ErrorCode::EndpointInvalid)
}

fn validate_plan(plan: &SigningPlanDocument) -> Result<(), ContractError> {
    version_one(plan.contract_version)?;
    version_one(plan.transform_version)?;
    validate_endpoint(&plan.source.endpoint_identity, plan.source.transport)?;
    validate_destination(&plan.destination)?;
    validate_identity(&plan.identity)?;
    for oid in [
        &plan.base_oid,
        &plan.source_anchor_oid,
        &plan.destination_anchor_oid,
        &plan.observed_source_head_oid,
        &plan.selected_source_head_oid,
    ] {
        oid_v1(oid)?;
    }
    require(
        (1..=MAX_COMMITS).contains(&plan.eligible_source_oids.len())
            && (1..=MAX_COMMITS).contains(&plan.commits.len()),
        ErrorCode::SchemaInvalid,
    )?;
    for (index, oid) in plan.eligible_source_oids.iter().enumerate() {
        oid_v1(oid)?;
        require(
            !plan.eligible_source_oids[..index].contains(oid),
            ErrorCode::SchemaInvalid,
        )?;
    }
    require(
        plan.source.endpoint_identity != plan.destination.endpoint_identity
            || plan.source.head_ref != plan.destination.head_ref,
        ErrorCode::RefSelfMapping,
    )?;
    // Equal durable endpoint IDs also identify the same registered resource.
    require(
        plan.source.endpoint_id != plan.destination.endpoint_id
            || plan.source.head_ref != plan.destination.head_ref,
        ErrorCode::RefSelfMapping,
    )?;
    let created = plan.authorization.created_at.as_u64();
    let expires = plan.authorization.expires_at.as_u64();
    require(expires > created, ErrorCode::ApprovalWindowInvalid)?;
    let valid_scope = match plan.policy.mode {
        SigningMode::ManualApproval => {
            plan.authorization.scope == AuthorizationScope::SignAndPublish
        }
        SigningMode::ManualPublication | SigningMode::FullyManual | SigningMode::SignOnly => {
            plan.authorization.scope == AuthorizationScope::Sign
        }
        SigningMode::Automatic => true,
    };
    require(valid_scope, ErrorCode::SchemaInvalid)?;
    match plan.dco.mode {
        DcoMode::AttestOnApproval => {
            let identity = plan
                .dco
                .attestor_identity_b64
                .as_ref()
                .ok_or(ErrorCode::SchemaInvalid)?;
            validate_attestor(identity.as_bytes())?;
        }
        _ => require(
            plan.dco.attestor_identity_b64.is_none()
                && plan.message_policy == MessagePolicy::Preserve,
            ErrorCode::SchemaInvalid,
        )?,
    }
    require(
        plan.commits.len() <= plan.eligible_source_oids.len()
            && plan
                .commits
                .iter()
                .zip(&plan.eligible_source_oids)
                .all(|(commit, eligible)| commit.source_oid == *eligible),
        ErrorCode::NoncontiguousSelection,
    )?;
    require(
        plan.eligible_source_oids.last() == Some(&plan.observed_source_head_oid),
        ErrorCode::SnapshotHeadMismatch,
    )?;
    require(
        plan.commits.last().map(|commit| &commit.source_oid)
            == Some(&plan.selected_source_head_oid),
        ErrorCode::SelectedHeadMismatch,
    )?;
    if let Some(expected) = plan.destination.expected.oid() {
        require(
            *expected == plan.destination_anchor_oid,
            ErrorCode::DestinationAnchorMismatch,
        )?;
    } else {
        require(
            plan.source_anchor_oid == plan.base_oid && plan.destination_anchor_oid == plan.base_oid,
            ErrorCode::NewBindingAnchorMismatch,
        )?;
    }

    let mut source_parent = &plan.source_anchor_oid;
    let mut reusable_parent = Some(&plan.destination_anchor_oid);
    for (index, commit) in plan.commits.iter().enumerate() {
        for oid in [
            &commit.source_oid,
            &commit.source_parent_oid,
            &commit.tree_oid,
        ] {
            oid_v1(oid)?;
        }
        validate_action(commit.action, commit.reuse_oid.as_ref())?;
        require(
            commit.source_parent_oid == *source_parent,
            ErrorCode::SourceParentMismatch,
        )?;
        let parent_matches = match &commit.destination_parent {
            DestinationParent::Anchor => index == 0,
            DestinationParent::Prior { source_oid } => {
                oid_v1(source_oid)?;
                index > 0 && *source_oid == plan.commits[index - 1].source_oid
            }
        };
        require(parent_matches, ErrorCode::DestinationParentMismatch)?;
        require(
            commit.action != CommitAction::Rebuild || commit.committer_time.as_u64() <= created,
            ErrorCode::CommitterTimeOutsidePlan,
        )?;
        validate_timezone(&commit.committer_timezone)?;
        validate_author(commit.source_author_b64.as_bytes())?;
        require(
            commit.output_author_b64 == commit.source_author_b64,
            ErrorCode::AuthorChanged,
        )?;
        match plan.message_policy {
            MessagePolicy::Preserve => require(
                commit.output_message_b64 == commit.source_message_b64,
                ErrorCode::MessageChanged,
            )?,
            MessagePolicy::DcoAppend => {
                let identity = plan
                    .dco
                    .attestor_identity_b64
                    .as_ref()
                    .ok_or(ErrorCode::SchemaInvalid)?;
                require(
                    commit.output_message_b64.as_bytes()
                        == dco_message(commit.source_message_b64.as_bytes(), identity.as_bytes())?,
                    ErrorCode::DcoTransformMismatch,
                )?;
            }
        }
        if commit.action == CommitAction::Reuse {
            require(
                commit.reuse_oid.as_ref() == Some(&commit.source_oid)
                    && reusable_parent == Some(source_parent)
                    && commit.output_message_b64 == commit.source_message_b64,
                ErrorCode::OriginalSignatureNotReusable,
            )?;
            reusable_parent = Some(&commit.source_oid);
        } else {
            reusable_parent = None;
        }
        source_parent = &commit.source_oid;
    }
    Ok(())
}

/// A structurally and semantically consistent signing proposal.
///
/// Immutable after construction, but deliberately not approved, authorized, or
/// proven against actual Git objects. Raw JSON must enter through from_json;
/// from_value is for already structured application data and cannot recover
/// duplicate keys discarded by an earlier parser.
///
/// Unlike its untrusted DTO, this wrapper cannot be deserialized directly:
///
/// ```compile_fail
/// use gpgsign_contracts::ValidatedSigningPlan;
/// let _ = serde_json::from_str::<ValidatedSigningPlan>("{}");
/// ```
#[derive(Debug, Clone)]
pub struct ValidatedSigningPlan {
    document: SigningPlanDocument,
    canonical: Vec<u8>,
    digest: PlanDigest,
}

impl ValidatedSigningPlan {
    pub fn from_json(input: &[u8]) -> Result<Self, ContractError> {
        Self::from_value(parse_strict(input)?)
    }

    pub fn from_value(value: Value) -> Result<Self, ContractError> {
        let (document, canonical) = prepare(value)?;
        validate_plan(&document)?;
        let digest =
            PlanDigest::from_content(digest_canonical(&canonical, DigestDomain::SigningPlan));
        Ok(Self {
            document,
            canonical,
            digest,
        })
    }

    pub fn document(&self) -> &SigningPlanDocument {
        &self.document
    }

    pub fn canonical_bytes(&self) -> &[u8] {
        &self.canonical
    }

    pub fn digest(&self) -> &PlanDigest {
        &self.digest
    }

    /// Project the planned fields with a supplied actual-parent OID.
    ///
    /// This only checks the descriptor's data. The application must resolve
    /// noninitial parents from its verified mapping; a supplied OID is no proof.
    pub fn resolve_transform(
        &self,
        index: usize,
        parent_oid: &GitOid,
    ) -> Result<ValidatedTransformDocument, ContractError> {
        let plan = &self.document;
        let commit = plan
            .commits
            .get(index)
            .ok_or(ErrorCode::CommitIndexInvalid)?;
        oid_v1(parent_oid)?;
        require(
            index != 0 || *parent_oid == plan.destination_anchor_oid,
            ErrorCode::DestinationParentMismatch,
        )?;
        require(
            commit.action != CommitAction::Reuse || *parent_oid == commit.source_parent_oid,
            ErrorCode::OriginalSignatureNotReusable,
        )?;
        let transform = TransformDocument {
            contract_version: 1,
            transform_version: plan.transform_version,
            source_oid: commit.source_oid.clone(),
            tree_oid: commit.tree_oid.clone(),
            parent_oids: vec![parent_oid.clone()],
            output_author_b64: commit.output_author_b64.clone(),
            output_message_b64: commit.output_message_b64.clone(),
            identity: plan.identity.clone(),
            committer_time: commit.committer_time,
            committer_timezone: commit.committer_timezone.clone(),
            signing: plan.signing.clone(),
            action: commit.action,
            reuse_oid: commit.reuse_oid.clone(),
        };
        let value = serde_json::to_value(transform)
            .map_err(|_| ContractError::new(ErrorCode::SchemaInvalid))?;
        ValidatedTransformDocument::from_value(value)
    }
}

macro_rules! document_accessors {
    ($document:ty, $digest:ty) => {
        pub fn document(&self) -> &$document {
            &self.document
        }

        pub fn canonical_bytes(&self) -> &[u8] {
            &self.canonical
        }

        pub fn digest(&self) -> &$digest {
            &self.digest
        }
    };
}

/// A well-formed public profile document, without executable or registry trust.
#[derive(Debug, Clone)]
pub struct ValidatedVerifierProfile {
    document: VerifierProfileDocument,
    canonical: Vec<u8>,
    digest: VerifierProfileDigest,
}

impl ValidatedVerifierProfile {
    pub fn from_json(input: &[u8]) -> Result<Self, ContractError> {
        Self::from_value(parse_strict(input)?)
    }

    pub fn from_value(value: Value) -> Result<Self, ContractError> {
        let (document, canonical): (VerifierProfileDocument, _) = prepare(value)?;
        version_one(document.contract_version)?;
        version_one(document.verification_rules_version)?;
        bounded_text(&document.git.version, 1, 128)?;
        bounded_text(&document.gpg.version, 1, 128)?;
        let digest = VerifierProfileDigest::from_content(digest_canonical(
            &canonical,
            DigestDomain::VerifierProfile,
        ));
        Ok(Self {
            document,
            canonical,
            digest,
        })
    }

    document_accessors!(VerifierProfileDocument, VerifierProfileDigest);
}

/// Evidence whose fields link to the supplied plan and public profile.
///
/// The strings claiming valid signatures remain untrusted claims. This type
/// cannot dispatch signing/publication and is not cryptographic verification.
#[derive(Debug, Clone)]
pub struct ValidatedVerificationDocument {
    document: VerificationDocument,
    canonical: Vec<u8>,
    digest: VerificationDigest,
}

impl ValidatedVerificationDocument {
    pub fn from_json(
        input: &[u8],
        plan: &ValidatedSigningPlan,
        profile: &ValidatedVerifierProfile,
    ) -> Result<Self, ContractError> {
        Self::from_value(parse_strict(input)?, plan, profile)
    }

    pub fn from_value(
        value: Value,
        plan: &ValidatedSigningPlan,
        profile: &ValidatedVerifierProfile,
    ) -> Result<Self, ContractError> {
        let (document, canonical): (VerificationDocument, _) = prepare(value)?;
        version_one(document.contract_version)?;
        require(
            document.plan_id == plan.document.plan_id
                && document.signing_plan_digest == plan.digest,
            ErrorCode::VerificationPlanMismatch,
        )?;
        require(
            document.verifier_profile_digest == profile.digest,
            ErrorCode::VerifierProfileMismatch,
        )?;
        let plan_data = &plan.document;
        require(
            plan_data.authorization.created_at.as_u64() <= document.verified_at.as_u64()
                && document.verified_at.as_u64() < plan_data.authorization.expires_at.as_u64(),
            ErrorCode::VerificationTimeInvalid,
        )?;
        require(
            document.results.len() == plan_data.commits.len(),
            ErrorCode::VerificationRangeMismatch,
        )?;
        let mut parent = &plan_data.destination_anchor_oid;
        for (result, commit) in document.results.iter().zip(&plan_data.commits) {
            for oid in [
                &result.source_oid,
                &result.signed_oid,
                &result.tree_oid,
                &result.signed_parent_oid,
            ] {
                oid_v1(oid)?;
            }
            require(
                result.source_oid == commit.source_oid
                    && result.tree_oid == commit.tree_oid
                    && result.signed_parent_oid == *parent,
                ErrorCode::VerificationMappingMismatch,
            )?;
            require(
                result.primary_fingerprint == plan_data.signing.primary_fingerprint
                    && result.signing_fingerprint == plan_data.signing.signing_fingerprint,
                ErrorCode::SignerFingerprintMismatch,
            )?;
            require(
                commit.action != CommitAction::Reuse
                    || commit.reuse_oid.as_ref() == Some(&result.signed_oid),
                ErrorCode::ReuseResultMismatch,
            )?;
            parent = &result.signed_oid;
        }
        let digest = VerificationDigest::from_content(digest_canonical(
            &canonical,
            DigestDomain::Verification,
        ));
        Ok(Self {
            document,
            canonical,
            digest,
        })
    }

    document_accessors!(VerificationDocument, VerificationDigest);
}

/// A publication manifest with consistent input/output document linkage.
///
/// It is not a publication capability and cannot establish evidence provenance.
#[derive(Debug, Clone)]
pub struct ValidatedPublicationDocument {
    document: PublicationDocument,
    canonical: Vec<u8>,
    digest: PublicationDigest,
}

impl ValidatedPublicationDocument {
    pub fn from_json(
        input: &[u8],
        plan: &ValidatedSigningPlan,
        evidence: &ValidatedVerificationDocument,
    ) -> Result<Self, ContractError> {
        Self::from_value(parse_strict(input)?, plan, evidence)
    }

    pub fn from_value(
        value: Value,
        plan: &ValidatedSigningPlan,
        evidence: &ValidatedVerificationDocument,
    ) -> Result<Self, ContractError> {
        let (document, canonical): (PublicationDocument, _) = prepare(value)?;
        version_one(document.contract_version)?;
        validate_destination(&document.destination)?;
        oid_v1(&document.signed_head_oid)?;
        let plan_data = &plan.document;
        require(
            document.plan_id == plan_data.plan_id
                && document.binding_id == plan_data.binding_id
                && document.history_epoch_id == plan_data.history_epoch_id
                && document.destination == plan_data.destination,
            ErrorCode::PublicationPlanMismatch,
        )?;
        require(
            document.signing_plan_digest == plan.digest,
            ErrorCode::SigningDigestMismatch,
        )?;
        require(
            document.policy_revision_id == plan_data.policy.revision_id,
            ErrorCode::PolicyRevisionMismatch,
        )?;
        require(
            plan_data.authorization.created_at.as_u64() <= document.created_at.as_u64()
                && document.created_at.as_u64() < document.expires_at.as_u64()
                && document.expires_at.as_u64() <= plan_data.authorization.expires_at.as_u64(),
            ErrorCode::PublicationWindowInvalid,
        )?;
        require(
            document.mappings.len() == plan_data.commits.len(),
            ErrorCode::PublicationRangeMismatch,
        )?;
        let mut parent = &plan_data.destination_anchor_oid;
        for (mapping, commit) in document.mappings.iter().zip(&plan_data.commits) {
            for oid in [
                &mapping.source_oid,
                &mapping.signed_oid,
                &mapping.tree_oid,
                &mapping.signed_parent_oid,
            ] {
                oid_v1(oid)?;
            }
            require(
                mapping.source_oid == commit.source_oid && mapping.tree_oid == commit.tree_oid,
                ErrorCode::PublicationMappingMismatch,
            )?;
            require(
                mapping.signed_parent_oid == *parent,
                ErrorCode::SignedParentMismatch,
            )?;
            require(
                commit.action != CommitAction::Reuse
                    || commit.reuse_oid.as_ref() == Some(&mapping.signed_oid),
                ErrorCode::ReuseResultMismatch,
            )?;
            parent = &mapping.signed_oid;
        }
        require(
            document.signed_head_oid == *parent,
            ErrorCode::SignedHeadMismatch,
        )?;
        require(
            plan_data.policy.mode != SigningMode::SignOnly,
            ErrorCode::PublicationForbidden,
        )?;
        require(
            evidence.document.plan_id == plan_data.plan_id
                && evidence.document.signing_plan_digest == plan.digest,
            ErrorCode::VerificationPlanMismatch,
        )?;
        require(
            document.verification_digest == evidence.digest,
            ErrorCode::VerificationDigestMismatch,
        )?;
        require(
            evidence.document.verified_at.as_u64() <= document.created_at.as_u64(),
            ErrorCode::VerificationTimeInvalid,
        )?;
        for (mapping, result) in document.mappings.iter().zip(&evidence.document.results) {
            require(
                mapping.source_oid == result.source_oid
                    && mapping.signed_oid == result.signed_oid
                    && mapping.tree_oid == result.tree_oid
                    && mapping.signed_parent_oid == result.signed_parent_oid,
                ErrorCode::VerificationResultMismatch,
            )?;
        }
        let digest = PublicationDigest::from_content(digest_canonical(
            &canonical,
            DigestDomain::Publication,
        ));
        Ok(Self {
            document,
            canonical,
            digest,
        })
    }

    document_accessors!(PublicationDocument, PublicationDigest);
}

/// A complete per-commit cache descriptor, without signing authorization.
#[derive(Debug, Clone)]
pub struct ValidatedTransformDocument {
    document: TransformDocument,
    canonical: Vec<u8>,
    digest: TransformDigest,
}

impl ValidatedTransformDocument {
    pub fn from_json(input: &[u8]) -> Result<Self, ContractError> {
        Self::from_value(parse_strict(input)?)
    }

    pub fn from_value(value: Value) -> Result<Self, ContractError> {
        let (document, canonical): (TransformDocument, _) = prepare(value)?;
        version_one(document.contract_version)?;
        version_one(document.transform_version)?;
        validate_identity(&document.identity)?;
        validate_timezone(&document.committer_timezone)?;
        validate_author(document.output_author_b64.as_bytes())?;
        validate_action(document.action, document.reuse_oid.as_ref())?;
        require(document.parent_oids.len() == 1, ErrorCode::SchemaInvalid)?;
        for oid in [
            &document.source_oid,
            &document.tree_oid,
            &document.parent_oids[0],
        ] {
            oid_v1(oid)?;
        }
        require(
            document.action != CommitAction::Reuse
                || document.reuse_oid.as_ref() == Some(&document.source_oid),
            ErrorCode::OriginalSignatureNotReusable,
        )?;
        let digest = TransformDigest::from_content(digest_canonical(
            &canonical,
            DigestDomain::CommitTransform,
        ));
        Ok(Self {
            document,
            canonical,
            digest,
        })
    }

    document_accessors!(TransformDocument, TransformDigest);
}
