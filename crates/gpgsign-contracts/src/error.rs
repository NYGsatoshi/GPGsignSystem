use std::fmt;

/// Stable, bounded diagnostic categories. No untrusted document bytes are echoed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorCode {
    DocumentSize,
    DocumentDepth,
    InvalidJson,
    BomForbidden,
    DuplicateMember,
    AsciiMemberRequired,
    UnicodeScalarRequired,
    FloatForbidden,
    NonfiniteForbidden,
    NoncanonicalInteger,
    IntegerRange,
    UnsupportedJsonType,
    SchemaInvalid,
    ObjectFormatUnsupported,
    EndpointInvalid,
    RefSelfMapping,
    ApprovalWindowInvalid,
    NoncontiguousSelection,
    SnapshotHeadMismatch,
    SelectedHeadMismatch,
    DestinationAnchorMismatch,
    NewBindingAnchorMismatch,
    SourceParentMismatch,
    DestinationParentMismatch,
    CommitterTimeOutsidePlan,
    TimezoneInvalid,
    AuthorHeaderInvalid,
    AuthorChanged,
    MessageChanged,
    DcoIdentityInvalid,
    DcoEncodingUnsupported,
    DcoAlreadyPresent,
    DcoTransformMismatch,
    MetadataSize,
    OriginalSignatureNotReusable,
    VerificationPlanMismatch,
    VerifierProfileMismatch,
    VerificationTimeInvalid,
    VerificationRangeMismatch,
    VerificationMappingMismatch,
    SignerFingerprintMismatch,
    ReuseResultMismatch,
    PublicationPlanMismatch,
    SigningDigestMismatch,
    PolicyRevisionMismatch,
    PublicationWindowInvalid,
    PublicationRangeMismatch,
    PublicationMappingMismatch,
    SignedParentMismatch,
    SignedHeadMismatch,
    PublicationForbidden,
    VerificationDigestMismatch,
    VerificationResultMismatch,
    CommitIndexInvalid,
    IntentRecordMismatch,
    IntentTargetMismatch,
    IntentRetryMismatch,
}

impl ErrorCode {
    /// Machine-readable diagnostic name shared with the Phase 0 reference oracle.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DocumentSize => "DOCUMENT_SIZE",
            Self::DocumentDepth => "DOCUMENT_DEPTH",
            Self::InvalidJson => "INVALID_JSON",
            Self::BomForbidden => "BOM_FORBIDDEN",
            Self::DuplicateMember => "DUPLICATE_MEMBER",
            Self::AsciiMemberRequired => "ASCII_MEMBER_REQUIRED",
            Self::UnicodeScalarRequired => "UNICODE_SCALAR_REQUIRED",
            Self::FloatForbidden => "FLOAT_FORBIDDEN",
            Self::NonfiniteForbidden => "NONFINITE_FORBIDDEN",
            Self::NoncanonicalInteger => "NONCANONICAL_INTEGER",
            Self::IntegerRange => "INTEGER_RANGE",
            Self::UnsupportedJsonType => "UNSUPPORTED_JSON_TYPE",
            Self::SchemaInvalid => "SCHEMA_INVALID",
            Self::ObjectFormatUnsupported => "OBJECT_FORMAT_UNSUPPORTED",
            Self::EndpointInvalid => "ENDPOINT_INVALID",
            Self::RefSelfMapping => "REF_SELF_MAPPING",
            Self::ApprovalWindowInvalid => "APPROVAL_WINDOW_INVALID",
            Self::NoncontiguousSelection => "NONCONTIGUOUS_SELECTION",
            Self::SnapshotHeadMismatch => "SNAPSHOT_HEAD_MISMATCH",
            Self::SelectedHeadMismatch => "SELECTED_HEAD_MISMATCH",
            Self::DestinationAnchorMismatch => "DESTINATION_ANCHOR_MISMATCH",
            Self::NewBindingAnchorMismatch => "NEW_BINDING_ANCHOR_MISMATCH",
            Self::SourceParentMismatch => "SOURCE_PARENT_MISMATCH",
            Self::DestinationParentMismatch => "DESTINATION_PARENT_MISMATCH",
            Self::CommitterTimeOutsidePlan => "COMMITTER_TIME_OUTSIDE_PLAN",
            Self::TimezoneInvalid => "TIMEZONE_INVALID",
            Self::AuthorHeaderInvalid => "AUTHOR_HEADER_INVALID",
            Self::AuthorChanged => "AUTHOR_CHANGED",
            Self::MessageChanged => "MESSAGE_CHANGED",
            Self::DcoIdentityInvalid => "DCO_IDENTITY_INVALID",
            Self::DcoEncodingUnsupported => "DCO_ENCODING_UNSUPPORTED",
            Self::DcoAlreadyPresent => "DCO_ALREADY_PRESENT",
            Self::DcoTransformMismatch => "DCO_TRANSFORM_MISMATCH",
            Self::MetadataSize => "METADATA_SIZE",
            Self::OriginalSignatureNotReusable => "ORIGINAL_SIGNATURE_NOT_REUSABLE",
            Self::VerificationPlanMismatch => "VERIFICATION_PLAN_MISMATCH",
            Self::VerifierProfileMismatch => "VERIFIER_PROFILE_MISMATCH",
            Self::VerificationTimeInvalid => "VERIFICATION_TIME_INVALID",
            Self::VerificationRangeMismatch => "VERIFICATION_RANGE_MISMATCH",
            Self::VerificationMappingMismatch => "VERIFICATION_MAPPING_MISMATCH",
            Self::SignerFingerprintMismatch => "SIGNER_FINGERPRINT_MISMATCH",
            Self::ReuseResultMismatch => "REUSE_RESULT_MISMATCH",
            Self::PublicationPlanMismatch => "PUBLICATION_PLAN_MISMATCH",
            Self::SigningDigestMismatch => "SIGNING_DIGEST_MISMATCH",
            Self::PolicyRevisionMismatch => "POLICY_REVISION_MISMATCH",
            Self::PublicationWindowInvalid => "PUBLICATION_WINDOW_INVALID",
            Self::PublicationRangeMismatch => "PUBLICATION_RANGE_MISMATCH",
            Self::PublicationMappingMismatch => "PUBLICATION_MAPPING_MISMATCH",
            Self::SignedParentMismatch => "SIGNED_PARENT_MISMATCH",
            Self::SignedHeadMismatch => "SIGNED_HEAD_MISMATCH",
            Self::PublicationForbidden => "PUBLICATION_FORBIDDEN",
            Self::VerificationDigestMismatch => "VERIFICATION_DIGEST_MISMATCH",
            Self::VerificationResultMismatch => "VERIFICATION_RESULT_MISMATCH",
            Self::CommitIndexInvalid => "COMMIT_INDEX_INVALID",
            Self::IntentRecordMismatch => "INTENT_RECORD_MISMATCH",
            Self::IntentTargetMismatch => "INTENT_TARGET_MISMATCH",
            Self::IntentRetryMismatch => "INTENT_RETRY_MISMATCH",
        }
    }
}

/// Errors intentionally retain neither raw metadata nor parser error prose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContractError {
    code: ErrorCode,
}

impl ContractError {
    pub const fn new(code: ErrorCode) -> Self {
        Self { code }
    }

    pub const fn code(self) -> &'static str {
        self.code.as_str()
    }

    pub const fn kind(self) -> ErrorCode {
        self.code
    }
}

impl From<ErrorCode> for ContractError {
    fn from(code: ErrorCode) -> Self {
        Self::new(code)
    }
}

impl fmt::Display for ContractError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code.as_str())
    }
}

impl std::error::Error for ContractError {}
