//! Strict wire DTOs. Deserializing these values does not validate cross-field
//! consistency, establish trust, or grant an operation capability.

pub use gpgsign_domain::EndpointTransport as Transport;
use gpgsign_domain::{
    BindingId, ContentDigest, EndpointId, EpochId, ExpectedDestination, GitBytes, GitOid, HeadRef,
    PlanDigest, PlanId, PolicyDigest, PublicFingerprint, RepositoryId, UtcSeconds, UuidId,
    VerificationDigest, VerifierProfileDigest,
};
use serde::{Deserialize, Deserializer, Serialize};

// Plain derive accepts positional arrays for structs. Restrict the entry point
// to deserialize_map, then let Serde enforce field names, duplicates and types.
macro_rules! strict_object {
    ($(#[$attribute:meta])* $visibility:vis struct $name:ident {
        $($(#[$field_attribute:meta])* $field_visibility:vis $field:ident: $field_type:ty),* $(,)?
    }) => {
        $(#[$attribute])*
        #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
        $visibility struct $name {
            $($(#[$field_attribute])* $field_visibility $field: $field_type,)*
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where D: Deserializer<'de> {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Wire {
                    $($(#[$field_attribute])* $field: $field_type,)*
                }
                struct ObjectVisitor;
                impl<'de> serde::de::Visitor<'de> for ObjectVisitor {
                    type Value = $name;
                    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        formatter.write_str("a closed JSON object")
                    }
                    fn visit_map<M>(self, mapping: M) -> Result<Self::Value, M::Error>
                    where M: serde::de::MapAccess<'de> {
                        let wire = Wire::deserialize(serde::de::value::MapAccessDeserializer::new(mapping))?;
                        Ok($name { $($field: wire.$field,)* })
                    }
                }
                deserializer.deserialize_map(ObjectVisitor)
            }
        }
    };
}

// Externally tagged unit-enum derive also accepts {"variant":null}. These wire
// fields are JSON strings only, so decode a String before matching exact names.
macro_rules! strict_string_enum {
    ($(#[$attribute:meta])* $visibility:vis enum $name:ident {
        $($variant:ident => $wire:literal),+ $(,)?
    }) => {
        $(#[$attribute])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        $visibility enum $name { $($variant,)+ }
        impl $name {
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $wire,)+ }
            }
        }
        impl Serialize for $name {
            fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
            where S: serde::Serializer {
                serializer.serialize_str(self.as_str())
            }
        }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where D: Deserializer<'de> {
                let value = String::deserialize(deserializer)?;
                match value.as_str() {
                    $($wire => Ok(Self::$variant),)+
                    _ => Err(serde::de::Error::custom("unsupported contract enum value")),
                }
            }
        }
    };
}

// Serde normally treats a missing Option field as None. A deserialize_with hook
// makes the field mandatory while still accepting an explicit JSON null.
fn required_nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

strict_object! {
pub struct SourceEndpoint {
    pub repository_id: RepositoryId,
    pub endpoint_id: EndpointId,
    pub endpoint_revision_id: UuidId,
    pub endpoint_identity: String,
    pub transport: Transport,
    #[serde(deserialize_with = "required_nullable")]
    pub credential_profile_id: Option<UuidId>,
    #[serde(rename = "ref")]
    pub head_ref: HeadRef,
}
}

strict_object! {
pub struct DestinationEndpoint {
    pub repository_id: RepositoryId,
    pub endpoint_id: EndpointId,
    pub endpoint_revision_id: UuidId,
    pub endpoint_identity: String,
    pub transport: Transport,
    #[serde(deserialize_with = "required_nullable")]
    pub credential_profile_id: Option<UuidId>,
    #[serde(rename = "ref")]
    pub head_ref: HeadRef,
    pub expected: ExpectedDestination,
}
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DestinationParent {
    Anchor,
    Prior { source_oid: GitOid },
}

// An internally tagged unit enum variant can discard extra content in Serde.
// Deserialize both alternatives through closed structs, including the anchor.
impl<'de> Deserialize<'de> for DestinationParent {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        strict_string_enum! {
            enum AnchorTag { Anchor => "anchor" }
        }
        strict_string_enum! {
            enum PriorTag { Prior => "prior" }
        }
        strict_object! {
            struct AnchorWire { kind: AnchorTag }
        }
        strict_object! {
            struct PriorWire {
                kind: PriorTag,
                source_oid: GitOid,
            }
        }
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Wire {
            Anchor(AnchorWire),
            Prior(PriorWire),
        }
        Ok(match Wire::deserialize(deserializer)? {
            Wire::Anchor(AnchorWire {
                kind: AnchorTag::Anchor,
            }) => Self::Anchor,
            Wire::Prior(PriorWire {
                kind: PriorTag::Prior,
                source_oid,
            }) => Self::Prior { source_oid },
        })
    }
}

strict_string_enum! {
pub enum CommitAction {
    Rebuild => "rebuild",
    Reuse => "reuse",
}
}

strict_object! {
pub struct PlannedCommit {
    pub source_oid: GitOid,
    pub source_parent_oid: GitOid,
    pub tree_oid: GitOid,
    pub destination_parent: DestinationParent,
    pub source_author_b64: GitBytes,
    pub output_author_b64: GitBytes,
    pub source_message_b64: GitBytes,
    pub output_message_b64: GitBytes,
    pub committer_time: UtcSeconds,
    pub committer_timezone: String,
    pub action: CommitAction,
    #[serde(deserialize_with = "required_nullable")]
    pub reuse_oid: Option<GitOid>,
}
}

strict_string_enum! {
pub enum SignatureFormat {
    OpenPgp => "openpgp",
}
}

strict_object! {
pub struct SigningProfileSnapshot {
    pub profile_id: UuidId,
    pub profile_revision_id: UuidId,
    pub format: SignatureFormat,
    pub primary_fingerprint: PublicFingerprint,
    pub signing_fingerprint: PublicFingerprint,
}
}

strict_object! {
pub struct IdentitySnapshot {
    pub profile_id: UuidId,
    pub profile_revision_id: UuidId,
    pub name: String,
    pub email: String,
}
}

strict_string_enum! {
pub enum SigningMode {
    Automatic => "Automatic",
    ManualApproval => "ManualApproval",
    ManualPublication => "ManualPublication",
    FullyManual => "FullyManual",
    SignOnly => "SignOnly",
}
}

strict_object! {
pub struct PolicySnapshot {
    pub revision_id: UuidId,
    pub digest: PolicyDigest,
    pub mode: SigningMode,
}
}

strict_string_enum! {
pub enum AuthorizationScope {
    Sign => "sign",
    SignAndPublish => "sign_and_publish",
}
}

strict_object! {
/// Proposed scope and times. This document is not an approval record.
pub struct AuthorizationWindow {
    pub scope: AuthorizationScope,
    pub created_at: UtcSeconds,
    pub expires_at: UtcSeconds,
}
}

strict_string_enum! {
pub enum DcoMode {
    Disabled => "Disabled",
    Preserve => "Preserve",
    RequireExisting => "RequireExisting",
    AttestOnApproval => "AttestOnApproval",
}
}

strict_object! {
pub struct DcoPlan {
    pub mode: DcoMode,
    #[serde(deserialize_with = "required_nullable")]
    pub attestor_identity_b64: Option<GitBytes>,
}
}

strict_string_enum! {
pub enum CiKind {
    Disabled => "disabled",
}
}

strict_object! {
pub struct CiPlan {
    pub kind: CiKind,
}
}

strict_string_enum! {
pub enum AuthorPolicy {
    Preserve => "preserve",
}
}

strict_string_enum! {
pub enum MessagePolicy {
    Preserve => "preserve",
    DcoAppend => "dco_append",
}
}

strict_object! {
/// Wire DTO only. Use ValidatedSigningPlan to check its immutable consistency.
pub struct SigningPlanDocument {
    pub contract_version: u8,
    pub transform_version: u8,
    pub plan_id: PlanId,
    pub binding_id: BindingId,
    pub history_epoch_id: EpochId,
    pub source: SourceEndpoint,
    pub destination: DestinationEndpoint,
    pub base_oid: GitOid,
    pub source_anchor_oid: GitOid,
    pub destination_anchor_oid: GitOid,
    pub observed_source_head_oid: GitOid,
    pub selected_source_head_oid: GitOid,
    pub eligible_source_oids: Vec<GitOid>,
    pub commits: Vec<PlannedCommit>,
    pub signing: SigningProfileSnapshot,
    pub identity: IdentitySnapshot,
    pub policy: PolicySnapshot,
    pub authorization: AuthorizationWindow,
    pub dco: DcoPlan,
    pub ci: CiPlan,
    pub author_policy: AuthorPolicy,
    pub message_policy: MessagePolicy,
}
}

strict_object! {
pub struct ExecutableArtifact {
    pub executable_digest: ContentDigest,
    pub version: String,
}
}

strict_object! {
pub struct VerifierProfileDocument {
    pub contract_version: u8,
    pub git: ExecutableArtifact,
    pub gpg: ExecutableArtifact,
    pub git_config_digest: ContentDigest,
    pub gpg_config_digest: ContentDigest,
    pub public_keyring_digest: ContentDigest,
    pub verification_rules_version: u8,
}
}

strict_string_enum! {
/// A string in untrusted evidence, not a cryptographic verification result.
pub enum SignatureStatusClaim {
    Valid => "valid",
}
}

strict_string_enum! {
/// A string in untrusted evidence, not proof that Git object bytes were checked.
pub enum MetadataStatusClaim {
    Match => "match",
}
}

strict_object! {
pub struct VerificationResultDocument {
    pub source_oid: GitOid,
    pub signed_oid: GitOid,
    pub tree_oid: GitOid,
    pub signed_parent_oid: GitOid,
    pub format: SignatureFormat,
    pub primary_fingerprint: PublicFingerprint,
    pub signing_fingerprint: PublicFingerprint,
    pub signature_status: SignatureStatusClaim,
    pub metadata_status: MetadataStatusClaim,
}
}

strict_object! {
pub struct VerificationDocument {
    pub contract_version: u8,
    pub plan_id: PlanId,
    pub signing_plan_digest: PlanDigest,
    pub verifier_profile_digest: VerifierProfileDigest,
    pub verified_at: UtcSeconds,
    pub results: Vec<VerificationResultDocument>,
}
}

strict_object! {
pub struct MappingDocument {
    pub source_oid: GitOid,
    pub signed_oid: GitOid,
    pub tree_oid: GitOid,
    pub signed_parent_oid: GitOid,
}
}

strict_object! {
pub struct PublicationDocument {
    pub contract_version: u8,
    pub plan_id: PlanId,
    pub signing_plan_digest: PlanDigest,
    pub binding_id: BindingId,
    pub history_epoch_id: EpochId,
    pub destination: DestinationEndpoint,
    pub mappings: Vec<MappingDocument>,
    pub signed_head_oid: GitOid,
    pub verification_digest: VerificationDigest,
    pub policy_revision_id: UuidId,
    pub created_at: UtcSeconds,
    pub expires_at: UtcSeconds,
}
}

strict_object! {
pub struct TransformDocument {
    pub contract_version: u8,
    pub transform_version: u8,
    pub source_oid: GitOid,
    pub tree_oid: GitOid,
    pub parent_oids: Vec<GitOid>,
    pub output_author_b64: GitBytes,
    pub output_message_b64: GitBytes,
    pub identity: IdentitySnapshot,
    pub committer_time: UtcSeconds,
    pub committer_timezone: String,
    pub signing: SigningProfileSnapshot,
    pub action: CommitAction,
    #[serde(deserialize_with = "required_nullable")]
    pub reuse_oid: Option<GitOid>,
}
}

strict_string_enum! {
pub enum OperationIntentKind {
    Sign => "sign",
    Publish => "publish",
}
}

strict_object! {
/// Exact v1 operation request envelope, not an authorization or a dispatch token.
pub struct OperationIntentDocument {
    pub contract_version: u8,
    pub intent_id: gpgsign_domain::IntentId,
    pub job_id: gpgsign_domain::JobId,
    pub signing_plan_digest: PlanDigest,
    pub kind: OperationIntentKind,
    pub step_index: u8,
    pub attempt: u64,
    pub authorization_id: gpgsign_domain::ApprovalId,
    #[serde(deserialize_with = "required_nullable")]
    pub publication_digest: Option<gpgsign_domain::PublicationDigest>,
    #[serde(deserialize_with = "required_nullable")]
    pub transform_digest: Option<gpgsign_domain::TransformDigest>,
    pub created_at: UtcSeconds,
}
}
