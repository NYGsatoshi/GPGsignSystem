//! Exact unsigned-preflight comparison and diagnostic signed-commit evidence.

use gpgsign_config::ResolvedPolicy;
use gpgsign_domain::{ConfigurationDigest, ContentDigest, GitOid, PolicyDigest, UtcSeconds};
use sha2::{Digest, Sha256};

use crate::{
    Commit, GitError, GitLimits, PublicKeyring, Result, VerifiedDetached, armor,
    object::parse_commit,
};

/// Claims selected by the host. An OID or policy supplied here is not an
/// approval or proof that the unsigned preflight came from an authorized plan.
pub struct CommitVerificationRequest<'a> {
    pub unsigned_oid: &'a GitOid,
    pub signed_oid: &'a GitOid,
    pub policy: &'a ResolvedPolicy,
    pub keyring: &'a PublicKeyring,
    pub now: UtcSeconds,
}

/// Diagnostic evidence from exact managed Git objects and native verification.
/// No public constructor, serde deserialization, approval or publication API.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedCommit {
    unsigned_oid: GitOid,
    signed_oid: GitOid,
    tree_oid: GitOid,
    parent_oid: GitOid,
    configuration_digest: ConfigurationDigest,
    policy_digest: PolicyDigest,
    context_digest: ContentDigest,
    signature: VerifiedDetached,
}

impl VerifiedCommit {
    pub(crate) fn new(
        request: &CommitVerificationRequest<'_>,
        signed: &Commit,
        signature: VerifiedDetached,
    ) -> Self {
        Self {
            unsigned_oid: request.unsigned_oid.clone(),
            signed_oid: signed.oid().clone(),
            tree_oid: signed.tree().clone(),
            parent_oid: signed.parents()[0].clone(),
            configuration_digest: request.policy.configuration_digest().clone(),
            policy_digest: request.policy.policy().digest().clone(),
            context_digest: ContentDigest::from_sha256(
                Sha256::digest(request.policy.context().canonical_bytes()).into(),
            ),
            signature,
        }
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

    pub fn configuration_digest(&self) -> &ConfigurationDigest {
        &self.configuration_digest
    }

    pub fn policy_digest(&self) -> &PolicyDigest {
        &self.policy_digest
    }

    pub fn context_digest(&self) -> &ContentDigest {
        &self.context_digest
    }

    pub fn signature(&self) -> &VerifiedDetached {
        &self.signature
    }
}

pub(crate) struct CheckedCommit {
    pub(crate) commit: Commit,
    pub(crate) signature: Vec<u8>,
}

/// Caller has already rehashed both exact object bodies. The strict commit
/// parser admits only one final gpgsig header, ordinary metadata and message
/// bytes. Remove only that header span, retaining the original separator and
/// all message bytes, then require byte-for-byte equality with the preflight.
pub(crate) fn check_preflight(
    unsigned_oid: &GitOid,
    unsigned: &[u8],
    signed_oid: &GitOid,
    signed: &[u8],
    limits: &GitLimits,
) -> Result<CheckedCommit> {
    let expected = parse_commit(unsigned_oid.clone(), unsigned, limits)?;
    let commit = parse_commit(signed_oid.clone(), signed, limits)?;
    if unsigned_oid == signed_oid
        || expected.parents().len() != 1
        || commit.parents().len() != 1
        || expected.source_signature_bytes().is_some()
    {
        return Err(GitError::CommitMetadataMismatch);
    }
    let signature = commit
        .source_signature_bytes()
        .ok_or(GitError::OpenPgpInvalidArmor)?;
    let end = signed
        .windows(2)
        .position(|pair| pair == b"\n\n")
        .ok_or(GitError::InvalidObject)?;
    let start = signed[..end]
        .windows(b"\ngpgsig ".len())
        .position(|window| window == b"\ngpgsig ")
        .map(|offset| offset + 1)
        .ok_or(GitError::InvalidObject)?;
    if unsigned.strip_prefix(&signed[..start]) != Some(&signed[end + 1..]) {
        return Err(GitError::CommitMetadataMismatch);
    }
    let signature = armor::decode(signature)?;
    Ok(CheckedCommit { commit, signature })
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use serde_json::Value;

    fn fixture() -> Value {
        serde_json::from_str(include_str!("../tests/fixtures/openpgp-git-commit-v1.json")).unwrap()
    }

    fn field(value: &Value, name: &str) -> Vec<u8> {
        STANDARD.decode(value[name].as_str().unwrap()).unwrap()
    }

    #[test]
    fn every_fixture_matches_exact_preflight_and_signature_bytes() {
        let fixture = fixture();
        for case in fixture["cases"].as_array().unwrap() {
            let unsigned_oid = GitOid::sha1(case["unsigned_oid"].as_str().unwrap()).unwrap();
            let signed_oid = GitOid::sha1(case["signed_oid"].as_str().unwrap()).unwrap();
            let unsigned = field(case, "unsigned_b64");
            let signed = field(case, "signed_b64");
            let checked = check_preflight(
                &unsigned_oid,
                &unsigned,
                &signed_oid,
                &signed,
                &GitLimits::default(),
            )
            .unwrap();
            let digest = ContentDigest::from_sha256(Sha256::digest(&checked.signature).into());
            assert_eq!(digest.as_str(), case["signature_sha256"].as_str().unwrap());
        }
    }

    #[test]
    fn individual_preflight_metadata_changes_are_not_normalized() {
        let fixture = fixture();
        let case = &fixture["cases"][0];
        let unsigned_oid = GitOid::sha1(case["unsigned_oid"].as_str().unwrap()).unwrap();
        let signed_oid = GitOid::sha1(case["signed_oid"].as_str().unwrap()).unwrap();
        let unsigned = String::from_utf8(field(case, "unsigned_b64")).unwrap();
        let signed = field(case, "signed_b64");
        for (old, replacement) in [
            ("tree 4b", "tree 5b"),
            ("parent 68", "parent 78"),
            ("author Synthetic", "author Different"),
            ("committer Synthetic", "committer Different"),
            ("1700000000 +0000", "1700000001 +0000"),
            ("no final newline", "no final newline\n"),
        ] {
            assert!(unsigned.contains(old));
            let modified = unsigned.replacen(old, replacement, 1);
            assert!(matches!(
                check_preflight(
                    &unsigned_oid,
                    modified.as_bytes(),
                    &signed_oid,
                    &signed,
                    &GitLimits::default(),
                ),
                Err(GitError::CommitMetadataMismatch)
            ));
        }
    }

    #[test]
    fn unsigned_and_duplicate_signature_headers_fail_closed() {
        let fixture = fixture();
        let case = &fixture["cases"][0];
        let unsigned_oid = GitOid::sha1(case["unsigned_oid"].as_str().unwrap()).unwrap();
        let signed_oid = GitOid::sha1(case["signed_oid"].as_str().unwrap()).unwrap();
        let unsigned = field(case, "unsigned_b64");
        let signed = String::from_utf8(field(case, "signed_b64")).unwrap();
        assert!(
            check_preflight(
                &unsigned_oid,
                &unsigned,
                &signed_oid,
                &unsigned,
                &GitLimits::default()
            )
            .is_err()
        );
        let duplicate = signed.replace(
            "\ngpgsig -----BEGIN PGP SIGNATURE-----",
            "\ngpgsig -----BEGIN PGP SIGNATURE-----\n -----END PGP SIGNATURE-----\ngpgsig -----BEGIN PGP SIGNATURE-----",
        );
        assert!(
            check_preflight(
                &unsigned_oid,
                &unsigned,
                &signed_oid,
                duplicate.as_bytes(),
                &GitLimits::default()
            )
            .is_err()
        );
    }
}
