//! Narrow signing-key revision transitions between untrusted resolved policies.

use serde_json::Value;

use crate::{ConfigError, ResolvedPolicy, Result};

fn same_except(left: &Value, right: &Value, ignored: &[&str]) -> bool {
    let (Some(left), Some(right)) = (left.as_object(), right.as_object()) else {
        return false;
    };
    left.iter()
        .all(|(key, value)| ignored.contains(&key.as_str()) || right.get(key) == Some(value))
        && right
            .iter()
            .all(|(key, value)| ignored.contains(&key.as_str()) || left.get(key) == Some(value))
}

fn signer_pair(value: &Value) -> (&str, &str) {
    let primary = value["fingerprint"]
        .as_str()
        .expect("validated fingerprint");
    let signer = value["signingSubkeyFingerprint"]
        .as_str()
        .unwrap_or(primary);
    (primary, signer)
}

/// Accept the exact same resolution or a new key revision of the same stable
/// signing profile, with every other selected context and effective policy
/// field unchanged. True denotes a rotation, false an exact repetition.
/// No registry admission, revocation freshness or human authorization is
/// implied. Callers must separately reject return to a retired key pair.
pub fn check_signing_rotation(previous: &ResolvedPolicy, next: &ResolvedPolicy) -> Result<bool> {
    if previous.context().canonical_bytes() == next.context().canonical_bytes()
        && previous.policy().canonical_bytes() == next.policy().canonical_bytes()
    {
        return Ok(false);
    }
    let old = previous.context().document();
    let new = next.context().document();
    let old_signing = &old["signing_profile"];
    let new_signing = &new["signing_profile"];
    if old["policy_revision_id"] == new["policy_revision_id"]
        || old["configuration_digest"] == new["configuration_digest"]
        || old_signing["revision_id"] == new_signing["revision_id"]
        || signer_pair(&old_signing["value"]) == signer_pair(&new_signing["value"])
        || !same_except(
            old,
            new,
            &[
                "policy_revision_id",
                "configuration_digest",
                "signing_profile",
            ],
        )
        || !same_except(old_signing, new_signing, &["revision_id", "value"])
        || !same_except(
            &old_signing["value"],
            &new_signing["value"],
            &["fingerprint", "signingSubkeyFingerprint"],
        )
        || !same_except(
            previous.policy().document(),
            next.policy().document(),
            &["revision_id", "signing_profile_revision_id"],
        )
    {
        return Err(ConfigError::new("SIGNING_ROTATION_CONFLICT"));
    }
    Ok(true)
}
