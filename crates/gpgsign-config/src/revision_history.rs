//! Cross-document consistency of previously resolved, untrusted claims.
//!
//! This is an offline bounded batch check, not the authoritative registry.
//! A future durable registry must check its entire history transactionally.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use serde_json::Value;

use crate::{ConfigError, ResolvedPolicy, Result};

/// Maximum number of resolutions in one offline diagnostic batch.
pub const MAX_REVISION_HISTORY_POLICIES: usize = 256;
/// Maximum combined canonical context and policy bytes in one batch.
pub const MAX_REVISION_HISTORY_BYTES: usize = 32 * 1024 * 1024;

#[derive(PartialEq, Eq)]
enum Claim<'a> {
    Endpoint(&'a Value),
    SigningProfile(&'a Value),
    IdentityProfile(&'a Value),
    GlobalScope(&'a Value),
    RepositoryScope {
        registration: &'a Value,
        snapshot: &'a Value,
    },
    PatternScope {
        registration: &'a Value,
        snapshot: &'a Value,
    },
    BindingScope {
        registration: &'a Value,
        binding: &'a Value,
        snapshot: &'a Value,
    },
    EffectivePolicy {
        context: &'a Value,
        policy: &'a Value,
    },
}

fn remember<'a>(
    claims: &mut BTreeMap<&'a str, Claim<'a>>,
    id: &'a Value,
    claim: Claim<'a>,
) -> Result<()> {
    match claims.entry(id.as_str().expect("validated revision identifier")) {
        Entry::Vacant(entry) => {
            entry.insert(claim);
            Ok(())
        }
        Entry::Occupied(entry) if entry.get() == &claim => Ok(()),
        Entry::Occupied(_) => Err(ConfigError::new("REGISTRATION_CONFLICT")),
    }
}

/// Check that every repeated revision UUID in this supplied batch has the
/// same kind, owner and complete snapshot. A policy revision additionally
/// retains its entire resolution context, not merely its policy digest.
/// Endpoint access revisions may be shared by both roles if identical.
///
/// Success does not authenticate any claim, assert history completeness, or
/// reserve a revision ID outside this call. Never truncate a registry history
/// to this batch limit and treat the result as authoritative admission.
pub fn validate_revision_history(history: &[ResolvedPolicy]) -> Result<()> {
    if history.len() > MAX_REVISION_HISTORY_POLICIES {
        return Err(ConfigError::new("REVISION_HISTORY_BUDGET"));
    }
    let mut bytes = 0usize;
    let mut claims = BTreeMap::new();
    for resolved in history {
        bytes = bytes
            .checked_add(resolved.context().canonical_bytes().len())
            .and_then(|size| size.checked_add(resolved.policy().canonical_bytes().len()))
            .filter(|size| *size <= MAX_REVISION_HISTORY_BYTES)
            .ok_or(ConfigError::new("REVISION_HISTORY_BUDGET"))?;
        let context = resolved.context().document();
        let scopes = &context["scopes"];
        let registration = &context["registration_id"];
        let binding = &context["binding_id"];
        for role in ["source_endpoint", "destination_endpoint"] {
            let snapshot = &context[role];
            remember(
                &mut claims,
                &snapshot["revision_id"],
                Claim::Endpoint(snapshot),
            )?;
        }
        for (name, claim) in [
            (
                "signing_profile",
                Claim::SigningProfile(&context["signing_profile"]),
            ),
            (
                "identity_profile",
                Claim::IdentityProfile(&context["identity_profile"]),
            ),
        ] {
            remember(&mut claims, &context[name]["revision_id"], claim)?;
        }
        remember(
            &mut claims,
            &scopes["global"]["revision_id"],
            Claim::GlobalScope(&scopes["global"]),
        )?;
        remember(
            &mut claims,
            &scopes["repository"]["revision_id"],
            Claim::RepositoryScope {
                registration,
                snapshot: &scopes["repository"],
            },
        )?;
        if !scopes["pattern"].is_null() {
            remember(
                &mut claims,
                &scopes["pattern"]["revision_id"],
                Claim::PatternScope {
                    registration,
                    snapshot: &scopes["pattern"],
                },
            )?;
        }
        if !scopes["binding"].is_null() {
            remember(
                &mut claims,
                &scopes["binding"]["revision_id"],
                Claim::BindingScope {
                    registration,
                    binding,
                    snapshot: &scopes["binding"],
                },
            )?;
        }
        remember(
            &mut claims,
            &context["policy_revision_id"],
            Claim::EffectivePolicy {
                context,
                policy: resolved.policy().document(),
            },
        )?;
    }
    Ok(())
}
