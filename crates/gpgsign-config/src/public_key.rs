//! Bounded interpretation of GnuPG public-key listing metadata.
//! Input is not authenticated: only a future qualified runner can establish
//! origin, exit status, keyring isolation and freshness. No signing capability
//! or secret-key availability is established here.

use std::collections::BTreeSet;

use gpgsign_domain::{PublicFingerprint, UtcSeconds};

use crate::{ConfigError, ResolvedPolicy, Result};

const MAX_LISTING_BYTES: usize = 1024 * 1024;
const MAX_LINE_BYTES: usize = 16 * 1024;
const MAX_RECORDS: usize = 4096;
const MAX_KEYS: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKeyMatch {
    primary: PublicFingerprint,
    signer: PublicFingerprint,
}

impl PublicKeyMatch {
    pub fn primary(&self) -> &PublicFingerprint {
        &self.primary
    }

    pub fn signer(&self) -> &PublicFingerprint {
        &self.signer
    }
}

struct KeyRecord<'a> {
    validity: &'a str,
    capabilities: &'a str,
    key_id: &'a str,
    created: UtcSeconds,
    expires: Option<UtcSeconds>,
}

fn invalid() -> ConfigError {
    ConfigError::new("OPENPGP_LISTING_INVALID")
}

fn timestamp(value: &str) -> Result<UtcSeconds> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid());
    }
    UtcSeconds::new(value.parse().map_err(|_| invalid())?).map_err(|_| invalid())
}

impl<'a> KeyRecord<'a> {
    fn parse(fields: &[&'a str]) -> Result<Self> {
        if fields.len() < 12
            || fields[4].len() != 16
            || !fields[4]
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'A'..=b'F').contains(&byte))
            || fields[1].len() > 1
            || !fields[11]
                .bytes()
                .all(|byte| b"escar tg?ESCARTGD".contains(&byte) && byte != b' ')
        {
            return Err(invalid());
        }
        let created = timestamp(fields[5])?;
        let expires = match fields[6] {
            "" | "0" => None,
            value => Some(timestamp(value)?),
        };
        if expires.is_some_and(|expiry| expiry.as_u64() <= created.as_u64()) {
            return Err(invalid());
        }
        Ok(Self {
            validity: fields[1],
            capabilities: fields[11],
            key_id: fields[4],
            created,
            expires,
        })
    }

    fn usable(&self, now: UtcSeconds) -> bool {
        matches!(self.validity, "o" | "-" | "q" | "m" | "f" | "u")
            && !self.capabilities.contains(['D', '?'])
            && self.created.as_u64() <= now.as_u64()
            && self
                .expires
                .is_none_or(|expiry| now.as_u64() < expiry.as_u64())
    }
}

fn fingerprint(value: &str) -> Result<PublicFingerprint> {
    if value.bytes().all(|byte| byte == b'0') {
        return Err(invalid());
    }
    PublicFingerprint::parse(value).map_err(|_| invalid())
}

/// Check one selected primary-key group from a public listing using the exact
/// resolved signing profile. Without an explicit signing subkey, only the
/// primary itself may sign: do not silently pick a different signing key.
/// The provider's trust, algorithms, secret availability, cryptographic
/// verification and actual dispatch authorization remain separate checks.
pub fn check_public_key_listing(
    resolved: &ResolvedPolicy,
    listing: &[u8],
    now: UtcSeconds,
) -> Result<PublicKeyMatch> {
    if listing.len() > MAX_LISTING_BYTES {
        return Err(ConfigError::new("OPENPGP_LISTING_BUDGET"));
    }
    if listing.is_empty() || !listing.ends_with(b"\n") {
        return Err(invalid());
    }
    let text = std::str::from_utf8(listing).map_err(|_| invalid())?;
    let profile = &resolved.context().document()["signing_profile"]["value"];
    let expected_primary = fingerprint(profile["fingerprint"].as_str().ok_or_else(invalid)?)?;
    let expected_signer = match profile.get("signingSubkeyFingerprint") {
        Some(value) => fingerprint(value.as_str().ok_or_else(invalid)?)?,
        None => expected_primary.clone(),
    };
    let mut pending = None;
    let mut seen = BTreeSet::new();
    let mut primary_seen = false;
    let mut primary_usable = false;
    let mut signer_usable = false;
    for (index, line) in text.lines().enumerate() {
        if index >= MAX_RECORDS || line.len() > MAX_LINE_BYTES {
            return Err(ConfigError::new("OPENPGP_LISTING_BUDGET"));
        }
        if line.is_empty() || line.chars().any(char::is_control) {
            return Err(invalid());
        }
        let fields: Vec<_> = line.split(':').collect();
        let tag = fields[0];
        if pending.is_some() && tag != "fpr" {
            return Err(invalid());
        }
        match tag {
            "pub" | "sub" => {
                if (tag == "pub" && primary_seen) || (tag == "sub" && !primary_seen) {
                    return Err(invalid());
                }
                if seen.len() >= MAX_KEYS {
                    return Err(ConfigError::new("OPENPGP_LISTING_BUDGET"));
                }
                pending = Some((tag == "pub", KeyRecord::parse(&fields)?));
            }
            "fpr" => {
                let (is_primary, key) = pending.take().ok_or_else(invalid)?;
                let observed = fingerprint(fields.get(9).copied().ok_or_else(invalid)?)?;
                if !observed.as_str().ends_with(key.key_id) || !seen.insert(observed.clone()) {
                    return Err(invalid());
                }
                if is_primary {
                    if observed != expected_primary {
                        return Err(ConfigError::new("OPENPGP_KEY_MISMATCH"));
                    }
                    primary_seen = true;
                    primary_usable = key.usable(now) && key.capabilities.contains('S');
                }
                if observed == expected_signer {
                    signer_usable = key.usable(now) && key.capabilities.contains('s');
                }
            }
            "tru" if !primary_seen => {}
            "uid" | "uat" | "grp" | "fp2" | "rvk" if primary_seen => {}
            // Secret listings, other certificate formats, unknown records and
            // a second primary group are outside this conservative profile.
            _ => return Err(invalid()),
        }
    }
    if pending.is_some() || !primary_seen {
        return Err(invalid());
    }
    if !seen.contains(&expected_signer) {
        return Err(ConfigError::new("OPENPGP_KEY_MISMATCH"));
    }
    if !primary_usable || !signer_usable {
        return Err(ConfigError::new("OPENPGP_KEY_UNUSABLE"));
    }
    Ok(PublicKeyMatch {
        primary: expected_primary,
        signer: expected_signer,
    })
}
