//! Strict positive profile for one binary detached OpenPGP verification.
//! This parser alone proves nothing about cryptographic validity or origin.

use gpgsign_domain::{PublicFingerprint, UtcSeconds};

use crate::{GitError, Result};

const MAX_STATUS_BYTES: usize = 64 * 1024;

fn invalid() -> GitError {
    GitError::OpenPgpStatusInvalid
}

fn number(value: &str) -> Result<u64> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid());
    }
    value.parse().map_err(|_| invalid())
}

fn epoch(value: &str) -> Result<UtcSeconds> {
    UtcSeconds::new(number(value)?).map_err(|_| invalid())
}

pub(crate) fn verified_status(
    bytes: &[u8],
    primary: &PublicFingerprint,
    signer: &PublicFingerprint,
    now: UtcSeconds,
) -> Result<UtcSeconds> {
    if bytes.len() > MAX_STATUS_BYTES {
        return Err(GitError::OutputLimit);
    }
    if bytes.is_empty() || !bytes.ends_with(b"\n") {
        return Err(invalid());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| invalid())?;
    let mut started = false;
    let mut good = false;
    let mut signature_id_time = None;
    let mut verified = None;
    for (index, line) in text.lines().enumerate() {
        if index >= 128 || line.len() > 16 * 1024 || line.chars().any(char::is_control) {
            return Err(invalid());
        }
        let body = line.strip_prefix("[GNUPG:] ").ok_or_else(invalid)?;
        let (tag, args) = body.split_once(' ').unwrap_or((body, ""));
        match tag {
            "NEWSIG" if index == 0 && !started => started = true,
            "KEY_CONSIDERED" if started && verified.is_none() => {
                let mut fields = args.split(' ');
                if fields.next() != Some(primary.as_str())
                    || fields.next() != Some("0")
                    || fields.next().is_some()
                {
                    return Err(GitError::OpenPgpSignatureRejected);
                }
            }
            "SIG_ID" if started && !good && signature_id_time.is_none() => {
                let fields: Vec<_> = args.split(' ').collect();
                if fields.len() != 3 || fields[0].is_empty() || fields[1].is_empty() {
                    return Err(invalid());
                }
                signature_id_time = Some(epoch(fields[2])?);
            }
            "GOODSIG" if started && !good => {
                let (key_id, _) = args.split_once(' ').ok_or_else(invalid)?;
                if key_id != signer.as_str() && key_id != &signer.as_str()[24..] {
                    return Err(GitError::OpenPgpSignatureRejected);
                }
                good = true;
            }
            "VALIDSIG" if good && verified.is_none() => {
                let fields: Vec<_> = args.split(' ').collect();
                // Full signer and primary fingerprints are required; no
                // short-ID or omitted-primary fallback. Only binary v4
                // detached signatures and SHA-2 digest IDs are admitted.
                if fields.len() != 10
                    || fields[0] != signer.as_str()
                    || fields[9] != primary.as_str()
                    || fields[1].is_empty()
                    || fields[4] != "4"
                    || fields[5] != "0"
                    || !matches!(fields[6], "1" | "3" | "19" | "22")
                    || !matches!(fields[7], "8" | "9" | "10")
                    || fields[8] != "00"
                {
                    return Err(GitError::OpenPgpSignatureRejected);
                }
                let created = epoch(fields[2])?;
                let expires = epoch(fields[3])?;
                if created.as_u64() == 0
                    || created > now
                    || signature_id_time.is_some_and(|time| time != created)
                    || (expires.as_u64() != 0 && (expires <= now || expires <= created))
                {
                    return Err(GitError::OpenPgpSignatureRejected);
                }
                verified = Some(created);
            }
            // Trust records are not authorization. TRUST_NEVER and all
            // other/unknown statuses are deliberately outside this profile.
            "TRUST_UNDEFINED" | "TRUST_MARGINAL" | "TRUST_FULLY" | "TRUST_ULTIMATE"
                if verified.is_some() => {}
            _ => return Err(GitError::OpenPgpSignatureRejected),
        }
    }
    verified.ok_or_else(invalid)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRIMARY: &str = "D048CE84B06EB3D50034DDE0B58C0121E6D2AD77";
    const SIGNER: &str = "07F213A034D12EA7722C47EBA0346DC6259E8594";

    fn status() -> String {
        format!(
            "[GNUPG:] NEWSIG\n[GNUPG:] KEY_CONSIDERED {PRIMARY} 0\n[GNUPG:] SIG_ID fixture 2026-12-03 1796339176\n[GNUPG:] GOODSIG A0346DC6259E8594 Synthetic\n[GNUPG:] VALIDSIG {SIGNER} 2026-12-03 1796339176 0 4 0 22 10 00 {PRIMARY}\n"
        )
    }

    fn verify(text: &str) -> Result<UtcSeconds> {
        verified_status(
            text.as_bytes(),
            &PublicFingerprint::parse(PRIMARY).unwrap(),
            &PublicFingerprint::parse(SIGNER).unwrap(),
            UtcSeconds::new(1_796_339_177).unwrap(),
        )
    }

    #[test]
    fn one_exact_valid_signature_status_is_required() {
        assert_eq!(verify(&status()).unwrap().as_u64(), 1_796_339_176);
        for invalid in [
            status().replace("GOODSIG", "BADSIG"),
            status().replace("GOODSIG", "EXPKEYSIG"),
            status().replace("GOODSIG", "REVKEYSIG"),
            status().replace("GOODSIG", "EXPSIG"),
            status().replace(" 22 10 00 ", " 22 2 00 "),
            status().replace(" 22 10 00 ", " 22 10 01 "),
            status().replace("1796339176 0 4", "1796339176 1796339177 4"),
            status().replace("1796339176", "1796339178"),
            status().replace(SIGNER, PRIMARY),
            format!("{}{}", status(), status()),
            status().trim_end().to_owned(),
            "[GNUPG:] GOODSIG A0346DC6259E8594 Synthetic\n".to_owned(),
            format!("{}[GNUPG:] FAILURE gpg-exit 1\n", status()),
        ] {
            assert!(verify(&invalid).is_err(), "unexpected acceptance");
        }
    }
}
