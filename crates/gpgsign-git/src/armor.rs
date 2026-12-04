//! Narrow ASCII armor profile for Git's OpenPGP gpgsig header.
//! Cryptographic verification is delegated to the existing native verifier.

use base64::{Engine as _, engine::general_purpose::STANDARD};

use crate::{GitError, Result, openpgp::MAX_SIGNATURE_BYTES, public_packets::detached_signature};

const MAX_ARMOR_BYTES: usize = 128 * 1024;

fn invalid() -> GitError {
    GitError::OpenPgpInvalidArmor
}

pub(crate) fn decode(armor: &[u8]) -> Result<Vec<u8>> {
    if armor.len() > MAX_ARMOR_BYTES {
        return Err(GitError::BudgetExceeded);
    }
    let mut lines = armor.split(|byte| *byte == b'\n');
    if lines.next() != Some(b"-----BEGIN PGP SIGNATURE-----".as_slice()) {
        return Err(invalid());
    }
    let mut headers = 0;
    loop {
        let line = lines.next().ok_or_else(invalid)?;
        if line.is_empty() {
            break;
        }
        headers += 1;
        if headers > 8
            || line.len() > 256
            || !line.iter().all(|byte| (0x20..=0x7e).contains(byte))
            || !(line.starts_with(b"Version: ") || line.starts_with(b"Comment: "))
        {
            return Err(invalid());
        }
    }
    let mut encoded = Vec::new();
    let mut checksum_seen = false;
    loop {
        let line = lines.next().ok_or_else(invalid)?;
        if line == b"-----END PGP SIGNATURE-----" {
            if lines.next().is_some() {
                return Err(invalid());
            }
            break;
        }
        if checksum_seen || line.is_empty() {
            return Err(invalid());
        }
        if let Some(checksum) = line.strip_prefix(b"=") {
            // An optional legacy CRC is framing, not integrity evidence.
            // Do not reject a signature solely because its CRC value differs.
            if encoded.is_empty()
                || checksum.len() != 4
                || STANDARD.decode(checksum).map_err(|_| invalid())?.len() != 3
            {
                return Err(invalid());
            }
            checksum_seen = true;
            continue;
        }
        if line.len() > 76 {
            return Err(invalid());
        }
        if encoded.len() + line.len() > MAX_SIGNATURE_BYTES.div_ceil(3) * 4 {
            return Err(GitError::BudgetExceeded);
        }
        encoded.extend_from_slice(line);
    }
    let signature = STANDARD.decode(&encoded).map_err(|_| invalid())?;
    if STANDARD.encode(&signature).as_bytes() != encoded {
        return Err(invalid());
    }
    if signature.len() > MAX_SIGNATURE_BYTES {
        return Err(GitError::BudgetExceeded);
    }
    detached_signature(&signature)?;
    Ok(signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn armor(body: &str) -> String {
        format!("-----BEGIN PGP SIGNATURE-----\n\n{body}\n-----END PGP SIGNATURE-----")
    }

    #[test]
    fn optional_crc_does_not_replace_binary_signature_validation() {
        for body in ["wgEE", "wgEE\n=AAAA", "wgEE\n=////"] {
            assert_eq!(decode(armor(body).as_bytes()).unwrap(), [0xc2, 1, 4]);
        }
        let with_header = armor("wgEE").replace(
            "-----\n\n",
            "-----\nVersion: Synthetic\nComment: Fixture only\n\n",
        );
        assert_eq!(decode(with_header.as_bytes()).unwrap(), [0xc2, 1, 4]);
    }

    #[test]
    fn malformed_or_non_signature_armor_is_rejected() {
        for body in [
            "",
            "wgE!",
            "wgEE\nwgEE",
            "xQEE",
            "wgEE\n=AAA",
            "wgEE\n=AAAA\nwgEE",
            "wgEE\n=AAAA\n=AAAA",
            "wgEE\r",
            "wgEE ",
        ] {
            assert!(decode(armor(body).as_bytes()).is_err());
        }
        let valid = armor("wgEE");
        assert!(decode(format!("{valid}\n{valid}").as_bytes()).is_err());
        assert!(
            decode(
                valid
                    .replace("-----\n\n", "-----\nUnknown: x\n\n")
                    .as_bytes()
            )
            .is_err()
        );
        assert_eq!(
            decode(&vec![b'x'; MAX_ARMOR_BYTES + 1]).unwrap_err(),
            GitError::BudgetExceeded
        );
    }
}
