//! Structural guard for bounded, binary OpenPGP public exports and detached
//! signatures. GnuPG, not this module, parses and verifies packet contents.

use crate::{GitError, Result};

fn invalid() -> GitError {
    GitError::OpenPgpInvalidPacket
}

fn length(bytes: &[u8], width: usize) -> Result<usize> {
    let value = bytes.get(..width).ok_or_else(invalid)?;
    Ok(value
        .iter()
        .fold(0usize, |result, byte| (result << 8) | usize::from(*byte)))
}

/// Read an old/new definite-length packet. Partial and indeterminate lengths
/// are outside this initial export profile. No body bytes are copied.
fn packet(input: &[u8]) -> Result<(u8, &[u8])> {
    let first = *input.first().ok_or_else(invalid)?;
    if first & 0x80 == 0 {
        return Err(invalid());
    }
    let (tag, header, size) = if first & 0x40 != 0 {
        let second = *input.get(1).ok_or_else(invalid)?;
        let (header, size) = match second {
            0..=191 => (2usize, usize::from(second)),
            192..=223 => {
                let third = *input.get(2).ok_or_else(invalid)?;
                (
                    3,
                    ((usize::from(second) - 192) << 8) + usize::from(third) + 192,
                )
            }
            255 => (6, length(&input[2..], 4)?),
            _ => return Err(invalid()),
        };
        (first & 0x3f, header, size)
    } else {
        let width = match first & 3 {
            0 => 1,
            1 => 2,
            2 => 4,
            _ => return Err(invalid()),
        };
        ((first >> 2) & 15, 1 + width, length(&input[1..], width)?)
    };
    if size == 0 {
        return Err(invalid());
    }
    let end = header.checked_add(size).ok_or_else(invalid)?;
    Ok((tag, input.get(end..).ok_or_else(invalid)?))
}

pub(crate) fn public_export(mut input: &[u8]) -> Result<()> {
    let mut count = 0;
    while !input.is_empty() {
        let (tag, rest) = packet(input)?;
        if (count == 0 && tag != 6) || (count > 0 && !matches!(tag, 2 | 13 | 14 | 17)) {
            // In particular, secret key/subkey (5/7), compressed,
            // encrypted, literal and additional primary packets are refused.
            return Err(invalid());
        }
        count += 1;
        if count > 4096 {
            return Err(GitError::BudgetExceeded);
        }
        input = rest;
    }
    if count == 0 {
        return Err(invalid());
    }
    Ok(())
}

pub(crate) fn detached_signature(input: &[u8]) -> Result<()> {
    let (tag, rest) = packet(input)?;
    if tag != 2 || !rest.is_empty() {
        return Err(invalid());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn definite_lengths_are_bounded_and_secret_packets_are_refused() {
        assert!(public_export(&[0xc6, 1, 4, 0xcd, 1, b'a', 0xc2, 1, 4]).is_ok());
        assert!(public_export(&[0x98, 1, 4, 0xb8, 1, 4]).is_ok());
        for bytes in [
            &[][..],
            &[0xc5, 1, 4],
            &[0xc6, 1, 4, 0xc7, 1, 4],
            &[0xc6, 1, 4, 0xc6, 1, 4],
            &[0xc6, 224, 4],
            &[0x9b, 4],
            &[0xc6, 255, 255, 255, 255, 255],
            &[0xc6, 2, 4],
            &[0xc6, 0],
        ] {
            assert!(public_export(bytes).is_err());
        }
    }

    #[test]
    fn detached_input_must_be_exactly_one_signature_packet() {
        assert!(detached_signature(&[0xc2, 1, 4]).is_ok());
        assert!(detached_signature(&[0x88, 1, 4]).is_ok());
        assert!(detached_signature(&[0xc2, 1, 4, 0xc2, 1, 4]).is_err());
        assert!(detached_signature(&[0xcb, 1, 4]).is_err());
    }
}
