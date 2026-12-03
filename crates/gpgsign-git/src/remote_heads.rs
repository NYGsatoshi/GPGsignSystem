//! Bounded parser for stdout of a qualified heads-only ls-remote operation.
//! No network operation or endpoint authentication is implemented here.

use std::collections::BTreeMap;

use gpgsign_domain::{GitObjectFormat, GitOid, HeadRef};

use crate::{GitError, Result};

/// Decode exact OID/tab/ref/newline records. Reject duplicates, symbolic refs,
/// non-head refs, unsupported object formats and incomplete output. A caller
/// must establish successful exit status, requested scope and endpoint identity
/// separately. An empty listing does not prove a branch absent.
pub fn parse_remote_heads(
    output: &[u8],
    format: GitObjectFormat,
    max_refs: usize,
) -> Result<BTreeMap<HeadRef, GitOid>> {
    format
        .require_v1()
        .map_err(|_| GitError::UnsupportedObjectFormat)?;
    if !(1..=1024).contains(&max_refs) {
        return Err(GitError::InvalidInput);
    }
    if output.len() > max_refs * 1066 {
        return Err(GitError::OutputLimit);
    }
    if !output.is_empty() && !output.ends_with(b"\n") {
        return Err(GitError::InvalidRef);
    }
    let text = std::str::from_utf8(output).map_err(|_| GitError::InvalidRef)?;
    let mut heads = BTreeMap::new();
    // Git's wire-oriented stdout uses LF. Do not normalize malformed ref bytes.
    for line in text.split_terminator('\n') {
        if heads.len() >= max_refs {
            return Err(GitError::BudgetExceeded);
        }
        let (oid, reference) = line.split_once('\t').ok_or(GitError::InvalidRef)?;
        let oid = GitOid::new(format, oid).map_err(|_| GitError::InvalidRef)?;
        let reference = HeadRef::new(reference).map_err(|_| GitError::InvalidRef)?;
        if heads.insert(reference, oid).is_some() {
            return Err(GitError::InvalidRef);
        }
    }
    Ok(heads)
}
