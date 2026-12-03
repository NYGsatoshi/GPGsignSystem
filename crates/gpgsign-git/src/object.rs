use gpgsign_domain::GitOid;

use crate::{GitError, GitLimits, Result};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Commit {
    pub(crate) oid: GitOid,
    pub(crate) tree: GitOid,
    pub(crate) parents: Vec<GitOid>,
    pub(crate) author: Vec<u8>,
    pub(crate) committer: Vec<u8>,
    pub(crate) message: Vec<u8>,
    pub(crate) signature: Option<Vec<u8>>,
    pub(crate) object_bytes: usize,
}

impl Commit {
    pub fn oid(&self) -> &GitOid {
        &self.oid
    }
    pub fn tree(&self) -> &GitOid {
        &self.tree
    }
    pub fn parents(&self) -> &[GitOid] {
        &self.parents
    }
    pub fn author_bytes(&self) -> &[u8] {
        &self.author
    }
    pub fn committer_bytes(&self) -> &[u8] {
        &self.committer
    }
    pub fn message_bytes(&self) -> &[u8] {
        &self.message
    }
    /// Existing bytes are reported as unverified source data, never trusted evidence.
    pub fn source_signature_bytes(&self) -> Option<&[u8]> {
        self.signature.as_deref()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LinearRange {
    pub(crate) base: GitOid,
    pub(crate) observed_head: GitOid,
    pub(crate) commits: Vec<Commit>,
    pub(crate) selected_count: usize,
}

impl LinearRange {
    pub fn base(&self) -> &GitOid {
        &self.base
    }
    pub fn observed_head(&self) -> &GitOid {
        &self.observed_head
    }
    pub fn selected_head(&self) -> &GitOid {
        &self.commits[self.selected_count - 1].oid
    }
    /// The complete validated range in oldest-first order, including the unselected suffix.
    pub fn eligible(&self) -> &[Commit] {
        &self.commits
    }
    pub fn selected(&self) -> &[Commit] {
        &self.commits[..self.selected_count]
    }
}

pub(crate) fn parse_commit(oid: GitOid, bytes: &[u8], limits: &GitLimits) -> Result<Commit> {
    if bytes.len() > limits.max_commit_bytes || bytes.contains(&0) {
        return Err(GitError::InvalidObject);
    }
    let end = bytes
        .windows(2)
        .position(|pair| pair == b"\n\n")
        .ok_or(GitError::InvalidObject)?;
    let message = &bytes[end + 2..];
    if message.len() > limits.max_message_bytes {
        return Err(GitError::BudgetExceeded);
    }
    let mut tree = None;
    let mut parents = Vec::new();
    let mut author = None;
    let mut committer = None;
    let mut signature: Option<Vec<u8>> = None;
    let mut in_signature = false;
    for line in bytes[..end].split(|byte| *byte == b'\n') {
        if line.contains(&b'\r') {
            return Err(GitError::InvalidObject);
        }
        if line.starts_with(b" ") {
            if !in_signature {
                return Err(GitError::InvalidObject);
            }
            let value = signature.as_mut().ok_or(GitError::InvalidObject)?;
            value.push(b'\n');
            value.extend_from_slice(&line[1..]);
            continue;
        }
        in_signature = false;
        let (name, value) = line.split_at(
            line.iter()
                .position(|byte| *byte == b' ')
                .ok_or(GitError::InvalidObject)?,
        );
        let value = &value[1..];
        match name {
            b"tree"
                if tree.is_none()
                    && parents.is_empty()
                    && author.is_none()
                    && committer.is_none() =>
            {
                tree = Some(parse_oid(value)?)
            }
            b"parent"
                if tree.is_some()
                    && author.is_none()
                    && committer.is_none()
                    && parents.len() < 256 =>
            {
                parents.push(parse_oid(value)?)
            }
            b"author" if tree.is_some() && author.is_none() && committer.is_none() => {
                validate_identity(value)?;
                author = Some(value.to_vec());
            }
            b"committer" if author.is_some() && committer.is_none() => {
                validate_identity(value)?;
                committer = Some(value.to_vec());
            }
            b"gpgsig"
                if committer.is_some()
                    && signature.is_none()
                    && value == b"-----BEGIN PGP SIGNATURE-----" =>
            {
                signature = Some(value.to_vec());
                in_signature = true;
            }
            _ => return Err(GitError::InvalidObject),
        }
    }
    if signature
        .as_ref()
        .is_some_and(|value| !value.ends_with(b"-----END PGP SIGNATURE-----"))
    {
        return Err(GitError::InvalidObject);
    }
    Ok(Commit {
        oid,
        tree: tree.ok_or(GitError::InvalidObject)?,
        parents,
        author: author.ok_or(GitError::InvalidObject)?,
        committer: committer.ok_or(GitError::InvalidObject)?,
        message: message.to_vec(),
        signature,
        object_bytes: bytes.len(),
    })
}

pub(crate) fn parse_oid(bytes: &[u8]) -> Result<GitOid> {
    GitOid::sha1(std::str::from_utf8(bytes).map_err(|_| GitError::InvalidObject)?)
        .map_err(|_| GitError::InvalidObject)
}

fn validate_identity(bytes: &[u8]) -> Result<()> {
    let mut parts = bytes.rsplitn(3, |byte| *byte == b' ');
    let zone = parts.next().ok_or(GitError::InvalidObject)?;
    let time = parts.next().ok_or(GitError::InvalidObject)?;
    let identity = parts.next().ok_or(GitError::InvalidObject)?;
    if zone.len() != 5
        || !b"+-".contains(&zone[0])
        || !zone[1..].iter().all(u8::is_ascii_digit)
        || std::str::from_utf8(time)
            .ok()
            .and_then(|value| value.parse::<i64>().ok())
            .is_none()
        || identity.iter().any(|byte| *byte < 0x20 || *byte == 0x7f)
    {
        return Err(GitError::InvalidObject);
    }
    let separator = identity
        .windows(2)
        .position(|pair| pair == b" <")
        .ok_or(GitError::InvalidObject)?;
    if separator == 0
        || !identity.ends_with(b">")
        || identity[separator + 2..identity.len() - 1].is_empty()
        || identity[..separator]
            .iter()
            .any(|byte| b"<>".contains(byte))
        || identity[separator + 2..identity.len() - 1]
            .iter()
            .any(|byte| b"<>".contains(byte))
    {
        return Err(GitError::InvalidObject);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EntryKind {
    Tree,
    Blob,
    Gitlink,
}

pub(crate) struct TreeEntry {
    pub kind: EntryKind,
    pub oid: GitOid,
}

pub(crate) fn parse_tree(bytes: &[u8], remaining_entries: usize) -> Result<Vec<TreeEntry>> {
    let mut input = bytes;
    let mut result = Vec::new();
    let mut names = std::collections::BTreeSet::new();
    let mut previous_sort_key: Option<Vec<u8>> = None;
    while !input.is_empty() {
        if result.len() >= remaining_entries {
            return Err(GitError::BudgetExceeded);
        }
        let space = input
            .iter()
            .position(|byte| *byte == b' ')
            .ok_or(GitError::InvalidObject)?;
        let kind = match &input[..space] {
            b"40000" => EntryKind::Tree,
            b"100644" | b"100755" | b"120000" => EntryKind::Blob,
            b"160000" => EntryKind::Gitlink,
            _ => return Err(GitError::InvalidObject),
        };
        input = &input[space + 1..];
        let nul = input
            .iter()
            .position(|byte| *byte == 0)
            .ok_or(GitError::InvalidObject)?;
        let name = &input[..nul];
        if name.is_empty()
            || name == b"."
            || name == b".."
            || name.contains(&b'/')
            || !names.insert(name.to_vec())
        {
            return Err(GitError::InvalidObject);
        }
        let mut sort_key = name.to_vec();
        sort_key.push(if kind == EntryKind::Tree { b'/' } else { 0 });
        if previous_sort_key
            .as_ref()
            .is_some_and(|prior| prior >= &sort_key)
        {
            return Err(GitError::InvalidObject);
        }
        previous_sort_key = Some(sort_key);
        input = &input[nul + 1..];
        if input.len() < 20 {
            return Err(GitError::InvalidObject);
        }
        let hex: String = input[..20]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        result.push(TreeEntry {
            kind,
            oid: GitOid::sha1(&hex).map_err(|_| GitError::InvalidObject)?,
        });
        input = &input[20..];
    }
    Ok(result)
}
