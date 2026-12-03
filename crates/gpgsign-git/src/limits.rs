use std::time::Duration;

use crate::{GitError, Result};

/// Limits can be lowered by callers. Hard ceilings cannot be raised by a caller.
#[derive(Clone, Debug)]
pub struct GitLimits {
    pub operation_timeout: Duration,
    pub max_commits: usize,
    pub max_refs: usize,
    pub max_commit_bytes: usize,
    pub max_message_bytes: usize,
    pub max_range_bytes: usize,
    pub max_tree_bytes: usize,
    pub max_blob_bytes: usize,
    pub max_tree_entries: usize,
    pub max_tree_depth: usize,
    pub max_stderr_bytes: usize,
    pub max_store_entries: usize,
    pub max_store_bytes: u64,
}

impl Default for GitLimits {
    fn default() -> Self {
        Self {
            operation_timeout: Duration::from_secs(60),
            max_commits: 128,
            max_refs: 1024,
            max_commit_bytes: 2 * 1024 * 1024,
            max_message_bytes: 1024 * 1024,
            max_range_bytes: 16 * 1024 * 1024,
            max_tree_bytes: 4 * 1024 * 1024,
            max_blob_bytes: 4 * 1024 * 1024,
            max_tree_entries: 100_000,
            max_tree_depth: 128,
            max_stderr_bytes: 256 * 1024,
            max_store_entries: 1_000_000,
            max_store_bytes: 20 * 1024 * 1024 * 1024,
        }
    }
}

impl GitLimits {
    pub(crate) fn validate(&self) -> Result<()> {
        let limits = [
            (self.max_commits, 256),
            (self.max_refs, 1024),
            (self.max_commit_bytes, 2 * 1024 * 1024),
            (self.max_message_bytes, 1024 * 1024),
            (self.max_range_bytes, 16 * 1024 * 1024),
            (self.max_tree_bytes, 4 * 1024 * 1024),
            (self.max_blob_bytes, 4 * 1024 * 1024),
            (self.max_tree_entries, 1_000_000),
            (self.max_tree_depth, 128),
            (self.max_stderr_bytes, 256 * 1024),
            (self.max_store_entries, 1_000_000),
        ];
        if limits
            .iter()
            .any(|(value, maximum)| *value == 0 || value > maximum)
            || self.operation_timeout.is_zero()
            || self.operation_timeout > Duration::from_secs(60)
            || self.max_store_bytes == 0
            || self.max_store_bytes > 20 * 1024 * 1024 * 1024
        {
            return Err(GitError::InvalidInput);
        }
        Ok(())
    }
}
