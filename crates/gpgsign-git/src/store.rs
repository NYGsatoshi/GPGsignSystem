use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    time::Instant,
};

use crate::{
    GitError, GitLimits, Result,
    process::{reject_link, reject_path_indirection},
    recovery_pins::{RECOVERY_PREFIX, RecoveryPin},
};
use gpgsign_domain::{GitOid, HeadRef};

pub(crate) const CONFIG: &[u8] =
    b"[core]\n\trepositoryformatversion = 0\n\tbare = true\n\tfilemode = false\n";
const MARKER: &[u8] = b"GPGsignSystem managed read store\nversion=1\nobject-format=sha1\n";
const HEAD: &[u8] = b"ref: refs/heads/main\n";

/// A store opened under an exclusive application lock.
///
/// The host must admit the parent as a private local application directory.
/// Unix ownership/mode and all-platform symlink/reparse checks are enforced.
/// Windows DACL admission is not implemented by this diagnostic crate.
#[derive(Debug)]
pub struct ManagedStore {
    root: PathBuf,
    git_dir: PathBuf,
    _lock: File,
    pub(crate) operation: tokio::sync::Mutex<()>,
}

#[cfg(unix)]
impl Drop for ManagedStore {
    fn drop(&mut self) {
        // flock is tied to an open file description. A concurrent fork can
        // briefly retain a duplicate until exec; release explicitly once
        // the owning store (and all borrows) have ended.
        let _ = self._lock.unlock();
    }
}

impl ManagedStore {
    pub fn path(&self) -> &Path {
        &self.root
    }

    pub fn git_dir(&self) -> &Path {
        &self.git_dir
    }

    pub(crate) fn prepare(path: &Path) -> Result<Self> {
        if !path.is_absolute() || path.file_name().is_none() {
            return Err(GitError::InvalidInput);
        }
        let parent = path.parent().ok_or(GitError::InvalidInput)?;
        reject_path_indirection(parent)?;
        if path.exists() || fs::symlink_metadata(path).is_ok() {
            return Err(GitError::StoreExists);
        }
        create_private_directory(path)?;
        let root = fs::canonicalize(path)?;
        create_private_directory(&root.join("empty"))?;
        create_private_directory(&root.join("temp"))?;
        create_private_file(&root.join("empty-config"), b"")?;
        create_private_file(&root.join("store-version"), MARKER)?;
        let lock = create_private_file(&root.join("store.lock"), b"")?;
        acquire_store_lock(&lock)?;
        Ok(Self {
            git_dir: root.join("objects.git"),
            root,
            _lock: lock,
            operation: tokio::sync::Mutex::new(()),
        })
    }

    pub(crate) fn open(path: &Path, limits: &GitLimits) -> Result<Self> {
        if !path.is_absolute() {
            return Err(GitError::InvalidInput);
        }
        reject_path_indirection(path)?;
        let root = fs::canonicalize(path)?;
        check_private_directory(&root)?;
        require_bytes(&root.join("store-version"), MARKER)?;
        check_lock_metadata(&fs::symlink_metadata(root.join("store.lock"))?)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .open(root.join("store.lock"))?;
        acquire_store_lock(&lock)?;
        let store = Self {
            git_dir: root.join("objects.git"),
            root,
            _lock: lock,
            operation: tokio::sync::Mutex::new(()),
        };
        store.validate(limits)?;
        Ok(store)
    }

    pub(crate) fn finish_initialization(&self) -> Result<()> {
        let metadata = fs::symlink_metadata(self.git_dir.join("config"))?;
        reject_link(&metadata)?;
        if !metadata.is_file() {
            return Err(GitError::InvalidConfig);
        }
        let stage = self.git_dir.join("config-stage");
        create_private_file(&stage, CONFIG)?;
        fs::rename(stage, self.git_dir.join("config"))?;
        require_bytes(&self.git_dir.join("HEAD"), HEAD)?;
        Ok(())
    }

    pub(crate) fn validate_control(&self, limits: &GitLimits) -> Result<()> {
        self.validate_control_at(limits, Instant::now())
    }

    fn validate_control_at(&self, limits: &GitLimits, started: Instant) -> Result<()> {
        reject_path_indirection(&self.root)?;
        check_private_directory(&self.root)?;
        require_bytes(&self.root.join("store-version"), MARKER)?;
        require_bytes(&self.root.join("empty-config"), b"")?;
        require_bytes(&self.git_dir.join("config"), CONFIG).map_err(|_| GitError::InvalidConfig)?;
        require_bytes(&self.git_dir.join("HEAD"), HEAD)?;
        check_directory(&self.root.join("empty"))?;
        if fs::read_dir(self.root.join("empty"))?.next().is_some() {
            return Err(GitError::ForbiddenRepositoryState);
        }
        for relative in [
            "shallow",
            "shallow.lock",
            "commondir",
            "gitdir",
            "worktrees",
            "config.worktree",
            "info/grafts",
            "objects/info/alternates",
            "objects/info/http-alternates",
            "refs/replace",
        ] {
            match fs::symlink_metadata(self.git_dir.join(relative)) {
                Ok(_) => return Err(GitError::ForbiddenRepositoryState),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(GitError::Io),
            }
        }
        let mut loose_count = 0;
        let mut entry_count = 0;
        validate_loose_refs(
            &self.git_dir.join("refs"),
            &self.git_dir,
            &mut loose_count,
            &mut entry_count,
            0,
            started,
            limits,
        )?;
        let packed = self.git_dir.join("packed-refs");
        if packed.exists() {
            let bytes = read_file_bounded(&packed, limits.max_refs * 1100)?;
            let mut count = 0;
            for line in bytes
                .split(|byte| *byte == b'\n')
                .filter(|line| !line.is_empty() && !line.starts_with(b"#"))
            {
                count += 1;
                if count > limits.max_refs {
                    return Err(GitError::BudgetExceeded);
                }
                if line.len() < 42 || line[40] != b' ' {
                    return Err(GitError::InvalidRef);
                }
                let oid = GitOid::sha1(
                    std::str::from_utf8(&line[..40]).map_err(|_| GitError::InvalidRef)?,
                )
                .map_err(|_| GitError::InvalidRef)?;
                validate_ref_target(
                    std::str::from_utf8(&line[41..]).map_err(|_| GitError::InvalidRef)?,
                    &oid,
                )?;
            }
        }
        Ok(())
    }

    pub(crate) fn validate(&self, limits: &GitLimits) -> Result<()> {
        let started = Instant::now();
        self.validate_control_at(limits, started)?;
        let mut scan = Scan {
            limits,
            entries: 0,
            bytes: 0,
            started,
        };
        scan.walk(&self.root, 0)?;
        for entry in fs::read_dir(&self.root)? {
            let name = entry?.file_name();
            if ![
                "empty",
                "temp",
                "empty-config",
                "store-version",
                "store.lock",
                "objects.git",
            ]
            .iter()
            .any(|allowed| name == *allowed)
            {
                return Err(GitError::InvalidStore);
            }
        }
        for entry in fs::read_dir(&self.git_dir)? {
            let name = entry?.file_name();
            if ![
                "HEAD",
                "config",
                "objects",
                "refs",
                "packed-refs",
                "info",
                "logs",
            ]
            .iter()
            .any(|allowed| name == *allowed)
            {
                return Err(GitError::ForbiddenRepositoryState);
            }
        }
        for entry in fs::read_dir(self.git_dir.join("objects"))? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_str().ok_or(GitError::InvalidStore)?;
            if name != "info" && name != "pack" && !is_lower_hex(name, 2) {
                return Err(GitError::ForbiddenRepositoryState);
            }
            if !entry.file_type()?.is_dir() {
                return Err(GitError::InvalidStore);
            }
            for child in fs::read_dir(entry.path())? {
                let child = child?;
                let child_name = child.file_name();
                let child_name = child_name.to_str().ok_or(GitError::InvalidStore)?;
                if name == "info" {
                    // No alternates, commit-graph, or other object-store indirection.
                    return Err(GitError::ForbiddenRepositoryState);
                }
                if name == "pack" {
                    let valid = child_name.strip_prefix("pack-").is_some_and(|rest| {
                        rest.split_once('.').is_some_and(|(hash, suffix)| {
                            is_lower_hex(hash, 40)
                                && ["pack", "idx", "rev", "bitmap"].contains(&suffix)
                        })
                    });
                    if !valid || !child.file_type()?.is_file() {
                        return Err(GitError::ForbiddenRepositoryState);
                    }
                } else if !is_lower_hex(child_name, 38) || !child.file_type()?.is_file() {
                    return Err(GitError::InvalidStore);
                }
            }
        }
        Ok(())
    }
}

pub(crate) fn validate_ref_target(reference: &str, oid: &GitOid) -> Result<()> {
    if reference.starts_with("refs/heads/") {
        HeadRef::new(reference).map_err(|_| GitError::InvalidRef)?;
    } else if reference.starts_with(RECOVERY_PREFIX) {
        if RecoveryPin::parse(reference)?.oid() != oid {
            return Err(GitError::RecoveryPinMismatch);
        }
    } else if !reference
        .strip_prefix("refs/gpgsignsystem/snapshots/")
        .is_some_and(|suffix| {
            !suffix.is_empty()
                && suffix.len() < 128
                && suffix
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return Err(GitError::ForbiddenRepositoryState);
    }
    Ok(())
}

fn validate_loose_refs(
    path: &Path,
    root: &Path,
    count: &mut usize,
    entries: &mut usize,
    depth: usize,
    started: Instant,
    limits: &GitLimits,
) -> Result<()> {
    if depth > 128 || started.elapsed() > limits.operation_timeout {
        return Err(GitError::BudgetExceeded);
    }
    check_directory(path)?;
    for entry in fs::read_dir(path)? {
        *entries += 1;
        if *entries > limits.max_store_entries.min(limits.max_refs * 129) {
            return Err(GitError::BudgetExceeded);
        }
        let entry = entry?;
        let metadata = fs::symlink_metadata(entry.path())?;
        reject_link(&metadata)?;
        if metadata.is_dir() {
            validate_loose_refs(
                &entry.path(),
                root,
                count,
                entries,
                depth + 1,
                started,
                limits,
            )?;
        } else if metadata.is_file() {
            *count += 1;
            if *count > limits.max_refs {
                return Err(GitError::BudgetExceeded);
            }
            let relative = entry
                .path()
                .strip_prefix(root)
                .map_err(|_| GitError::InvalidRef)?
                .to_path_buf();
            let reference = relative
                .components()
                .map(|component| component.as_os_str().to_str().ok_or(GitError::InvalidRef))
                .collect::<Result<Vec<_>>>()?
                .join("/");
            let bytes = read_file_bounded(&entry.path(), 1100)?;
            if bytes.starts_with(b"ref:") {
                return Err(GitError::SymbolicRef);
            }
            if bytes.len() != 41 || bytes[40] != b'\n' {
                return Err(GitError::InvalidRef);
            }
            let oid =
                GitOid::sha1(std::str::from_utf8(&bytes[..40]).map_err(|_| GitError::InvalidRef)?)
                    .map_err(|_| GitError::InvalidRef)?;
            validate_ref_target(&reference, &oid)?;
        } else {
            return Err(GitError::Permission);
        }
    }
    Ok(())
}

fn read_file_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)?;
    reject_link(&metadata)?;
    check_owner(&metadata)?;
    if !metadata.is_file() || metadata.len() > limit as u64 {
        return Err(GitError::InvalidStore);
    }
    let mut bytes = Vec::new();
    File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(GitError::BudgetExceeded);
    }
    Ok(bytes)
}

fn is_lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

struct Scan<'a> {
    limits: &'a GitLimits,
    entries: usize,
    bytes: u64,
    started: Instant,
}

impl Scan<'_> {
    fn walk(&mut self, path: &Path, depth: usize) -> Result<()> {
        if depth > 128 || self.started.elapsed() > self.limits.operation_timeout {
            return Err(GitError::BudgetExceeded);
        }
        let metadata = fs::symlink_metadata(path)?;
        reject_link(&metadata)?;
        check_owner(&metadata)?;
        self.entries = self
            .entries
            .checked_add(1)
            .ok_or(GitError::BudgetExceeded)?;
        if self.entries > self.limits.max_store_entries {
            return Err(GitError::BudgetExceeded);
        }
        if metadata.is_file() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if metadata.nlink() != 1 {
                    return Err(GitError::Permission);
                }
            }
            self.bytes = self
                .bytes
                .checked_add(metadata.len())
                .ok_or(GitError::BudgetExceeded)?;
            if self.bytes > self.limits.max_store_bytes {
                return Err(GitError::BudgetExceeded);
            }
        } else if metadata.is_dir() {
            for entry in fs::read_dir(path)? {
                self.walk(&entry?.path(), depth + 1)?;
            }
        } else {
            return Err(GitError::Permission);
        }
        Ok(())
    }
}

fn check_owner(metadata: &fs::Metadata) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.uid() != rustix::process::geteuid().as_raw()
            || metadata.permissions().mode() & 0o022 != 0
        {
            return Err(GitError::Permission);
        }
    }
    #[cfg(not(unix))]
    let _ = metadata;
    Ok(())
}

fn check_directory(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    reject_link(&metadata)?;
    check_owner(&metadata)?;
    if !metadata.is_dir() {
        return Err(GitError::InvalidStore);
    }
    Ok(())
}

pub(crate) fn check_private_directory(path: &Path) -> Result<()> {
    check_directory(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
            return Err(GitError::Permission);
        }
    }
    Ok(())
}

fn create_private_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    let mut builder = fs::DirBuilder::new();
    #[cfg(not(unix))]
    let builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    Ok(())
}

pub(crate) fn create_private_file(path: &Path, bytes: &[u8]) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(file)
}

fn check_lock_metadata(metadata: &fs::Metadata) -> Result<()> {
    reject_link(metadata)?;
    check_owner(metadata)?;
    if !metadata.is_file() || metadata.len() != 0 {
        return Err(GitError::InvalidStore);
    }
    Ok(())
}

fn acquire_store_lock(lock: &File) -> Result<()> {
    lock.try_lock().map_err(|error| match error {
        fs::TryLockError::WouldBlock => GitError::StoreBusy,
        fs::TryLockError::Error(_) => GitError::Io,
    })?;
    // Windows locks also prevent reads through another handle in this process.
    // A zero-length lock has no payload; inspect the acquired handle's metadata.
    check_lock_metadata(&lock.metadata()?)
}

fn require_bytes(path: &Path, expected: &[u8]) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    reject_link(&metadata)?;
    check_owner(&metadata)?;
    if !metadata.is_file() || metadata.len() != expected.len() as u64 {
        return Err(GitError::InvalidStore);
    }
    let mut contents = Vec::with_capacity(expected.len());
    File::open(path)?
        .take(expected.len() as u64 + 1)
        .read_to_end(&mut contents)?;
    if contents != expected {
        return Err(GitError::InvalidStore);
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod lock_release_tests {
    use super::*;

    #[test]
    fn normal_drop_unlocks_even_if_a_duplicate_description_survives() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cache");
        let store = ManagedStore::prepare(&path).unwrap();
        let duplicate = store._lock.try_clone().unwrap();
        let contender = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path.join("store.lock"))
            .unwrap();
        assert!(matches!(
            contender.try_lock(),
            Err(fs::TryLockError::WouldBlock)
        ));
        drop(store);
        contender.try_lock().unwrap();
        contender.unlock().unwrap();
        drop(duplicate);
    }
}
