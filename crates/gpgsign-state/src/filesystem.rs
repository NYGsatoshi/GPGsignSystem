use std::{
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
};

use crate::{DATABASE_FILE_NAME, ErrorCode, LOCK_FILE_NAME, Result};

pub(crate) const MAX_DATABASE_BYTES: u64 = 256 * 1024 * 1024;
pub(crate) const MAX_SIDECAR_BYTES: u64 = 128 * 1024 * 1024;
const WAL: &str = "state.sqlite3-wal";
const SHM: &str = "state.sqlite3-shm";
const JOURNAL: &str = "state.sqlite3-journal";

/// The lock deliberately has no payload. In particular, Windows must not read
/// this file through a second handle while its byte-range lock is held.
pub(crate) struct Files {
    pub(crate) root: PathBuf,
    _lock: InstanceLock,
}

impl Files {
    pub(crate) fn create(root: &Path) -> Result<Self> {
        validate_spelling(root)?;
        check_ancestors(root.parent().ok_or(ErrorCode::InvalidInput)?)?;
        match fs::symlink_metadata(root) {
            Ok(_) => check_private_dir(root)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                #[cfg(unix)]
                let mut builder = fs::DirBuilder::new();
                #[cfg(not(unix))]
                let builder = fs::DirBuilder::new();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    builder.mode(0o700);
                }
                builder.create(root)?;
                check_private_dir(root)?;
            }
            Err(error) => return Err(error.into()),
        }
        // Never adopt, overwrite, delete, or repair an existing database.
        match fs::symlink_metadata(root.join(DATABASE_FILE_NAME)) {
            Ok(_) => return Err(ErrorCode::AlreadyExists.into()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        for entry in fs::read_dir(root)? {
            if entry?.file_name() != LOCK_FILE_NAME {
                return Err(ErrorCode::UnsafePath.into());
            }
        }
        let lock = open_lock(root, true)?;
        let files = Self {
            root: fs::canonicalize(root)?,
            _lock: lock,
        };
        // Rust create_new, rather than SQLite's no-op OPEN_EXCLUSIVE flag,
        // establishes exclusive creation and private permissions.
        let database = private_new_file(&files.root.join(DATABASE_FILE_NAME))?;
        database.sync_all()?;
        files.validate()?;
        Ok(files)
    }

    pub(crate) fn open(root: &Path) -> Result<Self> {
        validate_spelling(root)?;
        check_ancestors(root)?;
        check_private_dir(root)?;
        let lock = open_lock(root, false)?;
        let files = Self {
            root: fs::canonicalize(root)?,
            _lock: lock,
        };
        files.validate()?;
        Ok(files)
    }

    pub(crate) fn database_path(&self) -> PathBuf {
        self.root.join(DATABASE_FILE_NAME)
    }

    pub(crate) fn validate(&self) -> Result<()> {
        check_ancestors(&self.root)?;
        check_private_dir(&self.root)?;
        let mut count = 0;
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            count += 1;
            if count > 5 {
                return Err(ErrorCode::UnsafePath.into());
            }
            let name = entry.file_name();
            if name == LOCK_FILE_NAME {
                // Metadata only: do not open or read the acquired lock again.
                check_file_metadata(&fs::symlink_metadata(entry.path())?, 0)?;
            } else if name == DATABASE_FILE_NAME {
                check_file_metadata(&fs::symlink_metadata(entry.path())?, MAX_DATABASE_BYTES)?;
            } else if [WAL, SHM, JOURNAL].iter().any(|allowed| name == *allowed) {
                check_file_metadata(&fs::symlink_metadata(entry.path())?, MAX_SIDECAR_BYTES)?;
            } else {
                return Err(ErrorCode::UnsafePath.into());
            }
        }
        check_file_metadata(
            &fs::symlink_metadata(self.database_path())?,
            MAX_DATABASE_BYTES,
        )?;
        let held_lock = self._lock.metadata()?;
        let named_lock = fs::symlink_metadata(self.root.join(LOCK_FILE_NAME))?;
        check_file_metadata(&held_lock, 0)?;
        check_file_metadata(&named_lock, 0)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if held_lock.dev() != named_lock.dev() || held_lock.ino() != named_lock.ino() {
                return Err(ErrorCode::UnsafePath.into());
            }
        }
        Ok(())
    }
}

pub(crate) fn validate_spelling(path: &Path) -> Result<()> {
    let value = path.to_str().ok_or(ErrorCode::InvalidInput)?;
    if !path.is_absolute()
        || path.file_name().is_none()
        || value.len() > 4096
        || value.chars().any(char::is_control)
    {
        return Err(ErrorCode::InvalidInput.into());
    }
    #[cfg(unix)]
    if value.split('/').any(|part| matches!(part, "." | "..")) {
        return Err(ErrorCode::UnsafePath.into());
    }
    #[cfg(windows)]
    {
        let plain = value.strip_prefix(r"\\?\").unwrap_or(value);
        let bytes = plain.as_bytes();
        if bytes.len() < 4
            || !bytes[0].is_ascii_alphabetic()
            || bytes[1] != b':'
            || bytes[2] != b'\\'
            || plain.encode_utf16().count() > 220
        {
            return Err(ErrorCode::UnsafePath.into());
        }
        for part in plain[3..].split('\\') {
            let base = part
                .split('.')
                .next()
                .unwrap_or_default()
                .trim_end_matches(' ')
                .to_ascii_uppercase();
            let device = matches!(
                base.as_str(),
                "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
            ) || ["COM", "LPT"].iter().any(|prefix| {
                base.strip_prefix(prefix).is_some_and(|suffix| {
                    matches!(
                        suffix,
                        "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                    )
                })
            });
            if part.is_empty()
                || part.ends_with([' ', '.'])
                || device
                || part.chars().any(|character| {
                    matches!(character, '<' | '>' | ':' | '"' | '/' | '|' | '?' | '*')
                })
            {
                return Err(ErrorCode::UnsafePath.into());
            }
        }
    }
    Ok(())
}

pub(crate) fn check_ancestors(path: &Path) -> Result<()> {
    for ancestor in path.ancestors() {
        let metadata = fs::symlink_metadata(ancestor)?;
        reject_link(&metadata)?;
        if !metadata.is_dir() {
            return Err(ErrorCode::UnsafePath.into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let uid = rustix::process::geteuid().as_raw();
            if (metadata.uid() != 0 && metadata.uid() != uid)
                || (metadata.mode() & 0o022 != 0 && metadata.mode() & 0o1000 == 0)
            {
                return Err(ErrorCode::PermissionDenied.into());
            }
        }
    }
    Ok(())
}

fn reject_link(metadata: &fs::Metadata) -> Result<()> {
    if metadata.file_type().is_symlink() {
        return Err(ErrorCode::UnsafePath.into());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & 0x400 != 0 {
            return Err(ErrorCode::UnsafePath.into());
        }
    }
    Ok(())
}

fn check_private(metadata: &fs::Metadata) -> Result<()> {
    reject_link(metadata)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != rustix::process::geteuid().as_raw() || metadata.mode() & 0o077 != 0 {
            return Err(ErrorCode::PermissionDenied.into());
        }
    }
    Ok(())
}

pub(crate) fn check_private_dir(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    check_private(&metadata)?;
    if !metadata.is_dir() {
        return Err(ErrorCode::UnsafePath.into());
    }
    Ok(())
}

pub(crate) fn check_file_metadata(metadata: &fs::Metadata, maximum: u64) -> Result<()> {
    check_private(metadata)?;
    if !metadata.is_file() {
        return Err(ErrorCode::UnsafePath.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.nlink() != 1 {
            return Err(ErrorCode::UnsafePath.into());
        }
    }
    if metadata.len() > maximum {
        return Err(ErrorCode::BudgetExceeded.into());
    }
    Ok(())
}

pub(crate) fn private_new_file(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    check_file_metadata(&file.metadata()?, 0)?;
    Ok(file)
}

/// Private exclusive-lock owner, never a clonable or externally mutable handle.
/// Linux flock belongs to the open file description; a transient duplicate
/// (including during another thread's fork/exec) can outlive a File close.
/// Explicit release by the acquiring process avoids retaining that stale lock.
/// Windows and other targets retain their existing close-based release.
pub(crate) struct InstanceLock {
    file: File,
    #[cfg(target_os = "linux")]
    owner_process: u32,
}

impl InstanceLock {
    pub(crate) fn metadata(&self) -> std::io::Result<fs::Metadata> {
        self.file.metadata()
    }

    pub(crate) fn sync_all(&self) -> std::io::Result<()> {
        self.file.sync_all()
    }
}

#[cfg(target_os = "linux")]
impl Drop for InstanceLock {
    fn drop(&mut self) {
        if self.owner_process == std::process::id() {
            // Only an acquired guard can reach this point. The StateStore
            // drops SQLite first; journal mutations are complete before drop.
            // If unlock fails, closing the file remains the fail-closed fallback.
            let _ = self.file.unlock();
        }
    }
}

pub(crate) fn open_lock(root: &Path, allow_create: bool) -> Result<InstanceLock> {
    let path = root.join(LOCK_FILE_NAME);
    let lock = match fs::symlink_metadata(&path) {
        Ok(metadata) => {
            check_file_metadata(&metadata, 0)?;
            OpenOptions::new().read(true).write(true).open(path)?
        }
        Err(error) if allow_create && error.kind() == std::io::ErrorKind::NotFound => {
            private_new_file(&path)?
        }
        Err(error) => return Err(error.into()),
    };
    lock.try_lock().map_err(|error| match error {
        fs::TryLockError::WouldBlock => ErrorCode::Busy,
        fs::TryLockError::Error(_) => ErrorCode::Io,
    })?;
    let lock = InstanceLock {
        file: lock,
        #[cfg(target_os = "linux")]
        owner_process: std::process::id(),
    };
    check_file_metadata(&lock.metadata()?, 0)?;
    Ok(lock)
}

#[cfg(all(test, target_os = "linux"))]
mod lock_tests {
    use super::*;
    use crate::StateStore;

    #[test]
    fn linux_store_releases_instance_lock_with_retained_descriptor() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("state");
        let store = StateStore::create(&root).unwrap();
        // Model a duplicate of the open file description that temporarily
        // survives the owning writer (e.g. during concurrent fork/exec).
        let retained = store.files._lock.file.try_clone().unwrap();
        assert_eq!(
            StateStore::open(&root, None).unwrap_err().code(),
            ErrorCode::Busy
        );
        drop(store);

        let replacement = StateStore::open(&root, None).unwrap();
        assert!(replacement.control().unwrap().paused());
        // Closing an old duplicate must not release the replacement's lock.
        drop(retained);
        assert_eq!(
            StateStore::open(&root, None).unwrap_err().code(),
            ErrorCode::Busy
        );
        drop(replacement);
        StateStore::open(&root, None).unwrap();
    }
}
