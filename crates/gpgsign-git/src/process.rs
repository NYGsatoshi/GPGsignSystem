use std::{
    ffi::OsString,
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    process::{ExitStatus, Stdio},
    sync::Arc,
    time::Duration,
};

#[cfg(windows)]
use process_wrap::tokio::JobObject;
#[cfg(unix)]
use process_wrap::tokio::ProcessGroup;
use process_wrap::tokio::{ChildWrapper, CommandWrap, KillOnDrop};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    process::Command,
    sync::Semaphore,
    time::timeout,
};

use crate::{GitError, GitLimits, Result, paths::git_path, preflight::UnsignedPreflight};

/// An explicitly admitted local executable, not a trust claim based on a version string.
///
/// The caller chooses the installation path outside repository control. Its exact
/// bytes are captured at admission and checked again before each process launch.
#[derive(Clone, Debug)]
pub(crate) struct TrustedExecutable {
    executable: PathBuf,
    sha256: [u8; 32],
    owners: Vec<u32>,
}

impl TrustedExecutable {
    pub fn new(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if !path.is_absolute() {
            return Err(GitError::UntrustedExecutable);
        }
        reject_path_indirection(path)?;
        let owners = executable_owners(path)?;
        let executable = fs::canonicalize(path).map_err(|_| GitError::UntrustedExecutable)?;
        let metadata = fs::metadata(&executable).map_err(|_| GitError::UntrustedExecutable)?;
        if !metadata.is_file() {
            return Err(GitError::UntrustedExecutable);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = metadata.permissions().mode();
            if mode & 0o111 == 0 || mode & 0o022 != 0 {
                return Err(GitError::UntrustedExecutable);
            }
        }
        #[cfg(windows)]
        if !executable
            .extension()
            .and_then(std::ffi::OsStr::to_str)
            .is_some_and(|value| value.eq_ignore_ascii_case("exe"))
        {
            // In particular, never let Command turn a batch file into cmd.exe /c.
            return Err(GitError::UntrustedExecutable);
        }
        let sha256 = hash_executable(&executable)?;
        Ok(Self {
            executable,
            sha256,
            owners,
        })
    }

    pub fn path(&self) -> &Path {
        &self.executable
    }

    pub fn sha256(&self) -> String {
        self.sha256
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    pub(crate) fn revalidate(&self) -> Result<()> {
        reject_path_indirection(&self.executable)?;
        if executable_owners(&self.executable)? != self.owners {
            return Err(GitError::ExecutableChanged);
        }
        if hash_executable(&self.executable)? != self.sha256 {
            return Err(GitError::ExecutableChanged);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if fs::metadata(&self.executable)?.permissions().mode() & 0o022 != 0 {
                return Err(GitError::UntrustedExecutable);
            }
        }
        Ok(())
    }
}

/// A Git executable admitted by the host. The generic pin is internal;
/// consumers cannot use it to construct arbitrary subprocess commands.
#[derive(Clone, Debug)]
pub struct TrustedGit(TrustedExecutable);

impl TrustedGit {
    pub fn new(path: impl AsRef<Path>) -> Result<Self> {
        TrustedExecutable::new(path).map(Self)
    }

    pub fn path(&self) -> &Path {
        self.0.path()
    }

    pub fn sha256(&self) -> String {
        self.0.sha256()
    }

    pub(crate) fn revalidate(&self) -> Result<()> {
        self.0.revalidate()
    }
}

fn hash_executable(path: &Path) -> Result<[u8; 32]> {
    let mut file = File::open(path).map_err(|_| GitError::UntrustedExecutable)?;
    let metadata = file.metadata().map_err(|_| GitError::UntrustedExecutable)?;
    if !metadata.is_file() || metadata.len() > 128 * 1024 * 1024 {
        return Err(GitError::UntrustedExecutable);
    }
    let mut hash = Sha256::new();
    let mut buffer = [0_u8; 32 * 1024];
    let mut size = 0_u64;
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        size += count as u64;
        if size > 128 * 1024 * 1024 {
            return Err(GitError::UntrustedExecutable);
        }
        hash.update(&buffer[..count]);
    }
    if size != metadata.len() {
        return Err(GitError::ExecutableChanged);
    }
    Ok(hash.finalize().into())
}

pub(crate) fn reject_path_indirection(path: &Path) -> Result<()> {
    let text = path.to_str().ok_or(GitError::InvalidInput)?;
    if text.len() > 4096 || text.chars().any(char::is_control) {
        return Err(GitError::InvalidInput);
    }
    for ancestor in path.ancestors() {
        let metadata = fs::symlink_metadata(ancestor).map_err(|_| GitError::Permission)?;
        reject_link(&metadata)?;
    }
    Ok(())
}

fn executable_owners(path: &Path) -> Result<Vec<u32>> {
    #[cfg(unix)]
    let mut owners = Vec::new();
    #[cfg(not(unix))]
    let owners = Vec::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        for ancestor in path.ancestors() {
            let metadata = fs::metadata(ancestor)?;
            let mode = metadata.permissions().mode();
            // The caller admits this installation and its owners. Preserve that
            // ownership snapshot, including container-mapped installation UIDs.
            // Writable shared parents require sticky-directory entry protection.
            if mode & 0o022 != 0 && !(metadata.is_dir() && mode & 0o1000 != 0) {
                return Err(GitError::UntrustedExecutable);
            }
            owners.push(metadata.uid());
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(owners)
}

pub(crate) fn reject_link(metadata: &fs::Metadata) -> Result<()> {
    if metadata.file_type().is_symlink() {
        return Err(GitError::Permission);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & 0x400 != 0 {
            return Err(GitError::Permission);
        }
    }
    Ok(())
}

const GIT_ENVIRONMENT: &[(&str, &str)] = &[
    ("LC_ALL", "C"),
    ("LANG", "C"),
    ("TZ", "UTC"),
    ("GIT_CONFIG_NOSYSTEM", "1"),
    ("GIT_ATTR_NOSYSTEM", "1"),
    ("GIT_NO_REPLACE_OBJECTS", "1"),
    ("GIT_NO_LAZY_FETCH", "1"),
    ("GIT_TERMINAL_PROMPT", "0"),
    ("GCM_INTERACTIVE", "Never"),
    ("GIT_OPTIONAL_LOCKS", "0"),
    ("GIT_ALLOW_PROTOCOL", ""),
    ("GIT_PAGER", ""),
    ("GIT_DEFAULT_HASH", "sha1"),
];
const GIT_SETTINGS: &[&str] = &[
    "core.fsmonitor=false",
    "gc.auto=0",
    "maintenance.auto=false",
    "color.ui=false",
    "credential.helper=",
    "protocol.allow=never",
    "commit.gpgsign=false",
    "tag.gpgsign=false",
    "push.default=nothing",
    "push.followTags=false",
    "push.recurseSubmodules=no",
    "fetch.fsckObjects=true",
    "transfer.fsckObjects=true",
    "uploadpack.packObjectsHook=",
];
const GIT_HOME_KEYS: &[&str] = &["HOME", "USERPROFILE", "XDG_CONFIG_HOME"];
const GIT_TEMP_KEYS: &[&str] = &["TMPDIR", "TMP", "TEMP"];

#[derive(Clone)]
pub(crate) struct Runner {
    git: TrustedGit,
    limits: GitLimits,
    capacity: Arc<Semaphore>,
}

pub(crate) struct ProcessOutput {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
}

/// The guard owns the *wrapped* child. Tokio's own kill_on_drop would only kill
/// the Unix leader; cancellation must also signal its complete process group.
struct ChildGuard {
    child: Box<dyn ChildWrapper>,
    armed: bool,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.child.start_kill();
        }
    }
}

impl Runner {
    pub fn new(git: TrustedGit, limits: GitLimits) -> Self {
        Self {
            git,
            limits,
            capacity: Arc::new(Semaphore::new(2)),
        }
    }

    pub(crate) fn verification_artifact(
        &self,
        version: String,
    ) -> Result<crate::verification_evidence::ArtifactSnapshot> {
        self.git.revalidate()?;
        let digest = gpgsign_domain::ContentDigest::parse(&format!("sha256:{}", self.git.sha256()))
            .map_err(|_| GitError::UntrustedExecutable)?;
        // The store's exact local config and empty control files are
        // validated before each native command. Physical path values are
        // deliberately represented as roles in this public snapshot.
        let config = gpgsign_contracts::canonicalize(&serde_json::json!({
            "snapshot_version": 1,
            "adapter": "managed-git-sha1-read",
            "platform": std::env::consts::OS,
            "architecture": std::env::consts::ARCH,
            "local_config": std::str::from_utf8(crate::store::CONFIG)
                .map_err(|_| GitError::InvalidConfig)?,
            "empty_global_system_config": "",
            "empty_hooks_and_exec_directory": true,
            "environment_cleared": true,
            "fixed_environment": GIT_ENVIRONMENT,
            "home_environment_keys": GIT_HOME_KEYS,
            "temporary_environment_keys": GIT_TEMP_KEYS,
            "path_role": "admitted executable parent",
            "windows_systemroot_role": "host OS installation only",
            "working_directory_role": "managed store root",
            "repository_role": "managed bare objects.git",
            "global_and_system_config_role": "managed empty-config",
            "exec_path_and_hooks_role": "managed empty directory",
            "fixed_prefix": ["--no-pager", "--git-dir=<managed repository>", "-c", "core.hooksPath=<managed empty directory>"],
            "fixed_settings": GIT_SETTINGS,
            "verification_rules_version": 1,
        })).map_err(|_| GitError::VerificationEvidenceMismatch)?;
        Ok(crate::verification_evidence::ArtifactSnapshot {
            version,
            digest,
            config,
        })
    }

    pub async fn git(
        &self,
        control: &Path,
        git_dir: Option<&Path>,
        arguments: &[OsString],
        input: Option<&[u8]>,
        stdout_limit: usize,
    ) -> Result<ProcessOutput> {
        self.git_with_identity(control, git_dir, arguments, input, stdout_limit, None)
            .await
    }

    pub(crate) async fn preflight(
        &self,
        control: &Path,
        git_dir: &Path,
        transform: &gpgsign_contracts::ValidatedTransformDocument,
        preflight: &UnsignedPreflight,
    ) -> Result<ProcessOutput> {
        let document = transform.document();
        let arguments = args(&[
            "commit-tree",
            document.tree_oid.hex(),
            "-p",
            document.parent_oids[0].hex(),
            "--no-gpg-sign",
            "-F",
            "-",
        ]);
        self.git_with_identity(
            control,
            Some(git_dir),
            &arguments,
            Some(document.output_message_b64.as_bytes()),
            128,
            Some(preflight),
        )
        .await
    }

    async fn git_with_identity(
        &self,
        control: &Path,
        git_dir: Option<&Path>,
        arguments: &[OsString],
        input: Option<&[u8]>,
        stdout_limit: usize,
        identity: Option<&UnsignedPreflight>,
    ) -> Result<ProcessOutput> {
        if arguments.len() > 32
            || arguments.iter().any(|value| value.len() > 8192)
            || input.is_some_and(|bytes| bytes.len() > 4 * 1024 * 1024)
            || stdout_limit > 16 * 1024 * 1024
        {
            return Err(GitError::BudgetExceeded);
        }
        let operation = async {
            let _permit = self.capacity.acquire().await.map_err(|_| GitError::Io)?;
            self.git.revalidate()?;
            let mut command = Command::new(self.git.path());
            command.env_clear().current_dir(control);
            // The only inherited platform value identifies the Windows OS installation.
            #[cfg(windows)]
            if let Some(system_root) = std::env::var_os("SystemRoot") {
                command.env("SystemRoot", git_path(Path::new(&system_root))?);
            }
            let path = self
                .git
                .path()
                .parent()
                .ok_or(GitError::UntrustedExecutable)?;
            command.env("PATH", git_path(path)?);
            let control_argument = git_path(control)?;
            for &key in GIT_HOME_KEYS {
                command.env(key, &control_argument);
            }
            let temporary_argument = git_path(&control.join("temp"))?;
            for &key in GIT_TEMP_KEYS {
                command.env(key, &temporary_argument);
            }
            for &(key, value) in GIT_ENVIRONMENT {
                command.env(key, value);
            }
            if let Some(identity) = identity {
                command.envs(identity.environment());
            }
            let configuration_argument = git_path(&control.join("empty-config"))?;
            let empty_argument = git_path(&control.join("empty"))?;
            command.env("GIT_CONFIG_GLOBAL", &configuration_argument);
            command.env("GIT_CONFIG_SYSTEM", &configuration_argument);
            command.env("GIT_EXEC_PATH", &empty_argument);
            command.arg("--no-pager");
            if let Some(directory) = git_dir {
                command.arg(format!("--git-dir={}", git_path(directory)?));
            }
            command
                .arg("-c")
                .arg(format!("core.hooksPath={}", empty_argument));
            for &setting in GIT_SETTINGS {
                command.arg("-c").arg(setting);
            }
            command.args(arguments);
            command.stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            });
            command.stdout(Stdio::piped()).stderr(Stdio::piped());
            run_bounded(command, input, stdout_limit, self.limits.max_stderr_bytes).await
        };
        timeout(self.limits.operation_timeout, operation)
            .await
            .map_err(|_| GitError::Timeout)?
    }
}

async fn read_bounded(mut reader: impl AsyncRead + Unpin, limit: usize) -> Result<Vec<u8>> {
    let mut result = Vec::with_capacity(limit.min(8192));
    let mut buffer = [0_u8; 8192];
    loop {
        let count = reader.read(&mut buffer).await?;
        if count == 0 {
            return Ok(result);
        }
        if count > limit.saturating_sub(result.len()) {
            return Err(GitError::OutputLimit);
        }
        result.extend_from_slice(&buffer[..count]);
    }
}

pub(crate) async fn run_bounded(
    command: Command,
    input: Option<&[u8]>,
    stdout_limit: usize,
    stderr_limit: usize,
) -> Result<ProcessOutput> {
    let mut wrapped = CommandWrap::from(command);
    wrapped.wrap(KillOnDrop);
    #[cfg(unix)]
    wrapped.wrap(ProcessGroup::leader());
    #[cfg(windows)]
    wrapped.wrap(JobObject);
    #[cfg(not(any(unix, windows)))]
    return Err(GitError::UnsupportedAdapter);

    let mut guard = ChildGuard {
        child: wrapped.spawn()?,
        armed: true,
    };
    let stdout = guard.child.stdout().take().ok_or(GitError::Io)?;
    let stderr = guard.child.stderr().take().ok_or(GitError::Io)?;
    let stdin = guard.child.stdin().take();
    let writer = async {
        if let Some(mut pipe) = stdin {
            pipe.write_all(input.unwrap_or_default()).await?;
            pipe.shutdown().await?;
        }
        Ok::<(), GitError>(())
    };
    let work = async {
        tokio::try_join!(
            async { guard.child.wait().await.map_err(GitError::from) },
            read_bounded(stdout, stdout_limit),
            read_bounded(stderr, stderr_limit),
            writer,
        )
    }
    .await;
    match work {
        Ok((status, stdout, _stderr, ())) => {
            guard.armed = false;
            Ok(ProcessOutput { status, stdout })
        }
        Err(error) => {
            let _ = guard.child.start_kill();
            // Reaping is bounded as well. Drop still closes the Windows Job and
            // signals the Unix group if the wrapper cannot finish promptly.
            let _ = timeout(Duration::from_secs(2), guard.child.wait()).await;
            Err(error)
        }
    }
}

pub(crate) fn args(values: &[&str]) -> Vec<OsString> {
    values.iter().map(OsString::from).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn fixture_command(mode: &str, directory: &Path) -> Command {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.env_clear();
        #[cfg(windows)]
        command.env("SystemRoot", std::env::var_os("SystemRoot").unwrap());
        command
            .env("GPGSIGN_FIXTURE_MODE", mode)
            .env("GPGSIGN_FIXTURE_DIR", directory);
        command.args([
            "--ignored",
            "--exact",
            "process::tests::process_fixture",
            "--nocapture",
        ]);
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    async fn ready(directory: &Path) {
        timeout(Duration::from_secs(5), async {
            while !directory.join("ready").exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("fixture process started");
    }

    #[test]
    #[ignore = "invoked only as an isolated subprocess by the process-tree tests"]
    fn process_fixture() {
        let Ok(mode) = std::env::var("GPGSIGN_FIXTURE_MODE") else {
            return;
        };
        let directory = PathBuf::from(std::env::var_os("GPGSIGN_FIXTURE_DIR").unwrap());
        match mode.as_str() {
            "tree" => {
                let mut command = std::process::Command::new(std::env::current_exe().unwrap());
                command.args([
                    "--ignored",
                    "--exact",
                    "process::tests::process_fixture",
                    "--nocapture",
                ]);
                command.env("GPGSIGN_FIXTURE_MODE", "descendant");
                let mut descendant = command.spawn().unwrap();
                fs::write(directory.join("ready"), b"spawned").unwrap();
                std::thread::sleep(Duration::from_secs(10));
                let _ = descendant.wait();
            }
            "descendant" => {
                std::thread::sleep(Duration::from_millis(900));
                fs::write(directory.join("escaped"), b"descendant survived").unwrap();
            }
            "both" => {
                let writer = std::thread::spawn(|| {
                    std::io::stderr()
                        .write_all(&vec![b'e'; 256 * 1024])
                        .unwrap();
                });
                std::io::stdout()
                    .write_all(&vec![b'o'; 256 * 1024])
                    .unwrap();
                writer.join().unwrap();
            }
            "flood" => loop {
                if std::io::stderr().write_all(&[b'x'; 8192]).is_err() {
                    break;
                }
            },
            _ => panic!("unknown fixture mode"),
        }
    }

    #[tokio::test]
    async fn independent_pipe_drains_prevent_stdout_stderr_deadlock() {
        let directory = tempfile::tempdir().unwrap();
        let output = timeout(
            Duration::from_secs(5),
            run_bounded(
                fixture_command("both", directory.path()),
                None,
                512 * 1024,
                512 * 1024,
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(output.status.success());
        assert!(output.stdout.iter().filter(|byte| **byte == b'o').count() >= 256 * 1024);
    }

    #[tokio::test]
    async fn stderr_overflow_stops_the_process_without_returning_raw_output() {
        let directory = tempfile::tempdir().unwrap();
        let result = timeout(
            Duration::from_secs(5),
            run_bounded(fixture_command("flood", directory.path()), None, 4096, 1024),
        )
        .await
        .unwrap();
        assert!(matches!(result, Err(GitError::OutputLimit)));
        assert_eq!(GitError::OutputLimit.to_string(), "GIT_OUTPUT_LIMIT");
    }

    #[tokio::test]
    async fn deadline_kills_descendants_that_would_otherwise_outlive_the_leader() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().to_owned();
        let task = tokio::spawn(async move {
            timeout(
                Duration::from_millis(600),
                run_bounded(fixture_command("tree", &path), None, 4096, 4096),
            )
            .await
        });
        ready(directory.path()).await;
        assert!(task.await.unwrap().is_err());
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(
            !directory.path().join("escaped").exists(),
            "descendant survived timeout"
        );
    }

    #[tokio::test]
    async fn cancelling_the_future_kills_the_whole_process_group_or_job() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().to_owned();
        let task = tokio::spawn(async move {
            run_bounded(fixture_command("tree", &path), None, 4096, 4096).await
        });
        ready(directory.path()).await;
        task.abort();
        assert!(matches!(task.await, Err(error) if error.is_cancelled()));
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(
            !directory.path().join("escaped").exists(),
            "descendant survived cancellation"
        );
    }

    #[test]
    fn executable_digest_is_rechecked_before_launch() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join(if cfg!(windows) {
            "fixture.exe"
        } else {
            "fixture"
        });
        fs::write(&file, b"synthetic executable bytes").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&file, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let trusted = TrustedGit::new(&file).unwrap();
        fs::write(&file, b"changed bytes").unwrap();
        assert_eq!(
            trusted.revalidate().unwrap_err(),
            GitError::ExecutableChanged
        );
    }
}
