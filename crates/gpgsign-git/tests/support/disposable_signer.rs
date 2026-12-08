//! Synthetic signing support compiled only into this integration-test binary.
//! There is no constructor for an existing home or a personal signing key.

use std::{
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    process::{ExitStatus, Stdio},
    time::{Duration, Instant},
};

use gpgsign_config::ResolvedPolicy;
use gpgsign_contracts::{ValidatedSigningPlan, ValidatedTransformDocument};
use gpgsign_domain::{ContentDigest, GitOid, PublicFingerprint, UtcSeconds};
use gpgsign_git::{CommitCandidate, GitEngine, GitError, ManagedStore, TrustedGit};
#[cfg(windows)]
use process_wrap::tokio::JobObject;
#[cfg(unix)]
use process_wrap::tokio::ProcessGroup;
use process_wrap::tokio::{ChildWrapper, CommandWrap, KillOnDrop};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    process::Command,
    time::timeout,
};

type Result<T> = std::result::Result<T, GitError>;
const DEADLINE: Duration = Duration::from_secs(30);
const OUTPUT_LIMIT: usize = 64 * 1024;

struct Program {
    path: PathBuf,
    digest: ContentDigest,
}

impl Program {
    fn selected(name: &str, digest_name: &str) -> Result<Self> {
        let path = PathBuf::from(std::env::var_os(name).ok_or(GitError::UntrustedExecutable)?);
        let digest = ContentDigest::parse(
            &std::env::var(digest_name).map_err(|_| GitError::UntrustedExecutable)?,
        )
        .map_err(|_| GitError::UntrustedExecutable)?;
        Self::new(&path, digest)
    }

    fn new(path: &Path, digest: ContentDigest) -> Result<Self> {
        // Reuse the public executable-admission checks; this does not qualify
        // the diagnostic Git/GnuPG installation for production.
        let admitted = TrustedGit::new(path)?;
        if admitted.sha256() != digest.hex() {
            return Err(GitError::UntrustedExecutable);
        }
        Ok(Self {
            path: admitted.path().to_path_buf(),
            digest,
        })
    }

    fn revalidate(&self) -> Result<()> {
        let mut bytes = Vec::new();
        File::open(&self.path)?
            .take(128 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > 128 * 1024 * 1024 || hash(&bytes) != self.digest {
            return Err(GitError::ExecutableChanged);
        }
        Ok(())
    }
}

pub(super) fn hash(bytes: &[u8]) -> ContentDigest {
    ContentDigest::from_sha256(Sha256::digest(bytes).into())
}

fn render(path: &Path) -> Result<String> {
    if !path.is_absolute() {
        return Err(GitError::InvalidInput);
    }
    let value = path.to_str().ok_or(GitError::InvalidInput)?;
    if value.len() > 4096 || value.chars().any(char::is_control) {
        return Err(GitError::InvalidInput);
    }
    #[cfg(windows)]
    let value = value.strip_prefix(r"\\?\").unwrap_or(value);
    Ok(value.to_owned())
}

// Private-key files are created and consumed by GnuPG only. Do not derive Debug
// or read/export those files; only the public export enters Rust memory.
pub(super) struct DisposableSigner {
    home: Option<tempfile::TempDir>,
    git: Program,
    gpg: Program,
    gpgconf: Program,
    primary: String,
    signer: String,
    public: Vec<u8>,
    invocations: usize,
}

impl DisposableSigner {
    pub(super) async fn new(git: &Path) -> Result<Self> {
        let admitted = TrustedGit::new(git)?;
        let git_digest = ContentDigest::parse(&format!("sha256:{}", admitted.sha256()))
            .map_err(|_| GitError::UntrustedExecutable)?;
        let gpg = Program::selected("GPGSIGN_TEST_GPG", "GPGSIGN_TEST_GPG_SHA256")?;
        let gpgconf = Program::selected("GPGSIGN_TEST_GPGCONF", "GPGSIGN_TEST_GPGCONF_SHA256")?;
        if gpg.path.parent() != gpgconf.path.parent() {
            return Err(GitError::UntrustedExecutable);
        }
        let mut builder = tempfile::Builder::new();
        builder.prefix("gpgsign-key-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(fs::Permissions::from_mode(0o700));
        }
        // Establish cleanup ownership before any GnuPG invocation can start
        // an agent, including constructor failures and unwinding.
        let mut owned = Self {
            home: Some(builder.tempdir()?),
            git: Program::new(git, git_digest)?,
            gpg,
            gpgconf,
            primary: String::new(),
            signer: String::new(),
            public: Vec::new(),
            invocations: 0,
        };
        fs::write(
            owned.home().join("gpg.conf"),
            b"batch\nno-tty\npinentry-mode loopback\nno-auto-key-retrieve\nno-auto-key-import\nauto-key-locate clear\ndisable-dirmngr\n",
        )?;
        fs::write(
            owned.home().join("gpg-agent.conf"),
            b"allow-loopback-pinentry\n",
        )?;
        owned.check_selected_home().await.inspect_err(|error| {
            eprintln!("Disposable fixture home selection failed: {}", error.code());
        })?;
        owned
            .gpg(&[
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
                "--quick-generate-key",
                "GPGsign disposable fixture <fixture@example.invalid>",
                "ed25519",
                "cert",
                "1d",
            ])
            .await
            .inspect_err(|error| {
                eprintln!(
                    "Disposable fixture primary generation failed: {}",
                    error.code()
                );
            })?;
        let primary = owned.public_fingerprints().await?;
        if primary.len() != 1 {
            return Err(GitError::OpenPgpProfileMismatch);
        }
        owned.primary = primary[0].clone();
        owned
            .gpg(&[
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
                "--quick-add-key",
                &owned.primary,
                "ed25519",
                "sign",
                "1d",
            ])
            .await
            .inspect_err(|error| {
                eprintln!(
                    "Disposable fixture subkey generation failed: {}",
                    error.code()
                );
            })?;
        let fingerprints = owned.public_fingerprints().await?;
        if fingerprints.len() != 2
            || fingerprints[0] != owned.primary
            || fingerprints[1] == owned.primary
        {
            return Err(GitError::OpenPgpProfileMismatch);
        }
        owned.signer = fingerprints[1].clone();
        owned.public = owned
            .gpg(&["--export", &owned.primary])
            .await
            .inspect_err(|error| {
                eprintln!("Disposable fixture public export failed: {}", error.code());
            })?;
        Ok(owned)
    }

    pub(super) fn home(&self) -> &Path {
        self.home.as_ref().expect("owned signing home").path()
    }

    pub(super) fn primary(&self) -> &str {
        &self.primary
    }

    pub(super) fn signer(&self) -> &str {
        &self.signer
    }

    pub(super) fn public(&self) -> &[u8] {
        &self.public
    }

    pub(super) fn invocations(&self) -> usize {
        self.invocations
    }

    fn command(&self, program: &Program) -> Result<Command> {
        program.revalidate()?;
        let mut command = Command::new(&program.path);
        command.env_clear().current_dir(self.home());
        for key in [
            "HOME",
            "USERPROFILE",
            "APPDATA",
            "LOCALAPPDATA",
            "XDG_CONFIG_HOME",
            "TMPDIR",
            "TMP",
            "TEMP",
        ] {
            command.env(key, render(self.home())?);
        }
        command.env("GNUPGHOME", ".");
        command.env("LC_ALL", "C").env("LANG", "C").env("TZ", "UTC");
        command.env(
            "PATH",
            std::env::join_paths([
                render(
                    self.gpg
                        .path
                        .parent()
                        .ok_or(GitError::UntrustedExecutable)?,
                )?,
                render(
                    self.git
                        .path
                        .parent()
                        .ok_or(GitError::UntrustedExecutable)?,
                )?,
            ])
            .map_err(|_| GitError::InvalidInput)?,
        );
        #[cfg(windows)]
        command.env(
            "SystemRoot",
            std::env::var_os("SystemRoot").ok_or(GitError::Io)?,
        );
        Ok(command)
    }

    async fn check_selected_home(&self) -> Result<()> {
        // Git invokes GPG without a homedir argument. Confirm this diagnostic
        // provider honors the isolated environment before any secret operation.
        // This is a directory metadata query, not a read of another keyring.
        let selected = self.reported_home(false).await?;
        let explicit = self.reported_home(true).await?;
        // Git-for-Windows reports MSYS paths, which Windows std::fs cannot
        // canonicalize. Compare the provider's own directory representations
        // against an explicit dot resolved from our fixed, privately owned CWD.
        if selected != explicit {
            eprintln!("Disposable home mismatch: selected={selected:?}; owned={explicit:?}");
            return Err(GitError::OpenPgpProfileMismatch);
        }
        Ok(())
    }

    async fn reported_home(&self, explicit: bool) -> Result<String> {
        let mut command = self.command(&self.gpgconf)?;
        if explicit {
            command.args(["--homedir", "."]);
        }
        command.args(["--list-dirs", "homedir"]);
        let output = run(command, None, 4096).await?;
        if !output.status.success() {
            return Err(GitError::ProcessFailed);
        }
        let value = output
            .stdout
            .strip_suffix(b"\n")
            .ok_or(GitError::InvalidInput)?;
        let value = value.strip_suffix(b"\r").unwrap_or(value);
        // A named --list-dirs query returns unescaped path data. A literal
        // percent sign belongs to the path and must not be decoded.
        let path = std::str::from_utf8(value).map_err(|_| GitError::InvalidInput)?;
        if path.is_empty() || path.chars().any(char::is_control) {
            return Err(GitError::InvalidInput);
        }
        Ok(path.to_owned())
    }

    async fn gpg(&self, arguments: &[&str]) -> Result<Vec<u8>> {
        let mut command = self.command(&self.gpg)?;
        command.args([
            "--no-options",
            "--homedir",
            ".",
            "--batch",
            "--no-tty",
            "--disable-dirmngr",
            "--no-auto-key-retrieve",
            "--no-auto-key-import",
            "--no-auto-key-locate",
        ]);
        command.args(arguments);
        let output = run(command, None, OUTPUT_LIMIT).await?;
        if !output.status.success() {
            return Err(GitError::ProcessFailed);
        }
        Ok(output.stdout)
    }

    async fn public_fingerprints(&self) -> Result<Vec<String>> {
        let listing = self
            .gpg(&[
                "--with-colons",
                "--with-fingerprint",
                "--with-subkey-fingerprint",
                "--list-keys",
            ])
            .await?;
        let text = std::str::from_utf8(&listing).map_err(|_| GitError::InvalidInput)?;
        text.lines()
            .filter(|line| line.starts_with("fpr:"))
            .map(|line| {
                let value = line.split(':').nth(9).ok_or(GitError::InvalidInput)?;
                PublicFingerprint::parse(value).map_err(|_| GitError::OpenPgpProfileMismatch)?;
                Ok(value.to_owned())
            })
            .collect()
    }

    fn git_command(&self, control: &Path) -> Result<Command> {
        let mut command = self.command(&self.git)?;
        for (key, value) in [
            ("GIT_CONFIG_NOSYSTEM", "1"),
            ("GIT_ATTR_NOSYSTEM", "1"),
            ("GIT_NO_REPLACE_OBJECTS", "1"),
            ("GIT_NO_LAZY_FETCH", "1"),
            ("GIT_TERMINAL_PROMPT", "0"),
            ("GCM_INTERACTIVE", "Never"),
            ("GIT_ALLOW_PROTOCOL", ""),
            ("GIT_PAGER", ""),
            ("GIT_DEFAULT_HASH", "sha1"),
        ] {
            command.env(key, value);
        }
        command.env("GIT_CONFIG_GLOBAL", render(&control.join("empty-config"))?);
        command.env("GIT_CONFIG_SYSTEM", render(&control.join("empty-config"))?);
        command.env("GIT_EXEC_PATH", render(&control.join("empty"))?);
        command.arg("--no-pager");
        command.arg(format!(
            "--git-dir={}",
            render(&control.join("objects.git"))?
        ));
        command.arg("-c").arg(format!(
            "core.hooksPath={}",
            render(&control.join("empty"))?
        ));
        for setting in [
            "core.fsmonitor=false",
            "gc.auto=0",
            "maintenance.auto=false",
            "credential.helper=",
            "protocol.allow=never",
            "commit.gpgsign=false",
            "tag.gpgsign=false",
            "gpg.format=openpgp",
        ] {
            command.arg("-c").arg(setting);
        }
        command
            .arg("-c")
            .arg(format!("gpg.openpgp.program={}", render(&self.gpg.path)?));
        Ok(command)
    }

    pub(super) async fn sign_initial(
        &mut self,
        engine: &GitEngine,
        store: &ManagedStore,
        plan: &ValidatedSigningPlan,
        policy: &ResolvedPolicy,
        now: UtcSeconds,
    ) -> Result<CommitCandidate> {
        let unsigned_oid =
            Box::pin(engine.preflight_initial_entry(store, plan, policy, now)).await?;
        let transform = plan
            .resolve_transform(0, &plan.document().destination_anchor_oid)
            .map_err(|_| GitError::InvalidInput)?;
        let selector = self.signer.clone();
        let signed_oid = self.sign(store.path(), &transform, &selector).await?;
        Ok(CommitCandidate {
            unsigned_oid,
            signed_oid,
        })
    }

    pub(super) async fn sign(
        &mut self,
        control: &Path,
        transform: &ValidatedTransformDocument,
        selector: &str,
    ) -> Result<GitOid> {
        PublicFingerprint::parse(selector).map_err(|_| GitError::InvalidInput)?;
        let document = transform.document();
        // This helper signs only the independent synthetic fixture metadata.
        // It is not a configurable provider adapter.
        if document.parent_oids.len() != 1
            || document.output_author_b64.as_bytes()
                != b"Synthetic Author <author@example.invalid> 1700000000 +0000"
            || document.identity.name != "Synthetic Committer"
            || document.identity.email != "committer@example.invalid"
            || document.committer_time.as_u64() != 1700000000
            || document.committer_timezone != "+0000"
            || document.output_message_b64.len() > 4096
        {
            return Err(GitError::UnsupportedAdapter);
        }
        self.check_selected_home().await?;
        self.gpg.revalidate()?;
        let mut command = self.git_command(control)?;
        command.envs([
            ("GIT_AUTHOR_NAME", "Synthetic Author"),
            ("GIT_AUTHOR_EMAIL", "author@example.invalid"),
            ("GIT_AUTHOR_DATE", "@1700000000 +0000"),
            ("GIT_COMMITTER_NAME", "Synthetic Committer"),
            ("GIT_COMMITTER_EMAIL", "committer@example.invalid"),
            ("GIT_COMMITTER_DATE", "@1700000000 +0000"),
        ]);
        command.args([
            "commit-tree",
            document.tree_oid.hex(),
            "-p",
            document.parent_oids[0].hex(),
        ]);
        command.arg(format!("-S{selector}!")).args(["-F", "-"]);
        self.invocations += 1;
        let output = run(command, Some(document.output_message_b64.as_bytes()), 128).await?;
        if !output.status.success() {
            return Err(GitError::ProcessFailed);
        }
        let value = output
            .stdout
            .strip_suffix(b"\n")
            .ok_or(GitError::InvalidObject)?;
        GitOid::sha1(std::str::from_utf8(value).map_err(|_| GitError::InvalidObject)?)
            .map_err(|_| GitError::InvalidObject)
    }

    pub(super) async fn commit_bytes(&self, control: &Path, oid: &GitOid) -> Result<Vec<u8>> {
        let mut command = self.git_command(control)?;
        command.args(["cat-file", "commit", oid.hex()]);
        let output = run(command, None, OUTPUT_LIMIT).await?;
        if !output.status.success() {
            return Err(GitError::ProcessFailed);
        }
        Ok(output.stdout)
    }

    pub(super) async fn refs(&self, control: &Path) -> Result<Vec<u8>> {
        let mut command = self.git_command(control)?;
        command.args(["for-each-ref", "--format=%(objectname) %(refname)"]);
        let output = run(command, None, OUTPUT_LIMIT).await?;
        if !output.status.success() {
            return Err(GitError::ProcessFailed);
        }
        Ok(output.stdout)
    }

    fn stop_agent(&self) -> Result<()> {
        self.gpgconf.revalidate()?;
        let template = self.command(&self.gpgconf)?;
        let mut command = std::process::Command::new(&self.gpgconf.path);
        command.env_clear().current_dir(self.home());
        for (key, value) in template.as_std().get_envs() {
            if let Some(value) = value {
                command.env(key, value);
            }
        }
        command.args(["--homedir", ".", "--kill", "all"]);
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut guard = CleanupChild(command.spawn()?);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = guard.0.try_wait()? {
                return if status.success() {
                    Ok(())
                } else {
                    Err(GitError::ProcessFailed)
                };
            }
            if Instant::now() >= deadline {
                let _ = guard.0.kill();
                let reap_deadline = Instant::now() + Duration::from_secs(1);
                while Instant::now() < reap_deadline {
                    if guard.0.try_wait()?.is_some() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                return Err(GitError::Timeout);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    pub(super) fn close(mut self) -> Result<()> {
        self.stop_agent()?;
        self.home.take().ok_or(GitError::Io)?.close()?;
        Ok(())
    }
}

impl Drop for DisposableSigner {
    fn drop(&mut self) {
        // Fallible close is asserted by the normal test. On unwinding, make a
        // bounded best effort before TempDir removes the owned files. Abort or
        // power loss is not covered by Rust destructors.
        if self.home.is_some() {
            let _ = self.stop_agent();
        }
    }
}

struct CleanupChild(std::process::Child);

impl Drop for CleanupChild {
    fn drop(&mut self) {
        // Also terminate the cleanup command if polling its status fails.
        let _ = self.0.kill();
    }
}

struct Output {
    status: ExitStatus,
    stdout: Vec<u8>,
}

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

async fn read_bounded(mut reader: impl AsyncRead + Unpin, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut buffer = [0_u8; 8192];
    loop {
        let count = reader.read(&mut buffer).await?;
        if count == 0 {
            return Ok(bytes);
        }
        if count > limit.saturating_sub(bytes.len()) {
            return Err(GitError::OutputLimit);
        }
        bytes.extend_from_slice(&buffer[..count]);
    }
}

async fn run(mut command: Command, input: Option<&[u8]>, limit: usize) -> Result<Output> {
    command.stdin(if input.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut wrapped = CommandWrap::from(command);
    wrapped.wrap(KillOnDrop);
    #[cfg(unix)]
    wrapped.wrap(ProcessGroup::leader());
    #[cfg(windows)]
    wrapped.wrap(JobObject);
    let mut guard = ChildGuard {
        child: wrapped.spawn()?,
        armed: true,
    };
    let stdout = guard.child.stdout().take().ok_or(GitError::Io)?;
    let stderr = guard.child.stderr().take().ok_or(GitError::Io)?;
    let stdin = guard.child.stdin().take();
    let work = timeout(DEADLINE, async {
        tokio::try_join!(
            async {
                #[cfg(windows)]
                {
                    // JobObject is the outer wrapper and waits for every job
                    // member, including the agent that outlives a GPG command.
                    // Keep its ownership while awaiting the command leader,
                    // then terminate and reap the remaining owned processes.
                    let status = guard.child.inner_mut().wait().await?;
                    guard.child.start_kill()?;
                    guard.child.wait().await?;
                    Ok::<ExitStatus, GitError>(status)
                }
                #[cfg(not(windows))]
                {
                    guard.child.wait().await.map_err(GitError::from)
                }
            },
            read_bounded(stdout, limit),
            read_bounded(stderr, OUTPUT_LIMIT),
            async {
                if let Some(mut pipe) = stdin {
                    pipe.write_all(input.unwrap_or_default()).await?;
                    pipe.shutdown().await?;
                }
                Ok::<(), GitError>(())
            },
        )
    })
    .await;
    match work {
        Ok(Ok((status, stdout, _, ()))) => {
            guard.armed = false;
            Ok(Output { status, stdout })
        }
        failed => {
            let _ = guard.child.start_kill();
            let _ = timeout(Duration::from_secs(2), guard.child.wait()).await;
            Err(match failed {
                Ok(Err(error)) => error,
                Err(_) => GitError::Timeout,
                Ok(Ok(_)) => unreachable!(),
            })
        }
    }
}
