//! Isolated public-only OpenPGP verification, not a signing or authorization API.

use std::{
    fmt, fs,
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};

use gpgsign_config::{ResolvedPolicy, check_public_key_listing};
use gpgsign_domain::{ContentDigest, PublicFingerprint, UtcSeconds};
use sha2::{Digest, Sha256};
use tokio::{process::Command, sync::Semaphore, time::timeout};

use crate::{
    GitError, Result,
    openpgp_status::verified_status,
    paths::git_path,
    process::{TrustedExecutable, reject_path_indirection, run_bounded},
    public_packets::{detached_signature, public_export},
    store::{check_private_directory, create_private_file},
};

const MAX_PUBLIC_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_SIGNATURE_BYTES: usize = 64 * 1024;
const MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
const DEADLINE: Duration = Duration::from_secs(60);

const GPG_HOME_KEYS: &[&str] = &[
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "XDG_CONFIG_HOME",
    "GNUPGHOME",
    "TMPDIR",
    "TMP",
    "TEMP",
];
const GPG_ENVIRONMENT: &[(&str, &str)] = &[("LC_ALL", "C"), ("LANG", "C"), ("TZ", "UTC")];
const GPG_OPTIONS: &[&str] = &[
    "--no-options",
    "--homedir",
    ".",
    "--batch",
    "--no-tty",
    "--no-autostart",
    "--disable-dirmngr",
    "--no-auto-key-retrieve",
    "--no-auto-key-import",
    "--no-auto-key-locate",
    "--no-default-keyring",
    "--keyring",
    "public.gpg",
    "--trust-model",
    "always",
    "--no-auto-check-trustdb",
    "--weak-digest",
    "SHA1",
];
const GPG_LIST_OPTIONS: &[&str] = &[
    "--with-colons",
    "--with-fingerprint",
    "--with-subkey-fingerprint",
    "--list-keys",
];
const GPG_VERIFY_OPTIONS: &[&str] = &[
    "--status-fd",
    "1",
    "--verify",
    "signature.bin",
    "payload.bin",
];

fn hash(bytes: &[u8]) -> ContentDigest {
    ContentDigest::from_sha256(Sha256::digest(bytes).into())
}

/// An owner-approved exact binary public export, not key identity or custody.
/// No private key or general key import API is provided.
pub struct PublicKeyring {
    bytes: Vec<u8>,
    digest: ContentDigest,
}

impl PublicKeyring {
    pub fn from_export(bytes: &[u8], expected_digest: &ContentDigest) -> Result<Self> {
        if bytes.len() > MAX_PUBLIC_BYTES {
            return Err(GitError::BudgetExceeded);
        }
        public_export(bytes)?;
        let digest = hash(bytes);
        if &digest != expected_digest {
            return Err(GitError::OpenPgpProfileMismatch);
        }
        Ok(Self {
            bytes: bytes.to_vec(),
            digest,
        })
    }

    pub fn digest(&self) -> &ContentDigest {
        &self.digest
    }

    pub(crate) fn public_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl fmt::Debug for PublicKeyring {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PublicKeyring")
            .field("digest", &self.digest)
            .finish_non_exhaustive()
    }
}

/// Cryptographic verification of exact supplied bytes by the pinned executable.
/// Does not establish Git tree/parent/author invariants, independent approval,
/// physical registry identity, live trust or permission to dispatch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedDetached {
    primary: PublicFingerprint,
    signer: PublicFingerprint,
    created_at: UtcSeconds,
    payload: ContentDigest,
    signature: ContentDigest,
    keyring: ContentDigest,
    executable: ContentDigest,
}

impl VerifiedDetached {
    pub fn primary(&self) -> &PublicFingerprint {
        &self.primary
    }

    pub fn signer(&self) -> &PublicFingerprint {
        &self.signer
    }

    pub fn created_at(&self) -> UtcSeconds {
        self.created_at
    }

    pub fn payload_digest(&self) -> &ContentDigest {
        &self.payload
    }

    pub fn signature_digest(&self) -> &ContentDigest {
        &self.signature
    }

    pub fn keyring_digest(&self) -> &ContentDigest {
        &self.keyring
    }

    pub fn executable_digest(&self) -> &ContentDigest {
        &self.executable
    }
}

#[derive(Clone)]
pub struct OpenPgpVerifier {
    executable: TrustedExecutable,
    digest: ContentDigest,
    scratch: PathBuf,
    capacity: Arc<Semaphore>,
}

impl OpenPgpVerifier {
    /// The trusted host supplies the already approved binary digest and a
    /// private local application directory. Windows ACL and helper/DLL
    /// qualification are still external gates.
    pub fn new(
        executable: impl AsRef<Path>,
        expected_digest: &ContentDigest,
        scratch: impl AsRef<Path>,
    ) -> Result<Self> {
        let executable = TrustedExecutable::new(executable)?;
        if executable.sha256() != expected_digest.hex() {
            return Err(GitError::UntrustedExecutable);
        }
        let scratch = scratch.as_ref();
        git_path(scratch)?;
        reject_path_indirection(scratch)?;
        let scratch = fs::canonicalize(scratch)?;
        check_private_directory(&scratch)?;
        Ok(Self {
            executable,
            digest: expected_digest.clone(),
            scratch,
            capacity: Arc::new(Semaphore::new(1)),
        })
    }

    /// Run the public listing and detached binary signature verification in
    /// a fresh per-call home. No caller-provided command flags or filenames.
    /// The supplied time is a host freshness/lifetime input, not a GPG clock
    /// override. GnuPG also uses its actual clock.
    pub async fn verify(
        &self,
        resolved: &ResolvedPolicy,
        keyring: &PublicKeyring,
        payload: &[u8],
        signature: &[u8],
        now: UtcSeconds,
    ) -> Result<VerifiedDetached> {
        if payload.len() > MAX_PAYLOAD_BYTES || signature.len() > MAX_SIGNATURE_BYTES {
            return Err(GitError::BudgetExceeded);
        }
        detached_signature(signature)?;
        timeout(DEADLINE, async {
            let _permit = self.capacity.acquire().await.map_err(|_| GitError::Io)?;
            self.verify_inner(resolved, keyring, payload, signature, now)
                .await
        })
        .await
        .map_err(|_| GitError::Timeout)?
    }

    async fn verify_inner(
        &self,
        resolved: &ResolvedPolicy,
        keyring: &PublicKeyring,
        payload: &[u8],
        signature: &[u8],
        now: UtcSeconds,
    ) -> Result<VerifiedDetached> {
        let (directory, home) = self.fresh_home()?;
        let ring_path = home.join("public.gpg");
        let payload_path = home.join("payload.bin");
        let signature_path = home.join("signature.bin");
        create_private_file(&ring_path, &keyring.bytes)?;
        create_private_file(&payload_path, payload)?;
        create_private_file(&signature_path, signature)?;
        let expected = resolved.context().document()["signing_profile"]["value"]["fingerprint"]
            .as_str()
            .ok_or(GitError::OpenPgpProfileMismatch)?;
        let primary =
            PublicFingerprint::parse(expected).map_err(|_| GitError::OpenPgpProfileMismatch)?;
        let mut list = self.command(&home)?;
        list.args(GPG_LIST_OPTIONS).arg(primary.as_str());
        let output = run_bounded(list, None, MAX_PUBLIC_BYTES, 256 * 1024).await?;
        if !output.status.success() {
            return Err(GitError::OpenPgpProfileMismatch);
        }
        let matched = check_public_key_listing(resolved, &output.stdout, now)
            .map_err(|_| GitError::OpenPgpProfileMismatch)?;
        let mut verify = self.command(&home)?;
        // These filenames are fixed by the adapter and resolved in its
        // fresh, explicitly selected working directory.
        verify.args(GPG_VERIFY_OPTIONS);
        let output = run_bounded(verify, None, MAX_SIGNATURE_BYTES, 256 * 1024).await?;
        if !output.status.success() {
            return Err(GitError::OpenPgpSignatureRejected);
        }
        let created_at = verified_status(&output.stdout, matched.primary(), matched.signer(), now)?;
        // Recheck exact bytes in the private scratch directory, including the
        // inputs, before returning any evidence.
        for (path, expected) in [
            (&ring_path, keyring.bytes.as_slice()),
            (&payload_path, payload),
            (&signature_path, signature),
        ] {
            if fs::symlink_metadata(path)?.len() != expected.len() as u64
                || fs::read(path)? != expected
            {
                return Err(GitError::OpenPgpSignatureRejected);
            }
        }
        directory.close()?;
        Ok(VerifiedDetached {
            primary: matched.primary().clone(),
            signer: matched.signer().clone(),
            created_at,
            payload: hash(payload),
            signature: hash(signature),
            keyring: keyring.digest.clone(),
            executable: self.digest.clone(),
        })
    }

    fn fresh_home(&self) -> Result<(tempfile::TempDir, PathBuf)> {
        reject_path_indirection(&self.scratch)?;
        check_private_directory(&self.scratch)?;
        let mut builder = tempfile::Builder::new();
        builder.prefix("gpgsign-verify-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(fs::Permissions::from_mode(0o700));
        }
        let directory = builder.tempdir_in(&self.scratch)?;
        let home = fs::canonicalize(directory.path())?;
        check_private_directory(&home)?;
        Ok((directory, home))
    }

    // Query the actual admitted binary with the same isolated launch
    // profile. The version probe has a fresh empty home and no key access.
    pub(crate) async fn verification_artifact(
        &self,
    ) -> Result<crate::verification_evidence::ArtifactSnapshot> {
        timeout(DEADLINE, async {
            let _permit = self.capacity.acquire().await.map_err(|_| GitError::Io)?;
            let (directory, home) = self.fresh_home()?;
            let mut command = self.command(&home)?;
            command.arg("--version");
            let output = run_bounded(command, None, 16 * 1024, 256 * 1024).await?;
            if !output.status.success() {
                return Err(GitError::ProcessFailed);
            }
            let version = std::str::from_utf8(&output.stdout)
                .map_err(|_| GitError::ProcessFailed)?
                .lines()
                .next()
                .ok_or(GitError::ProcessFailed)?;
            if !version.starts_with("gpg (GnuPG) ")
                || version.len() > 128
                || version.chars().any(char::is_control)
            {
                return Err(GitError::ProcessFailed);
            }
            self.executable.revalidate()?;
            directory.close()?;
            let config = gpgsign_contracts::canonicalize(&serde_json::json!({
                "snapshot_version": 1,
                "adapter": "isolated-public-openpgp",
                "platform": std::env::consts::OS,
                "architecture": std::env::consts::ARCH,
                "environment_cleared": true,
                "fixed_environment": GPG_ENVIRONMENT,
                "home_environment_keys": GPG_HOME_KEYS,
                "working_directory_role": "fresh private verification home",
                "path_role": "admitted executable parent",
                "windows_systemroot_role": "host OS installation only",
                "options_file": "disabled",
                "fixed_options": GPG_OPTIONS,
                "list_options": GPG_LIST_OPTIONS,
                "list_argument_role": "exact selected primary fingerprint",
                "verify_options": GPG_VERIFY_OPTIONS,
                "verification_rules_version": 1,
            }))
            .map_err(|_| GitError::VerificationEvidenceMismatch)?;
            Ok(crate::verification_evidence::ArtifactSnapshot {
                version: version.to_owned(),
                digest: self.digest.clone(),
                config,
            })
        })
        .await
        .map_err(|_| GitError::Timeout)?
    }

    fn command(&self, home: &Path) -> Result<Command> {
        self.executable.revalidate()?;
        let home_arg = git_path(home)?;
        let mut command = Command::new(self.executable.path());
        command.env_clear().current_dir(home);
        #[cfg(windows)]
        if let Some(system_root) = std::env::var_os("SystemRoot") {
            command.env("SystemRoot", git_path(Path::new(&system_root))?);
        }
        let executable_dir = self
            .executable
            .path()
            .parent()
            .ok_or(GitError::UntrustedExecutable)?;
        command.env("PATH", git_path(executable_dir)?);
        for &key in GPG_HOME_KEYS {
            command.env(key, &home_arg);
        }
        for &(key, value) in GPG_ENVIRONMENT {
            command.env(key, value);
        }
        // A fixed dot and bare keyring filename avoid MSYS path conversion
        // and drive-colon interpretation in GnuPG.
        command.args(GPG_OPTIONS);
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        Ok(command)
    }
}
