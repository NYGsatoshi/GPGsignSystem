use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use gpgsign_contracts::ValidatedSigningPlan;
use gpgsign_domain::{GitObjectFormat, GitOid, HeadRef};
use gpgsign_git::{
    ExactRemoteHead, GitEngine, GitError, GitLimits, ManagedStore, TrustedGit,
    parse_exact_remote_head,
};
use serde_json::{Value, json};
use tempfile::TempDir;

fn git_path() -> PathBuf {
    if let Some(path) = std::env::var_os("GPGSIGN_TEST_GIT") {
        return fs::canonicalize(path).expect("explicit test Git executable");
    }
    let executable = if cfg!(windows) { "git.exe" } else { "git" };
    std::env::split_paths(&std::env::var_os("PATH").expect("test PATH"))
        .map(|directory| directory.join(executable))
        .find(|candidate| candidate.is_file())
        .map(|path| fs::canonicalize(path).expect("canonical test executable"))
        .expect("Git is required for read-engine integration tests")
}

struct Fixture {
    _directory: TempDir,
    control: PathBuf,
    git: PathBuf,
    engine: GitEngine,
    store: ManagedStore,
}

impl Fixture {
    async fn new(limits: GitLimits) -> Self {
        let directory = tempfile::tempdir().expect("private fixture directory");
        let git = git_path();
        let engine = GitEngine::new(TrustedGit::new(&git).unwrap(), limits).unwrap();
        // Keep the original ordinary fixture spelling for test-only Git argv/env.
        // The engine separately retains canonical OS paths for validation.
        let control = directory.path().join("cache");
        let store = engine.create_store(&control).await.unwrap();
        Self {
            _directory: directory,
            control,
            git,
            engine,
            store,
        }
    }

    /// Test-only fixture authoring. Production does not expose arbitrary Git commands.
    fn git(&self, arguments: &[&str], input: &[u8]) -> Vec<u8> {
        let mut command = Command::new(&self.git);
        command.env_clear().current_dir(self.store.path());
        #[cfg(windows)]
        command.env("SystemRoot", std::env::var_os("SystemRoot").unwrap());
        // Fixture commands are built-ins and launch the explicit executable.
        command.env("PATH", "");
        command.env("GIT_CONFIG_NOSYSTEM", "1");
        command.env("GIT_CONFIG_GLOBAL", self.control.join("empty-config"));
        command.env("GIT_CONFIG_SYSTEM", self.control.join("empty-config"));
        command.env("GIT_DEFAULT_HASH", "sha1");
        for (key, value) in [
            ("GIT_AUTHOR_NAME", "Synthetic Author"),
            ("GIT_AUTHOR_EMAIL", "author@example.invalid"),
            ("GIT_COMMITTER_NAME", "Synthetic Committer"),
            ("GIT_COMMITTER_EMAIL", "committer@example.invalid"),
            ("GIT_AUTHOR_DATE", "@1700000000 +0000"),
            ("GIT_COMMITTER_DATE", "@1700000000 +0000"),
        ] {
            command.env(key, value);
        }
        command.arg(format!(
            "--git-dir={}",
            self.control.join("objects.git").display()
        ));
        command.arg("-c").arg(format!(
            "core.hooksPath={}",
            self.control.join("empty").display()
        ));
        command.arg("-c").arg("commit.gpgsign=false");
        command
            .args(arguments)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "fixture Git failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    }

    fn oid(&self, arguments: &[&str], input: &[u8]) -> GitOid {
        GitOid::sha1(
            std::str::from_utf8(&self.git(arguments, input))
                .unwrap()
                .trim(),
        )
        .unwrap()
    }

    fn empty_tree(&self) -> GitOid {
        self.oid(&["mktree"], b"")
    }

    fn tree(&self, body: &[u8]) -> (GitOid, GitOid) {
        let blob = self.oid(&["hash-object", "-w", "--stdin"], body);
        let tree = self.oid(
            &["mktree"],
            format!("100644 blob {}\tfile.txt\n", blob.hex()).as_bytes(),
        );
        (tree, blob)
    }

    fn commit(&self, tree: &GitOid, parents: &[&GitOid], message: &[u8]) -> GitOid {
        let mut arguments = vec!["commit-tree", tree.hex(), "--no-gpg-sign", "-F", "-"];
        for parent in parents {
            arguments.extend(["-p", parent.hex()]);
        }
        self.oid(&arguments, message)
    }

    fn raw_commit(
        &self,
        tree: &GitOid,
        parent: Option<&GitOid>,
        extra: &[u8],
        message: &[u8],
    ) -> GitOid {
        let mut bytes = format!("tree {}\n", tree.hex()).into_bytes();
        if let Some(parent) = parent {
            bytes.extend_from_slice(format!("parent {}\n", parent.hex()).as_bytes());
        }
        bytes.extend_from_slice(b"author Synthetic Author <author@example.invalid> 1700000000 +0000\ncommitter Synthetic Committer <committer@example.invalid> 1700000000 +0000\n");
        bytes.extend_from_slice(extra);
        bytes.push(b'\n');
        bytes.extend_from_slice(message);
        self.oid(
            &[
                "hash-object",
                "-w",
                "--literally",
                "-t",
                "commit",
                "--stdin",
            ],
            &bytes,
        )
    }

    fn set_head(&self, oid: &GitOid) -> HeadRef {
        let reference = HeadRef::new("refs/heads/AgentFix/topic").unwrap();
        self.git(&["update-ref", reference.as_str(), oid.hex()], b"");
        reference
    }
}

#[tokio::test]
async fn isolated_sha1_store_has_exact_config_empty_hooks_and_exclusive_lock() {
    let fixture = Fixture::new(GitLimits::default()).await;
    assert_eq!(
        fixture.git(&["rev-parse", "--show-object-format=storage"], b""),
        b"sha1\n"
    );
    assert_eq!(
        fs::read_dir(fixture.store.path().join("empty"))
            .unwrap()
            .count(),
        0
    );
    assert!(
        fixture
            .engine
            .version(&fixture.store)
            .await
            .unwrap()
            .starts_with("git version ")
    );
    assert_eq!(
        fixture
            .engine
            .open_store(fixture.store.path())
            .await
            .unwrap_err(),
        GitError::StoreBusy
    );
    assert_eq!(
        fixture
            .engine
            .create_store(fixture.store.path())
            .await
            .unwrap_err(),
        GitError::StoreExists
    );
    let path = fixture.store.path().to_owned();
    drop(fixture.store);
    let reopened = fixture.engine.open_store(&path).await.unwrap();
    drop(reopened);
    fs::write(path.join("store.lock"), b"unexpected payload").unwrap();
    assert_eq!(
        fixture.engine.open_store(&path).await.unwrap_err(),
        GitError::InvalidStore
    );
}

#[tokio::test]
async fn raw_bytes_prefix_and_entire_observed_range_are_preserved() {
    let fixture = Fixture::new(GitLimits::default()).await;
    let (tree, _) = fixture.tree(b"unexecuted file bytes\n");
    let base = fixture.commit(&tree, &[], b"base\n");
    let first = fixture.raw_commit(&tree, Some(&base), b"", b"first\r\n\n\xff");
    let last = fixture.commit(&tree, &[&first], b"last\n");
    let reference = fixture.set_head(&last);
    assert_eq!(
        fixture
            .engine
            .resolve_head(&fixture.store, &reference)
            .await
            .unwrap(),
        last
    );
    let range = fixture
        .engine
        .inspect_range(&fixture.store, &base, &last, 1)
        .await
        .unwrap();
    assert_eq!(range.observed_head(), &last);
    assert_eq!(range.selected_head(), &first);
    assert_eq!(range.eligible().len(), 2);
    assert_eq!(range.selected().len(), 1);
    assert_eq!(range.selected()[0].message_bytes(), b"first\r\n\n\xff");
    assert_eq!(range.selected()[0].tree(), &tree);
    assert!(range.selected()[0].source_signature_bytes().is_none());
}

#[tokio::test]
async fn unselected_merge_and_full_range_budget_cannot_be_hidden_by_prefix() {
    let fixture = Fixture::new(GitLimits::default()).await;
    let tree = fixture.empty_tree();
    let base = fixture.commit(&tree, &[], b"base");
    let first = fixture.commit(&tree, &[&base], b"first");
    let second = fixture.commit(&tree, &[&first], b"second");
    let merge = fixture.commit(&tree, &[&second, &base], b"merge");
    assert_eq!(
        fixture
            .engine
            .inspect_range(&fixture.store, &base, &merge, 1)
            .await
            .unwrap_err(),
        GitError::HistoryNotLinear
    );
    let limits = GitLimits {
        max_commits: 1,
        ..GitLimits::default()
    };
    let engine = GitEngine::new(TrustedGit::new(&fixture.git).unwrap(), limits).unwrap();
    assert_eq!(
        engine
            .inspect_range(&fixture.store, &base, &second, 1)
            .await
            .unwrap_err(),
        GitError::BudgetExceeded
    );
}

#[tokio::test]
async fn missing_history_wrong_base_and_invalid_selection_are_rejected() {
    let fixture = Fixture::new(GitLimits::default()).await;
    let tree = fixture.empty_tree();
    let base = fixture.commit(&tree, &[], b"base");
    let unrelated = fixture.commit(&tree, &[], b"unrelated");
    let missing = GitOid::sha1(&"a".repeat(40)).unwrap();
    let bad = fixture.raw_commit(&tree, Some(&missing), b"", b"missing parent");
    assert_eq!(
        fixture
            .engine
            .inspect_range(&fixture.store, &base, &bad, 1)
            .await
            .unwrap_err(),
        GitError::MissingObject
    );
    assert_eq!(
        fixture
            .engine
            .inspect_range(&fixture.store, &base, &unrelated, 1)
            .await
            .unwrap_err(),
        GitError::BaseNotAncestor
    );
    assert_eq!(
        fixture
            .engine
            .inspect_range(&fixture.store, &base, &base, 1)
            .await
            .unwrap_err(),
        GitError::NoChanges
    );
    assert_eq!(
        fixture
            .engine
            .inspect_range(&fixture.store, &base, &bad, 0)
            .await
            .unwrap_err(),
        GitError::InvalidSelection
    );
    let sha256 = GitOid::sha256(&"b".repeat(64)).unwrap();
    assert_eq!(
        fixture
            .engine
            .read_commit(&fixture.store, &sha256)
            .await
            .unwrap_err(),
        GitError::UnsupportedObjectFormat
    );
}

#[tokio::test]
async fn source_signature_is_data_and_unknown_headers_are_not_normalized() {
    let fixture = Fixture::new(GitLimits::default()).await;
    let tree = fixture.empty_tree();
    let signed = fixture.raw_commit(&tree, None,
        b"gpgsig -----BEGIN PGP SIGNATURE-----\n synthetic-unverified-data\n -----END PGP SIGNATURE-----\n", b"message");
    let commit = fixture
        .engine
        .read_commit(&fixture.store, &signed)
        .await
        .unwrap();
    assert_eq!(
        commit.source_signature_bytes().unwrap(),
        b"-----BEGIN PGP SIGNATURE-----\nsynthetic-unverified-data\n-----END PGP SIGNATURE-----"
    );
    let encoding = fixture.raw_commit(&tree, None, b"encoding ISO-8859-1\n", b"message");
    assert_eq!(
        fixture
            .engine
            .read_commit(&fixture.store, &encoding)
            .await
            .unwrap_err(),
        GitError::InvalidObject
    );
}

#[tokio::test]
async fn snapshot_pins_observed_object_without_moving_source_ref() {
    let fixture = Fixture::new(GitLimits::default()).await;
    let tree = fixture.empty_tree();
    let first = fixture.commit(&tree, &[], b"first");
    let second = fixture.commit(&tree, &[&first], b"second");
    let reference = fixture.set_head(&first);
    let snapshot = fixture
        .engine
        .capture_snapshot(&fixture.store, &reference)
        .await
        .unwrap();
    assert_eq!(snapshot.head(), &first);
    assert_eq!(
        fixture
            .engine
            .resolve_head(&fixture.store, &reference)
            .await
            .unwrap(),
        first
    );
    fixture.set_head(&second);
    assert_eq!(
        fixture.git(&["rev-parse", snapshot.private_ref()], b""),
        format!("{}\n", first.hex()).as_bytes()
    );
    assert_eq!(snapshot.source_ref(), &reference);
}

#[tokio::test]
async fn advertised_snapshot_rejects_stale_or_missing_observations_without_creating_refs() {
    let fixture = Fixture::new(GitLimits::default()).await;
    let tree = fixture.empty_tree();
    let first = fixture.commit(&tree, &[], b"first");
    let second = fixture.commit(&tree, &[&first], b"second");
    let reference = fixture.set_head(&first);
    let observed = |oid: &GitOid| {
        parse_exact_remote_head(
            format!("{}\t{}\n", oid.hex(), reference.as_str()).as_bytes(),
            Some(0),
            GitObjectFormat::Sha1,
            &reference,
        )
        .unwrap()
    };
    let initial = observed(&first);
    fixture.set_head(&second);
    let before = fixture.git(&["for-each-ref", "--format=%(refname) %(objectname)"], b"");
    assert_eq!(
        fixture
            .engine
            .capture_advertised_snapshot(&fixture.store, &initial)
            .await
            .unwrap_err(),
        GitError::SourceChanged
    );
    let missing = parse_exact_remote_head(b"", Some(2), GitObjectFormat::Sha1, &reference).unwrap();
    assert_eq!(
        fixture
            .engine
            .capture_advertised_snapshot(&fixture.store, &missing)
            .await
            .unwrap_err(),
        GitError::MissingRef
    );
    assert_eq!(
        fixture.git(&["for-each-ref", "--format=%(refname) %(objectname)"], b""),
        before
    );

    let latest = observed(&second);
    let retained = fixture
        .engine
        .capture_advertised_snapshot(&fixture.store, &latest)
        .await
        .unwrap();
    assert_eq!(retained.source_ref(), &reference);
    assert_eq!(retained.head(), &second);
    assert_eq!(
        fixture.git(&["rev-parse", retained.private_ref()], b""),
        format!("{}\n", second.hex()).as_bytes()
    );
    assert_eq!(
        fixture
            .engine
            .resolve_head(&fixture.store, &reference)
            .await
            .unwrap(),
        second
    );

    // A previously successful observation is not authority to retain a
    // subsequently changed local tip or overwrite an earlier pin.
    fixture.set_head(&first);
    let before = fixture.git(&["for-each-ref", "--format=%(refname) %(objectname)"], b"");
    assert_eq!(
        fixture
            .engine
            .capture_advertised_snapshot(&fixture.store, &latest)
            .await
            .unwrap_err(),
        GitError::SourceChanged
    );
    assert_eq!(
        fixture.git(&["for-each-ref", "--format=%(refname) %(objectname)"], b""),
        before
    );
    assert_eq!(
        fixture.git(&["rev-parse", retained.private_ref()], b""),
        format!("{}\n", second.hex()).as_bytes()
    );
}

#[tokio::test]
async fn retained_snapshot_range_checks_pin_without_substituting_live_head() {
    let fixture = Fixture::new(GitLimits::default()).await;
    let tree = fixture.empty_tree();
    let base = fixture.commit(&tree, &[], b"base");
    let selected = fixture.commit(&tree, &[&base], b"selected");
    let observed = fixture.commit(&tree, &[&selected], b"observed suffix");
    let appended = fixture.commit(&tree, &[&observed], b"later work");
    let reference = fixture.set_head(&observed);
    let snapshot = fixture
        .engine
        .capture_snapshot(&fixture.store, &reference)
        .await
        .unwrap();

    fixture.set_head(&appended);
    let before = fixture.git(&["for-each-ref", "--format=%(refname) %(objectname)"], b"");
    let range = fixture
        .engine
        .inspect_snapshot_range(&fixture.store, &snapshot, &base, 1)
        .await
        .unwrap();
    assert_eq!(range.selected_head(), &selected);
    assert_eq!(range.observed_head(), &observed);
    assert_eq!(range.eligible().len(), 2);
    assert_eq!(range.eligible()[1].oid(), &observed);
    assert_eq!(
        fixture.git(&["for-each-ref", "--format=%(refname) %(objectname)"], b""),
        before
    );

    // The objects still exist and the branch still has valid history, but
    // neither is a substitute for the exact retained observation.
    fixture.git(
        &[
            "update-ref",
            snapshot.private_ref(),
            appended.hex(),
            observed.hex(),
        ],
        b"",
    );
    let before = fixture.git(&["for-each-ref", "--format=%(refname) %(objectname)"], b"");
    assert_eq!(
        fixture
            .engine
            .inspect_snapshot_range(&fixture.store, &snapshot, &base, 1)
            .await
            .unwrap_err(),
        GitError::VerificationEvidenceMismatch
    );
    assert_eq!(
        fixture.git(&["for-each-ref", "--format=%(refname) %(objectname)"], b""),
        before
    );
    fixture.git(
        &["update-ref", "-d", snapshot.private_ref(), appended.hex()],
        b"",
    );
    let before = fixture.git(&["for-each-ref", "--format=%(refname) %(objectname)"], b"");
    assert_eq!(
        fixture
            .engine
            .inspect_snapshot_range(&fixture.store, &snapshot, &base, 1)
            .await
            .unwrap_err(),
        GitError::MissingRef
    );
    assert_eq!(
        fixture.git(&["for-each-ref", "--format=%(refname) %(objectname)"], b""),
        before
    );
}

#[tokio::test]
async fn retained_snapshot_range_rejects_invalid_unselected_suffix() {
    let fixture = Fixture::new(GitLimits::default()).await;
    let tree = fixture.empty_tree();
    let base = fixture.commit(&tree, &[], b"base");
    let first = fixture.commit(&tree, &[&base], b"first");
    let side = fixture.commit(&tree, &[&base], b"side");
    let merged = fixture.commit(&tree, &[&first, &side], b"merge");
    let reference = fixture.set_head(&merged);
    // Capture validates the tip object and tree, but not complete ancestry.
    let snapshot = fixture
        .engine
        .capture_snapshot(&fixture.store, &reference)
        .await
        .unwrap();
    let before = fixture.git(&["for-each-ref", "--format=%(refname) %(objectname)"], b"");
    assert_eq!(
        fixture
            .engine
            .inspect_snapshot_range(&fixture.store, &snapshot, &base, 1)
            .await
            .unwrap_err(),
        GitError::HistoryNotLinear
    );
    assert_eq!(
        fixture.git(&["for-each-ref", "--format=%(refname) %(objectname)"], b""),
        before
    );
}

#[tokio::test]
async fn symbolic_heads_are_rejected_even_when_the_target_is_valid() {
    let fixture = Fixture::new(GitLimits::default()).await;
    let tree = fixture.empty_tree();
    let commit = fixture.commit(&tree, &[], b"first");
    let reference = fixture.set_head(&commit);
    fixture.git(
        &[
            "symbolic-ref",
            "refs/heads/AgentFix/alias",
            reference.as_str(),
        ],
        b"",
    );
    assert_eq!(
        fixture
            .engine
            .resolve_head(&fixture.store, &reference)
            .await
            .unwrap_err(),
        GitError::SymbolicRef
    );
}

#[tokio::test]
async fn dangling_symbolic_broken_and_packed_replacement_refs_are_not_hidden_by_git() {
    for (contents, expected) in [
        (
            b"ref: refs/heads/missing\n".as_slice(),
            GitError::SymbolicRef,
        ),
        (b"not-an-object-id\n".as_slice(), GitError::InvalidRef),
    ] {
        let fixture = Fixture::new(GitLimits::default()).await;
        fs::write(fixture.store.git_dir().join("refs/heads/broken"), contents).unwrap();
        assert_eq!(
            fixture.engine.list_heads(&fixture.store).await.unwrap_err(),
            expected
        );
    }
    let fixture = Fixture::new(GitLimits::default()).await;
    let tree = fixture.empty_tree();
    let commit = fixture.commit(&tree, &[], b"synthetic");
    fs::write(
        fixture.store.git_dir().join("packed-refs"),
        format!(
            "# pack-refs with: sorted\n{} refs/replace/{}\n",
            commit.hex(),
            commit.hex()
        ),
    )
    .unwrap();
    assert_eq!(
        fixture
            .engine
            .read_commit(&fixture.store, &commit)
            .await
            .unwrap_err(),
        GitError::ForbiddenRepositoryState
    );
}

#[tokio::test]
async fn empty_reference_directories_count_against_the_filesystem_budget() {
    let fixture = Fixture::new(GitLimits::default()).await;
    for index in 0..32 {
        fs::create_dir(
            fixture
                .store
                .git_dir()
                .join(format!("refs/heads/empty-{index}")),
        )
        .unwrap();
    }
    let limits = GitLimits {
        max_store_entries: 24,
        ..GitLimits::default()
    };
    let engine = GitEngine::new(TrustedGit::new(&fixture.git).unwrap(), limits).unwrap();
    assert_eq!(
        engine.list_heads(&fixture.store).await.unwrap_err(),
        GitError::BudgetExceeded
    );
}

#[tokio::test]
async fn configuration_includes_and_executable_hook_entries_are_rejected() {
    let fixture = Fixture::new(GitLimits::default()).await;
    let config = fixture.store.git_dir().join("config");
    let original = fs::read(&config).unwrap();
    let mut changed = original.clone();
    changed.extend_from_slice(b"[include]\npath = ../../untrusted\n");
    fs::write(&config, changed).unwrap();
    assert_eq!(
        fixture.engine.list_heads(&fixture.store).await.unwrap_err(),
        GitError::InvalidConfig
    );
    fs::write(config, original).unwrap();
    fs::write(
        fixture.store.path().join("empty/pre-commit"),
        b"must never execute",
    )
    .unwrap();
    assert_eq!(
        fixture.engine.list_heads(&fixture.store).await.unwrap_err(),
        GitError::ForbiddenRepositoryState
    );
}

#[tokio::test]
async fn graph_indirection_shallow_and_promisor_markers_are_rejected() {
    for relative in [
        "objects/info/alternates",
        "objects/info/http-alternates",
        "info/grafts",
        "shallow",
        "config.worktree",
        "commondir",
        "objects/pack/pack-1111111111111111111111111111111111111111.promisor",
    ] {
        let fixture = Fixture::new(GitLimits::default()).await;
        let path = fixture.store.git_dir().join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"untrusted").unwrap();
        assert_eq!(
            fixture.engine.list_heads(&fixture.store).await.unwrap_err(),
            GitError::ForbiddenRepositoryState,
            "{relative}"
        );
    }
    let fixture = Fixture::new(GitLimits::default()).await;
    fs::create_dir(fixture.store.git_dir().join("refs/replace")).unwrap();
    assert_eq!(
        fixture.engine.list_heads(&fixture.store).await.unwrap_err(),
        GitError::ForbiddenRepositoryState
    );
}

#[tokio::test]
async fn blob_size_message_size_and_ref_count_are_bounded() {
    let limits = GitLimits {
        max_blob_bytes: 1,
        max_message_bytes: 2,
        max_refs: 1,
        ..GitLimits::default()
    };
    let fixture = Fixture::new(limits).await;
    let (tree, _) = fixture.tree(b"too long");
    let commit = fixture.commit(&tree, &[], b"ok");
    assert_eq!(
        fixture
            .engine
            .read_commit(&fixture.store, &commit)
            .await
            .unwrap_err(),
        GitError::BudgetExceeded
    );
    let empty = fixture.empty_tree();
    let long_message = fixture.commit(&empty, &[], b"long message");
    assert_eq!(
        fixture
            .engine
            .read_commit(&fixture.store, &long_message)
            .await
            .unwrap_err(),
        GitError::BudgetExceeded
    );
    fixture.set_head(&commit);
    fixture.git(
        &["update-ref", "refs/heads/AgentFix/other", commit.hex()],
        b"",
    );
    assert_eq!(
        fixture.engine.list_heads(&fixture.store).await.unwrap_err(),
        GitError::BudgetExceeded
    );
}

#[tokio::test]
async fn missing_tree_blob_is_rejected_but_gitlink_is_an_opaque_external_reference() {
    let fixture = Fixture::new(GitLimits::default()).await;
    let missing = "d".repeat(40);
    let tree = fixture.oid(
        &["mktree", "--missing"],
        format!("100644 blob {missing}\tmissing\n").as_bytes(),
    );
    let commit = fixture.commit(&tree, &[], b"missing blob");
    assert_eq!(
        fixture
            .engine
            .read_commit(&fixture.store, &commit)
            .await
            .unwrap_err(),
        GitError::MissingObject
    );
    let tree = fixture.oid(
        &["mktree", "--missing"],
        format!("160000 commit {missing}\tsubmodule\n").as_bytes(),
    );
    let commit = fixture.commit(&tree, &[], b"opaque gitlink");
    fixture
        .engine
        .read_commit(&fixture.store, &commit)
        .await
        .unwrap();
}

#[tokio::test]
async fn object_content_stored_under_the_wrong_oid_is_rejected() {
    let fixture = Fixture::new(GitLimits::default()).await;
    let (tree, first) = fixture.tree(b"first");
    let (_, second) = fixture.tree(b"different");
    let commit = fixture.commit(&tree, &[], b"commit");
    let object_path = |oid: &GitOid| {
        fixture
            .store
            .git_dir()
            .join("objects")
            .join(&oid.hex()[..2])
            .join(&oid.hex()[2..])
    };
    let target = object_path(&first);
    // Git makes loose objects read-only; reuse private temporary-file permissions.
    let writable = tempfile::tempfile_in(fixture._directory.path()).unwrap();
    fs::set_permissions(&target, writable.metadata().unwrap().permissions()).unwrap();
    fs::write(&target, fs::read(object_path(&second)).unwrap()).unwrap();
    assert_eq!(
        fixture
            .engine
            .read_commit(&fixture.store, &commit)
            .await
            .unwrap_err(),
        GitError::InvalidObject
    );
}

#[cfg(unix)]
#[tokio::test]
async fn symlinked_objects_are_rejected() {
    use std::os::unix::fs::symlink;
    let fixture = Fixture::new(GitLimits::default()).await;
    let (tree, first) = fixture.tree(b"first");
    let (_, second) = fixture.tree(b"different");
    let commit = fixture.commit(&tree, &[], b"commit");
    let object_path = |oid: &GitOid| {
        fixture
            .store
            .git_dir()
            .join("objects")
            .join(&oid.hex()[..2])
            .join(&oid.hex()[2..])
    };
    let target = object_path(&first);
    fs::remove_file(&target).unwrap();
    symlink(object_path(&second), target).unwrap();
    assert_eq!(
        fixture
            .engine
            .read_commit(&fixture.store, &commit)
            .await
            .unwrap_err(),
        GitError::Permission
    );
}

#[test]
fn executable_profile_requires_an_absolute_file_and_validated_limits() {
    assert_eq!(
        TrustedGit::new(Path::new("git")).unwrap_err(),
        GitError::UntrustedExecutable
    );
    assert_eq!(
        TrustedGit::new(std::env::temp_dir()).unwrap_err(),
        GitError::UntrustedExecutable
    );
    let profile = TrustedGit::new(git_path()).unwrap();
    assert_eq!(profile.sha256().len(), 64);
    assert!(profile.path().is_absolute());
    let invalid = GitLimits {
        max_commits: 257,
        ..GitLimits::default()
    };
    assert!(matches!(
        GitEngine::new(profile, invalid),
        Err(GitError::InvalidInput)
    ));
}

#[tokio::test]
async fn recovery_refs_require_exact_names_targets_and_direct_storage() {
    let fixture = Fixture::new(GitLimits::default()).await;
    let tree = fixture.empty_tree();
    let first = fixture.commit(&tree, &[], b"base\n");
    let second = fixture.commit(&tree, &[&first], b"child\n");
    let prefix = "refs/gpgsignsystem/recovery/00000000-0000-4000-8000-000000000009";
    let reference = format!("{prefix}/base/{}", first.hex());

    fixture.git(&["update-ref", &reference, first.hex()], b"");
    assert!(
        fixture
            .engine
            .list_heads(&fixture.store)
            .await
            .unwrap()
            .is_empty()
    );
    fixture.git(&["pack-refs", "--all"], b"");
    assert!(
        fixture
            .engine
            .list_heads(&fixture.store)
            .await
            .unwrap()
            .is_empty()
    );

    // A correct packed ref must not hide a conflicting loose ref.
    fixture.git(&["update-ref", &reference, second.hex()], b"");
    assert_eq!(
        fixture.engine.list_heads(&fixture.store).await.unwrap_err(),
        GitError::RecoveryPinMismatch
    );
    fixture.git(&["update-ref", "-d", &reference], b"");

    let unknown_purpose = format!("{prefix}/other/{}", first.hex());
    fixture.git(&["update-ref", &unknown_purpose, first.hex()], b"");
    assert_eq!(
        fixture.engine.list_heads(&fixture.store).await.unwrap_err(),
        GitError::InvalidRef
    );
    fixture.git(&["update-ref", "-d", &unknown_purpose], b"");

    let malformed = format!(
        "refs/gpgsignsystem/recovery/not-a-plan/base/{}",
        first.hex()
    );
    fixture.git(&["update-ref", &malformed, first.hex()], b"");
    assert_eq!(
        fixture.engine.list_heads(&fixture.store).await.unwrap_err(),
        GitError::InvalidRef
    );
    fixture.git(&["update-ref", "-d", &malformed], b"");

    let head = fixture.set_head(&first);
    fixture.git(&["symbolic-ref", &reference, head.as_str()], b"");
    assert_eq!(
        fixture.engine.list_heads(&fixture.store).await.unwrap_err(),
        GitError::SymbolicRef
    );
}

fn growth_plan(
    base: &GitOid,
    selected: &GitOid,
    prior: &GitOid,
    tree: &GitOid,
) -> ValidatedSigningPlan {
    let mut value: Value = serde_json::from_slice(include_bytes!(
        "../../../contracts/fixtures/plan-prefix-v1.json"
    ))
    .unwrap();
    for field in ["base_oid", "source_anchor_oid", "destination_anchor_oid"] {
        value[field] = json!(base);
    }
    value["destination"]["expected"] = json!({"kind":"absent"});
    value["source"]["credential_profile_id"] = Value::Null;
    value["destination"]["credential_profile_id"] = Value::Null;
    value["observed_source_head_oid"] = json!(prior);
    value["selected_source_head_oid"] = json!(selected);
    value["eligible_source_oids"] = json!([selected, prior]);
    let entry = &mut value["commits"][0];
    entry["source_oid"] = json!(selected);
    entry["source_parent_oid"] = json!(base);
    entry["tree_oid"] = json!(tree);
    let author = STANDARD.encode(b"Synthetic Author <author@example.invalid> 1700000000 +0000");
    let message = STANDARD.encode(b"selected\n");
    entry["source_author_b64"] = json!(author);
    entry["output_author_b64"] = json!(author);
    entry["source_message_b64"] = json!(message);
    entry["output_message_b64"] = json!(message);
    ValidatedSigningPlan::from_value(value).unwrap()
}

fn growth_advertisement(plan: &ValidatedSigningPlan, latest: Option<&GitOid>) -> ExactRemoteHead {
    let reference = &plan.document().source.head_ref;
    match latest {
        Some(oid) => parse_exact_remote_head(
            format!("{}\t{}\n", oid.hex(), reference.as_str()).as_bytes(),
            Some(0),
            GitObjectFormat::Sha1,
            reference,
        )
        .unwrap(),
        None => parse_exact_remote_head(b"", Some(2), GitObjectFormat::Sha1, reference).unwrap(),
    }
}

#[tokio::test]
async fn plan_source_growth_preserves_the_full_original_observation() {
    let fixture = Fixture::new(GitLimits::default()).await;
    let tree = fixture.empty_tree();
    let base = fixture.commit(&tree, &[], b"base");
    let selected = fixture.raw_commit(&tree, Some(&base), b"", b"selected\n");
    let prior = fixture.commit(&tree, &[&selected], b"original unselected suffix");
    let first = fixture.commit(&tree, &[&prior], b"appended one");
    let latest = fixture.commit(&tree, &[&first], b"appended two");
    let plan = growth_plan(&base, &selected, &prior, &tree);
    fixture.set_head(&latest);
    let refs = fixture.git(&["for-each-ref", "--format=%(refname) %(objectname)"], b"");

    let unchanged = fixture
        .engine
        .inspect_plan_source_growth(
            &fixture.store,
            &plan,
            &growth_advertisement(&plan, Some(&prior)),
        )
        .await
        .unwrap();
    assert!(unchanged.appended().is_empty());
    assert_eq!(unchanged.latest_observed_head(), &prior);

    let grown = fixture
        .engine
        .inspect_plan_source_growth(
            &fixture.store,
            &plan,
            &growth_advertisement(&plan, Some(&latest)),
        )
        .await
        .unwrap();
    assert_eq!(grown.plan_digest(), plan.digest());
    assert_eq!(grown.selected_head(), &selected);
    assert_eq!(grown.prior_observed_head(), &prior);
    assert_eq!(grown.latest_observed_head(), &latest);
    assert_eq!(grown.appended(), &[first, latest]);
    assert_eq!(plan.document().eligible_source_oids.len(), 2);
    assert_eq!(plan.document().commits.len(), 1);
    assert_eq!(
        fixture.git(&["for-each-ref", "--format=%(refname) %(objectname)"], b""),
        refs
    );
}

#[tokio::test]
async fn plan_source_growth_rejects_rollback_rewritten_suffix_and_unverified_objects() {
    let fixture = Fixture::new(GitLimits::default()).await;
    let tree = fixture.empty_tree();
    let base = fixture.commit(&tree, &[], b"base");
    let selected = fixture.raw_commit(&tree, Some(&base), b"", b"selected\n");
    let prior = fixture.commit(&tree, &[&selected], b"prior suffix");
    let latest = fixture.commit(&tree, &[&prior], b"append");
    let replaced_suffix = fixture.commit(&tree, &[&selected], b"rewritten suffix");
    let merge = fixture.commit(&tree, &[&latest, &replaced_suffix], b"merge");
    let missing = GitOid::sha1(&"a".repeat(40)).unwrap();
    let missing_tree = fixture.raw_commit(&missing, Some(&prior), b"", b"bad tree");
    let plan = growth_plan(&base, &selected, &prior, &tree);

    for (oid, expected) in [
        (&selected, GitError::SourceChanged),
        (&replaced_suffix, GitError::SourceChanged),
        (&merge, GitError::HistoryNotLinear),
        (&missing, GitError::MissingObject),
        (&missing_tree, GitError::MissingObject),
    ] {
        assert_eq!(
            fixture
                .engine
                .inspect_plan_source_growth(
                    &fixture.store,
                    &plan,
                    &growth_advertisement(&plan, Some(oid)),
                )
                .await
                .unwrap_err(),
            expected
        );
    }
    assert_eq!(
        fixture
            .engine
            .inspect_plan_source_growth(&fixture.store, &plan, &growth_advertisement(&plan, None),)
            .await
            .unwrap_err(),
        GitError::MissingRef
    );
    let wrong_ref = parse_exact_remote_head(
        b"",
        Some(2),
        GitObjectFormat::Sha1,
        &HeadRef::new("refs/heads/other").unwrap(),
    )
    .unwrap();
    assert_eq!(
        fixture
            .engine
            .inspect_plan_source_growth(&fixture.store, &plan, &wrong_ref)
            .await
            .unwrap_err(),
        GitError::InvalidRef
    );

    let limits = GitLimits {
        max_commits: 2,
        ..GitLimits::default()
    };
    let engine = GitEngine::new(TrustedGit::new(&fixture.git).unwrap(), limits).unwrap();
    assert_eq!(
        engine
            .inspect_plan_source_growth(
                &fixture.store,
                &plan,
                &growth_advertisement(&plan, Some(&latest)),
            )
            .await
            .unwrap_err(),
        GitError::BudgetExceeded
    );

    let mut changed: Value = serde_json::from_slice(plan.canonical_bytes()).unwrap();
    let wrong_message = STANDARD.encode(b"not the source message");
    changed["commits"][0]["source_message_b64"] = json!(wrong_message);
    changed["commits"][0]["output_message_b64"] = json!(wrong_message);
    let changed = ValidatedSigningPlan::from_value(changed).unwrap();
    assert_eq!(
        fixture
            .engine
            .inspect_plan_source_growth(
                &fixture.store,
                &changed,
                &growth_advertisement(&changed, Some(&latest)),
            )
            .await
            .unwrap_err(),
        GitError::CommitMetadataMismatch
    );
}
