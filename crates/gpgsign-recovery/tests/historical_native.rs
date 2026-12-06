//! End-to-end public-only revalidation after a checked SQLite reopen.
use std::{
    fs,
    time::{SystemTime, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use gpgsign_config::{
    ResolvedPolicy, ValidatedConfiguration, ValidatedResolutionContext, resolve_policy,
};
use gpgsign_contracts::ValidatedSigningPlan;
use gpgsign_domain::{ContentDigest, UtcSeconds, UuidId};
use gpgsign_git::{
    CommitCandidate, GitEngine, GitError, GitLimits, HistoricalKeyAssessment,
    HistoricalKeyDisposition, OpenPgpVerifier, PlanVerificationRequest, PublicKeyring,
    RecoveryPurpose, TrustedGit,
};
use gpgsign_recovery::{
    HistoricalPublicKey, PinOwnershipError, PinOwnershipRequest, inspect_pin_ownership,
    retain_and_record_keyed_history, reverify_and_retain_keyed_staged_history,
    reverify_and_retain_staged_history, reverify_keyed_staged_history,
    reverify_persisted_initial_mapping, reverify_persisted_mapping_history,
    reverify_recorded_keyed_history, reverify_retained_keyed_staged_history,
    reverify_retained_staged_history, reverify_staged_history, verify_and_record_initial_mapping,
    verify_and_record_mapping_continuation,
};
use gpgsign_state::{
    ErrorCode, MappingCandidate, MappingCheckpoint, MappingReplayHistory, PreparedMappingStore,
    StagedVerificationBatch, StateStore, TransactionCheckpoint,
};
use serde_json::{Value, json};

fn policy_inputs(
    fixture: &Value,
    edit: impl FnOnce(&mut Value),
) -> (ValidatedConfiguration, ValidatedResolutionContext) {
    let mut value: Value = serde_json::from_slice(include_bytes!(
        "../../gpgsign-config/tests/fixtures/policy-resolution-config-v1.json"
    ))
    .unwrap();
    value["signingProfiles"][0]["fingerprint"] = fixture["primary"].clone();
    value["signingProfiles"][0]["signingSubkeyFingerprint"] = fixture["signer"].clone();
    edit(&mut value);
    let config = ValidatedConfiguration::from_json(&serde_json::to_vec(&value).unwrap()).unwrap();
    let document = config.document();
    let repository = &document["repositories"][0];
    let mut context: Value = serde_json::from_slice(include_bytes!(
        "../../gpgsign-config/tests/fixtures/policy-resolution-context-v1.json"
    ))
    .unwrap();
    context["configuration_digest"] = json!(config.digest());
    context["scopes"]["global"]["value"] = document["global"].clone();
    context["scopes"]["repository"]["value"] = repository.clone();
    context["source_endpoint"]["value"] = repository["source"].clone();
    context["destination_endpoint"]["value"] = repository["destination"].clone();
    context["signing_profile"]["value"] = document["signingProfiles"][0].clone();
    context["identity_profile"]["value"] = document["identityProfiles"][0].clone();
    let context =
        ValidatedResolutionContext::from_json(&serde_json::to_vec(&context).unwrap()).unwrap();
    (config, context)
}

fn digest(fixture: &Value, name: &str) -> ContentDigest {
    ContentDigest::parse(fixture[name].as_str().unwrap()).unwrap()
}

fn decode_field(value: &Value, key: &str) -> Vec<u8> {
    STANDARD.decode(value[key].as_str().unwrap()).unwrap()
}

fn fixture_git() -> std::path::PathBuf {
    let executable = if cfg!(windows) { "git.exe" } else { "git" };
    std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .map(|directory| directory.join(executable))
        .find(|candidate| candidate.is_file())
        .map(|path| fs::canonicalize(path).unwrap())
        .expect("Git is required for signed-commit integration")
}

fn write_object(
    git: &std::path::Path,
    control: &std::path::Path,
    kind: &str,
    bytes: &[u8],
) -> gpgsign_domain::GitOid {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let mut command = Command::new(git);
    command.env_clear().current_dir(control);
    #[cfg(windows)]
    command.env("SystemRoot", std::env::var_os("SystemRoot").unwrap());
    command.env("PATH", "");
    command.env("GIT_CONFIG_NOSYSTEM", "1");
    command.env("GIT_CONFIG_GLOBAL", control.join("empty-config"));
    command.env("GIT_CONFIG_SYSTEM", control.join("empty-config"));
    command.env("GIT_DEFAULT_HASH", "sha1");
    command
        .arg(format!(
            "--git-dir={}",
            control.join("objects.git").display()
        ))
        .args(["hash-object", "-w", "-t", kind, "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    child.stdin.take().unwrap().write_all(bytes).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "synthetic Git fixture write failed"
    );
    gpgsign_domain::GitOid::sha1(std::str::from_utf8(&output.stdout).unwrap().trim()).unwrap()
}

// Test-only commands against the disposable fixture, never product GC.
fn fixture_command(
    git: &std::path::Path,
    control: &std::path::Path,
    arguments: &[&str],
) -> Vec<u8> {
    let mut command = std::process::Command::new(git);
    command.env_clear().current_dir(control);
    #[cfg(windows)]
    command.env("SystemRoot", std::env::var_os("SystemRoot").unwrap());
    command.env("PATH", "");
    command.env("GIT_CONFIG_NOSYSTEM", "1");
    command.env("GIT_CONFIG_GLOBAL", control.join("empty-config"));
    command.env("GIT_CONFIG_SYSTEM", control.join("empty-config"));
    command.env("GIT_DEFAULT_HASH", "sha1");
    let output = command
        .arg(format!(
            "--git-dir={}",
            control.join("objects.git").display()
        ))
        .arg("-c")
        .arg(format!(
            "core.hooksPath={}",
            control.join("empty").display()
        ))
        .args(arguments)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "synthetic Git fixture command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn batch_plan(
    policy: &ResolvedPolicy,
    base: &gpgsign_domain::GitOid,
    source: &gpgsign_domain::GitOid,
    suffix: &gpgsign_domain::GitOid,
    tree: &gpgsign_domain::GitOid,
    message: &[u8],
    now: UtcSeconds,
) -> Value {
    let mut plan: Value =
        serde_json::from_slice(include_bytes!("../../../contracts/fixtures/plan-v1.json")).unwrap();
    let context = policy.context().document();
    for (role, name) in [
        ("source", "source_endpoint"),
        ("destination", "destination_endpoint"),
    ] {
        let snapshot = &context[name];
        plan[role] = json!({
            "repository_id": snapshot["repository_id"],
            "endpoint_id": snapshot["endpoint_id"],
            "endpoint_revision_id": snapshot["revision_id"],
            "endpoint_identity": snapshot["value"]["url"],
            "transport": "https",
            "credential_profile_id": null,
            "ref": context[format!("{role}_ref")],
        });
    }
    plan["destination"]["expected"] = json!({"kind": "absent"});
    plan["binding_id"] = context["binding_id"].clone();
    for field in ["base_oid", "source_anchor_oid", "destination_anchor_oid"] {
        plan[field] = json!(base);
    }
    plan["observed_source_head_oid"] = json!(suffix);
    plan["selected_source_head_oid"] = json!(source);
    plan["eligible_source_oids"] = json!([source, suffix]);
    let author = STANDARD.encode(b"Synthetic Author <author@example.invalid> 1700000000 +0000");
    let message = STANDARD.encode(message);
    plan["commits"] = json!([{
        "source_oid": source,
        "source_parent_oid": base,
        "tree_oid": tree,
        "destination_parent": {"kind": "anchor"},
        "source_author_b64": author,
        "output_author_b64": author,
        "source_message_b64": message,
        "output_message_b64": message,
        "committer_time": 1700000000,
        "committer_timezone": "+0000",
        "action": "rebuild",
        "reuse_oid": null,
    }]);
    let signing = &context["signing_profile"];
    plan["signing"] = json!({
        "profile_id": signing["profile_id"],
        "profile_revision_id": signing["revision_id"],
        "format": "openpgp",
        "primary_fingerprint": signing["value"]["fingerprint"],
        "signing_fingerprint": signing["value"]["signingSubkeyFingerprint"],
    });
    let identity = &context["identity_profile"];
    plan["identity"] = json!({
        "profile_id": identity["profile_id"],
        "profile_revision_id": identity["revision_id"],
        "name": identity["value"]["committer"]["name"],
        "email": identity["value"]["committer"]["email"],
    });
    plan["policy"] = json!({
        "revision_id": context["policy_revision_id"],
        "digest": policy.policy().digest(),
        "mode": "ManualApproval",
    });
    plan["authorization"]["created_at"] = json!(now.as_u64() - 60);
    plan["authorization"]["expires_at"] = json!(now.as_u64() + 600);
    plan
}

struct HistoryFixture {
    config: ValidatedConfiguration,
    context: ValidatedResolutionContext,
    resolved: ResolvedPolicy,
    ring: PublicKeyring,
    scratch: tempfile::TempDir,
    verifier: OpenPgpVerifier,
    git: std::path::PathBuf,
    directory: tempfile::TempDir,
    control: std::path::PathBuf,
    engine: GitEngine,
    store: gpgsign_git::ManagedStore,
    base: gpgsign_domain::GitOid,
    candidates: Vec<MappingCandidate>,
    second_source: gpgsign_domain::GitOid,
    now: UtcSeconds,
    initial: ValidatedSigningPlan,
    next: ValidatedSigningPlan,
}

async fn prepare_history() -> HistoryFixture {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../gpgsign-git/tests/fixtures/openpgp-git-batch-v1.json"
    ))
    .unwrap();
    let (config, context) = policy_inputs(&fixture, |value| {
        let identity = &mut value["identityProfiles"][0];
        identity["committer"] = json!({
            "name": "Synthetic Committer",
            "email": "committer@example.invalid"
        });
        identity["allowedAuthors"] = json!([{
            "name": "Synthetic Author",
            "email": "author@example.invalid"
        }]);
    });
    let resolved = resolve_policy(&config, &context).unwrap();
    let ring = PublicKeyring::from_export(
        &decode_field(&fixture, "public_export_b64"),
        &digest(&fixture, "public_export_sha256"),
    )
    .unwrap();
    let executable = std::env::var_os("GPGSIGN_TEST_GPG").expect("explicit diagnostic GnuPG");
    let pin = ContentDigest::parse(&std::env::var("GPGSIGN_TEST_GPG_SHA256").unwrap()).unwrap();
    let mut builder = tempfile::Builder::new();
    builder.prefix("gpgsign plan verification-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let scratch = builder.tempdir().unwrap();
    let verifier = OpenPgpVerifier::new(executable, &pin, scratch.path()).unwrap();
    let git = fixture_git();
    let directory = tempfile::tempdir().unwrap();
    let control = directory.path().join("cache");
    let engine = GitEngine::new(TrustedGit::new(&git).unwrap(), GitLimits::default()).unwrap();
    let store = engine.create_store(&control).await.unwrap();
    let tree = write_object(&git, &control, "tree", b"");
    let base = write_object(
        &git,
        &control,
        "commit",
        &decode_field(&fixture, "parent_b64"),
    );
    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 3);
    assert_eq!(base.hex(), fixture["parent_oid"].as_str().unwrap());
    let candidates: Vec<_> = cases
        .iter()
        .map(|case| {
            let unsigned_oid = write_object(
                &git,
                &control,
                "commit",
                &decode_field(case, "unsigned_b64"),
            );
            let signed_oid =
                write_object(&git, &control, "commit", &decode_field(case, "signed_b64"));
            assert_eq!(unsigned_oid.hex(), case["unsigned_oid"].as_str().unwrap());
            assert_eq!(signed_oid.hex(), case["signed_oid"].as_str().unwrap());
            MappingCandidate {
                unsigned_oid,
                signed_oid,
            }
        })
        .collect();

    let first_bytes = String::from_utf8(decode_field(&cases[0], "unsigned_b64"))
        .unwrap()
        .replace(
            "committer Synthetic Committer",
            "committer Source Committer",
        );
    let first_source = write_object(&git, &control, "commit", first_bytes.as_bytes());
    let second_bytes = String::from_utf8(decode_field(&cases[1], "unsigned_b64"))
        .unwrap()
        .replace(
            "committer Synthetic Committer",
            "committer Source Committer",
        )
        .replace(
            &format!("parent {}", candidates[0].signed_oid.hex()),
            &format!("parent {}", first_source.hex()),
        );
    let second_source = write_object(&git, &control, "commit", second_bytes.as_bytes());
    let suffix_bytes = second_bytes
        .replace(
            &format!("parent {}", first_source.hex()),
            &format!("parent {}", second_source.hex()),
        )
        .replace("second batch entry", "unselected suffix");
    let suffix = write_object(&git, &control, "commit", suffix_bytes.as_bytes());
    let now = UtcSeconds::new(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    let mut data = batch_plan(
        &resolved,
        &base,
        &first_source,
        &suffix,
        &tree,
        b"first batch entry\n",
        now,
    );
    data["selected_source_head_oid"] = json!(second_source);
    data["eligible_source_oids"] = json!([first_source, second_source, suffix]);
    let mut second_entry = data["commits"][0].clone();
    second_entry["source_oid"] = json!(second_source);
    second_entry["source_parent_oid"] = json!(first_source);
    second_entry["destination_parent"] = json!({"kind": "prior", "source_oid": first_source});
    second_entry["source_message_b64"] = json!(STANDARD.encode(b"second batch entry\n"));
    second_entry["output_message_b64"] = second_entry["source_message_b64"].clone();
    data["commits"].as_array_mut().unwrap().push(second_entry);
    let mut initial_data = data.clone();
    initial_data["commits"].as_array_mut().unwrap().truncate(1);
    initial_data["selected_source_head_oid"] = json!(first_source);
    initial_data["observed_source_head_oid"] = json!(second_source);
    initial_data["eligible_source_oids"] = json!([first_source, second_source]);

    let mut next_data = data;
    next_data["plan_id"] = json!("00000000-0000-4000-8000-000000000099");
    next_data["source_anchor_oid"] = json!(first_source);
    next_data["destination_anchor_oid"] = json!(candidates[0].signed_oid);
    next_data["destination"]["expected"] =
        json!({"kind": "present", "oid": candidates[0].signed_oid});
    next_data["eligible_source_oids"] = json!([second_source, suffix]);
    next_data["commits"].as_array_mut().unwrap().remove(0);
    next_data["commits"][0]["destination_parent"] = json!({"kind": "anchor"});

    // These are deliberately expired proposals, not approval records. The
    // current provider clock and key validity must still be checked.
    initial_data["authorization"]["created_at"] = json!(now.as_u64() - 1200);
    initial_data["authorization"]["expires_at"] = json!(now.as_u64() - 600);
    next_data["authorization"]["created_at"] = json!(now.as_u64() - 600);
    next_data["authorization"]["expires_at"] = json!(now.as_u64() - 1);
    let initial = ValidatedSigningPlan::from_value(initial_data).unwrap();
    let next = ValidatedSigningPlan::from_value(next_data).unwrap();
    HistoryFixture {
        config,
        context,
        resolved,
        ring,
        scratch,
        verifier,
        git,
        directory,
        control,
        engine,
        store,
        base,
        candidates,
        second_source,
        now,
        initial,
        next,
    }
}

#[tokio::test]
#[ignore = "requires explicitly selected diagnostic GnuPG and Git executables"]
async fn native_staged_history_revalidation() {
    let HistoryFixture {
        config,
        context,
        resolved,
        ring,
        scratch,
        verifier,
        git,
        directory,
        control,
        engine,
        store,
        base,
        candidates,
        second_source,
        now,
        initial,
        next,
    } = prepare_history().await;
    let state_root = directory.path().join("state");
    let mut state = StateStore::create_mapping_staging(&state_root).unwrap();
    state.stage_configuration(&config, now).unwrap();
    state.stage_resolution(&context, now).unwrap();
    let stale = state.mapping_checkpoint().unwrap();
    assert!(
        state
            .stage_mapping_recipe(&initial, &candidates[..1], now)
            .unwrap()
    );
    assert!(
        state
            .stage_mapping_recipe(&next, &candidates[1..2], now)
            .unwrap()
    );
    let checkpoint = state.mapping_checkpoint().unwrap();
    let binding = &initial.document().binding_id;
    assert_eq!(
        state
            .mapping_replay_history(binding, &stale)
            .unwrap_err()
            .code(),
        ErrorCode::CheckpointMismatch
    );
    drop(state);
    let state = StateStore::open_mapping_staging_checked(&state_root, None, &checkpoint).unwrap();
    let snapshot = state.mapping_replay_history(binding, &checkpoint).unwrap();
    assert_eq!(snapshot.records().len(), 2);
    drop(state);
    let result = reverify_staged_history(&engine, &store, &verifier, &snapshot, &ring, now)
        .await
        .unwrap();
    assert_eq!(result.checkpoint(), &checkpoint);
    let batches = result.history().batches();
    assert_eq!(batches.len(), 2);
    assert_eq!(batches[0].plan_digest(), initial.digest());
    assert_eq!(batches[1].plan_digest(), next.digest());
    assert_eq!(batches[0].verified_at(), now);
    assert_eq!(batches[1].verified_at(), now);
    let prior = &batches[0].results()[0];
    let appended = &batches[1].results()[0];
    assert_eq!(prior.commit().signed_oid(), &candidates[0].signed_oid);
    assert_eq!(appended.commit().parent_oid(), prior.commit().signed_oid());
    assert_eq!(appended.commit().signed_oid(), &candidates[1].signed_oid);
    assert_eq!(appended.transform().document().source_oid, second_source);

    // The existing current-plan API must still reject the expired plan.
    let active_candidates = [CommitCandidate {
        unsigned_oid: candidates[0].unsigned_oid.clone(),
        signed_oid: candidates[0].signed_oid.clone(),
    }];
    assert_eq!(
        engine
            .verify_plan_batch(
                &store,
                &verifier,
                PlanVerificationRequest {
                    plan: &initial,
                    policy: &resolved,
                    keyring: &ring,
                    candidates: &active_candidates,
                    now,
                },
            )
            .await
            .unwrap_err(),
        GitError::PlanWindowInvalid
    );
    assert_eq!(
        reverify_staged_history(
            &engine,
            &store,
            &verifier,
            &snapshot,
            &ring,
            now.checked_sub(1201).unwrap(),
        )
        .await
        .unwrap_err(),
        GitError::PlanWindowInvalid
    );
    let bounded = GitEngine::new(
        TrustedGit::new(&git).unwrap(),
        GitLimits {
            max_commits: 2,
            ..GitLimits::default()
        },
    )
    .unwrap();
    assert_eq!(
        reverify_staged_history(&bounded, &store, &verifier, &snapshot, &ring, now)
            .await
            .unwrap_err(),
        GitError::BudgetExceeded
    );

    // A second catalog is internally consistent and independently
    // checkpointed, but points to a genuinely signed wrong-parent output.
    // It cannot substitute for cryptographic/metadata revalidation.
    let other_root = directory.path().join("other-state");
    let mut other = StateStore::create_mapping_staging(&other_root).unwrap();
    other.stage_configuration(&config, now).unwrap();
    other.stage_resolution(&context, now).unwrap();
    other
        .stage_mapping_recipe(&initial, &candidates[..1], now)
        .unwrap();
    other
        .stage_mapping_recipe(&next, &candidates[2..], now)
        .unwrap();
    let other_checkpoint = other.mapping_checkpoint().unwrap();
    let forged = other
        .mapping_replay_history(binding, &other_checkpoint)
        .unwrap();
    drop(other);
    assert_ne!(other_checkpoint, checkpoint);
    assert_eq!(
        reverify_staged_history(&engine, &store, &verifier, &forged, &ring, now)
            .await
            .unwrap_err(),
        GitError::CommitMetadataMismatch
    );
    // Retention must not write any ref until the entire native chain passes.
    assert_eq!(
        reverify_and_retain_staged_history(&engine, &store, &verifier, &forged, &ring, now)
            .await
            .unwrap_err(),
        GitError::CommitMetadataMismatch
    );
    assert!(fixture_command(&git, &control, &["for-each-ref"]).is_empty());
    assert_eq!(
        reverify_retained_staged_history(&engine, &store, &verifier, &snapshot, &ring, now)
            .await
            .unwrap_err(),
        GitError::RecoveryPinMissing
    );
    let limited = GitEngine::new(
        TrustedGit::new(&git).unwrap(),
        GitLimits {
            max_refs: 7,
            ..GitLimits::default()
        },
    )
    .unwrap();
    assert_eq!(
        reverify_and_retain_staged_history(&limited, &store, &verifier, &snapshot, &ring, now)
            .await
            .unwrap_err(),
        GitError::BudgetExceeded
    );
    assert!(fixture_command(&git, &control, &["for-each-ref"]).is_empty());

    let retained =
        reverify_and_retain_staged_history(&engine, &store, &verifier, &snapshot, &ring, now)
            .await
            .unwrap();
    assert_eq!(retained.checkpoint(), &checkpoint);
    let pins = retained.retained().pins();
    assert_eq!(pins.len(), 8);
    assert_eq!(retained.retained().created_count(), 8);
    for purpose in [
        RecoveryPurpose::Base,
        RecoveryPurpose::Source,
        RecoveryPurpose::Signed,
        RecoveryPurpose::Evidence,
    ] {
        assert_eq!(
            pins.iter().filter(|pin| pin.purpose() == purpose).count(),
            2
        );
    }
    assert!(engine.list_heads(&store).await.unwrap().is_empty());

    // Another plan's pin is not ours to release or rewrite.
    let orphan = format!(
        "refs/gpgsignsystem/recovery/00000000-0000-4000-8000-000000000088/base/{}",
        base.hex()
    );
    fixture_command(&git, &control, &["update-ref", &orphan, base.hex()]);
    let replay =
        reverify_and_retain_staged_history(&engine, &store, &verifier, &snapshot, &ring, now)
            .await
            .unwrap();
    assert_eq!(replay.retained().created_count(), 0);
    assert_eq!(replay.retained().pins(), pins);
    let inventory = fixture_command(&git, &control, &["for-each-ref", "--format=%(refname)"]);
    assert_eq!(std::str::from_utf8(&inventory).unwrap().lines().count(), 9);

    // GC is deliberately outside the product and occurs between managed-store
    // sessions in a disposable test. The competing, unpinned commit must be
    // pruned while both verified batches, including unsigned evidence, survive.
    drop(store);
    fixture_command(&git, &control, &["prune", "--expire=2099-01-01"]);
    let store = engine.open_store(&control).await.unwrap();
    assert_eq!(
        engine
            .read_commit(&store, &candidates[2].signed_oid)
            .await
            .unwrap_err(),
        GitError::MissingObject
    );
    let reopened =
        reverify_retained_staged_history(&engine, &store, &verifier, &snapshot, &ring, now)
            .await
            .unwrap();
    assert_eq!(reopened.retained().pins(), pins);
    assert_eq!(reopened.retained().created_count(), 0);
    assert_eq!(
        reopened.retained().history().batches()[1].results()[0]
            .commit()
            .signed_oid(),
        &candidates[1].signed_oid
    );

    let pin = pins
        .iter()
        .find(|pin| pin.purpose() == RecoveryPurpose::Evidence)
        .unwrap();
    let path = store.git_dir().join(pin.reference());
    fs::write(&path, format!("{}\n", base.hex())).unwrap();
    assert_eq!(
        reverify_retained_staged_history(&engine, &store, &verifier, &snapshot, &ring, now)
            .await
            .unwrap_err(),
        GitError::RecoveryPinMismatch
    );
    fs::write(&path, format!("{}\n", pin.oid().hex())).unwrap();
    fixture_command(&git, &control, &["update-ref", "-d", pin.reference()]);
    assert_eq!(
        reverify_retained_staged_history(&engine, &store, &verifier, &snapshot, &ring, now)
            .await
            .unwrap_err(),
        GitError::RecoveryPinMissing
    );
    assert!(!path.exists());
    // Explicit retention is distinct from checked recovery and may restore
    // the absent ref only after a fresh full native verification.
    let restored =
        reverify_and_retain_staged_history(&engine, &store, &verifier, &snapshot, &ring, now)
            .await
            .unwrap();
    assert_eq!(restored.retained().created_count(), 1);
    assert_eq!(restored.retained().pins(), pins);
    assert_eq!(
        fixture_command(&git, &control, &["rev-parse", &orphan]),
        format!("{}\n", base.hex()).as_bytes()
    );

    let state = StateStore::open_mapping_staging_checked(&state_root, None, &checkpoint).unwrap();
    assert!(state.control().unwrap().paused());
    assert_eq!(state.mapping_checkpoint().unwrap(), checkpoint);
    assert_eq!(fs::read_dir(scratch.path()).unwrap().count(), 0);
}

struct RotatedFixture {
    snapshot: MappingReplayHistory,
    checkpoint: MappingCheckpoint,
    new_ring: PublicKeyring,
    old_key: HistoricalKeyAssessment,
    new_key: HistoricalKeyAssessment,
    signed_oid: gpgsign_domain::GitOid,
}

fn prepare_rotation(fixture: &HistoryFixture) -> RotatedFixture {
    let HistoryFixture {
        config,
        context,
        resolved,
        ring,
        git,
        directory,
        control,
        candidates,
        second_source,
        now,
        initial,
        next,
        ..
    } = fixture;
    let binding = &initial.document().binding_id;
    // A separate v3 catalog admits only the selected signing-key change.
    // The new signature covers the exact second unsigned output and retains
    // the prior signed parent; it is not a re-signing of the first entry.
    let rotation: Value = serde_json::from_str(include_str!(
        "../../gpgsign-git/tests/fixtures/openpgp-git-rotation-v1.json"
    ))
    .unwrap();
    let new_ring = PublicKeyring::from_export(
        &decode_field(&rotation, "public_export_b64"),
        &digest(&rotation, "public_export_sha256"),
    )
    .unwrap();
    let rotated_signed = write_object(
        git,
        control,
        "commit",
        &decode_field(&rotation, "signed_b64"),
    );
    assert_eq!(
        rotated_signed.hex(),
        rotation["signed_oid"].as_str().unwrap()
    );
    assert_eq!(
        candidates[1].unsigned_oid.hex(),
        rotation["unsigned_oid"].as_str().unwrap()
    );
    let (rotated_config, rotated_context) = policy_inputs(&rotation, |value| {
        let identity = &mut value["identityProfiles"][0];
        identity["committer"] = json!({
            "name": "Synthetic Committer",
            "email": "committer@example.invalid"
        });
        identity["allowedAuthors"] = json!([{
            "name": "Synthetic Author",
            "email": "author@example.invalid"
        }]);
    });
    let mut changed = rotated_context.document().clone();
    changed["policy_revision_id"] = json!("00000000-0000-4000-8000-000000000079");
    changed["signing_profile"]["revision_id"] = json!("00000000-0000-4000-8000-000000000078");
    let rotated_context =
        ValidatedResolutionContext::from_json(&serde_json::to_vec(&changed).unwrap()).unwrap();
    let rotated_policy = resolve_policy(&rotated_config, &rotated_context).unwrap();
    assert!(gpgsign_config::check_signing_rotation(resolved, &rotated_policy).unwrap());
    assert!(!gpgsign_config::check_signing_rotation(resolved, resolved).unwrap());
    let mut rotated_data = serde_json::to_value(next.document()).unwrap();
    rotated_data["policy"]["revision_id"] = changed["policy_revision_id"].clone();
    rotated_data["policy"]["digest"] = json!(rotated_policy.policy().digest());
    rotated_data["signing"]["profile_revision_id"] =
        changed["signing_profile"]["revision_id"].clone();
    rotated_data["signing"]["primary_fingerprint"] = rotation["primary"].clone();
    rotated_data["signing"]["signing_fingerprint"] = rotation["signer"].clone();
    let rotated_plan = ValidatedSigningPlan::from_value(rotated_data).unwrap();
    let rotated_pair = [MappingCandidate {
        unsigned_oid: candidates[1].unsigned_oid.clone(),
        signed_oid: rotated_signed,
    }];

    let rotated_root = directory.path().join("rotated-state");
    let mut rotated_state = StateStore::create_mapping_staging(&rotated_root).unwrap();
    rotated_state.stage_configuration(config, *now).unwrap();
    rotated_state.stage_resolution(context, *now).unwrap();
    rotated_state
        .stage_configuration(&rotated_config, *now)
        .unwrap();
    rotated_state
        .stage_resolution(&rotated_context, *now)
        .unwrap();
    rotated_state
        .stage_mapping_recipe(initial, &candidates[..1], *now)
        .unwrap();
    rotated_state
        .stage_mapping_recipe(&rotated_plan, &rotated_pair, *now)
        .unwrap();
    let rotated_checkpoint = rotated_state.mapping_checkpoint().unwrap();

    // Returning to the old pair must be rejected even though the old policy
    // remains available for verification of the first immutable mapping.
    let mut rollback = serde_json::to_value(next.document()).unwrap();
    let suffix = next.document().observed_source_head_oid.clone();
    rollback["plan_id"] = json!("00000000-0000-4000-8000-00000000007a");
    rollback["source_anchor_oid"] = json!(second_source);
    rollback["destination_anchor_oid"] = json!(rotated_pair[0].signed_oid);
    rollback["destination"]["expected"] =
        json!({"kind": "present", "oid": rotated_pair[0].signed_oid});
    rollback["observed_source_head_oid"] = json!(suffix);
    rollback["selected_source_head_oid"] = json!(suffix);
    rollback["eligible_source_oids"] = json!([suffix]);
    rollback["commits"][0]["source_oid"] = json!(suffix);
    rollback["commits"][0]["source_parent_oid"] = json!(second_source);
    rollback["commits"][0]["source_message_b64"] = json!(STANDARD.encode(b"unselected suffix\n"));
    rollback["commits"][0]["output_message_b64"] =
        rollback["commits"][0]["source_message_b64"].clone();
    let rollback = ValidatedSigningPlan::from_value(rollback).unwrap();
    assert_eq!(
        rotated_state
            .stage_mapping_recipe(&rollback, &candidates[2..], *now)
            .unwrap_err()
            .code(),
        ErrorCode::IdempotencyConflict
    );
    assert_eq!(
        rotated_state.mapping_checkpoint().unwrap(),
        rotated_checkpoint
    );
    drop(rotated_state);
    let rotated_state =
        StateStore::open_mapping_staging_checked(&rotated_root, None, &rotated_checkpoint).unwrap();
    let rotated_snapshot = rotated_state
        .mapping_replay_history(binding, &rotated_checkpoint)
        .unwrap();
    drop(rotated_state);
    let assessment = |plan: &ValidatedSigningPlan, ring: &PublicKeyring| HistoricalKeyAssessment {
        profile_revision_id: plan.document().signing.profile_revision_id.clone(),
        primary: plan.document().signing.primary_fingerprint.clone(),
        signer: plan.document().signing.signing_fingerprint.clone(),
        public_export_digest: ring.digest().clone(),
        observed_at: *now,
        disposition: HistoricalKeyDisposition::Usable,
    };
    let old_key = assessment(initial, ring);
    let new_key = assessment(&rotated_plan, &new_ring);
    RotatedFixture {
        snapshot: rotated_snapshot,
        checkpoint: rotated_checkpoint,
        new_ring,
        old_key,
        new_key,
        signed_oid: rotated_pair[0].signed_oid.clone(),
    }
}

#[tokio::test]
#[ignore = "requires explicitly selected diagnostic GnuPG and Git executables"]
async fn native_rotated_history_revalidation() {
    let fixture = prepare_history().await;
    let RotatedFixture {
        snapshot: rotated_snapshot,
        checkpoint: rotated_checkpoint,
        new_ring,
        old_key,
        new_key,
        signed_oid: rotated_signed,
    } = prepare_rotation(&fixture);
    let HistoryFixture {
        ring,
        scratch,
        verifier,
        git,
        directory: _directory,
        control,
        engine,
        store,
        candidates,
        now,
        ..
    } = fixture;
    let keys = [
        HistoricalPublicKey {
            assessment: &old_key,
            keyring: &ring,
        },
        HistoricalPublicKey {
            assessment: &new_key,
            keyring: &new_ring,
        },
    ];
    let rotation_result =
        reverify_keyed_staged_history(&engine, &store, &verifier, &rotated_snapshot, &keys, now)
            .await
            .unwrap();
    assert_eq!(rotation_result.checkpoint(), &rotated_checkpoint);
    let rotation_batches = rotation_result.history().batches();
    assert_eq!(
        rotation_batches[0].results()[0]
            .commit()
            .signature()
            .signer(),
        &old_key.signer
    );
    assert_eq!(
        rotation_batches[1].results()[0]
            .commit()
            .signature()
            .signer(),
        &new_key.signer
    );
    assert_eq!(
        rotation_batches[1].results()[0].commit().signed_oid(),
        &rotated_signed
    );
    assert_eq!(
        rotation_batches[1].results()[0].commit().parent_oid(),
        &candidates[0].signed_oid
    );

    // Revocation, unknown status, stale observation and export substitution
    // must fail before accepting any part of a rotated history.
    for (bad, expected) in [
        (
            HistoricalKeyAssessment {
                disposition: HistoricalKeyDisposition::Revoked,
                ..old_key.clone()
            },
            GitError::KeyRevoked,
        ),
        (
            HistoricalKeyAssessment {
                disposition: HistoricalKeyDisposition::Unknown,
                ..old_key.clone()
            },
            GitError::KeyAssessmentInvalid,
        ),
        (
            HistoricalKeyAssessment {
                observed_at: now.checked_sub(1).unwrap(),
                ..old_key.clone()
            },
            GitError::KeyAssessmentInvalid,
        ),
        (
            HistoricalKeyAssessment {
                public_export_digest: new_ring.digest().clone(),
                ..old_key.clone()
            },
            GitError::KeyAssessmentInvalid,
        ),
    ] {
        let bad_keys = [
            HistoricalPublicKey {
                assessment: &bad,
                keyring: &ring,
            },
            HistoricalPublicKey {
                assessment: &new_key,
                keyring: &new_ring,
            },
        ];
        assert_eq!(
            reverify_keyed_staged_history(
                &engine,
                &store,
                &verifier,
                &rotated_snapshot,
                &bad_keys,
                now
            )
            .await
            .unwrap_err(),
            expected
        );
    }
    assert_eq!(
        reverify_keyed_staged_history(
            &engine,
            &store,
            &verifier,
            &rotated_snapshot,
            &keys[..1],
            now
        )
        .await
        .unwrap_err(),
        GitError::KeyAssessmentInvalid
    );
    assert_eq!(
        reverify_staged_history(&engine, &store, &verifier, &rotated_snapshot, &ring, now)
            .await
            .unwrap_err(),
        GitError::PlanPolicyMismatch
    );
    assert!(fixture_command(&git, &control, &["for-each-ref"]).is_empty());
    assert_eq!(fs::read_dir(scratch.path()).unwrap().count(), 0);
}

#[tokio::test]
#[ignore = "requires explicitly selected diagnostic GnuPG and Git executables"]
async fn native_rotated_history_retention() {
    let fixture = prepare_history().await;
    let RotatedFixture {
        snapshot: rotated_snapshot,
        checkpoint: rotated_checkpoint,
        new_ring,
        old_key,
        new_key,
        signed_oid: rotated_signed,
    } = prepare_rotation(&fixture);
    let HistoryFixture {
        ring,
        scratch,
        verifier,
        git,
        directory,
        control,
        engine,
        store,
        candidates,
        now,
        ..
    } = fixture;
    let keys = [
        HistoricalPublicKey {
            assessment: &old_key,
            keyring: &ring,
        },
        HistoricalPublicKey {
            assessment: &new_key,
            keyring: &new_ring,
        },
    ];
    // A status denial must precede even the first Git ref mutation.
    let revoked = HistoricalKeyAssessment {
        disposition: HistoricalKeyDisposition::Revoked,
        ..old_key.clone()
    };
    let denied = [
        HistoricalPublicKey {
            assessment: &revoked,
            keyring: &ring,
        },
        HistoricalPublicKey {
            assessment: &new_key,
            keyring: &new_ring,
        },
    ];
    assert_eq!(
        reverify_and_retain_keyed_staged_history(
            &engine,
            &store,
            &verifier,
            &rotated_snapshot,
            &denied,
            now,
        )
        .await
        .unwrap_err(),
        GitError::KeyRevoked
    );
    assert!(fixture_command(&git, &control, &["for-each-ref"]).is_empty());
    assert_eq!(
        reverify_retained_keyed_staged_history(
            &engine,
            &store,
            &verifier,
            &rotated_snapshot,
            &keys,
            now,
        )
        .await
        .unwrap_err(),
        GitError::RecoveryPinMissing
    );
    let retained = reverify_and_retain_keyed_staged_history(
        &engine,
        &store,
        &verifier,
        &rotated_snapshot,
        &keys,
        now,
    )
    .await
    .unwrap();
    assert_eq!(retained.checkpoint(), &rotated_checkpoint);
    assert_eq!(retained.retained().created_count(), 8);
    let pins = retained.retained().pins();
    assert_eq!(pins.len(), 8);
    assert!(
        pins.iter().any(|pin| {
            pin.purpose() == RecoveryPurpose::Signed && pin.oid() == &rotated_signed
        })
    );
    assert!(pins.iter().any(|pin| {
        pin.purpose() == RecoveryPurpose::Signed && pin.oid() == &candidates[0].signed_oid
    }));
    assert!(
        !pins
            .iter()
            .any(|pin| pin.oid() == &candidates[1].signed_oid)
    );
    assert!(engine.list_heads(&store).await.unwrap().is_empty());

    // Explicit replay of the same history is idempotent.
    let replay = reverify_and_retain_keyed_staged_history(
        &engine,
        &store,
        &verifier,
        &rotated_snapshot,
        &keys,
        now,
    )
    .await
    .unwrap();
    assert_eq!(replay.retained().created_count(), 0);
    assert_eq!(replay.retained().pins(), pins);

    // Only the disposable test invokes prune between store sessions. Both
    // competing old-key signed objects are negative controls.
    drop(store);
    fixture_command(&git, &control, &["prune", "--expire=2099-01-01"]);
    let store = engine.open_store(&control).await.unwrap();
    for candidate in &candidates[1..] {
        assert_eq!(
            engine
                .read_commit(&store, &candidate.signed_oid)
                .await
                .unwrap_err(),
            GitError::MissingObject
        );
    }
    let recovered = reverify_retained_keyed_staged_history(
        &engine,
        &store,
        &verifier,
        &rotated_snapshot,
        &keys,
        now,
    )
    .await
    .unwrap();
    assert_eq!(recovered.checkpoint(), &rotated_checkpoint);
    assert_eq!(recovered.retained().created_count(), 0);
    assert_eq!(recovered.retained().pins(), pins);
    let batches = recovered.retained().history().batches();
    assert_eq!(
        batches[0].results()[0].commit().signature().signer(),
        &old_key.signer
    );
    assert_eq!(
        batches[1].results()[0].commit().signature().signer(),
        &new_key.signer
    );
    assert_eq!(
        batches[1].results()[0].commit().signed_oid(),
        &rotated_signed
    );

    // Prior successful recovery and existing pins cannot bypass current
    // denial, and missing pins are never silently restored by recovery.
    assert_eq!(
        reverify_retained_keyed_staged_history(
            &engine,
            &store,
            &verifier,
            &rotated_snapshot,
            &denied,
            now,
        )
        .await
        .unwrap_err(),
        GitError::KeyRevoked
    );
    let pin = pins
        .iter()
        .find(|pin| pin.purpose() == RecoveryPurpose::Signed && pin.oid() == &rotated_signed)
        .unwrap();
    let path = store.git_dir().join(pin.reference());
    fixture_command(&git, &control, &["update-ref", "-d", pin.reference()]);
    assert_eq!(
        reverify_retained_keyed_staged_history(
            &engine,
            &store,
            &verifier,
            &rotated_snapshot,
            &keys,
            now,
        )
        .await
        .unwrap_err(),
        GitError::RecoveryPinMissing
    );
    assert!(!path.exists());
    assert_eq!(
        reverify_and_retain_keyed_staged_history(
            &engine,
            &store,
            &verifier,
            &rotated_snapshot,
            &denied,
            now,
        )
        .await
        .unwrap_err(),
        GitError::KeyRevoked
    );
    assert!(!path.exists());
    let restored = reverify_and_retain_keyed_staged_history(
        &engine,
        &store,
        &verifier,
        &rotated_snapshot,
        &keys,
        now,
    )
    .await
    .unwrap();
    assert_eq!(restored.retained().created_count(), 1);
    assert_eq!(restored.retained().pins(), pins);
    let state = StateStore::open_mapping_staging_checked(
        directory.path().join("rotated-state"),
        None,
        &rotated_checkpoint,
    )
    .unwrap();
    assert!(state.control().unwrap().paused());
    assert_eq!(state.mapping_checkpoint().unwrap(), rotated_checkpoint);
    assert_eq!(fs::read_dir(scratch.path()).unwrap().count(), 0);
}

#[tokio::test]
#[ignore = "requires explicitly selected diagnostic GnuPG and Git executables"]
async fn native_persisted_recovery_pin_ownership() {
    let HistoryFixture {
        config,
        context,
        ring,
        scratch,
        verifier,
        git,
        directory,
        control,
        engine,
        store,
        base,
        candidates,
        now,
        initial,
        next,
        ..
    } = prepare_history().await;
    let root = directory.path().join("pin-state");
    let journal = directory.path().join("pin-journal");
    let journal_id = UuidId::parse("00000000-0000-4000-8000-0000000000b1").unwrap();
    let store_id = UuidId::parse("00000000-0000-4000-8000-0000000000b2").unwrap();
    let wrong_id = UuidId::parse("00000000-0000-4000-8000-0000000000b3").unwrap();
    let mut state = PreparedMappingStore::create_pin_staging(&root, &journal, &journal_id).unwrap();
    state.stage_configuration(&config, now).unwrap();
    state.stage_resolution(&context, now).unwrap();
    state
        .stage_mapping_recipe(&initial, &candidates[..1], now)
        .unwrap();
    state
        .stage_mapping_recipe(&next, &candidates[1..2], now)
        .unwrap();
    let binding = &initial.document().binding_id;
    let before = state.head().unwrap().clone();
    let snapshot = state
        .state()
        .unwrap()
        .mapping_replay_history(binding, before.state().mapping())
        .unwrap();
    let key = HistoricalKeyAssessment {
        profile_revision_id: initial.document().signing.profile_revision_id.clone(),
        primary: initial.document().signing.primary_fingerprint.clone(),
        signer: initial.document().signing.signing_fingerprint.clone(),
        public_export_digest: ring.digest().clone(),
        observed_at: now,
        disposition: HistoricalKeyDisposition::Usable,
    };
    let keys = [HistoricalPublicKey {
        assessment: &key,
        keyring: &ring,
    }];
    let request = |head| PinOwnershipRequest {
        expected_head: head,
        binding,
        store_id: &store_id,
        keys: &keys,
        now,
    };
    assert_eq!(
        reverify_recorded_keyed_history(
            &engine,
            &store,
            &verifier,
            &state,
            request(before.digest())
        )
        .await
        .unwrap_err(),
        PinOwnershipError::UnrecordedHistory
    );
    // An unrelated orphan must never be silently adopted or deleted.
    let orphan = format!(
        "refs/gpgsignsystem/recovery/00000000-0000-4000-8000-0000000000b4/base/{}",
        base.hex()
    );
    fixture_command(&git, &control, &["update-ref", &orphan, base.hex()]);
    let report = inspect_pin_ownership(&engine, &store, &state, &store_id)
        .await
        .unwrap();
    assert_eq!(report.orphans().len(), 1);
    assert_eq!(
        retain_and_record_keyed_history(
            &engine,
            &store,
            &verifier,
            &mut state,
            request(before.digest())
        )
        .await
        .unwrap_err(),
        PinOwnershipError::UnexpectedPins
    );
    assert_eq!(state.head().unwrap(), &before);
    assert_eq!(
        fixture_command(&git, &control, &["rev-parse", &orphan]),
        format!("{}\n", base.hex()).as_bytes()
    );
    fixture_command(&git, &control, &["update-ref", "-d", &orphan]);

    // Simulate interruption after native refs exist but before SQL ownership.
    // Recovery reports these exact refs as unowned. Only the explicit retain
    // path with fresh native checks can record the complete planned set.
    let retained =
        reverify_and_retain_keyed_staged_history(&engine, &store, &verifier, &snapshot, &keys, now)
            .await
            .unwrap();
    assert_eq!(retained.retained().created_count(), 8);
    let report = inspect_pin_ownership(&engine, &store, &state, &store_id)
        .await
        .unwrap();
    assert_eq!(report.orphans().len(), 8);
    assert!(report.owned().is_empty());
    let recorded = retain_and_record_keyed_history(
        &engine,
        &store,
        &verifier,
        &mut state,
        request(before.digest()),
    )
    .await
    .unwrap();
    let after = recorded.checkpoint().clone();
    assert_eq!(recorded.retained().retained().created_count(), 0);
    assert_eq!(after.sequence(), before.sequence() + 2);
    assert_eq!(after.state().mapping(), before.state().mapping());
    assert_ne!(after.state().pins(), before.state().pins());
    assert!(
        inspect_pin_ownership(&engine, &store, &state, &store_id)
            .await
            .unwrap()
            .is_consistent()
    );
    drop(state);
    let state =
        PreparedMappingStore::open_pin_staging(&root, &journal, &journal_id, after.digest())
            .unwrap();
    let report = inspect_pin_ownership(&engine, &store, &state, &store_id)
        .await
        .unwrap();
    assert_eq!(report.owned().len(), 8);
    assert!(report.is_consistent());
    assert_eq!(
        state.state().unwrap().staged_pin_ownership().unwrap().len(),
        2
    );
    assert_eq!(
        reverify_recorded_keyed_history(
            &engine,
            &store,
            &verifier,
            &state,
            PinOwnershipRequest {
                store_id: &wrong_id,
                ..request(after.digest())
            }
        )
        .await
        .unwrap_err(),
        PinOwnershipError::StoreIdentityConflict
    );
    let recovered = reverify_recorded_keyed_history(
        &engine,
        &store,
        &verifier,
        &state,
        request(after.digest()),
    )
    .await
    .unwrap();
    assert_eq!(recovered.checkpoint(), &after);
    let pin = report
        .owned()
        .iter()
        .find(|pin| pin.purpose() == gpgsign_state::RecoveryPinPurpose::Signed)
        .unwrap();
    let reference = pin.reference();
    fixture_command(&git, &control, &["update-ref", "-d", &reference]);
    let mut state = state;
    let report = inspect_pin_ownership(&engine, &store, &state, &store_id)
        .await
        .unwrap();
    assert_eq!(report.missing(), std::slice::from_ref(pin));
    assert_eq!(
        retain_and_record_keyed_history(
            &engine,
            &store,
            &verifier,
            &mut state,
            request(after.digest())
        )
        .await
        .unwrap_err(),
        PinOwnershipError::MissingRecordedPins
    );
    assert_eq!(state.head().unwrap(), &after);
    assert!(!store.git_dir().join(&reference).exists());
    assert!(state.state().unwrap().control().unwrap().paused());
    assert_eq!(fs::read_dir(scratch.path()).unwrap().count(), 0);
}

fn active_aggregate_plan(fixture: &HistoryFixture) -> ValidatedSigningPlan {
    let mut value: Value = serde_json::from_slice(fixture.initial.canonical_bytes()).unwrap();
    let next: Value = serde_json::from_slice(fixture.next.canonical_bytes()).unwrap();
    value["selected_source_head_oid"] = next["selected_source_head_oid"].clone();
    value["observed_source_head_oid"] = next["observed_source_head_oid"].clone();
    let first = value["commits"][0]["source_oid"].clone();
    let mut eligible = vec![first.clone()];
    eligible.extend(
        next["eligible_source_oids"]
            .as_array()
            .unwrap()
            .iter()
            .cloned(),
    );
    value["eligible_source_oids"] = json!(eligible);
    let mut second = next["commits"][0].clone();
    second["destination_parent"] = json!({"kind": "prior", "source_oid": first});
    value["commits"].as_array_mut().unwrap().push(second);
    value["authorization"]["created_at"] = json!(fixture.now.as_u64() - 60);
    value["authorization"]["expires_at"] = json!(fixture.now.as_u64() + 600);
    ValidatedSigningPlan::from_value(value).unwrap()
}

fn evidence_key(
    plan: &ValidatedSigningPlan,
    ring: &PublicKeyring,
    now: UtcSeconds,
) -> HistoricalKeyAssessment {
    HistoricalKeyAssessment {
        profile_revision_id: plan.document().signing.profile_revision_id.clone(),
        primary: plan.document().signing.primary_fingerprint.clone(),
        signer: plan.document().signing.signing_fingerprint.clone(),
        public_export_digest: ring.digest().clone(),
        observed_at: now,
        disposition: HistoricalKeyDisposition::Usable,
    }
}

fn corrupt_aggregate_mapping(root: &std::path::Path) {
    let db = rusqlite::Connection::open(root.join(gpgsign_state::DATABASE_FILE_NAME)).unwrap();
    db.pragma_update(None, "recursive_triggers", true).unwrap();
    assert_eq!(
        db.query_row("SELECT count(*) FROM verification_record", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM commit_mapping", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert!(
        db.execute(
            "UPDATE staged_verification_batch SET mapping_bytes=x'5b5d'",
            []
        )
        .is_err()
    );
    let trigger: String = db
        .query_row(
            "SELECT sql FROM sqlite_schema WHERE name='staged_verification_batch_update'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    db.execute_batch("DROP TRIGGER staged_verification_batch_update; UPDATE staged_verification_batch SET mapping_bytes=x'5b5d';").unwrap();
    db.execute_batch(&trigger).unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly selected diagnostic GnuPG and Git executables"]
async fn native_persisted_aggregate_mapping() {
    let fixture = prepare_history().await;
    let plan = active_aggregate_plan(&fixture);
    let HistoryFixture {
        config,
        context,
        ring,
        scratch,
        verifier,
        git,
        directory,
        control,
        engine,
        store,
        candidates,
        now,
        ..
    } = fixture;
    let root = directory.path().join("evidence-state");
    let journal = directory.path().join("evidence-journal");
    let journal_id = UuidId::parse("00000000-0000-4000-8000-0000000000c1").unwrap();
    let store_id = UuidId::parse("00000000-0000-4000-8000-0000000000c2").unwrap();
    let mut state =
        PreparedMappingStore::create_evidence_staging(&root, &journal, &journal_id).unwrap();
    state.stage_configuration(&config, now).unwrap();
    state.stage_resolution(&context, now).unwrap();
    state
        .stage_mapping_recipe(&plan, &candidates[..2], now)
        .unwrap();
    let binding = &plan.document().binding_id;
    let key = evidence_key(&plan, &ring, now);
    let keys = [HistoricalPublicKey {
        assessment: &key,
        keyring: &ring,
    }];
    let request = |head| PinOwnershipRequest {
        expected_head: head,
        binding,
        store_id: &store_id,
        keys: &keys,
        now,
    };
    let before_pins = state.head().unwrap().clone();
    assert_eq!(
        verify_and_record_initial_mapping(
            &engine,
            &store,
            &verifier,
            &mut state,
            request(before_pins.digest())
        )
        .await
        .unwrap_err(),
        PinOwnershipError::UnrecordedHistory
    );
    assert_eq!(state.head().unwrap(), &before_pins);
    retain_and_record_keyed_history(
        &engine,
        &store,
        &verifier,
        &mut state,
        request(before_pins.digest()),
    )
    .await
    .unwrap();
    let before = state.head().unwrap().clone();
    assert_eq!(
        reverify_persisted_initial_mapping(
            &engine,
            &store,
            &verifier,
            &state,
            request(before.digest())
        )
        .await
        .unwrap_err(),
        PinOwnershipError::UnrecordedVerification
    );
    let recorded = verify_and_record_initial_mapping(
        &engine,
        &store,
        &verifier,
        &mut state,
        request(before.digest()),
    )
    .await
    .unwrap();
    let after = recorded.checkpoint().clone();
    assert_eq!(after.sequence(), before.sequence() + 2);
    assert_eq!(after.state().audit(), before.state().audit());
    assert_eq!(after.state().mapping(), before.state().mapping());
    assert_eq!(after.state().pins(), before.state().pins());
    assert_ne!(after.state().evidence(), before.state().evidence());
    let stored = state
        .state()
        .unwrap()
        .staged_verification_batches()
        .unwrap();
    assert_eq!(stored.len(), 1);
    let evidence = recorded.evidence();
    assert_eq!(
        stored[0].verification().canonical_bytes(),
        evidence.verification().canonical_bytes()
    );
    assert_eq!(
        stored[0].profile().canonical_bytes(),
        evidence.profile().document().canonical_bytes()
    );
    assert_eq!(
        stored[0].public_keyring_bytes(),
        evidence.profile().public_keyring_bytes()
    );
    assert_eq!(stored[0].mappings().len(), 2);
    for (index, mapping) in stored[0].mappings().iter().enumerate() {
        assert_eq!(mapping.signed_oid(), &candidates[index].signed_oid);
        assert_eq!(mapping.unsigned_oid(), &candidates[index].unsigned_oid);
        assert_eq!(
            mapping.transform_digest(),
            evidence.batch().results()[index].transform().digest()
        );
        assert_eq!(
            mapping.verification_digest(),
            evidence.verification().digest()
        );
    }
    assert_eq!(
        stored[0].mappings()[1].parent_oid(),
        &candidates[0].signed_oid
    );
    assert!(
        !state
            .stage_native_verification(after.digest(), &store_id, evidence)
            .unwrap()
    );
    assert_eq!(state.head().unwrap(), &after);
    drop(state);
    let (state, phase) = PreparedMappingStore::recover_evidence_staging(
        &root,
        &journal,
        &journal_id,
        before.digest(),
    )
    .unwrap();
    assert_eq!(phase, gpgsign_state::CheckpointPhase::Committed);
    assert_eq!(state.head().unwrap(), &after);
    drop(state);
    drop(store);
    // Disposable fixture only: verify GC protection after closing both stores.
    fixture_command(&git, &control, &["prune", "--expire=2099-01-01"]);
    let store = engine.open_store(&control).await.unwrap();
    let mut state =
        PreparedMappingStore::open_evidence_staging(&root, &journal, &journal_id, after.digest())
            .unwrap();
    // The original wire record is in-window; a later historical recheck
    // must not manufacture a new wire record or change the settled journal.
    let later = UtcSeconds::new(now.as_u64() + 601).unwrap();
    let late_key = evidence_key(&plan, &ring, later);
    let late_keys = [HistoricalPublicKey {
        assessment: &late_key,
        keyring: &ring,
    }];
    let late_request = || PinOwnershipRequest {
        expected_head: after.digest(),
        binding,
        store_id: &store_id,
        keys: &late_keys,
        now: later,
    };
    assert_eq!(
        verify_and_record_initial_mapping(&engine, &store, &verifier, &mut state, late_request())
            .await
            .unwrap_err(),
        PinOwnershipError::Git(GitError::PlanWindowInvalid)
    );
    let recovered =
        reverify_persisted_initial_mapping(&engine, &store, &verifier, &state, late_request())
            .await
            .unwrap();
    assert_eq!(
        recovered.verification().digest(),
        stored[0].verification().digest()
    );
    assert_eq!(recovered.mappings(), stored[0].mappings());
    assert_eq!(state.head().unwrap(), &after);
    let pins = inspect_pin_ownership(&engine, &store, &state, &store_id)
        .await
        .unwrap();
    let reference = pins
        .owned()
        .iter()
        .find(|p| p.purpose() == gpgsign_state::RecoveryPinPurpose::Signed)
        .unwrap()
        .reference();
    fixture_command(&git, &control, &["update-ref", "-d", &reference]);
    assert_eq!(
        reverify_persisted_initial_mapping(&engine, &store, &verifier, &state, late_request())
            .await
            .unwrap_err(),
        PinOwnershipError::MissingRecordedPins
    );
    assert_eq!(state.head().unwrap(), &after);
    assert!(state.state().unwrap().control().unwrap().paused());
    drop(state);
    corrupt_aggregate_mapping(&root);
    assert_eq!(
        PreparedMappingStore::open_evidence_staging(&root, &journal, &journal_id, after.digest())
            .unwrap_err()
            .code(),
        ErrorCode::CorruptState
    );
    assert_eq!(fs::read_dir(scratch.path()).unwrap().count(), 0);
}

struct ContinuationEvidenceFixture {
    history: HistoryFixture,
    rotation: RotatedFixture,
    initial: ValidatedSigningPlan,
    next: ValidatedSigningPlan,
    configuration: ValidatedConfiguration,
    context: ValidatedResolutionContext,
    store_id: UuidId,
    journal_id: UuidId,
    now: UtcSeconds,
}

impl ContinuationEvidenceFixture {
    fn new(history: HistoryFixture) -> Self {
        let mut rotation = prepare_rotation(&history);
        let mut initial: Value = serde_json::from_slice(history.initial.canonical_bytes()).unwrap();
        initial["authorization"]["created_at"] = json!(history.now.as_u64() - 60);
        initial["authorization"]["expires_at"] = json!(history.now.as_u64() + 1);
        let initial = ValidatedSigningPlan::from_value(initial).unwrap();
        let recipe = &rotation.snapshot.records()[1];
        let context = rotation
            .snapshot
            .policy_for(&recipe.plan().document().plan_id)
            .unwrap()
            .context()
            .clone();
        let mut next: Value = serde_json::from_slice(recipe.plan().canonical_bytes()).unwrap();
        // Evidence output must follow recipe order, not lexical plan-ID order.
        next["plan_id"] = json!("00000000-0000-4000-8000-000000000008");
        next["authorization"]["created_at"] = json!(history.now.as_u64());
        next["authorization"]["expires_at"] = json!(history.now.as_u64() + 600);
        let next = ValidatedSigningPlan::from_value(next).unwrap();
        let mut configuration = history.config.document().clone();
        configuration["signingProfiles"][0]["fingerprint"] =
            json!(next.document().signing.primary_fingerprint);
        configuration["signingProfiles"][0]["signingSubkeyFingerprint"] =
            json!(next.document().signing.signing_fingerprint);
        let configuration =
            ValidatedConfiguration::from_json(&serde_json::to_vec(&configuration).unwrap())
                .unwrap();
        assert_eq!(configuration.digest(), context.configuration_digest());
        let now = UtcSeconds::new(history.now.as_u64() + 2).unwrap();
        rotation.old_key.observed_at = now;
        rotation.new_key.observed_at = now;
        Self {
            history,
            rotation,
            initial,
            next,
            configuration,
            context,
            store_id: UuidId::parse("00000000-0000-4000-8000-0000000000d1").unwrap(),
            journal_id: UuidId::parse("00000000-0000-4000-8000-0000000000d2").unwrap(),
            now,
        }
    }

    fn paths(&self, label: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        (
            self.history.directory.path().join(format!("{label}-state")),
            self.history
                .directory
                .path()
                .join(format!("{label}-journal")),
        )
    }

    fn create_state(&self, label: &str) -> PreparedMappingStore {
        let (root, journal) = self.paths(label);
        let mut state =
            PreparedMappingStore::create_evidence_staging(root, journal, &self.journal_id).unwrap();
        state
            .stage_configuration(&self.history.config, self.history.now)
            .unwrap();
        state
            .stage_resolution(&self.history.context, self.history.now)
            .unwrap();
        state
            .stage_mapping_recipe(
                &self.initial,
                &self.history.candidates[..1],
                self.history.now,
            )
            .unwrap();
        state
    }

    fn append(&self, state: &mut PreparedMappingStore) {
        state
            .stage_configuration(&self.configuration, self.now)
            .unwrap();
        state.stage_resolution(&self.context, self.now).unwrap();
        let candidate = MappingCandidate {
            unsigned_oid: self.history.candidates[1].unsigned_oid.clone(),
            signed_oid: self.rotation.signed_oid.clone(),
        };
        state
            .stage_mapping_recipe(&self.next, &[candidate], self.now)
            .unwrap();
    }

    fn keys(&self) -> [HistoricalPublicKey<'_>; 2] {
        [
            HistoricalPublicKey {
                assessment: &self.rotation.old_key,
                keyring: &self.history.ring,
            },
            HistoricalPublicKey {
                assessment: &self.rotation.new_key,
                keyring: &self.rotation.new_ring,
            },
        ]
    }

    fn request<'a>(
        &'a self,
        head: &'a ContentDigest,
        keys: &'a [HistoricalPublicKey<'a>],
        now: UtcSeconds,
    ) -> PinOwnershipRequest<'a> {
        PinOwnershipRequest {
            expected_head: head,
            binding: &self.initial.document().binding_id,
            store_id: &self.store_id,
            keys,
            now,
        }
    }
}

fn assert_same_staged_batch(actual: &StagedVerificationBatch, expected: &StagedVerificationBatch) {
    assert_eq!(actual.plan_id(), expected.plan_id());
    assert_eq!(actual.store_id(), expected.store_id());
    assert_eq!(
        actual.verification().canonical_bytes(),
        expected.verification().canonical_bytes()
    );
    assert_eq!(
        actual.profile().canonical_bytes(),
        expected.profile().canonical_bytes()
    );
    assert_eq!(actual.git_config_bytes(), expected.git_config_bytes());
    assert_eq!(actual.gpg_config_bytes(), expected.gpg_config_bytes());
    assert_eq!(
        actual.public_keyring_bytes(),
        expected.public_keyring_bytes()
    );
    assert_eq!(actual.mappings(), expected.mappings());
}

async fn continuation_key_denials(
    fixture: &ContinuationEvidenceFixture,
    state: &mut PreparedMappingStore,
    head: &TransactionCheckpoint,
) {
    for (bad, expected) in [
        (
            HistoricalKeyAssessment {
                disposition: HistoricalKeyDisposition::Revoked,
                ..fixture.rotation.old_key.clone()
            },
            GitError::KeyRevoked,
        ),
        (
            HistoricalKeyAssessment {
                disposition: HistoricalKeyDisposition::Unknown,
                ..fixture.rotation.old_key.clone()
            },
            GitError::KeyAssessmentInvalid,
        ),
        (
            HistoricalKeyAssessment {
                observed_at: fixture.now.checked_sub(1).unwrap(),
                ..fixture.rotation.old_key.clone()
            },
            GitError::KeyAssessmentInvalid,
        ),
    ] {
        let keys = [
            HistoricalPublicKey {
                assessment: &bad,
                keyring: &fixture.history.ring,
            },
            HistoricalPublicKey {
                assessment: &fixture.rotation.new_key,
                keyring: &fixture.rotation.new_ring,
            },
        ];
        assert_eq!(
            Box::pin(verify_and_record_mapping_continuation(
                &fixture.history.engine,
                &fixture.history.store,
                &fixture.history.verifier,
                state,
                fixture.request(head.digest(), &keys, fixture.now),
            ))
            .await
            .unwrap_err(),
            PinOwnershipError::Git(expected)
        );
        assert_eq!(state.head().unwrap(), head);
    }
}

async fn continuation_pin_denial(
    fixture: &ContinuationEvidenceFixture,
    state: &mut PreparedMappingStore,
    head: &TransactionCheckpoint,
) {
    let pins = Box::pin(inspect_pin_ownership(
        &fixture.history.engine,
        &fixture.history.store,
        state,
        &fixture.store_id,
    ))
    .await
    .unwrap();
    let pin = pins
        .owned()
        .iter()
        .find(|pin| {
            pin.plan_id() == &fixture.initial.document().plan_id
                && pin.purpose() == gpgsign_state::RecoveryPinPurpose::Signed
        })
        .unwrap();
    let reference = pin.reference();
    fixture_command(
        &fixture.history.git,
        &fixture.history.control,
        &["update-ref", "-d", &reference],
    );
    let keys = fixture.keys();
    assert_eq!(
        Box::pin(verify_and_record_mapping_continuation(
            &fixture.history.engine,
            &fixture.history.store,
            &fixture.history.verifier,
            state,
            fixture.request(head.digest(), &keys, fixture.now),
        ))
        .await
        .unwrap_err(),
        PinOwnershipError::MissingRecordedPins
    );
    assert_eq!(state.head().unwrap(), head);
    assert!(!fixture.history.store.git_dir().join(&reference).exists());
    // Only this disposable test restores the exact deliberately removed ref.
    fixture_command(
        &fixture.history.git,
        &fixture.history.control,
        &["update-ref", &reference, pin.oid().hex()],
    );
}

async fn continuation_time_denial(
    fixture: &ContinuationEvidenceFixture,
    state: &PreparedMappingStore,
    head: &TransactionCheckpoint,
) {
    let before_recording = fixture.now.checked_sub(1).unwrap();
    let old_key = evidence_key(&fixture.initial, &fixture.history.ring, before_recording);
    let new_key = evidence_key(&fixture.next, &fixture.rotation.new_ring, before_recording);
    let keys = [
        HistoricalPublicKey {
            assessment: &old_key,
            keyring: &fixture.history.ring,
        },
        HistoricalPublicKey {
            assessment: &new_key,
            keyring: &fixture.rotation.new_ring,
        },
    ];
    assert_eq!(
        Box::pin(reverify_persisted_mapping_history(
            &fixture.history.engine,
            &fixture.history.store,
            &fixture.history.verifier,
            state,
            fixture.request(head.digest(), &keys, before_recording),
        ))
        .await
        .unwrap_err(),
        PinOwnershipError::Git(GitError::PlanWindowInvalid)
    );
    assert_eq!(state.head().unwrap(), head);
}

fn corrupt_remove_initial_evidence(root: &std::path::Path, plan: &ValidatedSigningPlan) {
    let db = rusqlite::Connection::open(root.join(gpgsign_state::DATABASE_FILE_NAME)).unwrap();
    db.pragma_update(None, "recursive_triggers", true).unwrap();
    assert!(
        db.execute(
            "DELETE FROM staged_verification_batch WHERE plan_id=?1",
            [plan.document().plan_id.as_str()],
        )
        .is_err()
    );
    let trigger: String = db
        .query_row(
            "SELECT sql FROM sqlite_schema WHERE name='staged_verification_batch_delete'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    db.execute_batch("DROP TRIGGER staged_verification_batch_delete")
        .unwrap();
    assert_eq!(
        db.execute(
            "DELETE FROM staged_verification_batch WHERE plan_id=?1",
            [plan.document().plan_id.as_str()],
        )
        .unwrap(),
        1
    );
    db.execute_batch(&trigger).unwrap();
}

async fn finish_continuation_evidence(
    fixture: ContinuationEvidenceFixture,
    state: PreparedMappingStore,
    initial_record: StagedVerificationBatch,
    next_record: StagedVerificationBatch,
) {
    eprintln!("Continuation evidence phase: reopen, expiry and corruption");
    let (root, journal) = fixture.paths("continuation");
    let after = state.head().unwrap().clone();
    drop(state);
    let ContinuationEvidenceFixture {
        history:
            HistoryFixture {
                engine,
                store,
                git,
                control,
                verifier,
                ring,
                scratch,
                directory: _directory,
                now,
                candidates,
                ..
            },
        rotation,
        initial,
        next,
        store_id,
        journal_id,
        ..
    } = fixture;
    drop(store);
    fixture_command(&git, &control, &["prune", "--expire=2099-01-01"]);
    let store = Box::pin(engine.open_store(&control)).await.unwrap();
    // The competing old-key second output had no recovery pin.
    assert_eq!(
        Box::pin(engine.read_commit(&store, &candidates[1].signed_oid))
            .await
            .unwrap_err(),
        GitError::MissingObject
    );
    let mut state =
        PreparedMappingStore::open_evidence_staging(&root, &journal, &journal_id, after.digest())
            .unwrap();
    let later = UtcSeconds::new(now.as_u64() + 601).unwrap();
    let old_key = evidence_key(&initial, &ring, later);
    let new_key = evidence_key(&next, &rotation.new_ring, later);
    let keys = [
        HistoricalPublicKey {
            assessment: &old_key,
            keyring: &ring,
        },
        HistoricalPublicKey {
            assessment: &new_key,
            keyring: &rotation.new_ring,
        },
    ];
    let request = || PinOwnershipRequest {
        expected_head: after.digest(),
        binding: &initial.document().binding_id,
        store_id: &store_id,
        keys: &keys,
        now: later,
    };
    assert_eq!(
        Box::pin(verify_and_record_mapping_continuation(
            &engine,
            &store,
            &verifier,
            &mut state,
            request()
        ))
        .await
        .unwrap_err(),
        PinOwnershipError::Git(GitError::PlanWindowInvalid)
    );
    let recovered = Box::pin(reverify_persisted_mapping_history(
        &engine,
        &store,
        &verifier,
        &state,
        request(),
    ))
    .await
    .unwrap();
    assert_eq!(recovered.len(), 2);
    assert_same_staged_batch(&recovered[0], &initial_record);
    assert_same_staged_batch(&recovered[1], &next_record);
    assert_eq!(state.head().unwrap(), &after);
    let pins = Box::pin(inspect_pin_ownership(&engine, &store, &state, &store_id))
        .await
        .unwrap();
    assert!(pins.is_consistent());
    let missing = pins
        .owned()
        .iter()
        .find(|pin| {
            pin.plan_id() == &initial.document().plan_id
                && pin.purpose() == gpgsign_state::RecoveryPinPurpose::Signed
        })
        .unwrap();
    let reference = missing.reference();
    fixture_command(&git, &control, &["update-ref", "-d", &reference]);
    assert_eq!(
        Box::pin(reverify_persisted_mapping_history(
            &engine,
            &store,
            &verifier,
            &state,
            request()
        ))
        .await
        .unwrap_err(),
        PinOwnershipError::MissingRecordedPins
    );
    assert!(!store.git_dir().join(&reference).exists());
    assert_eq!(state.head().unwrap(), &after);
    assert!(state.state().unwrap().control().unwrap().paused());
    drop(state);
    // Restore the schema after offline tampering. A missing predecessor
    // must fail catalog reconstruction, not only checkpoint comparison.
    corrupt_remove_initial_evidence(&root, &initial);
    assert_eq!(
        PreparedMappingStore::open_evidence_staging(&root, &journal, &journal_id, after.digest())
            .unwrap_err()
            .code(),
        ErrorCode::CorruptState
    );
    assert_eq!(fs::read_dir(scratch.path()).unwrap().count(), 0);
}

async fn continuation_initial_evidence(
    fixture: &ContinuationEvidenceFixture,
    state: &mut PreparedMappingStore,
) -> StagedVerificationBatch {
    eprintln!("Continuation evidence phase: initial aggregate");
    let initial_key = evidence_key(&fixture.initial, &fixture.history.ring, fixture.history.now);
    let initial_keys = [HistoricalPublicKey {
        assessment: &initial_key,
        keyring: &fixture.history.ring,
    }];
    let before_pins = state.head().unwrap().clone();
    Box::pin(retain_and_record_keyed_history(
        &fixture.history.engine,
        &fixture.history.store,
        &fixture.history.verifier,
        state,
        fixture.request(before_pins.digest(), &initial_keys, fixture.history.now),
    ))
    .await
    .unwrap();
    let before_initial = state.head().unwrap().clone();
    Box::pin(verify_and_record_initial_mapping(
        &fixture.history.engine,
        &fixture.history.store,
        &fixture.history.verifier,
        state,
        fixture.request(before_initial.digest(), &initial_keys, fixture.history.now),
    ))
    .await
    .unwrap();
    state
        .state()
        .unwrap()
        .staged_verification_batches()
        .unwrap()
        .remove(0)
}

async fn continuation_prefix_revalidation(
    fixture: &ContinuationEvidenceFixture,
    state: &mut PreparedMappingStore,
    initial_record: &StagedVerificationBatch,
) -> TransactionCheckpoint {
    eprintln!("Continuation evidence phase: appended prefix and denials");
    fixture.append(state);
    let keys = fixture.keys();
    let before_retention = state.head().unwrap().clone();
    Box::pin(retain_and_record_keyed_history(
        &fixture.history.engine,
        &fixture.history.store,
        &fixture.history.verifier,
        state,
        fixture.request(before_retention.digest(), &keys, fixture.now),
    ))
    .await
    .unwrap();
    let before = state.head().unwrap().clone();
    assert_eq!(
        Box::pin(verify_and_record_mapping_continuation(
            &fixture.history.engine,
            &fixture.history.store,
            &fixture.history.verifier,
            state,
            fixture.request(before_retention.digest(), &keys, fixture.now),
        ))
        .await
        .unwrap_err(),
        PinOwnershipError::State(ErrorCode::CheckpointMismatch.into())
    );
    // Appending an unverified tip must preserve read-only access to the
    // exact old record while rechecking the complete rotated history.
    let prefix = Box::pin(reverify_persisted_mapping_history(
        &fixture.history.engine,
        &fixture.history.store,
        &fixture.history.verifier,
        state,
        fixture.request(before.digest(), &keys, fixture.now),
    ))
    .await
    .unwrap();
    assert_eq!(prefix.len(), 1);
    assert_same_staged_batch(&prefix[0], initial_record);
    let first = Box::pin(reverify_persisted_initial_mapping(
        &fixture.history.engine,
        &fixture.history.store,
        &fixture.history.verifier,
        state,
        fixture.request(before.digest(), &keys, fixture.now),
    ))
    .await
    .unwrap();
    assert_same_staged_batch(&first, initial_record);
    assert_eq!(state.head().unwrap(), &before);
    Box::pin(continuation_key_denials(fixture, state, &before)).await;
    Box::pin(continuation_pin_denial(fixture, state, &before)).await;

    before
}

async fn continuation_write_evidence(
    fixture: &ContinuationEvidenceFixture,
    state: &mut PreparedMappingStore,
    initial_record: &StagedVerificationBatch,
    before: &TransactionCheckpoint,
) -> StagedVerificationBatch {
    eprintln!("Continuation evidence phase: continuation aggregate and replay");
    let keys = fixture.keys();
    let mut gap = fixture.create_state("continuation-gap");
    fixture.append(&mut gap);
    let gap_head = gap.head().unwrap().clone();
    Box::pin(retain_and_record_keyed_history(
        &fixture.history.engine,
        &fixture.history.store,
        &fixture.history.verifier,
        &mut gap,
        fixture.request(gap_head.digest(), &keys, fixture.now),
    ))
    .await
    .unwrap();
    let gap_head = gap.head().unwrap().clone();
    assert_eq!(
        Box::pin(verify_and_record_mapping_continuation(
            &fixture.history.engine,
            &fixture.history.store,
            &fixture.history.verifier,
            &mut gap,
            fixture.request(gap_head.digest(), &keys, fixture.now),
        ))
        .await
        .unwrap_err(),
        PinOwnershipError::UnrecordedVerification
    );
    assert_eq!(gap.head().unwrap(), &gap_head);
    let recorded = Box::pin(verify_and_record_mapping_continuation(
        &fixture.history.engine,
        &fixture.history.store,
        &fixture.history.verifier,
        state,
        fixture.request(before.digest(), &keys, fixture.now),
    ))
    .await
    .unwrap();
    let after = recorded.checkpoint().clone();
    assert_eq!(after.sequence(), before.sequence() + 2);
    assert_eq!(after.state().audit(), before.state().audit());
    assert_eq!(after.state().mapping(), before.state().mapping());
    assert_eq!(after.state().pins(), before.state().pins());
    assert_ne!(after.state().evidence(), before.state().evidence());
    assert_eq!(
        recorded.evidence().verification().document().verified_at,
        fixture.now
    );
    assert_eq!(
        recorded.evidence().batch().results()[0]
            .commit()
            .signature()
            .signer(),
        &fixture.rotation.new_key.signer
    );
    // A real native continuation token cannot bypass the state writer's
    // requirement for a complete predecessor evidence prefix.
    assert!(
        gap.stage_native_verification(gap_head.digest(), &fixture.store_id, recorded.evidence(),)
            .is_err()
    );
    assert_eq!(gap.head().unwrap(), &gap_head);
    drop(gap);
    let replay = Box::pin(verify_and_record_mapping_continuation(
        &fixture.history.engine,
        &fixture.history.store,
        &fixture.history.verifier,
        state,
        fixture.request(after.digest(), &keys, fixture.now),
    ))
    .await
    .unwrap();
    assert_eq!(replay.checkpoint(), &after);
    let records = Box::pin(reverify_persisted_mapping_history(
        &fixture.history.engine,
        &fixture.history.store,
        &fixture.history.verifier,
        state,
        fixture.request(after.digest(), &keys, fixture.now),
    ))
    .await
    .unwrap();
    assert_eq!(records.len(), 2);
    assert_same_staged_batch(&records[0], initial_record);
    assert_eq!(records[1].plan_id(), &fixture.next.document().plan_id);
    assert_eq!(
        records[1].mappings()[0].parent_oid(),
        &fixture.history.candidates[0].signed_oid
    );
    assert_eq!(
        records[1].mappings()[0].signed_oid(),
        &fixture.rotation.signed_oid
    );
    assert_eq!(state.head().unwrap(), &after);
    Box::pin(continuation_time_denial(fixture, state, &after)).await;
    records[1].clone()
}

async fn run_persisted_continuation_mapping() {
    let fixture = ContinuationEvidenceFixture::new(Box::pin(prepare_history()).await);
    let mut state = fixture.create_state("continuation");
    let initial = Box::pin(continuation_initial_evidence(&fixture, &mut state)).await;
    let before = Box::pin(continuation_prefix_revalidation(
        &fixture, &mut state, &initial,
    ))
    .await;
    let next = Box::pin(continuation_write_evidence(
        &fixture, &mut state, &initial, &before,
    ))
    .await;
    Box::pin(finish_continuation_evidence(fixture, state, initial, next)).await;
}

// Infer the opaque async return type without constructing a future or running
// an operation. These bounded diagnostics distinguish test-frame composition
// from a large production future under the runner's unchanged default stack.
fn async_future_size<Args, Output>(_: impl FnOnce(Args) -> Output) -> usize {
    std::mem::size_of::<Output>()
}

#[tokio::test]
#[ignore = "requires explicitly selected diagnostic GnuPG and Git executables"]
async fn native_persisted_continuation_mapping() {
    let runner_size = async_future_size(|()| run_persisted_continuation_mapping());
    let operation_size = async_future_size(
        |(engine, store, verifier, state, request): (
            &'static GitEngine,
            &'static gpgsign_git::ManagedStore,
            &'static OpenPgpVerifier,
            &'static mut PreparedMappingStore,
            PinOwnershipRequest<'static>,
        )| verify_and_record_mapping_continuation(engine, store, verifier, state, request),
    );
    let initial_size = async_future_size(
        |(engine, store, verifier, state, request): (
            &'static GitEngine,
            &'static gpgsign_git::ManagedStore,
            &'static OpenPgpVerifier,
            &'static mut PreparedMappingStore,
            PinOwnershipRequest<'static>,
        )| verify_and_record_initial_mapping(engine, store, verifier, state, request),
    );
    eprintln!(
        "Continuation future bytes: runner={runner_size}, initial={initial_size}, continuation={operation_size}"
    );
    Box::pin(run_persisted_continuation_mapping()).await;
}
