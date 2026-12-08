//! Native verification and synthetic signing with isolated, disposable fixtures.
use std::{
    fs,
    time::{SystemTime, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use gpgsign_config::{
    ResolvedPolicy, ValidatedConfiguration, ValidatedResolutionContext, resolve_policy,
};
use gpgsign_domain::{ContentDigest, UtcSeconds};
use gpgsign_git::{GitError, OpenPgpVerifier, PublicKeyring};
use serde_json::{Value, json};

#[path = "support/disposable_signer.rs"]
mod disposable_signer;

fn fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/openpgp-detached-v1.json")).unwrap()
}

fn policy(fixture: &Value) -> ResolvedPolicy {
    policy_with(fixture, |_| {})
}

fn policy_with(fixture: &Value, edit: impl FnOnce(&mut Value)) -> ResolvedPolicy {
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
    resolve_policy(&config, &context).unwrap()
}

fn digest(fixture: &Value, name: &str) -> ContentDigest {
    ContentDigest::parse(fixture[name].as_str().unwrap()).unwrap()
}

#[test]
fn public_export_requires_exact_digest_and_rejects_secret_packet_tags() {
    let fixture = fixture();
    let bytes = STANDARD
        .decode(fixture["public_export_b64"].as_str().unwrap())
        .unwrap();
    let expected = digest(&fixture, "public_export_sha256");
    assert_eq!(
        PublicKeyring::from_export(&bytes, &expected)
            .unwrap()
            .digest(),
        &expected
    );
    assert_eq!(
        PublicKeyring::from_export(&bytes, &digest(&fixture, "signature_sha256")).unwrap_err(),
        GitError::OpenPgpProfileMismatch
    );
    let mut malformed = bytes;
    malformed.extend_from_slice(&[0xc5, 1, 4]);
    assert_eq!(
        PublicKeyring::from_export(&malformed, &expected).unwrap_err(),
        GitError::OpenPgpInvalidPacket
    );
}

/// This test is invoked explicitly by the mandatory native provider CI step.
/// The ordinary workspace suite requires no external GnuPG installation.
#[tokio::test]
#[ignore = "requires an explicitly selected diagnostic GnuPG executable"]
async fn native_public_only_verification() {
    let executable = std::env::var_os("GPGSIGN_TEST_GPG").expect("explicit diagnostic GnuPG");
    let pin = ContentDigest::parse(
        &std::env::var("GPGSIGN_TEST_GPG_SHA256").expect("diagnostic executable digest"),
    )
    .unwrap();
    let mut builder = tempfile::Builder::new();
    builder.prefix("gpgsign public test-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let scratch = builder.tempdir().unwrap();
    let verifier = OpenPgpVerifier::new(executable, &pin, scratch.path()).unwrap();
    let fixture = fixture();
    let public = STANDARD
        .decode(fixture["public_export_b64"].as_str().unwrap())
        .unwrap();
    let ring =
        PublicKeyring::from_export(&public, &digest(&fixture, "public_export_sha256")).unwrap();
    let signature = STANDARD
        .decode(fixture["signature_b64"].as_str().unwrap())
        .unwrap();
    let payload = fixture["payload"].as_str().unwrap().as_bytes();
    let now = UtcSeconds::new(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    let resolved = policy(&fixture);
    let verified = verifier
        .verify(&resolved, &ring, payload, &signature, now)
        .await
        .unwrap();
    assert_eq!(
        verified.primary().as_str(),
        fixture["primary"].as_str().unwrap()
    );
    assert_eq!(
        verified.signer().as_str(),
        fixture["signer"].as_str().unwrap()
    );
    assert_eq!(
        verified.created_at().as_u64(),
        fixture["created_at"].as_u64().unwrap()
    );
    assert_eq!(
        verified.payload_digest(),
        &digest(&fixture, "payload_sha256")
    );
    assert_eq!(
        verified.signature_digest(),
        &digest(&fixture, "signature_sha256")
    );
    assert_eq!(verified.keyring_digest(), ring.digest());
    assert_eq!(verified.executable_digest(), &pin);
    assert_eq!(fs::read_dir(scratch.path()).unwrap().count(), 0);

    let mut tampered = payload.to_vec();
    tampered[0] ^= 1;
    assert_eq!(
        verifier
            .verify(&resolved, &ring, &tampered, &signature, now)
            .await
            .unwrap_err(),
        GitError::OpenPgpSignatureRejected
    );
    let mut wrong = fixture.clone();
    wrong["signer"] = json!("2222222222222222222222222222222222222222");
    assert_eq!(
        verifier
            .verify(&policy(&wrong), &ring, payload, &signature, now)
            .await
            .unwrap_err(),
        GitError::OpenPgpProfileMismatch
    );
    let mut twice = signature.clone();
    twice.extend_from_slice(&signature);
    assert_eq!(
        verifier
            .verify(&resolved, &ring, payload, &twice, now)
            .await
            .unwrap_err(),
        GitError::OpenPgpInvalidPacket
    );
    assert_eq!(fs::read_dir(scratch.path()).unwrap().count(), 0);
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

/// The mandatory native-provider CI driver executes this test explicitly.
/// Every object and public key is synthetic; no actual repository is modified.
#[tokio::test]
#[ignore = "requires explicitly selected diagnostic GnuPG and Git executables"]
async fn native_signed_commit_verification() {
    use gpgsign_git::{CommitVerificationRequest, GitEngine, GitLimits, TrustedGit};

    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/openpgp-git-commit-v1.json")).unwrap();
    let resolved = policy(&fixture);
    let ring = PublicKeyring::from_export(
        &decode_field(&fixture, "public_export_b64"),
        &digest(&fixture, "public_export_sha256"),
    )
    .unwrap();
    let executable = std::env::var_os("GPGSIGN_TEST_GPG").expect("explicit diagnostic GnuPG");
    let pin = ContentDigest::parse(&std::env::var("GPGSIGN_TEST_GPG_SHA256").unwrap()).unwrap();
    let mut builder = tempfile::Builder::new();
    builder.prefix("gpgsign commit verification-");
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
    let parent = write_object(
        &git,
        &control,
        "commit",
        &decode_field(&fixture, "parent_b64"),
    );
    assert_eq!(tree.hex(), fixture["tree_oid"].as_str().unwrap());
    assert_eq!(parent.hex(), fixture["parent_oid"].as_str().unwrap());
    let now = UtcSeconds::new(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        let unsigned = decode_field(case, "unsigned_b64");
        let signed = decode_field(case, "signed_b64");
        let unsigned_oid = write_object(&git, &control, "commit", &unsigned);
        let signed_oid = write_object(&git, &control, "commit", &signed);
        assert_eq!(unsigned_oid.hex(), case["unsigned_oid"].as_str().unwrap());
        assert_eq!(signed_oid.hex(), case["signed_oid"].as_str().unwrap());
        let verified = engine
            .verify_signed_commit(
                &store,
                &verifier,
                CommitVerificationRequest {
                    unsigned_oid: &unsigned_oid,
                    signed_oid: &signed_oid,
                    policy: &resolved,
                    keyring: &ring,
                    now,
                },
            )
            .await
            .unwrap();
        assert_eq!(verified.unsigned_oid(), &unsigned_oid);
        assert_eq!(verified.signed_oid(), &signed_oid);
        assert_eq!(verified.tree_oid(), &tree);
        assert_eq!(verified.parent_oid(), &parent);
        assert_eq!(verified.policy_digest(), resolved.policy().digest());
        assert_eq!(
            verified.configuration_digest(),
            resolved.configuration_digest()
        );
        assert_eq!(
            verified.signature().payload_digest(),
            &digest(case, "payload_sha256")
        );
        assert_eq!(
            verified.signature().signature_digest(),
            &digest(case, "signature_sha256")
        );
        assert_eq!(
            verified.signature().signer().as_str(),
            fixture["signer"].as_str().unwrap()
        );

        let mut altered_unsigned = unsigned.clone();
        altered_unsigned.push(b'!');
        let altered_oid = write_object(&git, &control, "commit", &altered_unsigned);
        assert_eq!(
            engine
                .verify_signed_commit(
                    &store,
                    &verifier,
                    CommitVerificationRequest {
                        unsigned_oid: &altered_oid,
                        signed_oid: &signed_oid,
                        policy: &resolved,
                        keyring: &ring,
                        now,
                    },
                )
                .await
                .unwrap_err(),
            GitError::CommitMetadataMismatch
        );
        // Rehash BOTH changed objects: exact metadata comparison now succeeds
        // but the original signature must fail cryptographic verification.
        let mut altered_signed = signed;
        altered_signed.push(b'!');
        let altered_signed_oid = write_object(&git, &control, "commit", &altered_signed);
        assert_eq!(
            engine
                .verify_signed_commit(
                    &store,
                    &verifier,
                    CommitVerificationRequest {
                        unsigned_oid: &altered_oid,
                        signed_oid: &altered_signed_oid,
                        policy: &resolved,
                        keyring: &ring,
                        now,
                    },
                )
                .await
                .unwrap_err(),
            GitError::OpenPgpSignatureRejected
        );
    }
    assert_eq!(fs::read_dir(scratch.path()).unwrap().count(), 0);
}

fn batch_policy(fixture: &Value, allowed: bool) -> ResolvedPolicy {
    policy_with(fixture, |value| {
        let identity = &mut value["identityProfiles"][0];
        identity["committer"] = json!({
            "name": "Synthetic Committer",
            "email": "committer@example.invalid"
        });
        identity["allowedAuthors"] = json!([{
            "name": if allowed { "Synthetic Author" } else { "Other Author" },
            "email": "author@example.invalid"
        }]);
    })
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

#[tokio::test]
#[ignore = "requires explicitly selected diagnostic GnuPG and Git executables"]
async fn native_plan_batch_verification() {
    use gpgsign_contracts::ValidatedSigningPlan;
    use gpgsign_git::{CommitCandidate, GitEngine, GitLimits, PlanVerificationRequest, TrustedGit};

    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/openpgp-git-commit-v1.json")).unwrap();
    let resolved = batch_policy(&fixture, true);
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
    let first = &fixture["cases"][0];
    let unsigned = decode_field(first, "unsigned_b64");
    let signed = decode_field(first, "signed_b64");
    let unsigned_oid =
        gpgsign_domain::GitOid::sha1(first["unsigned_oid"].as_str().unwrap()).unwrap();
    let signed_oid = write_object(&git, &control, "commit", &signed);
    // The source differs in its committer. Only the planned output matches
    // the public fixture's real signature, so this is a genuine transformation.
    let source_bytes = String::from_utf8(unsigned.clone()).unwrap().replace(
        "committer Synthetic Committer",
        "committer Source Committer",
    );
    let source = write_object(&git, &control, "commit", source_bytes.as_bytes());
    assert_ne!(source, unsigned_oid);
    let suffix_bytes = source_bytes
        .replace(
            &format!("parent {}", base.hex()),
            &format!("parent {}", source.hex()),
        )
        .replace("no final newline", "unselected suffix");
    let suffix = write_object(&git, &control, "commit", suffix_bytes.as_bytes());
    let now = UtcSeconds::new(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    let data = batch_plan(
        &resolved,
        &base,
        &source,
        &suffix,
        &tree,
        b"no final newline",
        now,
    );
    let plan = ValidatedSigningPlan::from_value(data.clone()).unwrap();
    assert_eq!(
        Box::pin(engine.preflight_initial_entry(&store, &plan, &resolved, now))
            .await
            .unwrap(),
        unsigned_oid
    );
    let candidates = [CommitCandidate {
        unsigned_oid,
        signed_oid,
    }];
    let request = PlanVerificationRequest {
        plan: &plan,
        policy: &resolved,
        keyring: &ring,
        candidates: &candidates,
        now,
    };
    let result = engine
        .verify_plan_batch(&store, &verifier, request)
        .await
        .unwrap();
    assert_eq!(result.plan_digest(), plan.digest());
    assert_eq!(result.verified_at(), now);
    assert_eq!(result.results().len(), 1);
    let entry = &result.results()[0];
    assert_eq!(entry.transform().document().source_oid, source);
    assert_eq!(
        entry.transform().document().parent_oids.as_slice(),
        std::slice::from_ref(&base)
    );
    assert_eq!(entry.commit().signed_oid(), &candidates[0].signed_oid);
    assert_eq!(
        entry.commit().signature().payload_digest(),
        &digest(first, "payload_sha256")
    );

    // Valid document shape is insufficient for any of these substitutions.
    let mut wrong_policy = data.clone();
    wrong_policy["policy"]["revision_id"] = json!("00000000-0000-4000-8000-000000000099");
    let mut wrong_source = data.clone();
    wrong_source["commits"][0]["source_message_b64"] = json!(STANDARD.encode(b"changed"));
    wrong_source["commits"][0]["output_message_b64"] =
        wrong_source["commits"][0]["source_message_b64"].clone();
    let mut wrong_output = data.clone();
    wrong_output["commits"][0]["committer_time"] = json!(1700000001);
    let mut wrong_suffix = data.clone();
    let unrelated = write_object(
        &git,
        &control,
        "commit",
        &decode_field(&fixture["cases"][1], "unsigned_b64"),
    );
    wrong_suffix["observed_source_head_oid"] = json!(unrelated);
    wrong_suffix["eligible_source_oids"][1] = json!(unrelated);
    let mut wrong_route = data.clone();
    wrong_route["destination"]["ref"] = json!("refs/heads/fix/other");
    let mut wrong_identity = data.clone();
    wrong_identity["identity"]["name"] = json!("Other Committer");
    let mut expired = data.clone();
    expired["authorization"]["expires_at"] = json!(now);
    let mut credential = data.clone();
    credential["destination"]["credential_profile_id"] =
        json!("00000000-0000-4000-8000-000000000099");
    for (bad, expected) in [
        (wrong_policy, GitError::PlanPolicyMismatch),
        (wrong_source, GitError::CommitMetadataMismatch),
        (wrong_output, GitError::CommitMetadataMismatch),
        (wrong_suffix, GitError::HistoryNotLinear),
        (wrong_route, GitError::PlanPolicyMismatch),
        (wrong_identity, GitError::PlanPolicyMismatch),
        (expired, GitError::PlanWindowInvalid),
        (credential, GitError::UnsupportedAdapter),
    ] {
        let bad = ValidatedSigningPlan::from_value(bad).unwrap();
        assert_eq!(
            engine
                .verify_plan_batch(
                    &store,
                    &verifier,
                    PlanVerificationRequest {
                        plan: &bad,
                        policy: &resolved,
                        keyring: &ring,
                        candidates: &candidates,
                        now,
                    }
                )
                .await
                .unwrap_err(),
            expected
        );
    }
    let denied = batch_policy(&fixture, false);
    // Use a matching policy digest, not a deliberately stale policy document.
    let denied_plan = ValidatedSigningPlan::from_value(batch_plan(
        &denied,
        &base,
        &source,
        &suffix,
        &tree,
        b"no final newline",
        now,
    ))
    .unwrap();
    assert_eq!(
        engine
            .verify_plan_batch(
                &store,
                &verifier,
                PlanVerificationRequest {
                    plan: &denied_plan,
                    policy: &denied,
                    keyring: &ring,
                    candidates: &candidates,
                    now,
                }
            )
            .await
            .unwrap_err(),
        GitError::PlanPolicyMismatch
    );
    assert_eq!(
        engine
            .verify_plan_batch(
                &store,
                &verifier,
                PlanVerificationRequest {
                    plan: &plan,
                    policy: &resolved,
                    keyring: &ring,
                    candidates: &[],
                    now,
                }
            )
            .await
            .unwrap_err(),
        GitError::InvalidSelection
    );
    assert_eq!(fs::read_dir(scratch.path()).unwrap().count(), 0);
}

#[tokio::test]
#[ignore = "requires explicitly selected diagnostic GnuPG and Git executables"]
async fn native_multi_entry_batch_verification() {
    use gpgsign_contracts::ValidatedSigningPlan;
    use gpgsign_git::{
        CommitCandidate, CommitVerificationRequest, GitEngine, GitLimits, PlanVerificationRequest,
        TrustedGit,
    };

    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/openpgp-git-batch-v1.json")).unwrap();
    let resolved = batch_policy(&fixture, true);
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
            CommitCandidate {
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
    let plan = ValidatedSigningPlan::from_value(data).unwrap();
    let selected = &candidates[..2];
    let verified = engine
        .verify_plan_batch(
            &store,
            &verifier,
            PlanVerificationRequest {
                plan: &plan,
                policy: &resolved,
                keyring: &ring,
                candidates: selected,
                now,
            },
        )
        .await
        .unwrap();
    assert_eq!(verified.plan_digest(), plan.digest());
    assert_eq!(verified.results().len(), 2);
    for (index, entry) in verified.results().iter().enumerate() {
        let parent = if index == 0 {
            &base
        } else {
            &selected[index - 1].signed_oid
        };
        assert_eq!(
            entry.transform().document().parent_oids.as_slice(),
            std::slice::from_ref(parent)
        );
        assert_eq!(entry.commit().signed_oid(), &selected[index].signed_oid);
        assert_eq!(
            entry.commit().signature().payload_digest(),
            &digest(&cases[index], "payload_sha256")
        );
    }
    assert_eq!(
        verified.results()[0].transform().document().source_oid,
        first_source
    );
    assert_eq!(
        verified.results()[1].transform().document().source_oid,
        second_source
    );

    // Positive control: the competing second output is genuinely signed by
    // the same key and valid in isolation, but its parent bypasses entry one.
    let competing = &candidates[2];
    let isolated = engine
        .verify_signed_commit(
            &store,
            &verifier,
            CommitVerificationRequest {
                unsigned_oid: &competing.unsigned_oid,
                signed_oid: &competing.signed_oid,
                policy: &resolved,
                keyring: &ring,
                now,
            },
        )
        .await
        .unwrap();
    assert_eq!(isolated.parent_oid(), &base);
    assert_eq!(
        isolated.signature().payload_digest(),
        &digest(&cases[2], "payload_sha256")
    );
    for bad in [
        [selected[0].clone(), competing.clone()],
        [selected[1].clone(), selected[0].clone()],
        [selected[0].clone(), selected[0].clone()],
    ] {
        assert_eq!(
            engine
                .verify_plan_batch(
                    &store,
                    &verifier,
                    PlanVerificationRequest {
                        plan: &plan,
                        policy: &resolved,
                        keyring: &ring,
                        candidates: &bad,
                        now,
                    },
                )
                .await
                .unwrap_err(),
            GitError::CommitMetadataMismatch
        );
    }
    assert_eq!(
        engine
            .verify_plan_batch(
                &store,
                &verifier,
                PlanVerificationRequest {
                    plan: &plan,
                    policy: &resolved,
                    keyring: &ring,
                    candidates: &selected[..1],
                    now,
                },
            )
            .await
            .unwrap_err(),
        GitError::InvalidSelection
    );
    assert_eq!(fs::read_dir(scratch.path()).unwrap().count(), 0);
}

#[tokio::test]
#[ignore = "requires explicitly selected diagnostic GnuPG and Git executables"]
async fn native_plan_continuation_verification() {
    use gpgsign_contracts::ValidatedSigningPlan;
    use gpgsign_git::{
        CommitCandidate, GitEngine, GitLimits, PlanContinuationRequest, PlanVerificationRequest,
        TrustedGit,
    };

    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/openpgp-git-batch-v1.json")).unwrap();
    let resolved = batch_policy(&fixture, true);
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
            CommitCandidate {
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

    let initial = ValidatedSigningPlan::from_value(initial_data.clone()).unwrap();
    let next = ValidatedSigningPlan::from_value(next_data.clone()).unwrap();
    let request = || PlanContinuationRequest {
        initial: PlanVerificationRequest {
            plan: &initial,
            policy: &resolved,
            keyring: &ring,
            candidates: &candidates[..1],
            now,
        },
        next_plan: &next,
        next_candidates: &candidates[1..2],
    };
    let verified = engine
        .verify_plan_continuation(&store, &verifier, request())
        .await
        .unwrap();
    assert_eq!(verified.initial().plan_digest(), initial.digest());
    assert_eq!(verified.continuation().plan_digest(), next.digest());
    let prior = &verified.initial().results()[0];
    let appended = &verified.continuation().results()[0];
    assert_eq!(prior.commit().signed_oid(), &candidates[0].signed_oid);
    assert_eq!(appended.commit().parent_oid(), prior.commit().signed_oid());
    assert_eq!(appended.commit().signed_oid(), &candidates[1].signed_oid);
    assert_eq!(appended.transform().document().source_oid, second_source);

    // An existing destination cannot enter through the initial-only API.
    assert_eq!(
        engine
            .verify_plan_batch(
                &store,
                &verifier,
                PlanVerificationRequest {
                    plan: &next,
                    candidates: &candidates[1..2],
                    ..request().initial
                },
            )
            .await
            .unwrap_err(),
        GitError::UnsupportedAdapter
    );

    let mut wrong_epoch = next_data.clone();
    wrong_epoch["history_epoch_id"] = json!("00000000-0000-4000-8000-000000000098");
    let mut repeated_id = next_data.clone();
    repeated_id["plan_id"] = initial_data["plan_id"].clone();
    let mut wrong_anchor = next_data.clone();
    wrong_anchor["destination_anchor_oid"] = json!(base);
    wrong_anchor["destination"]["expected"]["oid"] = json!(base);
    let mut wrong_base = next_data.clone();
    wrong_base["base_oid"] = json!(first_source);
    let mut rewritten = next_data.clone();
    rewritten["eligible_source_oids"] = json!([suffix]);
    rewritten["selected_source_head_oid"] = json!(suffix);
    rewritten["commits"][0]["source_oid"] = json!(suffix);
    for (bad, expected) in [
        (wrong_epoch, GitError::PlanPolicyMismatch),
        (repeated_id, GitError::PlanPolicyMismatch),
        (wrong_anchor, GitError::CommitMetadataMismatch),
        (wrong_base, GitError::PlanPolicyMismatch),
        (rewritten, GitError::SourceChanged),
    ] {
        let bad = ValidatedSigningPlan::from_value(bad).unwrap();
        assert_eq!(
            engine
                .verify_plan_continuation(
                    &store,
                    &verifier,
                    PlanContinuationRequest {
                        next_plan: &bad,
                        ..request()
                    },
                )
                .await
                .unwrap_err(),
            expected
        );
    }

    // The prior plan and candidate must be checked again. A matching claimed
    // anchor cannot make a different, genuinely signed object the prior result.
    let mut forged = next_data.clone();
    forged["destination_anchor_oid"] = json!(candidates[2].signed_oid);
    forged["destination"]["expected"]["oid"] = json!(candidates[2].signed_oid);
    let forged = ValidatedSigningPlan::from_value(forged).unwrap();
    assert_eq!(
        engine
            .verify_plan_continuation(
                &store,
                &verifier,
                PlanContinuationRequest {
                    initial: PlanVerificationRequest {
                        candidates: &candidates[2..],
                        ..request().initial
                    },
                    next_plan: &forged,
                    ..request()
                },
            )
            .await
            .unwrap_err(),
        GitError::CommitMetadataMismatch
    );
    assert_eq!(
        engine
            .verify_plan_continuation(
                &store,
                &verifier,
                PlanContinuationRequest {
                    next_candidates: &candidates[2..],
                    ..request()
                },
            )
            .await
            .unwrap_err(),
        GitError::CommitMetadataMismatch
    );

    let mut expired = initial_data;
    expired["authorization"]["expires_at"] = json!(now);
    let expired = ValidatedSigningPlan::from_value(expired).unwrap();
    assert_eq!(
        engine
            .verify_plan_continuation(
                &store,
                &verifier,
                PlanContinuationRequest {
                    initial: PlanVerificationRequest {
                        plan: &expired,
                        ..request().initial
                    },
                    ..request()
                },
            )
            .await
            .unwrap_err(),
        GitError::PlanWindowInvalid
    );
    // Each proposed range has two entries. The union has three and must
    // not pass when the diagnostic's admitted whole-chain limit is two.
    let bounded = GitEngine::new(
        TrustedGit::new(&git).unwrap(),
        GitLimits {
            max_commits: 2,
            ..GitLimits::default()
        },
    )
    .unwrap();
    assert_eq!(
        bounded
            .verify_plan_continuation(&store, &verifier, request())
            .await
            .unwrap_err(),
        GitError::BudgetExceeded
    );
    assert_eq!(fs::read_dir(scratch.path()).unwrap().count(), 0);
}

#[tokio::test]
#[ignore = "requires explicitly selected diagnostic GnuPG and Git executables"]
async fn native_aggregate_verification_evidence() {
    use gpgsign_contracts::ValidatedSigningPlan;
    use gpgsign_git::{CommitCandidate, GitEngine, GitLimits, PlanVerificationRequest, TrustedGit};

    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/openpgp-git-batch-v1.json")).unwrap();
    let resolved = batch_policy(&fixture, true);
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
            CommitCandidate {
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
    let plan = ValidatedSigningPlan::from_value(data.clone()).unwrap();
    let selected = &candidates[..2];
    let request = PlanVerificationRequest {
        plan: &plan,
        policy: &resolved,
        keyring: &ring,
        candidates: selected,
        now,
    };

    use gpgsign_contracts::{ValidatedVerificationDocument, ValidatedVerifierProfile};
    use sha2::{Digest, Sha256};
    let evidence = engine
        .verify_plan_batch_evidence(&store, &verifier, request)
        .await
        .unwrap();
    let profile = evidence.profile();
    let measured = profile.document().document();
    assert_eq!(
        measured.git.executable_digest.as_str(),
        format!("sha256:{}", TrustedGit::new(&git).unwrap().sha256())
    );
    assert_eq!(measured.git.version, engine.version(&store).await.unwrap());
    assert_eq!(measured.gpg.executable_digest, pin);
    assert!(measured.gpg.version.starts_with("gpg (GnuPG) "));
    let hash = |bytes: &[u8]| ContentDigest::from_sha256(Sha256::digest(bytes).into());
    assert_eq!(measured.git_config_digest, hash(profile.git_config_bytes()));
    assert_eq!(measured.gpg_config_digest, hash(profile.gpg_config_bytes()));
    assert_eq!(
        measured.public_keyring_digest,
        hash(profile.public_keyring_bytes())
    );
    assert_eq!(
        profile.public_keyring_bytes(),
        decode_field(&fixture, "public_export_b64")
    );
    let git_config: Value = serde_json::from_slice(profile.git_config_bytes()).unwrap();
    assert_eq!(git_config["environment_cleared"], true);
    assert!(
        git_config["fixed_settings"]
            .as_array()
            .unwrap()
            .contains(&json!("protocol.allow=never"))
    );
    let gpg_config: Value = serde_json::from_slice(profile.gpg_config_bytes()).unwrap();
    assert!(
        gpg_config["fixed_options"]
            .as_array()
            .unwrap()
            .contains(&json!("--no-auto-key-retrieve"))
    );
    assert!(
        gpg_config["fixed_options"]
            .as_array()
            .unwrap()
            .contains(&json!("--no-options"))
    );
    let verified = evidence.verification();
    assert_eq!(verified.document().verified_at, now);
    assert_eq!(verified.document().signing_plan_digest, *plan.digest());
    assert_eq!(
        verified.document().verifier_profile_digest,
        *profile.document().digest()
    );
    assert_eq!(verified.document().results.len(), 2);
    for (index, result) in verified.document().results.iter().enumerate() {
        let parent = if index == 0 {
            &base
        } else {
            &selected[index - 1].signed_oid
        };
        let source = if index == 0 {
            &first_source
        } else {
            &second_source
        };
        let entry = &evidence.batch().results()[index];
        assert_eq!(&result.source_oid, source);
        assert_eq!(result.signed_oid, selected[index].signed_oid);
        assert_eq!(&result.signed_parent_oid, parent);
        assert_eq!(result.tree_oid, tree);
        assert_eq!(
            result.signing_fingerprint,
            *entry.commit().signature().signer()
        );
        assert_eq!(
            entry.commit().signature().payload_digest(),
            &digest(&cases[index], "payload_sha256")
        );
    }
    let decoded_profile =
        ValidatedVerifierProfile::from_json(profile.document().canonical_bytes()).unwrap();
    let decoded = ValidatedVerificationDocument::from_json(
        verified.canonical_bytes(),
        &plan,
        &decoded_profile,
    )
    .unwrap();
    assert_eq!(decoded.digest(), verified.digest());
    let mut substituted = serde_json::to_value(measured).unwrap();
    substituted["public_keyring_digest"] = json!(hash(b"wrong export"));
    let substituted = ValidatedVerifierProfile::from_value(substituted).unwrap();
    assert!(
        ValidatedVerificationDocument::from_json(verified.canonical_bytes(), &plan, &substituted)
            .is_err()
    );
    let wrong_parent = [selected[0].clone(), candidates[2].clone()];
    assert_eq!(
        engine
            .verify_plan_batch_evidence(
                &store,
                &verifier,
                PlanVerificationRequest {
                    plan: &plan,
                    policy: &resolved,
                    keyring: &ring,
                    candidates: &wrong_parent,
                    now,
                },
            )
            .await
            .unwrap_err(),
        GitError::CommitMetadataMismatch
    );
    let mut expired = data;
    expired["authorization"]["expires_at"] = json!(now);
    let expired = ValidatedSigningPlan::from_value(expired).unwrap();
    assert_eq!(
        engine
            .verify_plan_batch_evidence(
                &store,
                &verifier,
                PlanVerificationRequest {
                    plan: &expired,
                    policy: &resolved,
                    keyring: &ring,
                    candidates: selected,
                    now
                }
            )
            .await
            .unwrap_err(),
        gpgsign_git::GitError::PlanWindowInvalid
    );
    assert_eq!(fs::read_dir(scratch.path()).unwrap().count(), 0);
    assert!(engine.list_heads(&store).await.unwrap().is_empty());
}

// Real Git reconstruction from independent signed-object vectors, without
// pre-populating the expected unsigned objects or requiring a private key.
#[tokio::test]
async fn initial_preflight_reconstructs_exact_bytes_and_preserves_refs() {
    use gpgsign_contracts::ValidatedSigningPlan;
    use gpgsign_domain::GitOid;
    use gpgsign_git::{GitEngine, GitLimits, TrustedGit};

    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/openpgp-git-commit-v1.json")).unwrap();
    let resolved = batch_policy(&fixture, true);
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
    let now = UtcSeconds::new(1700000600).unwrap();
    let initial_heads = engine.list_heads(&store).await.unwrap();
    let initial_pins = engine.list_recovery_pins(&store).await.unwrap();

    for case in fixture["cases"].as_array().unwrap() {
        let unsigned = decode_field(case, "unsigned_b64");
        let expected_oid = GitOid::sha1(case["unsigned_oid"].as_str().unwrap()).unwrap();
        let message_offset = unsigned
            .windows(2)
            .position(|pair| pair == b"\n\n")
            .unwrap()
            + 2;
        let message = unsigned[message_offset..].to_vec();
        let source_bytes = String::from_utf8(unsigned).unwrap().replacen(
            "committer Synthetic Committer",
            "committer Source Committer",
            1,
        );
        let source = write_object(&git, &control, "commit", source_bytes.as_bytes());
        let suffix = write_object(
            &git,
            &control,
            "commit",
            source_bytes
                .replacen(
                    &format!("parent {}", base.hex()),
                    &format!("parent {}", source.hex()),
                    1,
                )
                .as_bytes(),
        );
        let data = batch_plan(&resolved, &base, &source, &suffix, &tree, &message, now);
        let plan = ValidatedSigningPlan::from_value(data.clone()).unwrap();
        assert!(matches!(
            Box::pin(engine.read_commit(&store, &expected_oid)).await,
            Err(GitError::MissingObject)
        ));
        let created = Box::pin(engine.preflight_initial_entry(&store, &plan, &resolved, now))
            .await
            .unwrap();
        assert_eq!(created, expected_oid);
        let commit = Box::pin(engine.read_commit(&store, &created))
            .await
            .unwrap();
        assert_eq!(commit.message_bytes(), message.as_slice());
        assert!(commit.source_signature_bytes().is_none());
        assert_eq!(
            Box::pin(engine.preflight_initial_entry(&store, &plan, &resolved, now))
                .await
                .unwrap(),
            created
        );

        let mut wrong_policy = data.clone();
        wrong_policy["policy"]["revision_id"] = json!("00000000-0000-4000-8000-000000000099");
        let mut wrong_source = data.clone();
        wrong_source["commits"][0]["source_message_b64"] = json!(STANDARD.encode(b"changed"));
        wrong_source["commits"][0]["output_message_b64"] =
            wrong_source["commits"][0]["source_message_b64"].clone();
        let mut wrong_suffix = data.clone();
        wrong_suffix["observed_source_head_oid"] = json!(expected_oid);
        wrong_suffix["eligible_source_oids"][1] = json!(expected_oid);
        let mut expired = data;
        expired["authorization"]["expires_at"] = json!(now);
        for (bad, expected) in [
            (wrong_policy, GitError::PlanPolicyMismatch),
            (wrong_source, GitError::CommitMetadataMismatch),
            (wrong_suffix, GitError::HistoryNotLinear),
            (expired, GitError::PlanWindowInvalid),
        ] {
            let bad = ValidatedSigningPlan::from_value(bad).unwrap();
            assert_eq!(
                Box::pin(engine.preflight_initial_entry(&store, &bad, &resolved, now))
                    .await
                    .unwrap_err(),
                expected
            );
        }
    }
    assert_eq!(engine.list_heads(&store).await.unwrap(), initial_heads);
    assert_eq!(
        engine.list_recovery_pins(&store).await.unwrap(),
        initial_pins
    );
}

/// Fresh key generation and signing exist only in this test binary. The
/// mandatory driver explicitly executes this case on both supported runners.
#[tokio::test]
#[ignore = "requires explicitly selected diagnostic GnuPG, gpgconf and Git executables"]
async fn native_disposable_signing_roundtrip() {
    use disposable_signer::{DisposableSigner, hash};
    use gpgsign_contracts::ValidatedSigningPlan;
    use gpgsign_domain::GitOid;
    use gpgsign_git::{
        CommitVerificationRequest, GitEngine, GitLimits, PlanVerificationRequest, TrustedGit,
    };

    fn clock_now() -> UtcSeconds {
        UtcSeconds::new(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap()
    }

    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/openpgp-git-commit-v1.json")).unwrap();
    let git = fixture_git();
    let mut signer = Box::pin(DisposableSigner::new(&git)).await.unwrap();
    let owned_home = signer.home().to_path_buf();
    let key_fixture = json!({"primary": signer.primary(), "signer": signer.signer()});
    assert_ne!(signer.primary(), signer.signer());
    let resolved = batch_policy(&key_fixture, true);
    let ring = PublicKeyring::from_export(signer.public(), &hash(signer.public())).unwrap();
    let executable = std::env::var_os("GPGSIGN_TEST_GPG").expect("explicit diagnostic GnuPG");
    let pin = ContentDigest::parse(&std::env::var("GPGSIGN_TEST_GPG_SHA256").unwrap()).unwrap();
    let mut builder = tempfile::Builder::new();
    builder.prefix("gpgsign fresh public verification-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let scratch = builder.tempdir().unwrap();
    let verifier = OpenPgpVerifier::new(executable, &pin, scratch.path()).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let control = directory.path().join("cache");
    let engine = GitEngine::new(TrustedGit::new(&git).unwrap(), GitLimits::default()).unwrap();
    let store = Box::pin(engine.create_store(&control)).await.unwrap();
    let initial_refs = signer.refs(&control).await.unwrap();
    assert!(initial_refs.is_empty());
    let tree = write_object(&git, &control, "tree", b"");
    let base = write_object(
        &git,
        &control,
        "commit",
        &decode_field(&fixture, "parent_b64"),
    );
    assert_eq!(base.hex(), fixture["parent_oid"].as_str().unwrap());
    assert_eq!(tree.hex(), fixture["tree_oid"].as_str().unwrap());
    let missing = "2222222222222222222222222222222222222222";
    assert_ne!(missing, signer.primary());
    assert_ne!(missing, signer.signer());
    let mut wrong_key = key_fixture.clone();
    wrong_key["signer"] = json!(missing);
    let wrong_policy = batch_policy(&wrong_key, true);
    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 3);

    for (index, case) in cases.iter().enumerate() {
        let unsigned = decode_field(case, "unsigned_b64");
        let expected_oid = GitOid::sha1(case["unsigned_oid"].as_str().unwrap()).unwrap();
        let message_offset = unsigned
            .windows(2)
            .position(|pair| pair == b"\n\n")
            .unwrap()
            + 2;
        let message = &unsigned[message_offset..];
        let source_bytes = String::from_utf8(unsigned.clone()).unwrap().replacen(
            "committer Synthetic Committer",
            "committer Source Committer",
            1,
        );
        let source = write_object(&git, &control, "commit", source_bytes.as_bytes());
        let suffix = write_object(
            &git,
            &control,
            "commit",
            source_bytes
                .replacen(
                    &format!("parent {}", base.hex()),
                    &format!("parent {}", source.hex()),
                    1,
                )
                .as_bytes(),
        );
        let now = clock_now();
        let data = batch_plan(&resolved, &base, &source, &suffix, &tree, message, now);
        let plan = ValidatedSigningPlan::from_value(data.clone()).unwrap();
        assert!(matches!(
            Box::pin(engine.read_commit(&store, &expected_oid)).await,
            Err(GitError::MissingObject)
        ));

        // The test-only sequence must stop before invoking Git signing when
        // the actual Rust preflight rejects either policy or input bytes.
        let mut stale_policy = data.clone();
        stale_policy["policy"]["revision_id"] = json!("00000000-0000-4000-8000-000000000099");
        let mut invalid_message = data;
        invalid_message["commits"][0]["source_message_b64"] = json!(STANDARD.encode([0xff]));
        invalid_message["commits"][0]["output_message_b64"] =
            invalid_message["commits"][0]["source_message_b64"].clone();
        for (denied, expected) in [
            (stale_policy, GitError::PlanPolicyMismatch),
            (invalid_message, GitError::UnsupportedAdapter),
        ] {
            let denied = ValidatedSigningPlan::from_value(denied).unwrap();
            let before = signer.invocations();
            assert_eq!(
                Box::pin(signer.sign_initial(&engine, &store, &denied, &resolved, now))
                    .await
                    .unwrap_err(),
                expected
            );
            assert_eq!(signer.invocations(), before);
        }

        let before = signer.invocations();
        let candidate = Box::pin(signer.sign_initial(&engine, &store, &plan, &resolved, now))
            .await
            .unwrap();
        assert_eq!(signer.invocations(), before + 1);
        assert_eq!(candidate.unsigned_oid, expected_oid);
        assert_ne!(candidate.signed_oid, candidate.unsigned_oid);
        assert_eq!(
            signer
                .commit_bytes(&control, &candidate.unsigned_oid)
                .await
                .unwrap(),
            unsigned
        );
        let signed_bytes = signer
            .commit_bytes(&control, &candidate.signed_oid)
            .await
            .unwrap();
        let verified_now = clock_now();
        let verified = Box::pin(engine.verify_signed_commit(
            &store,
            &verifier,
            CommitVerificationRequest {
                unsigned_oid: &candidate.unsigned_oid,
                signed_oid: &candidate.signed_oid,
                policy: &resolved,
                keyring: &ring,
                now: verified_now,
            },
        ))
        .await
        .unwrap();
        assert_eq!(verified.unsigned_oid(), &expected_oid);
        assert_eq!(verified.signed_oid(), &candidate.signed_oid);
        assert_eq!(verified.tree_oid(), &tree);
        assert_eq!(verified.parent_oid(), &base);
        assert_eq!(verified.signature().primary().as_str(), signer.primary());
        assert_eq!(verified.signature().signer().as_str(), signer.signer());
        assert_eq!(
            verified.signature().payload_digest(),
            &digest(case, "payload_sha256")
        );
        let commit = Box::pin(engine.read_commit(&store, &candidate.signed_oid))
            .await
            .unwrap();
        assert_eq!(commit.message_bytes(), message);
        assert_eq!(
            commit.author_bytes(),
            b"Synthetic Author <author@example.invalid> 1700000000 +0000"
        );
        assert_eq!(
            commit.committer_bytes(),
            b"Synthetic Committer <committer@example.invalid> 1700000000 +0000"
        );
        assert!(commit.source_signature_bytes().is_some());
        let batch = Box::pin(engine.verify_plan_batch(
            &store,
            &verifier,
            PlanVerificationRequest {
                plan: &plan,
                policy: &resolved,
                keyring: &ring,
                candidates: std::slice::from_ref(&candidate),
                now: verified_now,
            },
        ))
        .await
        .unwrap();
        assert_eq!(batch.plan_digest(), plan.digest());
        assert_eq!(batch.results().len(), 1);
        assert_eq!(batch.results()[0].commit(), &verified);

        assert_eq!(
            Box::pin(engine.verify_signed_commit(
                &store,
                &verifier,
                CommitVerificationRequest {
                    unsigned_oid: &candidate.unsigned_oid,
                    signed_oid: &candidate.signed_oid,
                    policy: &wrong_policy,
                    keyring: &ring,
                    now: verified_now,
                }
            ))
            .await
            .unwrap_err(),
            GitError::OpenPgpProfileMismatch
        );
        // Alter both payload copies so exact-byte comparison still agrees;
        // the captured fresh signature must then fail cryptographically.
        let mut tampered_unsigned = unsigned;
        tampered_unsigned.push(b'!');
        let mut tampered_signed = signed_bytes;
        tampered_signed.push(b'!');
        let tampered_unsigned_oid = write_object(&git, &control, "commit", &tampered_unsigned);
        let tampered_signed_oid = write_object(&git, &control, "commit", &tampered_signed);
        assert_eq!(
            Box::pin(engine.verify_signed_commit(
                &store,
                &verifier,
                CommitVerificationRequest {
                    unsigned_oid: &tampered_unsigned_oid,
                    signed_oid: &tampered_signed_oid,
                    policy: &resolved,
                    keyring: &ring,
                    now: verified_now,
                }
            ))
            .await
            .unwrap_err(),
            GitError::OpenPgpSignatureRejected
        );

        if index == 0 {
            let transform = plan.resolve_transform(0, &base).unwrap();
            let before = signer.invocations();
            assert_eq!(
                Box::pin(signer.sign(&control, &transform, missing))
                    .await
                    .unwrap_err(),
                GitError::ProcessFailed
            );
            assert_eq!(signer.invocations(), before + 1);
        }
        assert_eq!(signer.refs(&control).await.unwrap(), initial_refs);
        assert_eq!(fs::read_dir(scratch.path()).unwrap().count(), 0);
    }
    assert_eq!(signer.invocations(), 4);
    signer.close().unwrap();
    assert!(!owned_home.exists());
}
