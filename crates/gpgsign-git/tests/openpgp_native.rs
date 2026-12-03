//! Native public-only verification with disposable, public fixture material.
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

fn fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/openpgp-detached-v1.json")).unwrap()
}

fn policy(fixture: &Value) -> ResolvedPolicy {
    let mut value: Value = serde_json::from_slice(include_bytes!(
        "../../gpgsign-config/tests/fixtures/policy-resolution-config-v1.json"
    ))
    .unwrap();
    value["signingProfiles"][0]["fingerprint"] = fixture["primary"].clone();
    value["signingProfiles"][0]["signingSubkeyFingerprint"] = fixture["signer"].clone();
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
    builder.prefix("gpgsign-public-test-");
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
