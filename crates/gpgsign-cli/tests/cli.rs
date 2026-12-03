use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_gpgsign"))
        .args(args)
        .output()
        .expect("start the tested CLI")
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../contracts/fixtures")
        .join(name)
}

#[test]
fn help_has_no_sign_or_publish_command() {
    let result = cli(&["--help"]);
    assert!(result.status.success());
    assert!(result.stderr.is_empty());
    assert!(
        String::from_utf8(result.stdout)
            .unwrap()
            .contains("validate-plan")
    );
    for command in [
        "sign",
        "publish",
        "run",
        "approve",
        "resume",
        "activate-config",
    ] {
        let result = cli(&[command]);
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
    }
}

#[test]
fn canonical_output_preserves_exact_fixture_bytes_without_newline() {
    let result = cli(&["canonicalize", fixture("plan-v1.json").to_str().unwrap()]);
    assert!(result.status.success());
    assert_eq!(
        result.stdout,
        fs::read(fixture("plan-v1.canonical.json")).unwrap()
    );
    assert!(result.stderr.is_empty());
}

#[test]
fn validation_never_claims_authority_or_signature_verification() {
    let result = cli(&["validate-plan", fixture("plan-v1.json").to_str().unwrap()]);
    assert!(result.status.success());
    let value: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(value["status"], "valid_contract");
    assert_eq!(value["authorized"], false);
    assert_eq!(value["git_objects_verified"], false);
    assert_eq!(value["signature_verified"], false);
}

#[test]
fn duplicate_keys_and_invalid_domain_fail_without_document_or_path_echo() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("PRIVATE_INPUT_MARKER.json");
    fs::write(&path, br#"{"secret_marker":1,"secret_marker":2}"#).unwrap();
    let result = cli(&["canonicalize", path.to_str().unwrap()]);
    assert_eq!(result.status.code(), Some(3));
    assert!(result.stdout.is_empty());
    let error = String::from_utf8(result.stderr).unwrap();
    assert!(error.contains("DUPLICATE_MEMBER"));
    assert!(!error.contains("PRIVATE_INPUT_MARKER"));
    assert!(!error.contains("secret_marker"));
    let result = cli(&["digest", "PRIVATE_DOMAIN_MARKER", path.to_str().unwrap()]);
    assert_eq!(result.status.code(), Some(2));
    assert!(
        !String::from_utf8(result.stderr)
            .unwrap()
            .contains("PRIVATE_DOMAIN_MARKER")
    );
}

#[test]
fn oversize_and_non_file_inputs_fail_before_parsing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("large.json");
    fs::File::create(&path)
        .unwrap()
        .set_len(16 * 1024 * 1024 + 1)
        .unwrap();
    let result = cli(&["canonicalize", path.to_str().unwrap()]);
    assert_eq!(result.status.code(), Some(4));
    assert!(result.stdout.is_empty());
    assert!(
        String::from_utf8(result.stderr)
            .unwrap()
            .starts_with("INPUT_TOO_LARGE:")
    );
    let result = cli(&["canonicalize", dir.path().to_str().unwrap()]);
    assert_eq!(result.status.code(), Some(4));
    assert!(result.stdout.is_empty());
}

#[test]
fn extra_arguments_cannot_be_silently_ignored() {
    let result = cli(&["--version", "extra", "extra", "extra", "extra", "extra"]);
    assert_eq!(result.status.code(), Some(2));
    assert!(result.stdout.is_empty());
}

#[test]
fn configuration_normalization_matches_the_frozen_contract_without_activation() {
    let example = fixture("configuration-v1.json")
        .parent()
        .unwrap()
        .join("../../examples/config.valid.json");
    let normalized = cli(&["normalize-config", example.to_str().unwrap()]);
    assert!(normalized.status.success());
    assert!(normalized.stderr.is_empty());
    assert_eq!(
        normalized.stdout,
        fs::read(fixture("configuration-v1.canonical.json")).unwrap()
    );
    let validated = cli(&["validate-config", example.to_str().unwrap()]);
    assert!(validated.status.success());
    assert!(validated.stderr.is_empty());
    let value: serde_json::Value = serde_json::from_slice(&validated.stdout).unwrap();
    assert_eq!(
        value,
        serde_json::json!({
            "status": "valid_contract",
            "configuration_digest": fs::read_to_string(fixture("configuration-v1.digest.txt")).unwrap().trim(),
            "activated": false,
            "authorized": false,
            "endpoint_identity_verified": false,
            "signing_key_verified": false,
        })
    );
}

#[test]
fn a_consistent_policy_does_not_authenticate_its_enrollment_claims() {
    let validated = cli(&[
        "validate-policy",
        fixture("effective-policy-v1.json").to_str().unwrap(),
    ]);
    assert!(validated.status.success());
    assert!(validated.stderr.is_empty());
    let value: serde_json::Value = serde_json::from_slice(&validated.stdout).unwrap();
    assert_eq!(
        value,
        serde_json::json!({
            "status": "valid_contract",
            "effective_policy_digest": fs::read_to_string(fixture("effective-policy-v1.digest.txt")).unwrap().trim(),
            "authorized": false,
            "enrollment_verified": false,
            "automatic_scope_verified": false,
        })
    );
}

#[test]
fn configuration_and_policy_commands_enforce_one_mebibyte_before_parsing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("large.json");
    let mut bytes = vec![b' '; 1024 * 1024 - 1];
    bytes.extend_from_slice(b"{}");
    fs::write(&path, bytes).unwrap();
    for command in ["validate-config", "normalize-config", "validate-policy"] {
        let result = cli(&[command, path.to_str().unwrap()]);
        assert_eq!(result.status.code(), Some(4));
        assert!(result.stdout.is_empty());
        assert!(result.stderr.starts_with(b"INPUT_TOO_LARGE:"));
    }
    // The older generic contract command keeps its separate 16 MiB limit.
    let generic = cli(&["canonicalize", path.to_str().unwrap()]);
    assert!(generic.status.success());
    assert_eq!(generic.stdout, b"{}");
}

#[test]
fn configuration_commands_reject_yaml_and_redact_input_errors() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("PRIVATE_PATH_MARKER.yaml");
    for input in [
        b"version: 1\nPRIVATE_VALUE_MARKER: true\n".as_slice(),
        br#"{"PRIVATE_VALUE_MARKER":1,"PRIVATE_VALUE_MARKER":2}"#.as_slice(),
    ] {
        fs::write(&path, input).unwrap();
        for command in ["validate-config", "normalize-config", "validate-policy"] {
            let result = cli(&[command, path.to_str().unwrap()]);
            assert_eq!(result.status.code(), Some(3));
            assert!(result.stdout.is_empty());
            let error = String::from_utf8(result.stderr).unwrap();
            assert!(error.starts_with("CONTRACT_INVALID:"));
            assert!(!error.contains("PRIVATE_PATH_MARKER"));
            assert!(!error.contains("PRIVATE_VALUE_MARKER"));
        }
    }
}
