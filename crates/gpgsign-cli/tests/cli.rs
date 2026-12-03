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
    for command in ["sign", "publish", "run", "approve"] {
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
