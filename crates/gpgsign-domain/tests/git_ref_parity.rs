use std::process::{Command, Stdio};

use gpgsign_domain::{DomainError, HeadRef, MAX_HEAD_REF_BYTES};

/// The trusted Git CLI is a real syntax oracle, not a replacement fake. This
/// command creates no repository/ref, contacts no remote and runs no hooks.
fn git_accepts(value: &str) -> bool {
    let mut command = Command::new("git");
    command.env_clear();
    for name in ["PATH", "SystemRoot", "WINDIR"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("LC_ALL", "C")
        .args(["check-ref-format", value])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("Git must be installed for the non-skipped ref parity test")
        .success()
}

#[test]
fn head_ref_matches_real_git_for_synthetic_ref_syntax() {
    for suffix in [
        "a",
        "main",
        "AgentFix/ISSUE-42",
        "fix/nested/topic",
        "-option-like",
        "@",
        "a@b",
        "foo.LOCK",
        "foo.locked",
        "foo./bar",
        "foo]bar",
        "foo{bar}",
        "résumé",
        "re\u{301}sume\u{301}",
        "変更/問題",
        "",
        "/a",
        "a/",
        "a//b",
        ".a",
        "a/.b",
        "a.lock",
        "a.lock/b",
        "a..b",
        "a@{1}",
        "a.",
        "a b",
        "a\tb",
        "a\nb",
        "a\rb",
        "a\u{7f}b",
        "a~b",
        "a^b",
        "a:b",
        "a?b",
        "a*b",
        "a[b",
        "a\\b",
    ] {
        let value = format!("refs/heads/{suffix}");
        assert_eq!(
            HeadRef::new(&value).is_ok(),
            git_accepts(&value),
            "ref parity mismatch for {value:?}"
        );
    }
}

#[test]
fn every_non_nul_ascii_byte_matches_real_git_in_a_component() {
    for byte in 1_u8..=127 {
        let value = format!("refs/heads/p{}x", char::from(byte));
        assert_eq!(
            HeadRef::new(&value).is_ok(),
            git_accepts(&value),
            "ref parity mismatch for byte {byte}"
        );
    }
    // NUL cannot be passed to an OS argv. It is independently rejected in Rust.
    assert_eq!(
        HeadRef::new("refs/heads/p\0x"),
        Err(DomainError::InvalidHeadRef)
    );
}

#[test]
fn namespace_and_byte_budget_are_explicit_extra_domain_restrictions() {
    for non_head in ["refs/tags/v1", "refs/remotes/origin/main"] {
        assert!(git_accepts(non_head));
        assert!(HeadRef::new(non_head).is_err());
    }
    for shorthand in ["main", "HEAD", "@{-1}"] {
        assert!(HeadRef::new(shorthand).is_err());
    }
    let prefix = "refs/heads/";
    let at_limit = format!("{prefix}{}", "a".repeat(MAX_HEAD_REF_BYTES - prefix.len()));
    assert!(HeadRef::new(&at_limit).is_ok());
    assert!(git_accepts(&at_limit));
    let over_limit = format!("{at_limit}a");
    assert!(git_accepts(&over_limit));
    assert!(HeadRef::new(&over_limit).is_err());
    let unicode_over = format!(
        "{prefix}{}",
        "é".repeat((MAX_HEAD_REF_BYTES - prefix.len()) / 2 + 1)
    );
    assert!(HeadRef::new(&unicode_over).is_err());
}

#[test]
fn case_and_unicode_bytes_are_preserved_and_serde_revalidates() {
    let composed = HeadRef::new("refs/heads/Résumé").unwrap();
    let decomposed = HeadRef::new("refs/heads/Re\u{301}sume\u{301}").unwrap();
    assert_ne!(composed, decomposed);
    assert_ne!(
        HeadRef::new("refs/heads/Fix/a").unwrap(),
        HeadRef::new("refs/heads/fix/a").unwrap()
    );
    assert_eq!(composed.as_str(), "refs/heads/Résumé");
    let serialized = serde_json::to_string(&composed).unwrap();
    assert_eq!(
        serde_json::from_str::<HeadRef>(&serialized).unwrap(),
        composed
    );
    for input in [
        r#""sensitive-marker""#,
        r#""refs/heads/a..b""#,
        "null",
        "10",
    ] {
        let error = serde_json::from_str::<HeadRef>(input)
            .unwrap_err()
            .to_string();
        assert!(!error.contains("sensitive-marker"));
    }
}
