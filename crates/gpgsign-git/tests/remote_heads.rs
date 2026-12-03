//! Offline parsing tests. No remote repository is accessed.

use gpgsign_domain::{GitObjectFormat, HeadRef};
use gpgsign_git::{GitError, parse_remote_heads};

const OID: &str = "0123456789abcdef0123456789abcdef01234567";

#[test]
fn remote_heads_preserve_exact_ref_and_oid_bytes() {
    let input = format!("{OID}\trefs/heads/AgentFix/Topic\n{OID}\trefs/heads/main\n");
    let heads = parse_remote_heads(input.as_bytes(), GitObjectFormat::Sha1, 2).unwrap();
    assert_eq!(heads.len(), 2);
    assert_eq!(
        heads[&HeadRef::new("refs/heads/AgentFix/Topic").unwrap()].as_str(),
        OID
    );
    assert!(
        parse_remote_heads(b"", GitObjectFormat::Sha1, 1)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn remote_heads_reject_nonhead_symbolic_duplicate_and_truncated_records() {
    for input in [
        format!("{OID}\trefs/tags/v1\n"),
        "ref: refs/heads/main\tHEAD\n".to_owned(),
        format!("{OID}\trefs/heads/main\n{OID}\trefs/heads/main\n"),
        format!("{OID}\trefs/heads/main"),
        format!("{OID}\trefs/heads/main\r\n"),
        format!("{OID}\trefs/heads/main\textra\n"),
        format!("{}\trefs/heads/main\n", "0".repeat(40)),
        format!("{}\trefs/heads/main\n", OID.to_uppercase()),
    ] {
        assert!(parse_remote_heads(input.as_bytes(), GitObjectFormat::Sha1, 8).is_err());
    }
}

#[test]
fn remote_heads_enforce_hard_budgets_and_object_format() {
    assert_eq!(
        parse_remote_heads(b"", GitObjectFormat::Sha256, 1).unwrap_err(),
        GitError::UnsupportedObjectFormat
    );
    assert_eq!(
        parse_remote_heads(b"", GitObjectFormat::Sha1, 1025).unwrap_err(),
        GitError::InvalidInput
    );
    let oversized = vec![b'x'; 1067];
    assert_eq!(
        parse_remote_heads(&oversized, GitObjectFormat::Sha1, 1).unwrap_err(),
        GitError::OutputLimit
    );
    let two = format!("{OID}\trefs/heads/a\n{OID}\trefs/heads/b\n");
    assert_eq!(
        parse_remote_heads(two.as_bytes(), GitObjectFormat::Sha1, 1).unwrap_err(),
        GitError::BudgetExceeded
    );
}
