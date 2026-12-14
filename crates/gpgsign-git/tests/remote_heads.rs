//! Offline parsing tests. No remote repository is accessed.

use gpgsign_contracts::ValidatedSigningPlan;
use gpgsign_domain::{GitObjectFormat, GitOid, HeadRef};
use gpgsign_git::{
    ExactRemoteHead, GitError, PlanHeadComparison, RemoteHeadAdvertisement, RemoteHeadComparison,
    compare_plan_remote_heads, parse_exact_remote_head, parse_remote_heads,
};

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

fn advertisement(reference: &HeadRef, oid: Option<&GitOid>) -> ExactRemoteHead {
    match oid {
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

#[test]
fn exact_remote_head_checks_exit_status_and_full_ref_name() {
    let reference = HeadRef::new("refs/heads/AgentFix/Topic").unwrap();
    let oid = GitOid::sha1(OID).unwrap();
    let present = advertisement(&reference, Some(&oid));
    assert_eq!(present.reference(), &reference);
    assert_eq!(
        present.advertisement(),
        &RemoteHeadAdvertisement::Present(oid)
    );
    assert_eq!(
        advertisement(&reference, None).advertisement(),
        &RemoteHeadAdvertisement::NotAdvertised
    );

    let exact = format!("{OID}\trefs/heads/AgentFix/Topic\n");
    let tail = format!("{OID}\trefs/heads/nested/refs/heads/AgentFix/Topic\n");
    for output in [
        b"".to_vec(),
        tail.as_bytes().to_vec(),
        format!("{exact}{tail}").into_bytes(),
        format!("{exact}{exact}").into_bytes(),
        format!("{OID}\trefs/heads/AgentFix/topic\n").into_bytes(),
        format!("{OID}\trefs/tags/AgentFix/Topic\n").into_bytes(),
        exact.trim_end().as_bytes().to_vec(),
    ] {
        assert!(
            parse_exact_remote_head(&output, Some(0), GitObjectFormat::Sha1, &reference).is_err()
        );
    }
    assert!(
        parse_exact_remote_head(exact.as_bytes(), Some(2), GitObjectFormat::Sha1, &reference)
            .is_err()
    );
    for code in [None, Some(-1), Some(1), Some(128)] {
        assert_eq!(
            parse_exact_remote_head(b"", code, GitObjectFormat::Sha1, &reference).unwrap_err(),
            GitError::ProcessFailed
        );
    }
    assert_eq!(
        parse_exact_remote_head(b"", Some(2), GitObjectFormat::Sha256, &reference).unwrap_err(),
        GitError::UnsupportedObjectFormat
    );
}

#[test]
fn plan_remote_head_comparison_uses_observed_not_selected_source() {
    let checked = ValidatedSigningPlan::from_json(include_bytes!(
        "../../../contracts/fixtures/plan-prefix-v1.json"
    ))
    .unwrap();
    let plan = checked.document();
    let source = advertisement(&plan.source.head_ref, Some(&plan.observed_source_head_oid));
    let destination = advertisement(&plan.destination.head_ref, plan.destination.expected.oid());
    assert_eq!(
        compare_plan_remote_heads(&checked, &source, &destination).unwrap(),
        PlanHeadComparison {
            source: RemoteHeadComparison::MatchesExpectedOid,
            destination: RemoteHeadComparison::MatchesExpectedOid,
        }
    );
    assert_ne!(plan.observed_source_head_oid, plan.selected_source_head_oid);
    let selected = advertisement(&plan.source.head_ref, Some(&plan.selected_source_head_oid));
    assert_eq!(
        compare_plan_remote_heads(&checked, &selected, &destination)
            .unwrap()
            .source,
        RemoteHeadComparison::DifferentOid
    );
    let missing_source = advertisement(&plan.source.head_ref, None);
    let missing_destination = advertisement(&plan.destination.head_ref, None);
    assert_eq!(
        compare_plan_remote_heads(&checked, &missing_source, &missing_destination).unwrap(),
        PlanHeadComparison {
            source: RemoteHeadComparison::ExpectedOidNotAdvertised,
            destination: RemoteHeadComparison::ExpectedOidNotAdvertised,
        }
    );
    let different = GitOid::sha1(OID).unwrap();
    let changed = advertisement(&plan.destination.head_ref, Some(&different));
    assert_eq!(
        compare_plan_remote_heads(&checked, &source, &changed)
            .unwrap()
            .destination,
        RemoteHeadComparison::DifferentOid
    );
    assert_eq!(
        compare_plan_remote_heads(&checked, &destination, &source).unwrap_err(),
        GitError::InvalidRef
    );
}

#[test]
fn plan_remote_head_comparison_never_proves_destination_absence() {
    let checked = ValidatedSigningPlan::from_json(include_bytes!(
        "../../../contracts/fixtures/plan-new-destination-v1.json"
    ))
    .unwrap();
    let plan = checked.document();
    assert!(plan.destination.expected.is_absent());
    let source = advertisement(&plan.source.head_ref, Some(&plan.observed_source_head_oid));
    let missing = advertisement(&plan.destination.head_ref, None);
    assert_eq!(
        compare_plan_remote_heads(&checked, &source, &missing)
            .unwrap()
            .destination,
        RemoteHeadComparison::AbsenceUnproven
    );
    let unexpected = advertisement(
        &plan.destination.head_ref,
        Some(&plan.destination_anchor_oid),
    );
    assert_eq!(
        compare_plan_remote_heads(&checked, &source, &unexpected)
            .unwrap()
            .destination,
        RemoteHeadComparison::UnexpectedOid
    );
}
