//! Bounded parser for stdout of a qualified heads-only ls-remote operation.
//! No network operation or endpoint authentication is implemented here.

use std::collections::BTreeMap;

use gpgsign_contracts::ValidatedSigningPlan;
use gpgsign_domain::{GitObjectFormat, GitOid, HeadRef};

use crate::{GitError, Result};

/// Decode exact OID/tab/ref/newline records. Reject duplicates, symbolic refs,
/// non-head refs, unsupported object formats and incomplete output. A caller
/// must establish successful exit status, requested scope and endpoint identity
/// separately. An empty listing does not prove a branch absent.
pub fn parse_remote_heads(
    output: &[u8],
    format: GitObjectFormat,
    max_refs: usize,
) -> Result<BTreeMap<HeadRef, GitOid>> {
    format
        .require_v1()
        .map_err(|_| GitError::UnsupportedObjectFormat)?;
    if !(1..=1024).contains(&max_refs) {
        return Err(GitError::InvalidInput);
    }
    if output.len() > max_refs * 1066 {
        return Err(GitError::OutputLimit);
    }
    if !output.is_empty() && !output.ends_with(b"\n") {
        return Err(GitError::InvalidRef);
    }
    let text = std::str::from_utf8(output).map_err(|_| GitError::InvalidRef)?;
    let mut heads = BTreeMap::new();
    // Git's wire-oriented stdout uses LF. Do not normalize malformed ref bytes.
    for line in text.split_terminator('\n') {
        if heads.len() >= max_refs {
            return Err(GitError::BudgetExceeded);
        }
        let (oid, reference) = line.split_once('\t').ok_or(GitError::InvalidRef)?;
        let oid = GitOid::new(format, oid).map_err(|_| GitError::InvalidRef)?;
        let reference = HeadRef::new(reference).map_err(|_| GitError::InvalidRef)?;
        if heads.insert(reference, oid).is_some() {
            return Err(GitError::InvalidRef);
        }
    }
    Ok(heads)
}

/// What the scoped command advertised, not proof of remote ref existence.
/// A hidden or otherwise unadvertised ref may still exist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RemoteHeadAdvertisement {
    Present(GitOid),
    NotAdvertised,
}

/// A checked representation of caller-supplied command results. The requested
/// ref is retained to prevent accidental substitution during plan comparison.
/// This is not an authenticated endpoint or a fresh remote observation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExactRemoteHead {
    reference: HeadRef,
    advertisement: RemoteHeadAdvertisement,
}

impl ExactRemoteHead {
    pub fn reference(&self) -> &HeadRef {
        &self.reference
    }

    pub fn advertisement(&self) -> &RemoteHeadAdvertisement {
        &self.advertisement
    }
}

/// Decode the narrow, exact-ref, heads-only ls-remote --refs --exit-code
/// result profile. The host must qualify the executable, endpoint, arguments,
/// output completeness, process termination and capture independently.
/// Git matches patterns against ref tails: reject all non-exact records,
/// including another branch whose name ends in the requested full ref.
/// Exit 2 with empty stdout means NotAdvertised, never confirmed absence.
/// Exit 0 requires exactly one matching record; all other exits fail closed.
pub fn parse_exact_remote_head(
    output: &[u8],
    exit_code: Option<i32>,
    format: GitObjectFormat,
    reference: &HeadRef,
) -> Result<ExactRemoteHead> {
    if !matches!(exit_code, Some(0 | 2)) {
        return Err(GitError::ProcessFailed);
    }
    let mut heads = parse_remote_heads(output, format, 1)?;
    let advertisement = if exit_code == Some(0) {
        RemoteHeadAdvertisement::Present(heads.remove(reference).ok_or(GitError::InvalidRef)?)
    } else if heads.is_empty() {
        RemoteHeadAdvertisement::NotAdvertised
    } else {
        return Err(GitError::InvalidRef);
    };
    Ok(ExactRemoteHead {
        reference: reference.clone(),
        advertisement,
    })
}

/// Diagnostic comparison only. A changed source is not necessarily a rebase,
/// and a missing advertisement cannot prove an absent destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteHeadComparison {
    MatchesExpectedOid,
    DifferentOid,
    ExpectedOidNotAdvertised,
    UnexpectedOid,
    AbsenceUnproven,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlanHeadComparison {
    pub source: RemoteHeadComparison,
    pub destination: RemoteHeadComparison,
}

fn compare_advertisement(
    advertisement: &RemoteHeadAdvertisement,
    expected: Option<&GitOid>,
) -> RemoteHeadComparison {
    match (advertisement, expected) {
        (RemoteHeadAdvertisement::Present(actual), Some(expected)) if actual == expected => {
            RemoteHeadComparison::MatchesExpectedOid
        }
        (RemoteHeadAdvertisement::Present(_), Some(_)) => RemoteHeadComparison::DifferentOid,
        (RemoteHeadAdvertisement::NotAdvertised, Some(_)) => {
            RemoteHeadComparison::ExpectedOidNotAdvertised
        }
        (RemoteHeadAdvertisement::Present(_), None) => RemoteHeadComparison::UnexpectedOid,
        (RemoteHeadAdvertisement::NotAdvertised, None) => RemoteHeadComparison::AbsenceUnproven,
    }
}

/// Compare the exact advertised refs with an immutable plan. Compare source
/// against the entire observed head, not its selected prefix. Endpoint
/// identity, role, observation freshness, ancestry, authorization and
/// publication leases remain independent host responsibilities. Never
/// convert this result into permission to sign, create or overwrite a ref.
pub fn compare_plan_remote_heads(
    plan: &ValidatedSigningPlan,
    source: &ExactRemoteHead,
    destination: &ExactRemoteHead,
) -> Result<PlanHeadComparison> {
    let plan = plan.document();
    if source.reference() != &plan.source.head_ref
        || destination.reference() != &plan.destination.head_ref
    {
        return Err(GitError::InvalidRef);
    }
    Ok(PlanHeadComparison {
        source: compare_advertisement(source.advertisement(), Some(&plan.observed_source_head_oid)),
        destination: compare_advertisement(
            destination.advertisement(),
            plan.destination.expected.oid(),
        ),
    })
}
