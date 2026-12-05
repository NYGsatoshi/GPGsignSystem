//! Generated private ref names and exact retention evidence. No dispatch rights.

use std::collections::BTreeMap;

use gpgsign_domain::{GitOid, PlanId};

use crate::{GitError, HistoryVerificationRequest, Result, ReverifiedPlanHistory};

pub(crate) const RECOVERY_PREFIX: &str = "refs/gpgsignsystem/recovery/";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryPurpose {
    Base,
    Source,
    Signed,
    Evidence,
}

impl RecoveryPurpose {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Base => "base",
            Self::Source => "source",
            Self::Signed => "signed",
            Self::Evidence => "evidence",
        }
    }

    fn parse(value: &str) -> Result<Self> {
        match value {
            "base" => Ok(Self::Base),
            "source" => Ok(Self::Source),
            "signed" => Ok(Self::Signed),
            "evidence" => Ok(Self::Evidence),
            _ => Err(GitError::InvalidRef),
        }
    }
}

/// A direct, content-addressed private ref, not a persisted ownership record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryPin {
    plan_id: PlanId,
    purpose: RecoveryPurpose,
    oid: GitOid,
    reference: String,
}

impl RecoveryPin {
    fn new(plan_id: &PlanId, purpose: RecoveryPurpose, oid: &GitOid) -> Result<Self> {
        oid.require_v1()
            .map_err(|_| GitError::UnsupportedObjectFormat)?;
        Ok(Self {
            plan_id: plan_id.clone(),
            purpose,
            oid: oid.clone(),
            reference: format!(
                "{RECOVERY_PREFIX}{}/{}/{}",
                plan_id.as_str(),
                purpose.as_str(),
                oid.hex()
            ),
        })
    }

    pub(crate) fn parse(reference: &str) -> Result<Self> {
        let suffix = reference
            .strip_prefix(RECOVERY_PREFIX)
            .ok_or(GitError::InvalidRef)?;
        let mut parts = suffix.split('/');
        let plan = PlanId::parse(parts.next().ok_or(GitError::InvalidRef)?)
            .map_err(|_| GitError::InvalidRef)?;
        let purpose = RecoveryPurpose::parse(parts.next().ok_or(GitError::InvalidRef)?)?;
        let oid = GitOid::sha1(parts.next().ok_or(GitError::InvalidRef)?)
            .map_err(|_| GitError::InvalidRef)?;
        if parts.next().is_some() {
            return Err(GitError::InvalidRef);
        }
        let result = Self::new(&plan, purpose, &oid)?;
        if result.reference != reference {
            return Err(GitError::InvalidRef);
        }
        Ok(result)
    }

    pub fn plan_id(&self) -> &PlanId {
        &self.plan_id
    }

    pub fn purpose(&self) -> RecoveryPurpose {
        self.purpose
    }

    pub fn oid(&self) -> &GitOid {
        &self.oid
    }

    pub fn reference(&self) -> &str {
        &self.reference
    }
}

/// A successful native history recheck with all required pins observed.
/// Neither a durable database pin row nor power-loss qualification is implied.
#[derive(Clone, Debug)]
pub struct RetainedPlanHistory {
    history: ReverifiedPlanHistory,
    pins: Vec<RecoveryPin>,
    created_count: usize,
}

impl RetainedPlanHistory {
    pub(crate) fn new(
        history: ReverifiedPlanHistory,
        pins: Vec<RecoveryPin>,
        created_count: usize,
    ) -> Self {
        Self {
            history,
            pins,
            created_count,
        }
    }

    pub fn history(&self) -> &ReverifiedPlanHistory {
        &self.history
    }

    pub fn pins(&self) -> &[RecoveryPin] {
        &self.pins
    }

    /// Number of new refs created in this successful operation.
    pub fn created_count(&self) -> usize {
        self.created_count
    }
}

// Call only after the complete historical plan shape has been checked.
// Source-head reachability covers the full observed range to the fixed base;
// every unsigned preflight needs its own pin because it is not an ancestor
// of the corresponding signed commit.
pub(crate) fn expected_pins(
    request: &HistoryVerificationRequest<'_>,
    max_refs: usize,
) -> Result<Vec<RecoveryPin>> {
    let mut result = BTreeMap::new();
    for batch in request.batches {
        let plan = batch.plan.document();
        let mut add = |purpose, oid| -> Result<()> {
            let pin = RecoveryPin::new(&plan.plan_id, purpose, oid)?;
            result.insert(pin.reference.clone(), pin);
            if result.len() > max_refs {
                return Err(GitError::BudgetExceeded);
            }
            Ok(())
        };
        add(RecoveryPurpose::Base, &plan.base_oid)?;
        add(RecoveryPurpose::Source, &plan.observed_source_head_oid)?;
        for candidate in batch.candidates {
            add(RecoveryPurpose::Signed, &candidate.signed_oid)?;
            add(RecoveryPurpose::Evidence, &candidate.unsigned_oid)?;
        }
    }
    Ok(result.into_values().collect())
}

pub(crate) fn missing_pins<'a>(
    pins: &'a [RecoveryPin],
    refs: &BTreeMap<String, GitOid>,
) -> Result<Vec<&'a RecoveryPin>> {
    let mut missing = Vec::new();
    for pin in pins {
        match refs.get(pin.reference()) {
            Some(oid) if oid == pin.oid() => {}
            Some(_) => return Err(GitError::RecoveryPinMismatch),
            None => missing.push(pin),
        }
    }
    Ok(missing)
}

/// Construct an atomic transaction using only generated direct names.
/// Existing pins are verified, not rewritten. Missing pins require absence.
pub(crate) fn create_transaction(
    pins: &[RecoveryPin],
    refs: &BTreeMap<String, GitOid>,
) -> String {
    let mut input = String::from("start\n");
    for pin in pins {
        let action = if refs.contains_key(pin.reference()) {
            "verify"
        } else {
            "create"
        };
        input.push_str(&format!(
            "option no-deref\n{action} {} {}\n",
            pin.reference(),
            pin.oid().hex()
        ));
    }
    input.push_str("prepare\ncommit\n");
    input
}
