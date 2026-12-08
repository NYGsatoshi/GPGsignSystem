# AUTH-01 — Diagnostic approval-record consistency

This is a bounded, non-authorizing Rust increment for the existing
[approval](../phase-0/02-approval-digest.md) and
[persistence](../phase-0/04-persistence.md) requirements. It introduces no
live approvals or new supported SQLite state. No accepted migration is changed.

## Record and evidence profile

The existing SQL approval row has an opaque evidence BLOB. Its exact envelope
is not frozen by the accepted SQL contract. For diagnostic testing, this
increment proposes a closed version-1 evidence envelope containing
contract_version, approval_id, signing_plan_id, nullable publication_plan_id,
gate, actor_kind, actor_id, decision, subject_digest, created_at, expires_at,
policy_revision_id, policy_digest, reason and nullable dco_attestation.
All are mandatory, encoded using the existing restricted canonical JSON.
The row and checked plan/policy must exactly reproduce the envelope; an opaque
BLOB, unknown fields or merely equivalent noncanonical bytes are rejected.
Reason text is bounded to 512 Unicode scalars and 2048 UTF-8 bytes without NUL.
This is an implementation candidate, not a newly accepted live IPC or digest
domain. A later storage increment must explicitly admit and audit the profile.

## Checks

ApprovalRecord compares exact plan and policy IDs, digest, binding, revision
links, mode, DCO mode and validity window. The historical actor classification
must match the policy gate: manual requires human and automatic requires
policy. A signing grant uses the exact planned scope. Combined approval is
admitted only for ManualApproval's combined gate or Automatic's combined
scope; separate publication must match the exact local publication ID and
checked manifest. SignOnly and covered-by-signing-approval do not admit a
separate publication approval.

Positive signing decisions in AttestOnApproval require distinct evidence
matching the plan digest, exact identity bytes and the supplied actor identity
claim. Automatic policy cannot attest. Rejected or publication-only decisions
must have null attestation. None of these comparisons authenticates the
person or establishes contribution rights.

Historical revocation checks match the approval/plan ID and prohibit a
revocation before creation. The candidate reason-code profile is nonempty
uppercase ASCII letters, digits and underscore, bounded to 128 bytes.
Intent checks require an approved matching record, a matching exact
signing/publication target, and a current supplied time inside the record and
publication validity. Any supplied revocation blocks use, including with a
regressed clock. Historical records remain inspectable after expiry or
revocation.

No checked record is an execution capability. The host must authenticate the
actor, registry and snapshot, independently load all current revocations,
verify actual key/objects/parent retention, and atomically recheck job
revision, pause, policy and destination before committed intent and dispatch.
The existing paused-only state profiles still refuse live approval/intent
rows. The Rust tests exercise the diagnostic profile without opening or
modifying a live database or accessing a private key.
