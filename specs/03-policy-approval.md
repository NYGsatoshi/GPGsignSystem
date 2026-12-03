# 03 — Policy, approval and identity

## 1. Modes

All enabled modes discover eligible changes. Signing and publication have
separate authorization gates. ManualApproval means one explicit approval
covers signing and publication of the immutable plan, conditional on successful
verification; the later publication gate must revalidate the plan and its
authorization. FullyManual requires distinct approval after signing and
verification of the exact resulting OID.

| Mode | Signing | Publication |
|---|---|---|
| Automatic | Explicit enrolled policy | Explicit enrolled policy |
| ManualApproval (default) | Human plan approval | Same approved plan, after verification |
| ManualPublication | Automatic policy | Human approval of verified result |
| FullyManual | Human signing approval | Separate human result approval |
| SignOnly | Configured signing gate (manual default) | Forbidden |
| MonitorOnly | Forbidden | Forbidden |
| Disabled | No discovery or processing | Forbidden |

No automatic mode bypasses invariants, trust enrollment, DCO, or a blocking
policy. Automatic mode means authorization of a bounded plan under a locally
configured policy, not a generic signing oracle.

## 2. Effective policy

Resolve global -> repository -> branch pattern -> explicit binding. Pattern
rules must be unambiguous; refuse conflicting matches without deterministic
declared precedence. Ordinary options inherit and may be overridden; mandatory
denials, emergency pause, global limits and key-access restrictions cannot be
relaxed by lower-level rules. A batch approval is not a policy override.
Persist resolved policy revision and canonical digest for each job.

Change modes dynamically without restart. Tightening policy immediately
invalidates incompatible pending authorizations and prevents new dispatch;
cancel work where safe, reconcile already-dispatched remote operations.
Switching manual to automatic applies to new plans only: existing pending
plans remain manual unless separately reviewed or explicitly abandoned and
replanned by an authorized user, never automatically laundered into new jobs.
A stricter global override/pause applies even if a repository is Automatic.

## 3. Immutable authorization

A canonical, versioned, domain-separated digest (SHA-256 candidate, not a Git
object OID) MUST bind source/destination repository IDs and canonical
endpoints, source/destination refs, source head, fixed base/epoch, ordered
eligible OIDs and trees, complete transform including planned identity,
trailers, signing time rule and allowed key, expected destination OID/absence,
resolved policy revision, CI conditions, approval scope and expiration.
Canonical serialization must be deterministic across platforms, with golden
vectors, strict field validation and explicit digest version.

Approval records identify authenticated local actor or exact policy rule,
decision, plan digest, timestamp, expiry, type and revocation/use state.
Default expiry is 24 h, configurable; validate immediately before sensitive
dispatch. A signing approval may authorize a contiguous prefix of a linear
batch only; construct a new exact plan for the selected prefix, never sign
a child without its approved ancestry. Publication-only approval includes the
verified signed head and expected destination. Recheck verification at publish.
One operation authorization must not be replayed for an unrelated plan; retry
the same persisted intent only with valid state/authorization. Reject stale,
revoked, superseded and expired plans; changes to source history, destination,
key, or policy require a new plan as applicable. New appended source commits
are separate plans; never silently enlarge approved scope.

## 4. Identity and DCO

The Author is untrusted input, not proof of writer identity. Maintain allowed
author/committer profiles; preserve author name, email and timestamp by default,
block unknown or disallowed identities under configured identity policy.
Changing author metadata is an exceptional explicit transformation with
documented justification and authorization; never impersonate a contributor.

DCO attestation is independent of cryptographic signing and of general approval.

| DCO policy | Meaning |
|---|---|
| Disabled | Do not add or alter DCO trailers. |
| Preserve | Preserve existing sign-offs; do not attest automatically. |
| RequireExisting | Validate required existing sign-offs against repository policy or block. |
| AttestOnApproval | Add only the actual approver's explicitly confirmed sign-off on the exact commit set. |
| ExternalPolicy | Apply separately defined trusted repository policy; future adapter. |

A matching trailer is not evidence that the attestation is true. DCO consent
must be explicit about the contribution rights; neither automatic signing,
an agent's instruction, author identity match, nor code review alone is consent.
No blanket auto-attestation. If required sign-offs are missing, block until
appropriate contributor action; do not fabricate another person's sign-off.
A DCO modification is part of the approved transform, verified before release.
O3DE example: AttestOnApproval or RequireExisting according to contributor
policy; no claim of compliance without actual checks.

## 5. Integration and provenance

Keep original commit message by default; optional explicitly approved
provenance trailers must not claim human authorship or AI verification.
Canonical source-to-signed mapping lives in local storage; optional Git Notes
are separately authorized future publication. Report local crypto verification,
identity policy, DCO status, CI status and provider Verified status separately.
No automatic merge, and no provider check may substitute for local integrity
validation.

Reference: https://developercertificate.org/ .
