# CORE-02 — plan-bound native diagnostic verification

Status: implementation increment, not activation, authorization or release
qualification. See the [signed-object verifier](git-signed-commit-verification.md)
and [normative plan contract](../phase-0/02-approval-digest.md).

The new `GitEngine::verify_plan_batch` API takes a validated plan, resolved
policy, exact public export, ordered unsigned/signed candidate OID pairs
and a caller-supplied current time. It does not accept caller-created
success records or an asserted prior signed parent.

The initial supported profile is deliberately restricted to an absent
destination and both anchors equal to the fixed base, rebuild actions,
message preservation, DCO Disabled/Preserve, and no credential profile
references. The credential alias-to-ID mapping needs the future trusted
registry; an existing destination needs a verified prior durable mapping;
reuse and DCO RequireExisting/AttestOnApproval need additional checks. These
cases are explicitly refused instead of treated as supported. A claim of
destination absence or enrollment is not a fresh remote observation.

The plan/policy check matches the binding, exact effective digest and
revision, mode and DCO mode, both endpoint identities/IDs/revisions and
refs, signing profile/revision/fingerprints, and identity profile/revision
and committer. It checks the supplied time against the exclusive expiry
and policy duration. The canonical plan byte limit, selected and complete
eligible range count, and selected message byte limits are checked. The
engine's admitted Git limits and a whole-batch deadline remain in force.
Other operational policy limits (including disk reservations, external
transport, provider-specific isolation, IPC and authenticated control)
remain admission/dispatch requirements, not claims of this diagnostic.

Under one managed-store operation lock and shared object budget, the engine
reads and rehashes the base and the complete eligible chain, including the
unselected suffix. Each selected source must match its planned tree, sole
parent, author and message. When required by policy, the exact name/email
bytes must be in the selected identity's author allowlist. Tree/blob closure
is verified through the existing bounded Git adapter. For each candidate,
the actual destination parent is the base or the immediately preceding
successful signed result. The existing transform resolver binds that parent
to the exact planned fields. Both output objects are rehashed; their
byte-exact unsigned preflight and signature header are checked by the
existing verifier. Tree, single parent, author, committer (name, email,
time and timezone) and message must match the resolved transform before
native GnuPG verifies the actual signature. No partial batch evidence is
returned on failure.

The opaque diagnostic result retains the plan digest, context hash,
supplied verification time, and ordered pairs of validated transform
documents and actual signature/object evidence. It is not a successful
canonical verification record; qualification of executable versions and
configuration artifact hashes, authenticated admission of the verifier
profile, trusted time, durable approval, manual holds, revocation,
snapshot freshness and operation fencing remain required. The source ref
is not reobserved remotely, and earlier base ancestry is not inspected.
No write, ref change, key access, signing operation or publication occurs
in the production API.

## Verification

The mandatory native integration test uses the existing real, disposable
signed-commit vector. Its actual source differs from the output committer;
an additional unselected child tests inspection of the complete source
chain. The test verifies a one-entry selected prefix and rejects a matching
wire document with false source bytes, wrong output date, wrong policy
revision, destination ref, committer, expired window, credential reference,
unrelated suffix, unknown author or absent candidate. This establishes
the initial diagnostic path, not multi-commit positive batch qualification,
large-repository performance or product acceptance. The CI driver explicitly
requires a passing named native test, not a successful zero-test filter.

### Multi-entry regression increment

A separate public-only fixture contains a two-entry signed output chain and
an independently valid signature over a second output that points directly
to the base. The latter must succeed in standalone commit verification
and fail plan-bound verification. The native test also rejects reversed,
duplicate and truncated candidate sequences and checks both resolved parent
links and source identities for the positive batch with an unselected suffix.

The fixture was generated with Git 2.47.3 and GnuPG 2.4.7, using a disposable
Ed25519 certification key and signing subkey. Git's own verify-commit
with a separate public-only keyring succeeded for all three signed objects,
and the exact unsigned payloads were independently compared. Generation
and verification keyrings were removed. The new named test is mandatory in
the native CI driver on both platforms. No production signing, approval,
publication, dependency or migration behavior changes in this increment.
Hosted qualification must be confirmed separately.

### Initial-to-continuation diagnostic increment

The read-only `GitEngine::verify_plan_continuation` API takes an initial
absent-destination plan and candidates, plus an immediately following
present-destination plan and candidates. Both use one caller-selected
resolved policy, public export, verifier and supplied verification time.
Both plans must be within their own validity windows. The initial
proposal must have sign-and-publish scope; this does not establish that
publication or approval actually occurred.

The boundary requires distinct plan IDs, the same binding, epoch and
fixed base, nondecreasing creation times, the earlier selected source
head as the next source anchor, and the earlier final signed candidate
as both the next expected destination and destination anchor. The
complete earlier unselected suffix must be an exact prefix of the
next eligible range. The combined source range and canonical plan
bytes are bounded by the configured limits and engine commit ceiling.
Source and signed identifiers must remain disjoint across the two
batches, with no repeated source or signed output identifiers.

Under one store lock, deadline and cumulative object/tree budget, the
engine rechecks the entire initial batch (including its unselected
suffix) using the existing exact-object and native cryptographic
verification. Only after this succeeds is the continuation verified
from the checked source and destination anchors. No partial result is
returned on failure. The initial-only API still rejects an existing
destination. The new opaque result contains both diagnostic batches,
not an approval, canonical verification record or durable mapping.

A mandatory native test reuses the public-only two-entry fixture. The
first plan selects entry one and observes entry two; the next plan
selects entry two and observes an additional suffix. It checks exact
parent continuity and rejects wrong epoch/base, repeated plan ID,
wrong destination anchor, rewritten observed suffix, substitution
of the earlier signed candidate (even with a matching claimed next
anchor), wrong-parent continuation, expired initial window and an
aggregate range exceeding a lowered engine ceiling.

This is a deliberately bounded two-plan recheck, not an incremental
signing scheduler or an implementation of general historical mappings.
Expired prior proposals, policy/key changes, credential references,
reuse and DCO attestation remain unsupported. Trusted time, durable
mapping/admission and recovery, remote destination observation,
publication reconciliation, authorization, real signing and dispatch
are still separate prerequisites. Existing migration bytes and
external dependency versions are unchanged.

## Native-derived aggregate verification evidence

The active initial-plan diagnostic now has a separate
`GitEngine::verify_plan_batch_evidence` entry point. Under the same managed
store operation lock and cumulative deadline, it captures the actual
admitted Git and GnuPG executable digests and version strings, the public
keyring export, and exact canonical public configuration snapshots before
and after the native batch. The snapshots contain the actual compiled
fixed environment and option arrays shared with subprocess construction,
the exact validated Git local config, empty-config and hooks/exec controls,
and platform and logical path roles rather than machine-specific paths.
GnuPG version is probed with the same public-only command profile in a fresh
private home. The public snapshots deliberately exclude private credentials,
installation paths and machine secrets. They describe the isolated adapter
configuration, not an authenticated OS/helper/DLL installation or live
trusted registry. Rules version remains one; the accepted wire contracts,
digest domains, and existing migration bytes are unchanged.

The opaque `NativeVerifierProfile` retains the exact configuration bytes,
binary public export, and canonical `ValidatedVerifierProfile`. Each
artifact digest is ordinary SHA-256 over the returned bytes. Profile capture
must agree before/after the complete actual batch, including the pinned
executables. `NativeVerificationEvidence` derives the ordered results
from the actual verified transforms, signed objects, tree and parent
OIDs, primary and subkey fingerprints and native signature evidence. It
checks the candidate pairs, resolved transform, policy/context linkage,
GnuPG executable and public export against the profile and constructs the
accepted `ValidatedVerificationDocument`. No caller-supplied successful
result strings or verifier-profile document enter this API. Only the
supplied current host time within the original plan interval is admitted;
historical rechecks after expiry cannot manufacture an in-window record.
This does not establish trusted time, approval, prior publication,
registration, or durable live mapping promotion. There is no publication
or signing dispatch, SQLite write or ref mutation in this API.

A separately mandatory native fixture test checks the actual executable
hash/version and public snapshot hashes, exact result linkage, canonical
roundtrip, substituted profile rejection and expired-plan rejection. Both
existing native tests and all original contract/acceptance gates remain.
The [v5 staging profile](mapping-staging.md) retains these public profile and
verification artifacts under an exact prepared checkpoint. Trusted registry
admission and current policy/authorization conditions remain prerequisites
for live use; a syntactically valid record on its own cannot grant authority.

## Retained continuation aggregate evidence

`GitEngine::verify_retained_continuation_evidence` accepts a
`KeyedHistoryVerificationRequest` with at least two plans. It checks the
complete retained chain using the existing keyed historical profile:
initial fixed-base anchors, exact prior source and signed-output anchors,
preserved observed suffixes, distinct plan and output identities, supported
policy/key transitions, and a current supplied assessment plus exact public
export for every signing-profile revision. Existing history, plan-byte,
commit-count and policy limits apply to the aggregate operation. This does
not broaden the original two-plan `verify_plan_continuation` API, whose
single-policy and active-both-plans constraints remain unchanged.

The newest plan must be active at the supplied current time. Earlier plans
may have expired, but must still pass the historical time checks and fresh
native verification under their own retained policies and selected keys.
Prior success, persisted evidence and retained refs cannot substitute for
the current assessment or actual signature checks. Unsupported transitions
and unavailable, stale or denied key assessments fail the whole operation.

All required recovery refs must already exist. Under one managed-store
operation lock, cumulative object/tree budget and whole-history deadline,
the engine observes the full ref inventory, captures the newest plan's
actual public verifier profile, and rechecks every source/output batch in
order. It compares that profile and the full ref inventory again after the
complete native work. It never creates or repairs missing refs and returns
no partial result on failure.

The opaque `NativeContinuationEvidence` exposes `history()` for the complete
fresh historical result and `evidence()` for the newest active aggregate.
Only that newest batch receives a new canonical verification document with
the supplied current observation time and captured profile. Earlier batches
remain historical results and cannot be promoted into new in-window wire
documents. The state/recovery layer separately compares those fresh results
to immutable prior aggregates before extending the persisted evidence prefix.

Accepted wire contracts, existing hash domains and the narrow supported
history/rotation profiles are unchanged. Time, key-status observations and
store identity still require trusted host admission; the diagnostic neither
proves prior approval/publication nor authorizes a future signing or publish
operation. No SQLite transaction, private-key access, signing or publication
occurs in this Git API. Exact-revision hosted qualification remains a
separate gate from this implementation description.
