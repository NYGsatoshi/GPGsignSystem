# 02 — Repository and Git protocol

## 1. Registration and ref mapping

Register stable repository IDs, explicit source/destination endpoints,
credential references, optional upstream, base branch and signing profile.
Resolve endpoint identity independently of display URL; pin canonical remote
identity and transport. Reject ambiguous aliases, redirects or endpoint changes
until reauthorized. Only supported transports are enabled; local paths are
explicitly registered and canonicalized.

Mapping examples: AgentFix/* -> fix/*, AgentSecurity/* -> security/*,
AgentFeature/* -> feature/*, AgentRefactor/* -> refactor/*, AgentDocs/* -> docs/*,
AgentTest/* -> test/*, AgentChore/* -> chore/*, agent/* -> signed/*,
unsigned/* -> verified/*, work/ai/* -> work/review/*, users/bot/* ->
users/developer/*. These are examples, not implicit permissions.

MVP glob grammar: exact literal ref or one terminal wildcard capturing a
nonempty ref suffix (which may include slashes); destination must use the same
capture exactly once. Match case-sensitively and reject case-insensitive
collisions on affected platforms. Validate full refs with Git ref-format rules;
reject ambiguous patterns, overlapping destinations, self-mappings and cycles
across registered endpoints. Restrict to heads, reject protected/default/base
refs, and never infer authorization from a prefix alone. Regex and tag signing
are future features.

Enrollment modes: Explicit, PatternDiscovery (default; discover and require
initial approval), PatternAutoEnrollment (explicitly trusted source only),
ManualImport. A source is bound to exactly one destination within a route;
the destination has one writer and one binding. An existing destination MUST
NOT be overwritten or assumed to belong to the daemon. Adoption requires
explicit owner approval and proof of base, equivalent commit trees, parent
mapping, identity and signature policy for the adopted history. Otherwise
block or use a new destination.

## 2. Discovery, isolation and snapshots

Poll registered ref namespaces using ls-remote; fetch explicit refs to a
daemon-managed bare object store. Never clone/check out into a user's working
tree. Disable tag auto-fetch, recursive submodules and repository code execution.
Apply resource and transport limits. Verify fetched source OID equals the
observed snapshot, or supersede and replan. Keep required source, base, signed
and in-flight objects reachable under managed private refs. Git LFS object
contents are not needed to reconstruct commits, but cross-repo publication
must not claim a usable checkout if required LFS content is unavailable.

Fix the approved base OID for a binding/history epoch. Base inference may use
the explicitly configured upstream/base branch and ancestry, but the proposed
base must be approved; ambiguous or non-ancestor bases block. Do not use a
moving merge base to silently expand the signing scope. Preserve trusted
upstream objects unchanged. Snapshot source head, base, destination expectation
(including absence), ordered eligible commits, policy revision and key profile.
Reject unsupported object formats; SHA-1 and SHA-256 are distinct algorithms
and no mixed-format transfer is allowed. MVP support is qualified with SHA-1;
SHA-256 is a compatibility milestone, not silently accepted.

## 3. Planning and reconstruction

Pipeline: Discover -> Fetch -> Snapshot -> Analyze -> Plan -> Approve Signing
-> Reconstruct & Sign -> Verify -> Approve Publication -> Publish -> Reconcile.
Approval and state semantics are specified separately.

For MVP, walk the linear source chain from fixed base to selected head in
parent-first order, validate reachability and exact eligible range, then reuse
existing valid mappings or reconstruct each missing commit via Git commit-tree.
A merge, root outside approved base, unsupported extra header, malformed
object, unsupported encoding, or ambiguous boundary must block. Validate raw
commit bytes and require lossless handling of author metadata and message
(including line endings and final newline); any Git CLI normalization that
violates the approved transform is a failure, not silently accepted. Commit
message changes are allowed only for explicitly planned trailers.

| Field | Transformation |
|---|---|
| Tree OID | Identical, including modes, symlinks and gitlinks |
| Ordered parents | Approved base or corresponding signed parent OIDs |
| Author name/email/date/timezone | Preserve exactly by default |
| Committer | Registered signing identity; explicit signing timestamp |
| Commit message and co-author trailers | Preserve unless approved transform |
| DCO trailers | Independent attestation policy |
| Existing signature | Preserve source object; never copy stale signature bytes |
| New signature | Expected provider and key |
| Commit OID | Recompute; ordinary append does not change prior signed OIDs |

Git commit-tree creates a new object without checkout. Use controlled arguments
and input; no shell interpolation. Verify resulting raw object fields against
the immutable plan, not just command success. Conditional preservation of a
source signature is allowed only if the entire original object is valid for
the destination parent graph and key policy and no field needs changing.
Otherwise rebuild, preserving the original in the source mapping. For example
A,B,C map to A',B',C'; appending D creates only D'. Never rebase the signed
destination merely because source commits arrive.

## 4. Invariants

| ID | Mandatory invariant |
|---|---|
| INV-01 | Source/signed tree OIDs match per commit. |
| INV-02 | Parent order and mapping match the approved graph. |
| INV-03 | Every reconstructed commit has a valid cryptographic signature. |
| INV-04 | Actual signer fingerprint matches the authorized profile. |
| INV-05 | No unapproved eligible commit appears in a publication. |
| INV-06 | Update only the registered authorized destination ref. |
| INV-07 | Preserve valid prior mappings in ordinary append-only sync. |
| INV-08 | Do not modify source refs. |
| INV-09 | No unapproved metadata mutation. |
| INV-10 | Confirm the remote destination OID equals the planned signed head. |

## 5. History and conflicts

| Event | Default |
|---|---|
| New source ref | Enrollment policy |
| Fast-forward | Incremental processing |
| Amend/rebase/non-fast-forward source | Stop automatic path; compare and reapprove |
| Merge commit | Block in MVP; later graph-aware design |
| Source deletion | Suspend watch; retain destination |
| Destination deletion | Conflict; explicit re-creation approval |
| External destination update | Conflict; never overwrite or merge automatically |
| Upstream base movement | Keep existing fixed base |
| Approved base change | New history epoch |
| Key rotation | New plans use new key; old valid mappings remain; revoked keys may require blocking |

History modes: Reject, RequireApproval (default), CreateNewBranch,
AllowControlledRewrite. Nonlinear reconstruction and actual source-history
rewrite support are deferred beyond MVP; detecting them and failing closed is
MVP. Approval is not an implementation of unsupported reconstruction. A new
history epoch must not reuse mappings if their parent/transform differs.

## 6. Publication protocol

Bind publication to the verified signed head and expected old destination OID
or absence. Persist an intent before starting. Serialize operations by
destination identity and ref. Fetch current refs and validate source snapshot,
policy, approvals, emergency stop and destination expectation again at the
point of dispatch. A normal update MUST be proven fast-forward and use an
explicit expected-OID lease, including empty expectation for create-if-absent.
The lease check must be enforced by the remote Git operation, not only a prior
read. No unconditional force; no implicit matching pushes; no automatic tag or
other-ref updates. An approved rewrite may use explicit force-with-lease only
when supported and separately authorized. Local publication uses update-ref
with exact expected old OID. Reject providers that cannot enforce the required
semantics. Do not bypass branch protection or hooks on the remote server.

Re-read the destination after transport success or ambiguous failure. Exact
match -> reconcile published. Old OID -> retry only if all authorizations still
valid. Any other OID -> conflict. A concurrent policy pause cannot undo a
remote update already accepted; mark in-flight ambiguity and reconcile.

Optional PR/MR creation defaults off, uses signed ref as head, and requires
provider authorization. Never auto-merge. Provider status is separate from
local signature verification. Optional CI gates must bind result to exact OID,
trusted workflow identity and policy revision. A signed-head CI gate may use
a separately authorized validation ref (a publication requiring its own
authorization); do not equate source and signed OID results. No execution of
repository tests locally by this daemon.

References: https://git-scm.com/docs/git-commit-tree ,
https://git-scm.com/docs/git-push , https://git-scm.com/docs/git-update-ref ,
https://git-scm.com/docs/git-verify-commit .
