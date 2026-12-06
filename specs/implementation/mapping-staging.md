# CORE-02 — Non-authorizing mapping replay storage

This fresh-only v3 staging profile extends the paused v2 catalog with
immutable replay recipes. It is **not** an admitted registry, a verified
mapping, a successful verification_record, or permission to sign or publish.
It does not open or migrate an existing v1/v2 store. The original migration
bytes, native verifier, and all dispatch gates remain unchanged.

`StateStore::create_mapping_staging` initializes a new private local store
with all three migrations. The new migration's fresh-only guard and existing
pause/activation guards remain in force. All live business tables including
commit_mapping and verification_record must remain empty.

`stage_mapping_recipe` retains the exact validated plan and ordered proposed
unsigned/signed OID pairs, with a canonical resolved transform and transform
digest for each pair. The selected route, policy, identity and signing profile
are linked to the retained v2 resolution. The supported staging profile is
rebuild-only, message-preserving, DCO Disabled/Preserve, credential-free and
sign-and-publish scope. The first recipe for each binding uses absent
destination and fixed base anchors. Subsequent recipes must use the same
epoch and base, exact prior head mapping, and preserve the prior observed
suffix. Policy transitions are limited to the signing-key rotation profile
below. Source and signed OIDs cannot collide across this chain.
Adoption, rewrite and original-object reuse are deferred.
No Git objects or signatures are checked in this storage API; native
verification and the complete runtime policy checks remain mandatory.

The catalog is reconstructed before admission and before/after writes.
Each transform is rederived from the plan and preceding proposed output
rather than trusted from disk; exact canonical bytes and SQL projections
are compared. Limits are 128 batches, 4,096 selected entries, 1 MiB combined
bytes per batch and 16 MiB total recipe bytes. These conservative diagnostic
limits do not replace production history or recovery-pin capacity.
Exact replay retains the original insertion time; divergent plan-ID reuse,
wrong policy/anchor, reordered/rewritten observed ranges and unsupported
profiles are rejected. SQLite append-only guards reject replacement and
mutation; this is not tamper-proof against a privileged database rewrite.

`mapping_checkpoint` binds the entire v2 catalog checkpoint and ordered
recipe manifest (position, plan digest, candidate-byte hash, insertion
time) in the new mapping-staging-checkpoint v1 domain. The host must retain
it independently. `open_mapping_staging_checked` requires that checkpoint
and validates both reader and writer; the v1/v2 open methods reject v3.
Any append changes the exact catalog checkpoint. Independent durable
checkpoint coordination, rollback protection of the pause audit, object
retention, crash qualification, historical cryptographic revalidation,
trusted time, revocation, approval and publication reconciliation remain
future work. No raw secrets are accepted or stored.

## Historical native revalidation

`StateStore::mapping_replay_history` reconstructs the complete retained
history of one binding and its resolved policy from a single v3 catalog
matched against an independently retained checkpoint. It returns owned
untrusted data, not a database guard or authenticated admission.
The new `gpgsign-recovery` crate connects this snapshot to
`GitEngine::reverify_plan_history`, without coupling either the Git
adapter or SQLite state crate to the other.

The historical diagnostic requires the initial fixed-base plan followed
by the complete proposed append-only chain; all plans share one policy
and keyring, binding, epoch and base, have distinct IDs, preserve earlier
observed suffixes and use the exact prior source and signed output as
anchors. It rejects source/signed collisions, enforces aggregate commit
and plan-byte ceilings, and rechecks all actual source/output objects,
tree closures and native GPG signatures under one lock, cumulative
object budget and deadline. The recovery layer compares every rederived
transform to the exact stored canonical transform and digest and binds
its result to the snapshot checkpoint. No SQLite handle or transaction
is held by this layer during GPG execution, and no writes are performed.

The historical API permits expiry of a retained proposal while still
rejecting future creation times and excessive plan duration. Existing
current-plan APIs continue to enforce the exclusive expiry. Native GPG
and key listing verification use the supplied current time and provider
clock; this does not establish when the output was originally signed
relative to the plan window, nor establish a prior approval or publication.
Only the present-time diagnostic result is returned. It cannot be
converted into a canonical successful verification record or a dispatch
permit, and policy/key rotation, trusted clock/admission, remote
observation, durable recovery pins, audit/checkpoint coordination and
live approval remain separate prerequisites.

The mandatory native integration uses the existing synthetic public-only
two-entry fixture with expired proposals, a checked SQLite reopen and a
separate internally consistent catalog containing a wrong-parent but
genuinely signed output. It checks present-time success, unchanged paused
state and checkpoint, stale-checkpoint rejection, active-plan expiry,
future historical time, aggregate ceiling and wrong-parent rejection.
No private keys, external dependency version or migration bytes change.

## Recovery-ref retention diagnostic

A distinct explicit retain operation now verifies the complete proposed
historical chain, then creates its missing private recovery refs using one
`update-ref --stdin` start/prepare/commit transaction with no-dereference
and absence expectations. The compiled namespace is
`refs/gpgsignsystem/recovery/<plan UUID>/<purpose>/<object OID>` with
canonical UUID, nonzero SHA-1 OID, and exactly one of base, source, signed
or evidence. Loose, packed and enumerated refs must have this exact
shape, must be direct, and must point to the OID encoded in their name.
The existing head and snapshot namespaces remain unchanged.

Each plan retains its base and observed source head (including the
unselected suffix), every signed output, and every unsigned preflight.
The unsigned object is not in the signed parent chain and needs a
separate evidence ref. All objects required by the supported diagnostic
are covered, not arbitrary base ancestry, external gitlinks or public
key material. The operation preflights the total ref ceiling, rechecks
the unchanged complete ref inventory after native verification, verifies
existing refs without rewriting, creates only absent refs, and verifies
the resulting inventory. No ref is deleted or moved. An uncertain
transaction may leave pins; they are retained for investigation. Explicit
ref fsync settings are requested; pre-existing object fsync, directory
durability, power loss, concurrent same-user mutation and full local
publication transaction qualification are not established.

The recovery wrapper exposes separate retain and checked recovery APIs.
Both return the exact snapshot checkpoint and native evidence plus
observed required pins. Checked recovery fails on absent or inconsistent
pins, never repairs them. It does not delete unrelated retained refs.
The complete diagnostic result is still non-authorizing: no usable SQL
recovery_pin row, trusted ownership, durable intent, independent
checkpoint coordination, release/cleanup, automated GC or publication is
implemented. The host must prevent external GC/mutation during operations
and retain the actual store and public export separately.

The native integration exercises missing refs, a lowered ref ceiling,
wrong-parent history with no writes, eight generated refs, idempotent
retention, an unrelated pin, and a disposable test-only prune between
store sessions. The competing unpinned commit must disappear while the
two verified batches and their unsigned evidence survive. It then checks
mismatched and missing pins, non-repairing checked recovery, and an
explicit successful restoration while the objects still exist. Separate
ordinary Git integration covers loose/packed refs, a conflicting target,
invalid purpose/UUID and symbolic refs. No external dependencies or
migration bytes change.

## Narrow signing-key rotation and current-status diagnostics

A new resolved policy may extend the same staged binding only when the
selected context changes exactly its configuration digest, policy revision
and signing profile revision/key fingerprints. The stable profile identity,
route, identity snapshot, all selected scopes and all effective policy
fields other than the two revision identities stay unchanged. New key
pairs must differ, and returning to a previously used pair in this retained
history is rejected. Exact repetition remains allowed. This is checked
during append and full SQLite reconstruction, with existing staged
registry revision consistency still enforced. The v3 schema, digest domain
and existing stored recipe bytes do not change. The old reader rejects
newly rotated histories rather than misinterpreting them.

The owned replay snapshot now resolves every recipe to its exact retained
policy. The new read-only keyed replay API takes a current explicit
assessment and exact public export per used signing-profile revision.
It checks full fingerprints, public export digest, and equality of the
host-supplied observation and verification time. Unknown, missing, stale,
ambiguous or explicitly revoked assessments fail closed. Every actual
signature still undergoes native GPG verification using its own original
policy and selected public export at the supplied current time. A usable
claim is not authenticated key status; the host must supply current public
material and independent status admission. No online revocation retrieval
or trusted status registry is implemented. Existing single-policy APIs remain closed to rotated histories. No automatic fallback,
historic-signing-time inference, approval or publication is introduced.

All batches retain the original fixed base and parent relationships,
observed suffixes, unique identifiers and shared object budget. The
aggregate plan and commit limits remain bounded by every retained policy.
The recovery wrapper compares the exact reconstructed transforms and
binds evidence to the snapshot checkpoint.

A public-only rotation fixture signs the already existing exact second
unsigned payload with a different disposable Ed25519 signing subkey and
preserves the first signed parent. Independent Git 2.47.3 and GnuPG 2.4.7
public-only verification checked the exact payload and full fingerprints;
the generation keyring was removed. The mandatory SQLite/GPG integration
adds a checked rotated-catalog reopen, actual distinct signer evidence,
explicit revocation/unknown/stale/export-mismatch and missing-key
rejections, and the old single-key API's rejection. No existing migration
or external dependency version changes.

The native rotation regression runs as its own mandatory named test, sharing
the disposable-history fixture setup with the existing recovery regression.
This avoids an oversized combined debug async test frame on Windows without
raising stack limits or weakening any case. Returning to the old key pair
is also tested against the staged catalog, with its checkpoint unchanged.

## Rotated-history recovery refs

The keyed historical profile now also has explicit retain and read-only
checked recovery entry points, sharing the same private ref transaction
and inventory checks as the original single-policy diagnostic. All
per-revision key assessments, exact export digests, policy transitions,
actual signatures and cumulative limits must pass. Neither an existing
pin nor a prior successful verification substitutes for present-time
assessment. Missing required refs block checked recovery; explicit
retention can create absent refs after a fresh full native recheck.
No pin is moved, deleted or used as authority for live mapping.

A separate mandatory native integration uses the exact rotated fixture,
checks revoked status with no writes, eight generated refs and idempotence,
prunes the disposable store between sessions, checks both competing
unpinned old-key output objects are absent, and verifies both distinct
signatures after reopen. It then tests current revoked status, deletion
of a required new-key output pin, non-repairing recovery and explicit
restoration. SQLite stays paused with an unchanged mapping checkpoint.
No external dependencies, migration bytes, or live authorization change.
This still does not establish durable pin ownership or power-loss safety.

## Independent exact checkpoint journal (paused-only)

`MappingStateCheckpoint` pairs the exact audit head (sequence and event hash)
with the exact mapping catalog digest in one SQLite read transaction.
`open_mapping_staging_exact` checks both before writer admission and after
opening the writer. This is stricter than the existing audit-prefix API.
No v1/v2/v3 schema or existing migration changes.

`AnchoredMappingStore` is an explicit fresh-only diagnostic wrapper owning
the state instance lock and a separate private journal directory lock. The
host must select distinct protected roots and a non-nil journal UUID.
There is no adoption or automatic re-anchor operation. A journal record is
the exact ASCII marker `GPGsignSystem checkpoint journal v1` followed by LF,
UUID, decimal generation, previous digest, decimal audit sequence, audit
digest and mapping digest, each followed by LF. SHA-256 of the domain
`GPGsignSystem\\0checkpoint-journal\\0v1\\0` (NUL separators) and these exact
payload bytes is appended as canonical digest text plus LF. Each record
uses an eight-digit generation filename with suffix `.checkpoint`.
Generation one has the zero previous digest and genesis audit. Subsequent
records are contiguous, hash-linked, non-repeating, and change either the
mapping catalog with an unchanged audit or one audit event with an unchanged
mapping. Bounds are 4096 records and 1024 bytes each. Exact canonical
reconstruction, path/permission checks, create-new writes, file sync,
Unix directory sync, and full readback are required; Windows directory
durability and DACL/local-volume admission remain unqualified.

For each supported scoped mutation (configuration, resolution, recipe or
pause), verify the exact previous pair and journal, execute the existing
SQLite transaction, then persist the new checkpoint before returning
success. Exact no-op replay does not advance the journal. Errors after
an ambiguous commit or journal write block the wrapper. A process exit
after SQLite commit and before journal append leaves a detectable
mismatch: reopen refuses, even if the newer database is internally valid.
Partial, missing, substituted, or noncanonical records never cause
fallback to an earlier record. Neither root is automatically repaired.
The optional independently retained journal head digest detects whole
journal rollback; simultaneous coherent rollback of both roots without
that third anchor is not detected. Legacy staging APIs are not an
authoritative admission path for an anchored deployment.

This deliberately fail-closed increment does not make the two stores
atomic, establish trusted journal provisioning, provide a recovery
decision/reconciliation protocol, qualify physical power loss, or
persist Git pin ownership. A crash gap may require operator investigation.
No signing, approval, activation, publication or live mapping is enabled.
Tests exercise exact paired checkpoints, replays, wrong journal identity,
torn/missing/substituted records and a real child process exiting after a
SQLite commit without a journal update.

## Prepared checkpoint transactions (fresh-only, paused metadata)

The new `PreparedMappingStore` uses a distinct journal format and fresh
state/journal roots. The original `AnchoredMappingStore` and existing
journal bytes are unchanged; neither reader adopts the other format.
Each file `NNNNNNNN.tx-checkpoint` is the exact marker
`GPGsignSystem prepared checkpoint journal v1` plus LF, journal UUID,
decimal record sequence, prior digest, phase, decimal audit sequence,
audit digest, mapping digest (each LF-terminated), then the SHA-256 digest
of the domain `GPGsignSystem\0prepared-checkpoint\0v1\0` and the preceding
payload bytes, plus LF. The phases are genesis, prepared, committed,
aborted. Genesis is record one with zero previous digest and genesis audit.
A prepared record must follow a settled record and contain the exact
different proposed state. Its result must link that prepared digest and
contain exactly its target (committed) or the preceding settled state
(aborted). No record is overwritten, deleted or reused. At most 4095
records (2047 attempts plus genesis) of at most 1024 bytes are admitted;
both slots are reserved before mutation. The format has no signing-plan
digest-domain changes.

Under the independent journal and database instance locks, an immediate
SQLite transaction checks the old pair, runs one supported local metadata
mutation, validates the entire uncommitted catalog/audit and calculates the
exact target pair. No Git, GPG, network, or human wait occurs inside this
transaction. Persist and synchronize the prepared record and verify readback
BEFORE SQLite commit. After commit, reread the exact target and append and
synchronize the committed result before returning success. Exact replay
does not create a record; rejected mutations roll back. Ambiguous writes
block the handle. Existing unprepared legacy opens remain diagnostics,
not admission for this wrapper.

Ordinary open refuses any pending attempt. Explicit recovery requires the
independently retained previous settled journal digest and can settle only
the directly following attempt. With one state instance lock held across
read-only preflight and writer admission, require the fully validated DB to
match exactly the prepared target or its preceding settled pair; never
derive a new target from the observed DB or replay the SQL mutation.
Append committed or aborted accordingly. A third state, stale external
anchor, or torn/missing/interleaved record blocks without repair. If the
result itself was already durably recorded, explicit recovery can recognize
that same one attempt and exact resulting DB idempotently without writes.
No arbitrary re-anchor, truncation or cleanup API exists.

Tests terminate a real child process inside the actual mutation path at
four boundaries (before prepare, after durable prepare, after DB commit,
after durable result). They check unchanged state, aborted attempt,
committed attempt, already-recorded result, exact replay, torn intent
and a different internally valid DB state. File sync and Unix directory
sync are requested; physical power-loss and Windows directory/DACL
qualification, externally protected identity and latest head, live
operation intents, pin ownership, signing and publishing remain separate
gates. No existing SQLite schema or dependency changes.

## Prepared v4 staged recovery pin ownership

A fresh-only storage-v4 profile adds `staged_recovery_pin_set`, leaving
the live `recovery_pin`, `commit_mapping`, and operation-intent tables
empty. The exact migration is pinned; v1-v3 migration bytes are unchanged.
No existing database or journal is upgraded or adopted. Each immutable
row references a retained recipe's plan ID, a host-selected non-nil
managed-store UUID, exact canonical pin bytes and original UTC creation
time. Pin bytes are the ordered JSON array of [purpose, SHA-1 hex OID]
pairs, ordered by base/source/signed/evidence enum and then OID.
The plan ID and purpose generate the exact existing recovery namespace.
The complete set is rederived from the recipe (base, observed source
head, every signed output and every unsigned preflight). Partial,
duplicate, substituted and conflicting-store claims are rejected.
Claims for each binding form a contiguous prefix under a single stable
store ID. Bounds: 128 sets, 8448 total pins, 1024 pins per store, 1 MiB
per record and 4 MiB total bytes. The pin checkpoint hashes canonical
JSON with contract_version 1 and pin_sets ordered by plan ID, containing
[plan ID, store ID, raw pin-bytes SHA-256 digest, original creation
time], under `GPGsignSystem\0pin-staging-checkpoint\0v1\0`.

Prepared checkpoint journal v2 uses marker
`GPGsignSystem prepared checkpoint journal v2` and an extra pin-catalog
digest line after the mapping digest, using the
`GPGsignSystem\0prepared-checkpoint\0v2\0` hash domain. Existing v1
journal records remain byte-identical. Every transition changes exactly
one of audit head, mapping catalog or pin catalog; the complete triple
is checked inside the immediate transaction before and after mutation.
Fresh v4 creation and explicit exact-head open/recovery are separate
entry points. All precommit/commit/result safety rules still apply.
The mapping digest itself retains its v3 meaning.

Native orchestration first reconciles all recorded and actual direct
private recovery refs for the host-selected store ID. Missing recorded
pins block and are never implicitly recreated. Unrelated orphan refs
block retention; orphans in the exact selected history can be explicitly
recorded only after fresh complete keyed native verification and actual
ref readback. The database records only the fully observed set, using
the independently prepared checkpoint transaction and exact prior head.
No database transaction spans a native process await. A failure after
Git retention but before ownership recording leaves protective refs for
investigation. Checked reopen requires both-direction reconciliation,
full recorded coverage and fresh native verification; it does not
write or repair anything. The store UUID remains a host assertion,
not authenticated filesystem identity. Native observations do not prove
past publication, approval or physical power-loss durability. The raw
state staging API accepts only structurally exact claims, not trusted
native evidence. There is no cleanup/release, GC automation, trusted
mapping promotion or live authorization.

Tests use synthetic OIDs for catalog shape, exact replay, stale anchor,
store conflicts, old-reader refusal, SQL immutability, byte corruption,
and v4 prepared-result recovery. A mandatory native integration retains
actual signed objects, detects an unrelated orphan, simulates the
Git-ref/DB-record gap, explicitly records a freshly verified exact
orphan set, reopens checked state, reconciles both directions, and
blocks a missing recorded pin without repairing it.

## Staged native aggregate verification and mapping evidence (v5)

Fresh-only storage v5 adds an immutable `staged_verification_batch`
referencing the exact per-plan pin set. One record per plan verified in its
active window retains the canonical accepted verification and profile
documents, actual public Git/GnuPG configuration snapshots, binary public export, and ordered
canonical mapping projections: source, unsigned, signed, tree and mapped
parent OIDs, transform digest and aggregate verification digest. Projection
and artifact bytes are reconstructed/hashed on load; the original plan
and policy remain immutable dependencies. A same-plan exact replay is a
no-op; conflicting bytes are never replaced. Bounds: 128 batches, 1.75 MiB
per aggregate and 32 MiB total artifact bytes, with tighter column limits.
Native writes take an opaque `NativeVerificationEvidence`, not raw
success documents, through an internal workspace dependency on the Git
crate. No external dependency versions change. On read, the reconstructed
records remain historical claims, never a newly issued native token.

The evidence catalog checkpoint uses canonical JSON with
contract_version 1 and batches ordered by plan ID; each tuple is
[plan ID, store ID, verification digest, profile digest, verified_at,
raw SHA-256 of canonical mapping bytes]. Its domain is
`GPGsignSystem\0evidence-staging-checkpoint\0v1\0`. Prepared journal v3
adds the evidence digest after the pin digest and hashes with
`GPGsignSystem\0prepared-checkpoint\0v3\0`. Existing migrations and
v1/v2 journal bytes remain unchanged. Each transition changes exactly
one of audit, mapping, pin or evidence catalogs. Legacy readers refuse
the new profile. V5 exact open and explicit recovery require the external
settled digest. No implicit upgrades or re-anchoring.

The `verify_and_record_initial_mapping` write remains limited to a binding
with one initial plan. Reconcile complete stored/actual pins, require exact
coverage, admit the supplied current keyed assessment, and generate active
aggregate evidence with the same managed-store lock and deadline as the profile
capture/native batch. Missing pins or changed ref inventory block without
repair. Compare the reconciled inventory again before the short prepared
SQLite write. No native await occurs in SQL. The aggregate verification
time must be in the original plan window and at or after the staged pin
record time. On reopen the explicit read-only recheck compares current
native results to all persisted mapping projections; it may verify an
expired plan but does not generate a new in-window wire record or infer
current profile equivalence. Store ID, trusted time and key assessments
remain host assertions. No live verification_record, commit_mapping,
authorization, signing, publication or cleanup is enabled.

Independent SQL checks exercise fresh-only v5, pin foreign key and
immutability. The separately mandatory native integration uses two real
signed outputs, ownership-first recording, exact replay, prepared-result
recovery, GC between store sessions, expired-plan rejection, historical
read-only recheck, missing recorded pin refusal and offline corruption
of stored mapping bytes. Existing v3/v4 and native tests remain mandatory.
Physical power-loss, authenticated registry and live intent ownership
are separate release gates.

## Contiguous continuation evidence in the existing v5 profile

`verify_and_record_mapping_continuation` extends the staged evidence prefix
with the newest active plan of a complete retained mapping history. Every
predecessor must already have immutable aggregate evidence. The catalog
reconstructs the full per-binding recipe order before deriving continuation
projections; an existing destination is accepted only through that checked
append-only chain. Evidence records must form a contiguous prefix of those
recipes under one stable store ID, and their original verification times
must be nondecreasing. Every record still falls inside its own plan window
and at or after its corresponding pin ownership time. A missing predecessor,
changed store, earlier verification time or divergent same-plan record is
rejected without replacing retained evidence.

The wrapper requires the exact settled journal head and complete reconciled
pin ownership, then invokes the native retained-continuation operation.
The native result includes a fresh verification of the entire keyed history
and an active aggregate for only the newest plan. The wrapper compares all
persisted predecessor mapping projections to those fresh results before
recording the newest aggregate with the prepared SQLite transaction. Earlier
plans may have expired; they receive no new in-window verification documents.
Current supplied key assessments and the actual signatures of every earlier
batch still have to pass. The supported narrow key-rotation rules remain
unchanged. Native waits remain outside SQL, and pins are reconciled again
around the write without creating, repairing or deleting any ref.

`reverify_persisted_mapping_history` performs a read-only full keyed-history
recheck and returns the existing `StagedVerificationBatch` records in recipe
order. It compares every persisted mapping projection and permits a retained
recipe suffix whose aggregate evidence has not yet been recorded; it neither
fills that suffix nor treats it as evidenced. The original verification
documents, profile artifacts, public exports and observation times are
unchanged. The supplied current recheck time must not precede any returned
record's original verification time; a clock regression is refused rather
than reported as current revalidation. Expired plans remain eligible for this
historical diagnostic, subject to the same present-time key assessment and
native checks. The existing `reverify_persisted_initial_mapping` also uses this full-history
recheck after recipes are appended and returns the original first record.
The initial-only write continues to refuse a multi-plan history.

This extension changes no migration bytes, stored aggregate representation,
checkpoint hash domains or external dependency versions. Existing v5 initial
records remain readable. Earlier software that accepts only initial-plan
evidence refuses a catalog containing continuation aggregates; it does not
interpret them as initial records. The immutable record rule also means that
a later native observation time is a different record, not an update or an
exact replay. No live mapping, approval, signing, publication, cleanup or
trusted admission capability follows from either returned result.

The continuation regression must exercise a recorded initial aggregate,
later active continuation with an expired predecessor, original-byte
preservation, restart/revalidation and refusal of missing predecessor
evidence, invalid current key assessment, missing pins and an expired
newest plan. Read-only checks also cover an unevidenced continuation suffix,
recipe order differing from plan-ID order, and a regressed supplied clock.
Passing qualification is recorded separately for the exact
implementation revision and hosted environment.
