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
epoch, base and policy, exact prior head mapping, and preserve the prior
observed suffix. Source and signed OIDs cannot collide across this chain.
Key rotation, adoption, rewrite and original-object reuse are deferred.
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
