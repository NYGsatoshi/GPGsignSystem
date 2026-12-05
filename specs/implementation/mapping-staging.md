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
