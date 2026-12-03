# AUTH-01 — immutable snapshot and revision-history preparation

Status: **offline implementation increment and draft SQL component only**.
This work is stacked on the policy resolver. It is not storage v2, registration
admission, configuration activation, or signing authorization.

## Exact configuration record

The existing normalized configuration contract and its v1 digest domain are
reused unchanged. A persisted record must contain the full canonical bytes
(1 through 1,048,576 bytes), the exact configuration digest, contract version
1, and immutable creation time in safe-integer UTC seconds. The Rust
`ValidatedConfiguration::from_canonical_record` reconstructs and validates the
configuration, then compares the input byte-for-byte against the normalized
canonical result and the supplied digest. Whitespace, equivalent nonnormalized
values and mismatched digests are rejected; no repair or silent normalization
of stored bytes is permitted. Successful reconstruction is not origin proof.

The [draft SQL component](../../contracts/sqlite/drafts/configuration_snapshot.sql)
models this one table in disposable databases. It uses STRICT typing, bounded
bytes and time, explicit duplicate-insert rejection (including REPLACE), and
append-only triggers. Application-level canonicalization and digest
recomputation remain mandatory. A future writer must compare an existing exact
record before treating a request as replay and must use its authoritative
transaction and generation fence. The SQL component is deliberately not a
versioned migration and is not called by the state library.

## Revision identity across resolutions

`validate_revision_history(&[ResolvedPolicy])` checks repeated revision UUIDs
across supplied, previously resolved policies. Endpoint access snapshots
retain their stable endpoint and repository IDs; identical access snapshots
can be reused for either role. Signing and identity snapshots retain their
profile owner. Global scope has a singleton owner within the supplied
registry history; repository and pattern scopes bind the registration ID
(the pattern's selector is included in the snapshot); binding scope binds
both registration and binding IDs. Effective policy revision identity includes
the complete context and effective policy, even when distinct contexts
produce identical policy bytes. Exact unchanged scope snapshots can be
selected by later configurations; the effective policy context binds the
exact selected configuration digest separately. No cross-role revision
aliasing or differing content under a reused UUID is accepted.

The batch validator is read-only, bounded at 256 resolutions and 32 MiB
combined canonical policy/context bytes, and intentionally does not claim
complete historical coverage. Those are diagnostic budgets, not the live
registry's limits. Never validate disjoint windows and infer global uniqueness.
A durable implementation must enforce the equivalent typed ownership and
exact equality across all admitted history atomically, and must separately
verify stable resource/route identities and current generation, revocation,
enrollment, consent and external admission.

## Acceptance boundary and evidence

The existing Rust integration suite adds exact canonical record checks,
cross-context reuse/owner/kind/provenance checks and the batch count boundary.
Independent Python tests exercise the isolated draft table, SQL structural
bounds, replacement/immutability defenses, canonical digest recomputation,
file reopen and transaction rollback. These tests are discovered by existing
CI; no gates, prior migration bytes, frozen vectors, external dependencies
or live state APIs are changed.

The full activation prerequisites remain in
[activation-prerequisites.md](activation-prerequisites.md). No existing
database is upgraded, no approval is created, and no live key or credential
is used. SQL triggers do not protect against an attacker able to replace the
database or schema. Trusted storage, migration and independently anchored
audit/reopen verification remain required before live admission.
