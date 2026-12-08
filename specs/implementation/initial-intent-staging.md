# CORE-03 / AUTH-01 — Initial signing-intent staging

This fresh-only v6 diagnostic profile extends the v5 prepared-checkpoint
store with a fifth independently bound component. It retains an exact
initial signing plan, a checked human combined approval claim and the first
signing intent in one immutable row and one prepared SQLite mutation.
It is not live approval or an executable intent. All operational tables
remain empty, the database remains paused and unconfigured, and no signer
or remote operation is available.

The deliberately restricted profile admits one initial absent-destination
binding per retained bundle, a manual combined approval, no DCO attestation,
no credential references, first-step rebuild and first attempt. It reuses
the complete resolved-policy snapshot comparison from mapping staging.
No actual parent, key, actor or revocation catalog is authenticated.
Retained plan IDs must agree with any matching mapping recipe. Later
parents, renewed approvals, retries, revocations, publication and live
admission need separate increments.

The row stores exact canonical plan, approval evidence and intent bytes;
all SQL projections are reconstructed and compared on load. The approval
and intent are checked at the original supplied historical staging time,
not interpreted as current authority. Replaying identical bytes leaves the
original time and journal unchanged; conflicting IDs and bindings are
rejected. Per-record limits are 1 MiB plan, 8 KiB approval and 2 KiB intent;
the catalog is capped at 128 bundles and 16 MiB total input bytes.

The new migration is explicitly applied only on creation of a fresh v6
store. Existing v1-v5 files and journal formats remain unchanged. The
prepared checkpoint v4 marker/domain adds the initial-intent catalog
digest. The ordinary open and explicit recovery APIs require an independently
retained exact journal anchor. A coherent row removal cannot be accepted
against the unchanged external checkpoint. These are diagnostic guarantees,
not trusted external clock or power-loss qualification.

See [approval record checks](approval-records.md),
[operation intent documents](operation-intent-documents.md) and
[the v6 migration](../../contracts/sqlite/0006_intent_staging.sql).
