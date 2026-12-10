# CORE-03 / AUTH-01 — Initial-intent renewal lineage

Fresh-only storage v8 extends [revocation staging](initial-revocation-staging.md)
with linear, immutable successors of initial diagnostic bundles. No existing
database or journal is migrated. A successor uses new plan, approval, intent and
job identities and a new plan authorization window. Every other byte-level plan
field must remain identical. A changed policy, route, source range or transform
is not renewal. The previous approval must have expired or have an immutable
approval revocation at or before the new plan's creation time. Creation times
strictly increase and the predecessor's historical staging time is a lower bound.

There is at most one root per binding and one successor per predecessor. Both
SQL and Rust validate linkage; the total catalog remains bounded to 128 bundles
and 16 MiB. A same-ID exact replay is a historical no-op, not reauthorization.
Superseded snapshots fail even under a regressed clock. A retained ancestor
plan revocation blocks all descendants; it does not erase their history.
Insertion also refuses renewal when a mapping recipe for the binding already
exists. Renewal after actual signing or an uncertain external effect is outside
this diagnostic profile.

The creation-only migration rebuilds two **empty** staging tables to add the
predecessor foreign key and uniqueness constraints. Prior migrations are
byte-identical. The v8 intent catalog uses a new digest domain version and
includes each predecessor ID; prepared journal v6 commits the profile and
the exact catalog digest. Old readers reject the new marker. Revocation
facts retain their v1 encoding. Exact independent anchors and full catalog
revalidation are required on reopen and recovery.

These are historical, caller-supplied claims only. The operational job,
approval, intent and revocation tables remain empty. No authenticated
actor, current authorization, production key access, trusted clock,
dispatch or publication is established. Reconciliation, verified parent
retention, live approval and trusted admission are still prerequisites.

See [migration v8](../../contracts/sqlite/0008_renewal_staging.sql).
