# AUTH-01 — Storage v2 non-authorizing staging profile

This increment adds a fresh-only storage profile, not the general activation
migration. The accepted v1 migration is unchanged. Existing stores use
`StateStore::open` and never migrate implicitly. A trusted host may explicitly
create a new private store using `StateStore::create_staging`; reopening
requires `StateStore::open_staging`. Both are library APIs, not CLI commands.
The existing filesystem and Windows ACL qualification limitations remain.

The new [migration](../../contracts/sqlite/0002_staging.sql) runs after v1
initialization only in the newly created file. Its guard requires a fresh
paused/unconfigured database with no historical or business rows. It
preserves the v1 schema-migration metadata and installs a second immutable
version marker. A v1 reader rejects v2; the v2 reader rejects v1. A crash
between creation phases may leave an incomplete or v1 file; no automatic
retry, upgrade, deletion or adoption is allowed. A protected backup and
upgrade path for existing data remains future work.

## Staging and typed projections

Store validated normalized configurations by existing configuration digest.
Store exact resolution-context bytes with their configuration reference and
derived effective-policy digest. Reconstruct the policy from the stored
configuration and exact context rather than trusting the stored digest.
A revision identity has a globally unique ID, typed kind and owner key.
Each resolution has explicit role/kind/owner-bound foreign-key links.
Every row and link is compared to the complete rederived projection;
cross-context content consistency uses the existing revision-history checker.
The full set must fit the staging budgets (256 configurations and 32 MiB
configuration bytes; 256 resolutions and 32 MiB combined context/policy
canonical bytes; at most nine links per resolution). No partial scans,
eviction or silent replacement are permitted. These intentionally limited
staging budgets are not the final registry capacity contract.

Exact replay returns false and retains original stored data/time. An insert
returns true only after commit. A conflicting revision, missing configuration,
noncanonical content, unexpected links, or unsupported schema/state blocks.
Staging transactions reuse the instance lock, SQLite settings and recovery
required behavior; verification occurs before commit and on reopen. A
staged record is merely checked data, not a trusted endpoint, profile,
actor, enrollment or authorization. No stage operation changes global control
revision, enables signing, or creates an approval. Staged content is not
included in the existing pause audit ledger. Therefore a coherent removal
or rollback of staging data cannot be detected via the v1 audit checkpoint;
the host must re-admit every input at any future activation. There is no
activation or resume path in this profile, including SQL control guards.

No raw keys, passphrases or credentials are accepted by these interfaces;
configuration contains opaque credential references only. Actual identity
admission, revocation, authorization/audit binding, durable manual holds,
configuration activation and the final trusted registry remain gated by
[activation prerequisites](activation-prerequisites.md). The new tables are
not an authoritative replacement for v1 business tables.
