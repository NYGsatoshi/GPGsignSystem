# CORE-03 / AUTH-01 — Initial-intent revocation staging

Storage v7 is a fresh-only diagnostic extension of
[initial intent staging](initial-intent-staging.md). It retains one immutable
approval revocation and one immutable plan revocation per existing bundle.
Each fact binds the exact plan or approval ID, actor claim, reason code and
historical time at or after the original staging time. The original plan,
approval and intent remain byte-identical. A conflicting replacement, unknown
subject or invalid time is refused; an exact replay is a no-op.

Prepared checkpoint v5 adds a separate domain-bound revocation catalog digest.
Existing catalog and journal encodings remain unchanged. Reopen reconstructs
all facts, validates each against the retained bundle and compares the
independently retained exact checkpoint. The historical snapshot check
refuses either recorded revocation even when the supplied clock regresses.
A v6 store has no checked revocation snapshot and cannot report one.

No operational approval or revocation rows are admitted; all operational
tables stay empty and the service remains paused/unconfigured. A successful
diagnostic snapshot check does not establish current state or actor authority,
and does not permit signing or publishing. The separate trusted clock,
authenticated local peer, current policy/registry, actual Git/key checks and
dispatch fence remain required. There is no reapproval, live job transition,
retry, production signature or existing-store migration.

See [the v7 migration](../../contracts/sqlite/0007_revocation_staging.sql).
