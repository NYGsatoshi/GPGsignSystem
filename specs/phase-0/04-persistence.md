# Phase 0 — Storage, transactions and recovery contract

Contract: `gpgsignsystem.storage.v1`. This document refines
[the state and recovery baseline](../05-state-recovery.md). The executable
[initial SQL contract](../../contracts/sqlite/0001_initial.sql) and
[storage contract tests](../../tests/contracts/test_persistence.py) accompany
it. They are a storage specification and reference checks; the daemon, real
Git recovery, Windows service, power-loss qualification and production backups
remain implementation work.

## 1. Runtime and ownership

The initial deployment candidate MUST use SQLite **3.53.1 or later**, with a
reviewed, pinned build recorded in release evidence. This is a compatibility
floor, not a claim that every later version or build is secure. The SQL syntax
uses features available since SQLite 3.37.0 (`STRICT` tables). Contract-only
tests may run on that syntax floor and MUST report the actual SQLite version;
passing them does not qualify an older deployment runtime. The 3.53.1 release
includes the WAL-reset fix from 3.53.0. See the
[official release record](https://sqlite.org/releaselog/3_53_1.html) and
[STRICT-table documentation](https://sqlite.org/stricttables.html).

One user-session daemon owns one state database on a local supported filesystem.
It MUST acquire the instance lock and validate the private directory, file
ownership and access restrictions before opening storage. Network filesystems,
shared multi-PC databases and repository-provided database paths are excluded.
The CLI and GUI access state through IPC and MUST NOT open the live database
for writes. SQLite locks protect database transactions; they do not lock a
remote ref and do not prevent another PC from publishing.

Initialize and read back these settings for **each connection**, outside any
transaction where necessary:

| Setting | Required value or action |
|---|---|
| `foreign_keys` | `ON`; reject a connection if the readback is not `1`. |
| `recursive_triggers` | `ON`; needed for immutable-row checks on `REPLACE` deletion paths. |
| `trusted_schema` | `OFF`; no application-defined SQL functions/extensions in stored schema. |
| `journal_mode` | `WAL` for a deployed local file; verify the returned mode. |
| `synchronous` | `FULL`; do not reduce it to improve benchmark results. |
| `busy_timeout` | 5,000 ms; a bounded local retry, not permission to retry a remote write. |
| Extension loading | Disabled; the daemon exposes no SQL or extension API. |
| Defensive configuration | Enable supported defensive DB configuration; leave `writable_schema=OFF`. |

Configure all handles, including a read-only diagnostic handle; do not assume
settings persist or inherit across connections. `STRICT` applies lossless
SQLite coercion and is not a substitute for Rust typed input validation.
SQLite documents that foreign-key enforcement is per connection and cannot be
enabled in the middle of a transaction. WAL requires local shared memory and
has associated WAL/SHM files. References:
[foreign keys](https://sqlite.org/foreignkeys.html),
[PRAGMAs](https://sqlite.org/pragma.html),
[WAL](https://sqlite.org/wal.html).

## 2. Data encodings and authoritative records

IDs are non-nil canonical lowercase UUID text. Git object IDs have an explicit
algorithm; this schema version accepts `sha1` with 40 lowercase nonzero hex
characters. SHA-256 Git repositories MUST block in MVP; supporting them is a
schema/runtime qualification change, not string truncation. An absent remote
ref is represented by `expected_destination_kind='absent'` and a NULL OID;
the all-zero object ID is not a stored commit.

All application digests retain their complete wire form,
`sha256:<64 lowercase hexadecimal digits>`. Digest domain/version is determined
by the owning record and its canonical contract. Times are integer UTC epoch
seconds in `0..9007199254740991`. Git author timestamps and exact metadata
remain encoded in the canonical plan; they are not reconstructed from database
display fields. The protocol's full fingerprints are stored in uppercase.

Canonical bytes are BLOBs. The daemon MUST validate schema, strict JSON,
canonical encoding, digest, semantic invariants and every denormalized SQL
projection **before** insertion and again when loading a record for sensitive
execution. The SQL checks do not perform any of those cryptographic or
cross-format validations. A row containing the right digest-shaped text is not
evidence of a valid plan or signature.

| Physical table | Contract and authority |
|---|---|
| `schema_migration` | Applied version/time; migration artifact checksums belong in the signed build manifest. |
| `daemon_control` | Global mutation revision, persistent emergency pause, active validated configuration digest; starts paused/unconfigured. |
| `repository`, `remote_endpoint` | Registered repository and globally unique canonical endpoint identity. Endpoint rows are immutable. |
| `policy_revision` | Immutable canonical resolved policy and digest. Policy configuration is not read from source repository files. |
| `branch_binding` | Immutable source/destination route with mutable enrollment/retirement only. One non-retired binding reserves a destination. |
| `history_epoch` | Immutable base and source/destination anchors; one active epoch per binding. |
| `signing_plan`, `plan_revocation` | Immutable exact plan and separately appended revocation. Observed source head and selected source head are distinct. |
| `verification_record` | Immutable successful verification evidence; signed head is the last verified mapping's signed OID. |
| `publication_plan` | Immutable publication envelope, bound by foreign key to the same signing plan, verification digest and signed head. |
| `approval_record`, `approval_revocation` | Immutable gate, exact digest, actor, decision and interval; revocation appends a new fact. |
| `signing_job`, `job_transition` | Mutable state projection with a monotonically increasing safe53 row version; permitted transition topology is fixed. |
| `operation_intent` | Durable authorized side-effect request; immutable except the first conclusive completion time. |
| `operation_observation`, `operation_result` | Append-only observations; at most one conclusive result per intent. A timeout is only an observation. |
| `destination_claim` | Retained claim on the exact destination while publication is unresolved. |
| `commit_mapping` | Immutable source, signed object, tree, mapped parent, transform digest and verification evidence. |
| `recovery_pin` | Recorded ownership of an actual private Git ref that keeps a required object reachable. |
| `ipc_mutation_request` | Durable idempotency receipt keyed by OS actor and operation UUID. |
| `audit_event` | Append-only sequence, canonical payload, previous hash and event hash. |

`remote_endpoint` identifies a stable registered Git resource for collision
checks; it is not a credential-access profile. Its `transport` is enrollment
metadata, not permission to use an arbitrary channel. Source and destination
may share that `endpoint_id` while using distinct role-specific
`endpoint_revision_id` and `credential_profile_id` values frozen in the
canonical plan/policy snapshots. No credential is selected from the database
endpoint row. Resolve registered URL/transport aliases to the same canonical
resource before binding; do not evade single-writer reservation by registering
the same resource under another credential profile. Generic Git cannot prove
that every arbitrary URL alias names the same remote, so unknown aliases
require explicit enrollment resolution rather than a claim of automatic
provider-independent identity discovery.

The conceptual mapping-rule, identity, signing-profile and notification entities
from the baseline need not each be a SQL table: their immutable effective
configuration is included in policy/plan canonical bytes, and notifications
derive from durable jobs/audit. Do not place a mutable profile reference in a
plan where a frozen key, identity or policy value is required.

### Projection mapping

`signing_plan.id` is wire `plan_id`; `digest` is the signing-plan digest;
`created_at`/`expires_at` are wire `authorization.created_at`/`expires_at`.
`publication_plan.id` is a local storage UUID, while its `signing_plan_id`
matches wire `plan_id` and the plan resolved from `signing_plan_digest`.
`verification_record.signing_plan_id` resolves its wire `plan_id`, and its
head projection is the final `results[].signed_oid`; `verified_at` is the wire
verification timestamp. All OID projection columns
use the accompanying object algorithm. Reject inconsistent projections before
they become executable, even if all SQL constraints pass.

## 3. Authorization and concurrency transactions

Use `BEGIN IMMEDIATE` for state-changing transactions. Never keep a SQLite
transaction open while awaiting GnuPG, network I/O, Pinentry or a human. Use
parameterized SQL and require the expected row version on every job update:

```sql
UPDATE signing_job
SET state = :next_state, row_version = row_version + 1,
    updated_at = :now
WHERE id = :job_id AND row_version = :expected_version;
```

Exactly one affected row means the local compare-and-swap succeeded. Zero
affected rows is `STALE_REVISION`, not a successful no-op. The transition table
enforces topology; **all transition guards belong to the daemon**. In
particular, `Approved` does not itself prove the approval exists and `Published`
does not itself prove the remote ref was read. The application MUST validate
and atomically persist the corresponding evidence. SQL's negative tests catch
structural violations without pretending to implement the signing engine.

Before dispatch, hold the per-destination application mutex and perform:

1. Reload immutable plan/verification and validate their digests and fields.
2. Check current effective policy revision, pause state, enrollment, key status,
   exact scope, deadlines, source ancestry and destination expectation.
3. Check the approval decision, subject digest, gate, revocation and actor
   authority. For signing, accept `sign`/`sign_and_publish`; for publication,
   accept the same plan's `sign_and_publish` grant or exact publication grant.
4. In a short transaction, compare state versions, append the intent and audit
   event, and acquire the publication destination claim. Commit and confirm
   success before dispatch. A failed or ambiguous local commit means no new
   external action may begin until local state is reconciled.
5. Recheck pause/revocation/current policy at the dispatch fence. A pause raced
   after dispatch cannot retroactively cancel a completed external effect.

SQL performs matching-plan/gate/time checks using the persisted intent time;
it does not know real current time or provider state. Never treat creation of
an intent as an indefinite authorization to dispatch later.

Manual-to-automatic changes apply to new work only. Keep original pending
plans/jobs and their manual policy snapshot; do not generate an automatic
replacement containing the same unapproved range. Explicit cancellation or
replanning must preserve the manual backlog requirement unless an authorized
human makes the distinct disposition allowed by the policy contract. Rejection
and supersession are durable history and cannot be erased to create a clean
automatic job. Tightening policy appends necessary revocations, increments the
authoritative policy state and prevents new dispatch in one transaction.

For approval decisions/revocations, `expected_state_revision` is the owning
job's `row_version`; any change to review availability MUST increment it in the
same transaction. Reconciliation requests use that job revision as well.
Configuration activation and global pause/resume use
`daemon_control.state_revision`. These are per-resource revisions, not a single
counter incremented by unrelated polling or every background job.

The DDL's idempotency receipt is inserted in the **same transaction** as an IPC
mutation. Compare `(actor_id, operation_id)` before checking the current resource revision or executing: an identical
semantic request digest returns its accepted receipt; a changed digest returns
`IDEMPOTENCY_CONFLICT`. Do not hash transport/session/request correlation IDs.
Persist only the semantic result, not session/request correlation fields; wrap
it in a fresh transport envelope on replay. The receipt contains a durable resource/job reference; a client may subsequently
read current status without executing the mutation again. Never purge a receipt
while a client retry can legitimately reuse it; version-1 storage retains
receipts rather than applying the operational-log TTL.

`actor_kind='human'` is an audit classification established by the authorized
local approval path, not a client-supplied proof. OS account authentication
cannot distinguish the owner from an AI process running as that same account.
An untrusted same-user process is outside the independent human-approval
guarantee. Such agents require a separate OS/account/host security boundary if
that guarantee is required; no SQL trigger, CLI confirmation or UUID repairs
that trust assumption.

## 4. Side effects and recovery matrix

The database, Git object store and remote ref have separate commit boundaries.
Use per-commit signing intents and a per-publication intent. `step_index` is the
zero-based plan commit index for signing and zero for publication. No second
unresolved intent may exist for the same plan/kind/step. An immutable result
must precede the first `completed_at` update; update result, job projection and
audit atomically where possible. The application MUST enforce the exact step
and attempt order. SQL stores attempts but does not prove external execution.

| Durable/local situation | Required next action |
|---|---|
| No committed intent | No external action is authorized; retry local planning only. |
| Intent committed; definitely not dispatched | Revalidate authorization, then dispatch or record `cancelled_before_dispatch`. |
| Signing process outcome unknown | Move to `Reconciling`; inspect only owned recovery objects/refs and verify against exact plan. Never assume success or exactly-once signing. |
| Signed object exists; no aggregate mapping yet | Verify raw fields, signature, parent and identity; pin the exact object, then record its provisional per-commit result/pin. Create mappings only after full-batch verification as described below. If there is no trustworthy matching result, block or safely regenerate under valid authorization. |
| Mapping references a missing or invalid object/ref | Block affected binding; restore from a verified backup or re-fetch a proven object. Do not publish a substitute OID. |
| Publication intent committed; transport timeout or process crash | Retain `destination_claim`; append uncertainty observation and read authoritative remote state. Do not submit another push first. |
| Remote equals intended signed head | Append `remote_match` with the observed OID, complete intent and reconcile `Published`; never re-sign. |
| Remote equals the old expected state, including absence | Record `old_state_observed`. This proves current state, not that no transient publication ever occurred. Revalidate all gates and leases before a new attempt; preserve the uncertainty history. |
| Remote is a different OID or unexpectedly absent | Record conflict; complete the intent only after the authoritative observation is captured, stop the binding and notify. Never overwrite. |
| Cannot read remote reliably | Remain `Reconciling`; no retry of the write. |
| Pause/revocation during an in-flight operation | Prevent subsequent dispatch and reconcile any already-started operation; keep the destination claim while unresolved. |
| Database is corrupt, migration is incomplete or audit verification fails | Enter blocked/read-only recovery; preserve original data and do not overwrite from assumptions. |

`not_applied` is reserved for a proven pre-dispatch failure or definitive
rejection; a network timeout does not qualify. `remote_match` records observed
state, not causal proof that this daemon performed the update. Once a
publication result is conclusive, release the destination claim and move the
job with a version check in the same transaction. Unknown effects prohibit
terminal cancellation/failure; record the user's cancellation request while
remaining in reconciliation until the effect is accounted for.

`RetryPending`, `KeyLocked` and `Blocked` are recoverable only through their
allowed state transitions plus fresh guards. `Reconciling` is a recovery state,
not an approval bypass. `Rejected`, `Cancelled`, `Superseded`, `Failed`,
`Conflict`, `Published`, `SignedOnly` and `Monitored` are terminal in the stored
job topology. A resolution creates a new explicitly related job/plan where
necessary; it does not silently reset a terminal row.

### Exact operation request identity

`operation_intent.canonical_request` stores the canonical bytes of this exact
version-1 envelope; unknown fields are forbidden. All IDs are non-nil UUIDs,
`step_index` is `0..255`, `attempt` is `1..9007199254740991`, and `created_at`
uses the normal UTC epoch-seconds range:

```json
{
  "contract_version": 1,
  "intent_id": "00000000-0000-0000-0000-000000000011",
  "job_id": "00000000-0000-0000-0000-000000000010",
  "signing_plan_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
  "kind": "sign",
  "step_index": 0,
  "attempt": 1,
  "authorization_id": "00000000-0000-0000-0000-000000000009",
  "publication_digest": null,
  "transform_digest": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
  "created_at": 1796256060
}
```

Hash with the domain prefix ASCII `GPGsignSystem\0operation-intent\0v1\0`
plus canonical bytes. The stored `request_digest` is the full wire digest.
This domain differs from the incoming IPC request digest: a single IPC
approval may authorize several separately recorded external operations.
For `sign`, `transform_digest` MUST be the exact resolved
[commit-transform descriptor](../../contracts/transform.schema.json) and
`publication_digest` MUST be null. For `publish`, `publication_digest` MUST
match the exact publication envelope, `transform_digest` MUST be null and
`step_index` MUST be zero. Resolve `authorization_id` to its immutable approval
record and verify that it grants this operation; a digest-shaped ID is not
permission.

Before storing or dispatching, recompute the request digest and match every
projection to the canonical request and referenced records. An uncertain
attempt keeps its original identity. Once a conclusive result permits another
attempt, revalidate authorization, assign a new intent UUID and increment
`attempt` by exactly one. The new request digest therefore differs even when
the target signed object is unchanged; it cannot collide with the prior
UNIQUE request digest. Attempt numbers never reset or skip for the same
plan/kind/step. Exhausted counters or resource budgets block; never wrap.

### Provisional results and aggregate mappings

Whole-batch verification evidence is intentionally required by the
`commit_mapping.verification_digest` foreign key. Use this staging order:

1. After one signed object is produced, validate the raw object and that step's
   signature/metadata. Create and verify the actual private recovery ref.
2. In a short transaction, append the provisional `operation_result` with
   outcome `signed`, the intent-owned `recovery_pin` (without a mapping ID),
   completion time and audit event. This step does not create publication
   authority or a full-batch `verification_record`.
3. Continue parent-first, using only the exact retained predecessor result.
   A restart can recover these exact results/pins without signing them again.
4. After all selected commits are available, perform complete chain, field,
   tree and cryptographic verification. Atomically insert the aggregate
   `verification_record`, all newly established `commit_mapping` rows and
   job/audit updates. Only then construct the publication plan.

A new database mapping may be inserted only after the referenced aggregate
record exists. Existing mappings can be reused only after fresh policy and
object validation; an immutable uniqueness conflict with a different signed
OID is a conflict, not an `INSERT OR REPLACE` update. Do not rewrite descendants
to hide a different previously retained signing result.

`commit_mapping.transform_digest` is computed with the `commit-transform`
domain over the exact descriptor. Retain the immutable source signing plan,
select its commit entry by `source_oid`, resolve its parent from the stored
`mapped_parent_oid`, and reconstruct the descriptor with that plan's frozen
identity/signing profile revisions, output bytes, action, reuse OID and fixed
committer time/timezone. On every reuse, validate the descriptor schema and
recompute the digest; also check the raw signed object. The descriptor excludes
plan IDs and approval times so renewed approvals can reuse the same transform.
The history epoch remains part of the SQL mapping key. Retention MUST preserve
all input records needed for this reconstruction; otherwise block cache reuse.

## 5. Git pins and garbage collection

Use the managed private namespace
`refs/gpgsignsystem/recovery/<plan UUID>/<purpose>/<object OID>`; `purpose` is
one of `source`, `base`, `signed`, or `evidence`. Validate the complete ref and
record ownership before any cleanup decision. Persist the object and actual
Git ref using the required Git durability settings before inserting a usable
mapping/pin row. A SQL `recovery_pin` row alone does not keep an object alive.
These refs MUST NOT appear in an implicit push refspec.

On startup, reconcile pins in both directions. An owned orphan ref may be
retained and investigated; an absent ref required by an active plan/mapping
blocks. Cleanup requires no outstanding dependent intent, plan, mapping or
retention requirement. Commit the cleanup intent before deletion, verify the
Git result, then mark `released_at`. Unexpected concurrent GC or a deleted
pin is an integrity fault. The application, not SQLite, checks the full
dependency closure. Ordinary operational-log retention never deletes active
provenance, approval, intent or mapping data.

## 6. Audit format, backup and migrations

For audit-event version 1, hash this canonical JSON envelope using the
[restricted canonicalization contract](02-approval-digest.md):

```json
{
  "contract_version": 1,
  "sequence": 1,
  "event_type": "plan.created",
  "actor_id": "local-owner-or-policy-rule",
  "job_id": null,
  "payload_b64": "e30=",
  "previous_hash": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
  "occurred_at": 1796256000
}
```

`payload_b64` is canonical padded base64 of `canonical_payload` bytes. The
payload is bounded to 1 MiB and must itself be canonical JSON; it contains no credentials, private
keys or passphrases. The hash input is ASCII
`GPGsignSystem\0audit-event\0v1\0` followed by canonical UTF-8 envelope bytes,
with actual zero bytes at each `\0`, no BOM and no trailing newline. Store the
result as `sha256:<lowercase hex>`. The event's own hash is excluded from the
input. A genesis event uses the all-zero *digest* above; this is distinct from
the prohibited all-zero Git commit OID.

SQL checks sequence/previous-hash continuity and blocks update/delete; the
daemon MUST recompute hashes, verify every record and compare a trusted
checkpoint. A malicious database owner can bypass triggers or replace the
whole ledger. Hash chains alone cannot detect a complete rewrite or truncation
without a separately retained trusted anchor. Version 1 keeps the durable audit
chain; the 90-day default applies to disposable operational logs. Archive or
rotation of the durable ledger requires a later explicit format with retained
anchors and restoration tests.

For a backup, pause new side effects and cleanup, reconcile or record all
outstanding operations, pin the required object closure, and snapshot the DB
with SQLite's backup API into a new protected file. Capture configuration,
managed Git objects/refs and a manifest containing schema/digest versions,
object inventory, hashes and audit head. Keep the pins until the package is
verified. An online DB backup alone is not a cross-store backup. Do not copy a
live DB file while ignoring WAL/SHM, and never include private signing keys.
The [SQLite backup API](https://sqlite.org/backup.html) supplies the database
snapshot mechanism, not atomicity with Git or the remote host.

Restore into a separate directory with dispatch disabled. Check manifest,
schema, foreign keys, full database integrity, canonical digests, audit anchor,
object/pin closure, current configuration and all remote destination states.
Resume only after conflicts and stale authorizations are resolved. An old
backup must not republish or regenerate a branch from stale state.

The migration file applies once in a transaction, sets `user_version=1` and
appends `schema_migration`. Application startup MUST compare the schema version
and trusted migration checksums; an unknown newer version blocks mutation.
Before a later migration, take a verified backup and stop all handles/writers;
failure preserves the last working DB. No destructive downgrade or schema
repair occurs automatically. Neither the schema fixture nor its unit tests
qualify physical power-loss durability, storage-controller guarantees, or
Windows ACL behavior; those remain release acceptance work.

## 7. Validation boundaries

Run `python3 -m unittest discover -s tests/contracts -p test_persistence.py -v`.
The tests cover referential integrity, exact approval scope and validity,
immutable plans, revocations, unresolved-intent protection, state compare-and-
swap, transaction rollback, destination claims, audit sequence and local
database reopen/locking. They do not contact a Git host or exercise a real
signer. Positive opaque fixture bytes intentionally isolate SQL constraints;
the application validator would reject those bytes as an executable plan.

Traceability: AT-08 through AT-13, AT-17/18, AT-22/23, AT-26/29, and
ST-02/04/11/12/15/17. Contract-test success is evidence for these database
subcontracts, not a PASS for the corresponding complete application case.
