# gpgsign-state

Daemon-owned SQLite lifecycle, durable global pause, semantic idempotency and
audit verification for the first CORE-03 increment. This is a library and a
synthetic example, not an installed daemon or a live-state CLI command.

The crate embeds the accepted [initial storage DDL](../../contracts/sqlite/0001_initial.sql)
unchanged and follows the [persistence contract](../../specs/phase-0/04-persistence.md).
It grants no signing, publication, configuration activation, independent human
approval or secret-custody capability. A typed actor name identifies a caller
supplied by a trusted host; parsing that name does not authenticate the caller.

## Supported state profile

A newly created store is paused, unconfigured and at revision zero. This
increment can only append `service.pause` operations. Each new accepted
operation advances the revision exactly once, even if the service is already
paused. It persists the control projection, original semantic response and
`service.paused` audit event in one `BEGIN IMMEDIATE` transaction.

Every admitted store must remain paused and unconfigured. Future business
tables are present because the accepted migration creates them, but they must
be empty; the immutable `job_transition` seed must match the trusted migration.
Unknown methods/events, activated configuration, plans or other unsupported
business records cause refusal without deletion or repair. A later increment
must add the corresponding validators before admitting those states. There is
no arbitrary SQL, connection escape, resume or plan-insertion API.

## Public interface

| API | Behavior |
|---|---|
| `StateStore::create(root)` | Exclusively create a database in an absent or existing private directory; never overwrite an existing database. |
| `StateStore::open(root, checkpoint)` | Acquire the lifetime lock, perform read-only schema/integrity/audit admission, then open a configured writer and repeat admission. |
| `control()` | Return the verified paused control projection. |
| `pause(actor, request, now)` | Atomically persist or replay the operation, using its expected revision for a new mutation. |
| `receipt(actor, operation_id)` | Return the original verified semantic result, if retained. |
| `verify_audit(checkpoint)` | Verify the supported ledger and every receipt/control projection, compare an optional independently retained prefix anchor and return its current head. |
| `runtime()` | Report actual SQLite version/source ID, migration/schema identities and writer connection settings. |

`ActorId` accepts 1–200 Unicode scalars, excluding NUL, as a bounded trusted-host
identifier. `PauseRequest` accepts the existing non-nil `OperationId`, safe53
`RowVersion`, and at most 512 Unicode scalars for the reason. The reason may
contain escaped control characters, including NUL, as permitted by the IPC
schema. It must not contain credentials, keys or passphrases.

The exact request digest document is:

```json
{"expected_state_revision":0,"method":"service.pause","params":{"reason":"Synthetic example","scope":"all"}}
```

It uses the existing `ipc-request` domain. Actor and operation IDs form the
receipt key and do not enter this document. Request/session correlation IDs
and the caller's retry time are excluded. A matching `(actor, operation_id)`
receipt is checked before the new-operation CAS: an identical digest returns
the original response and timestamp even after later revisions or restart.
A different digest for the same key returns `IDEMPOTENCY_CONFLICT`. A fresh
key with a stale revision returns `STALE_REVISION` and remains unused.

The stored response has exactly `kind`, `operation_id`, `status`, `resource_id`,
`job_id`, and `state_revision`; kind is `operation`, status is `completed`, and
both resource IDs are null. The event payload contains exactly
`contract_version`, `operation_id`, the request document, `request_digest`,
and resulting `state_revision`. Its envelope and hash use the existing audit
contract, including canonical padded base64 and the `audit-event` domain.
Strict canonical bytes, hashes, revision progression, actor/operation keys,
timestamps, response projections and the complete control projection are
checked on reopen and every public state read or mutation.

Known failures before commit explicitly roll back. A failed commit or rollback
blocks the handle with `STATE_RECOVERY_REQUIRED`; it never reports the receipt
as accepted. Close it, reopen through full admission, and query/retry the same
operation ID to reconcile an uncertain result. The library does not invent a
new operation ID or automatically retry an uncertain mutation.

## Filesystem and connection admission

The host must supply a private, local application directory outside monitored
repositories, with a trusted writer process and trusted ancestors. The fixed
filenames are `state.sqlite3` and the empty `instance.lock`, plus SQLite's
`state.sqlite3-wal`, `state.sqlite3-shm` and optional rollback journal. Paths
must be absolute OS paths; URI inputs are not accepted. Creation uses Rust's
`create_new` and private Unix permissions, rather than SQLite's ineffective
`OPEN_EXCLUSIVE` flag. Partial creation failures retain their files and cannot
be silently adopted by another `create` call.

The crate checks ancestor/file symlinks, all Windows reparse points, file type,
directory contents and bounded file sizes. Unix admission checks ownership,
private root/file modes and regular-file hard links; ancestor owners must be
the current user or root, and shared writable ancestors require the sticky
bit. The same empty lock handle is held until SQLite closes; its metadata is
checked without a second payload read, including on Windows.

Windows owner/DACL, hard-link and held-versus-named file-identity admission,
volume locality, supported filesystem behavior and a hostile same-user process boundary remain host
qualification requirements. Rejecting UNC syntax does not prove a drive is
local. These filesystem checks are not a race-proof capability boundary
against an unrestricted process running as the same user.

All connections, including read-only preflight and the trusted in-memory schema
reference, disable extension loading through the safe wrapper before queries.
A constant negative SQL probe confirms denial; the report does not claim a
raw C API flag readback. Defensive configuration is on; writable/trusted schema
and legacy double-quoted strings are off; foreign keys, recursive triggers and
trigger execution are on. The crate sets and reads back `synchronous=FULL` and
a 5,000 ms busy timeout, and requires WAL for admitted on-disk stores. No live
SQL/extension interface is exposed.

Startup verifies the exact embedded migration SHA-256, version/history row,
complete `sqlite_schema` representation against the same pinned SQLite's
freshly created trusted schema, immutable topology seed, full integrity check
and foreign keys. It refuses newer, partial, altered or unsupported state.
Existing files are checked through a read-only handle before any writer opens;
no migration, downgrade, journal conversion or schema repair occurs on open.
SQLite WAL readers may still access or create shared-memory sidecars, so this
is not a promise of zero filesystem effects during a rejected open.

The admitted runtime is the reviewed bundled SQLite **3.54.1**, with exact source
ID checked in addition to the normative minimum **3.53.1**. The dependency lock
and build review record the source; the runtime report exposes its identity.
Compiler/build environment trust remains necessary. These checks do not claim
bit-for-bit reproducible native binaries.

## Audit anchors and resource bounds

`AuditCheckpoint` is a syntactically checked `(sequence, event_hash)` pair.
The caller must retain a nonzero anchor independently of the database and
supply it on reopen. Verification checks that exact prefix and accepts valid
extensions. A mismatched or absent anchored prefix blocks. `None` and the
genesis checkpoint only establish internal consistency: a database owner can
replace a whole valid history or restore an older valid snapshot. A local hash
chain cannot prove authenticity, human consent, or detect such replacement
without an independent anchor. This increment does not implement an anchor
distribution or cross-store backup service.

The implementation bounds the main file to 256 MiB and each recognized sidecar
to 128 MiB at admission, the audit to 100,000 events and 64 MiB of cumulative
canonical payload, each audit payload to 1 MiB, and a semantic response to
1 KiB. It streams audit rows and checks lengths before owned blob allocation.
SQLite connection limits additionally bound record/SQL size, schema objects,
columns, expression/parser depth, variables, trigger steps/depth and attached
databases. These are this increment's supported-profile bounds; exceeding them
blocks instead of pruning retained receipts or audit events.

After complete admission, a writer also sets and reads back `max_page_count`
for the 256 MiB main-file bound. This logical-page guard avoids committing a
main database that the next open would reject for size. It does not impose a
hard WAL, physical disk, Git ingress or operating-system quota. The busy
timeout is not an I/O deadline; full ledger verification is linear in retained
history and may involve many bounded reads. Real power loss, controller/cache
behavior, backup/restore and production service behavior remain unqualified.

## Synthetic verification

```sh
cargo test -p gpgsign-state --locked
cargo run -p gpgsign-state --example durable_pause --locked
```

The example always creates a disposable temporary directory, pauses once,
replays the same request, retains a checkpoint, and reopens the synthetic
store. It does not accept a live database path or touch personal signing keys.
The integration suite compares canonical responses and two chained events
against the independent Phase 0 Python canonicalizer, checks process locking,
reopen/CAS/idempotency behavior and offline corruption/rollback rejection.
A private unit test injects failure at the final audit insert to verify that
the already-executed control and receipt writes roll back together. Another
uses a deferred foreign-key violation to fail COMMIT, verifies the blocked
handle and checks rollback through a fresh admitted reopen. None of
these checks qualifies an installed signer, IPC actor authentication, Windows
ACL enforcement or physical power-loss durability.
