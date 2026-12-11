# CORE-03 — Durable control implementation

Version: 0.3.0 development foundation, 2026-12-03.

This first CORE-03 increment implements a Rust library for private SQLite
lifecycle management, persistent paused/unconfigured control, atomic pause
receipts and verified audit history. CORE-03 remains in progress. The library
does not install or start a signing daemon.

The [Phase 0 persistence](../phase-0/04-persistence.md) and
[IPC](../phase-0/03-ipc.md) contracts remain normative. See
[ADR-0004](../decisions/0004-durable-control.md), the
[dependency review](core-03-dependencies.md) and the
[validation record](core-03-validation.md).

## Delivered interface

The [gpgsign-state crate](../../crates/gpgsign-state/) exposes typed methods on
`StateStore`. It does not expose its connection, an arbitrary SQL method, a
database-path command-line argument or a live IPC endpoint.

| Interface | Behavior |
|---|---|
| `create(root)` | Exclusively initialize new private state with the accepted schema, revision zero, paused state and no active configuration |
| `open(root, checkpoint)` | Validate existing files, schema, supported data profile and audit before admitting a writer |
| `control()` | Return verified global control state |
| `pause(actor, request, now)` | Atomically append one accepted pause, receipt and audit event under a revision check |
| `receipt(actor, operation_id)` | Read the original semantic receipt after verifying persisted state |
| `verify_audit(checkpoint)` | Verify the chain and optional independently trusted anchor; return the current head |
| `runtime()` | Report admitted SQLite identity, migration/schema digests and checked connection settings |

The future daemon host owns this interface. CLI and GUI clients still require
authenticated IPC before accessing live mutations. `ActorId` is a bounded host
identifier, not OS authentication or independent human consent. `UtcSeconds` is
caller-supplied validated epoch time, not a trusted-clock implementation.

## Run a disposable demonstration

Install the pinned Rust toolchain and a supported native C compiler, then run:

```sh
cargo run --locked -p gpgsign-state --example durable_pause
```

The example owns a synthetic temporary directory. It demonstrates initialization,
one durable pause, identical retry, an audit checkpoint and a verified reopen.
It does not enroll a repository, touch a user database, request a signing key,
install autostart or change another program's service state. Its pause is a
durable control record for a future host, not a claim that a running signing
worker was interrupted.

## Storage admission and initialization

The host must supply a private directory on a supported local filesystem outside
source-repository control. The library uses fixed `state.sqlite3` and
`instance.lock` names and admits only its known SQLite sidecars. It rejects
unexpected entries, symlinks/reparse points and invalid file kinds. Unix checks
include ownership, access modes and hard-link counts; Windows owner/DACL and
complete local-volume admission remain unqualified. Rejecting a UNC spelling
alone does not prove a volume is local.

An instance retains an exclusive file lock for the writer lifetime. Lock
contention has a distinct bounded error, and the held lock's metadata is
validated without opening a second content-reading handle. SQLite closes before
the instance lock is released. The private lock guard explicitly unlocks on
Linux when dropped by its acquiring process, so temporary duplicates of the
file description cannot retain a dead writer's lock. Failed acquisition does
not create a guard. Other platforms retain close-based release. A native
regression retains a duplicate across writer destruction, checks immediate
reopen and verifies that closing the duplicate does not unlock the replacement.
This addresses a demonstrable lock-lifetime defect; it does not prove the
source of every SQLite Busy error. See the [Rust File locking API](https://doc.rust-lang.org/std/fs/struct.File.html#method.unlock).
New initialization uses filesystem create-new
semantics rather than assuming SQLite's `OPEN_EXCLUSIVE` flag prevents overwrite.

The accepted [migration](../../contracts/sqlite/0001_initial.sql) is embedded
unchanged and checked against its pinned SHA-256. A fresh in-memory application
of that trusted migration defines the expected schema and transition seed data.
Tracked Git attributes require LF checkout bytes for the migration and frozen
pause vectors on every OS. CI compares those files with their committed blobs
and checks Windows-style checkout filtering before building; the runtime checksum
does not normalize or accept alternate line endings.
On reopen, the store checks the migration record, user version, exact schema,
full SQLite integrity, foreign keys, seed data and supported record profile.

An existing database receives a configured read-only preflight before writer
admission. Rejection does not trigger a migration, journal-mode conversion,
repair, downgrade or deletion. A read-only WAL connection can still use or
create a shared-memory sidecar; this is not a claim that every filesystem byte
remains untouched. Existing WAL/SHM files are never deleted as a repair action,
and a live DB file alone is not a backup.

Each connection explicitly disables extension loading, applies defensive and
resource settings and reads them back where the safe API supports it. The
writer requires WAL, FULL synchronization, foreign keys and recursive triggers
enabled, untrusted schema, writable schema disabled and a 5,000 ms busy timeout.
Extension disabling is established by the safe disabling API succeeding and a
fixed negative SQL probe; it is not represented as a raw C flag readback.

## Supported data profile

The full accepted version-1 DDL is present so the storage contract is not forked.
The runtime deliberately admits only the records it can completely validate:

- Control is paused, has no active configuration and begins at revision zero.
- Every later control revision has exactly one supported pause receipt and
  `service.paused` audit event, with matching actor, request, result and time.
- Migration and transition seed data retain the accepted shape and values.
- Business tables for endpoints, policies, plans, approvals, jobs, intents,
  mappings and recovery pins remain empty.

A richer database from a later implementation is refused as unsupported and
preserved. There is no setter accepting a syntactically valid configuration
digest as activation authority. Implementing configuration activation, resume
or signing-plan persistence requires the corresponding validated documents,
enrollment and policy invariants first.

## Atomic pause and replay

A `PauseRequest` contains a non-nil operation UUID, expected control revision
and a reason of at most 512 Unicode scalar values. Scope is fixed to `all`.
Its domain-separated IPC request digest covers exactly:

```json
{
  "method": "service.pause",
  "params": {"scope": "all", "reason": "Synthetic maintenance"},
  "expected_state_revision": 0
}
```

The transaction uses `BEGIN IMMEDIATE`, verifies existing durable state and
looks up `(actor_id, operation_id)` before testing the current control revision.
An identical digest returns the original receipt, even if later operations have
advanced the revision. A different digest for the same key is an idempotency
conflict. A new request with a stale revision fails without creating a receipt
or audit event.

An accepted new request advances the control revision once, including an
explicit request made while already paused. The control update, canonical
semantic result and audit event commit together. Receipt bytes contain the
`operation` result defined by the IPC schema, with status `completed`, null
resource/job IDs and the resulting revision. Session and transport request IDs
are not stored or hashed. The future IPC host must supply a fresh transport
envelope on replay.

The only side effect here is local state persistence. A completed pause receipt
does not authorize signing or publication and does not cancel an external
operation that was already dispatched. The implementation does not hold a
transaction across human input, GnuPG or network work.

A known failure before commit explicitly rolls back. A failed commit or rollback
blocks the handle with `STATE_RECOVERY_REQUIRED`; no successful receipt is
returned. The host must close it, reopen through full admission and query or
retry the same operation ID to reconcile the result. This does not assume that
an I/O error proves either successful persistence or successful rollback.

## Audit verification and checkpoints

Each audit payload contains `contract_version`, the operation UUID, the exact
semantic request, its digest and the resulting state revision. The accepted
audit envelope binds sequence, event type, actor, null job ID, canonical payload
bytes encoded in base64, previous hash and occurrence time. The hash uses the
normative `audit-event` domain.

Verification rechecks strict canonical bytes, the request digest, receipt
bytes/projections, sequential revisions and every chain hash. A supplied
`AuditCheckpoint` must match the stored event at its sequence; a shorter or
different prefix is rejected. This accepts later appends after the checkpoint.

The host must retain a trusted checkpoint independently of the database if it
needs detection of rollback or replacement. `None` establishes internal
consistency only. A genesis checkpoint cannot detect loss of later history, and
an anchor read from the same replaced database provides no independent evidence.
There is no checkpoint persistence, signing or distribution service in this
increment.

## Limits and remaining work

Bounded strings, files, schema inventory, SQLite execution limits and audit
counts prevent this API from accepting arbitrarily large data. Limits fail
explicitly; receipts and durable audit history are not silently purged or
rotated. These checks do not enforce a whole-filesystem/WAL quota or a physical
disk-I/O deadline. See the crate's documented constants for the selected caps.

This increment leaves endpoint registration/identity, generic source ingestion,
Windows storage admission, normalized configuration/policy validation, plan and
approval persistence, signing intents, polling, dispatch, publication, backup,
cross-store recovery, authenticated IPC, desktop and installation work pending.
Physical power-loss durability and storage-controller behavior require separate
acceptance evidence. No complete AT/ST product acceptance case is marked passed.

The earlier [CORE-01 validation record](core-01-validation.md) and its manifest
remain historical evidence for that increment. New state code and dependency
changes are bound by the separate CORE-03 record and manifest.
