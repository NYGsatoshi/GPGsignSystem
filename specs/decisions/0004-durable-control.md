# ADR-0004 — Add durable control before enabling ingestion or dispatch

Status: accepted implementation refinement, 2026-12-03. Version: 0.3.0 development.
Authority: the owner's instruction to continue implementation using the approved
recommendations and Rust core.

## Context

CORE-01 provides typed contracts and reads within a managed Git store. It does
not yet establish arbitrary repository identity, supported transport admission,
Windows owner/DACL checks or an enforceable ingress storage budget. Enabling
generic ingestion now would bypass those remaining requirements.

The accepted SQLite and IPC contracts already specify an independent useful
increment: durable paused/unconfigured control, atomic mutation receipts and an
audit chain. Implementing this increment makes restart and request-retry behavior
testable before a daemon can acquire signing or publication authority.

## Decisions

1. Add a fifth Rust workspace crate, `gpgsign-state`, for daemon-owned storage.
   Keep SQLite connections and SQL execution private. Do not add a CLI command
   that writes a live database; the accepted IPC-only client boundary remains.
2. Apply the accepted version-1 migration unchanged. Embed and verify its exact
   checksum, compare stored schema with a fresh trusted schema, and reject
   unknown versions, incomplete migrations, corruption and unsupported state.
   Do not repair, downgrade or overwrite existing state automatically.
3. Require a private host-controlled directory on a supported local filesystem.
   Use fixed filenames, exclusive instance locking, create-new initialization
   and file/sidecar admission. Unix ownership/mode and Windows reparse checks
   support this boundary; they do not complete Windows owner/DACL, local-volume,
   hard-link or hostile same-user filesystem qualification.
4. Pin `rusqlite` 0.43.0 and its bundled SQLite 3.54.1 build. Disable extension
   loading explicitly through the safe API. Verify required connection settings,
   including WAL, FULL synchronization, defensive mode, foreign keys, recursive
   triggers, untrusted schema and a 5,000 ms busy timeout.
5. Expose only initial paused/unconfigured state and global pause mutations.
   Each accepted new operation atomically advances the control revision and
   stores its canonical semantic receipt and `service.paused` audit event.
   Replay an identical actor/operation request before checking the current
   revision; reject reuse with different semantic bytes.
6. Admit only this increment's state profile on reopen. The control remains
   paused with no active configuration, events and receipts match every revision,
   fixed transition seed data remains exact, and unimplemented business tables
   are empty. A valid later implementation's richer state is unsupported, not a
   reason to erase or reinterpret it. No bare configuration digest grants resume.
7. Verify canonical audit payloads, every chain link and hash, receipt linkage
   and control projection. Compare a caller-supplied independently trusted
   checkpoint when available. Without such an anchor, internal consistency is
   not proof against complete ledger replacement or truncation.
8. Provide a disposable example and independent reference vectors. Test real
   SQLite files, contention, reopen, rejection, rollback and retries on Linux
   and Windows. Record unqualified physical durability and platform boundaries
   separately from these software tests.

## Consequences

The new library proves a small durable control path, not an installed resident
service. There is no resume, normalized configuration activation, persisted
signing plan, approval mutation, authenticated IPC server, poller, signer,
publisher or cross-store recovery implementation in this increment.

Actor identifiers come from a future trusted host; constructing an identifier
does not authenticate a human. The state database and audit contain operational
metadata, not private keys or passphrases. Rust remains the core language, and
the J01–J50 decisions, external GnuPG/Pinentry custody and Avalonia client choice
remain unchanged.

Finite file, row and SQLite limits are refusal boundaries for this implementation.
They are not enforceable whole-filesystem or WAL quotas, and synchronous disk I/O
has no hard deadline. Release acceptance still requires native platform storage
admission, power-loss testing and the complete backup/recovery protocol.

See the [implementation guide](../implementation/core-03.md) and
[validation record](../implementation/core-03-validation.md).
