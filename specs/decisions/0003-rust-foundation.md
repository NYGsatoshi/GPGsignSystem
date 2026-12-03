# ADR-0003 — Implement the Rust foundation with explicit admission boundaries

Status: accepted implementation refinement, 2026-12-03. Version: 0.3.0 development.
Authority: the owner's instruction to start CORE-01 following Phase 0.

## Context

The accepted specification defines exact approval bytes and isolated Git
operations. Executable Rust code must preserve those contracts before the
project can add real signing or durable authorization. A permissive serializer
or an arbitrary Git runner would undermine the required boundary.

## Decisions

1. Use four Rust workspace crates for domain values, document contracts,
   managed Git inspection and the diagnostic CLI. Keep the selected Rust
   1.100.1/2024 toolchain, commit the lockfile and disable package publication.
2. Enforce the restricted JSON profile before construction, then require the
   actual object/string shapes. Reject Serde's alternate positional-array,
   tagged-object enum and ignored unit-variant representations.
3. Make canonical/digest/plan validation available locally without creating
   an approval, verified-signature result or dispatch capability.
4. Admit only controlled managed-store Git reads and internal retention refs
   in this increment. Verify executable continuity, exact managed controls,
   bounded subprocesses, immutable object identity and complete linear ranges.
5. Leave generic source ingestion, Windows owner/DACL admission, hard storage
   quotas, endpoint ownership and credential contexts gated until implemented
   and tested. A library's trusted host-directory precondition is not an ACL
   verification implementation. CORE-01 therefore remains in progress.
6. Use vetted process/cryptographic dependencies with exact versions and a
   checked dependency graph. Keep all personal signing keys and passphrases out
   of code, tests, configuration and CI.
7. Run the Rust build/tests on Linux and Windows and compare the actual CLI
   against the independent Phase 0 Python/Node fixtures. Record successful and
   failed checks honestly and retain the original product acceptance gates.

## Consequences

The project now has executable Rust foundation code, not a complete signing
application. Production activation remains impossible because the signer,
approval store, dispatch loop and publisher are not implemented or exposed.
The user-selected language, Avalonia client, external key custody, policy modes
and J01–J50 decisions are unchanged.

The narrower managed-read limits reject unsupported objects explicitly. They
must not be bypassed to claim general O3DE or remote-repository compatibility.
The next work can extend endpoint/storage admission and implement persistence
against the stable types. A broader capability requires its own direct runtime
evidence; passing canonical fixtures alone cannot qualify it.

See the [implementation guide](../implementation/core-01.md).
