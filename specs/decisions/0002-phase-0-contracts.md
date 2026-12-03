# ADR-0002 — Freeze Phase 0 contracts and qualification boundaries

Status: accepted implementation refinement, 2026-12-03. Version: 0.2.0.
Authority: the owner's instruction to proceed from the approved J01–J50
baseline into Phase 0. This ADR does not claim a new personal approval of
every implementation detail or alter the owner-selected Rust/Avalonia split.

## Context

The initial specification intentionally left canonical bytes, domain values,
IPC, storage, trusted Git execution and measurable budgets to Phase 0. Without
these contracts, implementations could disagree about what was approved or
reuse a signature under a different parent/metadata transformation.

## Decisions

| ID | Refinement |
|---|---|
| FND-DEC-01 | Strict JSON Schema 2020-12 and a bounded RFC 8785-compatible canonical subset; separate SHA-256 domains for each artifact. |
| FND-DEC-02 | Freeze source observation and selected prefix separately; preserve metadata bytes via canonical base64; freeze exact per-commit transformation timestamps. |
| FND-DEC-03 | Verification evidence and resolved transformation descriptors have defined digests; renewal may reuse an identical verified object without treating the old approval as current. |
| FND-DEC-04 | Four-byte length-framed JSON over authenticated local pipes/sockets; durable semantic idempotency and optimistic revisions. |
| FND-DEC-05 | Explicit SQLite DDL, immutable evidence, persistent pause, operation intents/results, object pins and recovery from uncertain outcomes. |
| FND-DEC-06 | Local camelCase JSON/YAML config retains its vocabulary; normalized staged config and resolved effective policy are separate hashed artifacts. |
| FND-DEC-07 | Fix initial budget defaults and hard contract bounds; unsupported strict quota enforcement blocks qualification. |
| FND-DEC-08 | Pin Rust 1.100.1/2024 for first implementation; define candidate Git/GnuPG/SQLite versions separately from executed reference checks. |
| FND-DEC-09 | Keep the signing authority outside the private-key/passphrase lifecycle. Same-user IPC authentication is not proof of human consent; isolate untrusted local agents. |
| FND-DEC-10 | Store English contracts plus executable reference checks and CI. No product runtime or AT/ST acceptance is claimed by contract-only success. |

## Consequences

The Phase 0 package is the normative refinement for versions of the contracts
it defines. Where v0.1 described an eventual feature, a v1 capability guard
may reject it until its assigned phase is qualified. The original 50 decisions,
12 principles, 10 invariants and 48 acceptance/security requirements are retained.

Rust crates and third-party dependency versions are not admitted by merely
listing candidates. The first actual Cargo dependency graph requires review,
lockfile and advisory/license checks. The current Python/Node code is an offline
contract oracle, not an alternative product runtime and not a new signer.

No new license, GUI framework, agent vendor, hosting provider, automatic merge
behavior or key custody model is introduced. The next authorized work is the
Rust engine foundation with the same vectors and boundaries. See the
[Phase 0 index](../phase-0/README.md) and [qualification matrix](../phase-0/07-qualification.md).
