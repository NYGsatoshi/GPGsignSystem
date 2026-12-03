# ADR-0001 — Owner-approved design register

Status: Accepted, 2026-12-03. The owner explicitly selected Rust instead of C#
for J02, citing stronger control over secret erasure than garbage collection,
and accepted all other recommendations. This records all 50 decisions.
Rust does not guarantee total secret erasure; the security specification
requires external key custody and bounded explicit wiping. Choices below
are design decisions, not implemented or tested features.

| ID | Decision | Accepted outcome |
|---|---|---|
| J01 | Scope | General Git repositories, not O3DE-only or all VCS. |
| J02 | Language | Rust (owner override); all security-sensitive core, daemon and CLI. |
| J03 | Architecture | Modular monolith, ports/adapters. |
| J04 | GUI | Avalonia thin client; no secrets; Rust daemon authoritative. |
| J05 | Platforms | Windows first; qualify Linux/macOS later. |
| J06 | Worker separation | Independent user-session process. |
| J07 | License | Apache-2.0 for new work; preserve initial MIT terms/notice. |
| J08 | Git operation | Trusted Git CLI. |
| J09 | Endpoints | Same or different source/destination repositories. |
| J10 | Mapping | Glob initially; regex later. |
| J11 | Enrollment | Initial approval by default, configurable. |
| J12 | Existing destination | Explicit verified adoption only. |
| J13 | Base | Infer candidate then approve; fix OID per epoch. |
| J14 | Source deletion | Retain destination. |
| J15 | Tags | Commit-only MVP. |
| J16 | Cache | Dedicated managed bare repository. |
| J17 | Default approval | ManualApproval. |
| J18 | Policy scope | Global, repository, pattern, binding, batch. |
| J19 | Sign/publish gates | Configurable combined or separate authorization. |
| J20 | Approval granularity | Exact commit or contiguous batch, not indefinite branch approval. |
| J21 | Expiry | Configurable; 24 h default. |
| J22 | Manual -> auto | New plans only; existing pending plans remain manual. |
| J23 | Signing formats | OpenPGP first, abstract provider; SSH/X.509 later. |
| J24 | Key selection | Per repository and branch. |
| J25 | Locked key | User prompt or block, no bypass. |
| J26 | Existing signature | Preserve conditionally when complete object remains valid. |
| J27 | Author | Preserve; explicit approval for exceptional changes. |
| J28 | DCO | Separate attestation policy; no unconsented sign-off. |
| J29 | Message | Preserve by default; optional approved provenance trailer. |
| J30 | Provenance | Local DB canonical; optional Git Notes later. |
| J31 | Reconstruction | Git commit-tree with field-by-field validation. |
| J32 | Source rebase | Detect; manual approval for supported reconstruction, not automatic. |
| J33 | Force push | Only explicit approved rewrite with exact lease; no unconditional force. |
| J34 | Merge commits | Deferred; block in MVP. |
| J35 | Synchronization | Incremental; preserve stable prior OIDs. |
| J36 | Destination external changes | Stop; no overwrite or implicit merge. |
| J37 | PR creation | Configurable, disabled initially. |
| J38 | PR merge | Not supported. |
| J39 | CI | Configurable gates; exact-OID evidence and separate validation authorization. |
| J40 | Host verification | Configurable for supported provider; separate from mandatory local verify. |
| J41 | Monitoring | Polling first; local watch hints, webhook later. |
| J42 | State | SQLite. |
| J43 | Configuration | Local trusted directory outside monitored repos. |
| J44 | Daemon | User service, not system account. |
| J45 | Multiple PCs | Single writer initially. |
| J46 | Configuration UI | GUI and CLI. |
| J47 | Audit | Append-only application interface and hash-chain tamper detection. |
| J48 | Telemetry | None initially. |
| J49 | Updates | Optional signed distribution/update. |
| J50 | Extensions | Built-in adapters first; no arbitrary plugin loader. |

## Consequences and implementation clarifications

The prior .NET Worker, C# CLI and .NET persistence/logging choices are superseded
by Rust equivalents. J04 remains the accepted Avalonia presentation layer,
not a managed signing engine. A full Rust GUI replacement would require
superseding J04; it is not silently assumed. The repository's working product
name is GPGsignSystem. The initial MIT grant remains intact; this baseline
adopts Apache-2.0 for new work under J07.

No additional owner decisions are implied by provisional Rust crate choices,
draft command names, example settings, resource budgets to qualify, or later
provider details. Phase 0 must resolve those implementation contracts and
record any material trade-offs via follow-up ADRs. Security invariants remain
mandatory in all modes. Unsupported features must block until implemented and
qualified, even if their eventual behavior is already approved.
