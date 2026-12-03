# 08 — Roadmap and execution backlog

Status: FND-01's detailed contract baseline is delivered in the
[Phase 0 package](phase-0/README.md). Its reference validation evidence is
[recorded separately](phase-0/validation-2026-12-03.md). The
[first CORE-01 increment](implementation/core-01.md) implements Rust domain and
document contracts, a diagnostic CLI and managed-store Git reads. CORE-01 remains
in progress because generic source ingestion and production storage/platform
admission are not complete. The [first CORE-03 increment](implementation/core-03.md)
implements SQLite lifecycle, durable pause/idempotency and audit verification;
monitoring, intents and cross-store recovery remain unimplemented. The
[first AUTH-01 increment](implementation/auth-01.md) adds offline JSON
configuration normalization and effective-policy validation, including mode,
identity, mapping and budget checks. The
[second AUTH-01 increment](implementation/policy-resolution.md) implements
deterministic policy derivation from checked configuration/revision snapshots.
Trusted registration, activation, authenticated approval and all other product
work packages remain unimplemented;
no complete AT/ST product acceptance case is claimed.

| Phase | Work package | Dependencies | Exit |
|---|---|---|---|
| 0 | FND-01 Specification foundation | ADR-0001 | Normative domain types, threat model, config/digest/IPC contracts, resource limits, toolchain/MSRV, acceptance traceability |
| 1 | CORE-01 Rust workspace and isolated Git engine | FND-01 | Typed Git operations, ref validation, bare caches, snapshot/base, no unsafe repository execution |
| 1 | CORE-02 Incremental signing and verification | CORE-01 | OpenPGP, exact field/parent/tree verification, stable mappings, disposable key tests |
| 1 | CORE-03 Persistence and monitoring | FND-01, CORE-01 | SQLite, migrations, intents, bounded polling/local hints, recovery refs |
| 2 | AUTH-01 Policy and approval | CORE-01/02/03 | All modes, dynamic policy changes, immutable approvals, DCO and identity |
| 2 | PUB-01 Safe publication and reconciliation | AUTH-01, CORE-03 | Exact leases, conflicts, restart and fault tests; headless MVP candidate |
| 3 | UX-01 CLI, authenticated IPC and desktop | AUTH-01, PUB-01 | CLI, Avalonia tray/dashboard, approval/diff UI, Windows autostart; full MVP gates |
| 4 | EXT-01 Provider and CI integration | PUB-01, UX-01 | GitHub adapter, PR optional, exact-OID CI, provider status, SSH signing |
| 5 | EXT-02 Advanced Git and platforms | Full MVP | Approved rewrite and merge DAGs, GitLab and other adapters, Linux/macOS, X.509/hardware, optional signed updater/webhooks |

Implementation order is dependency-driven. Pure domain tests may run in
parallel with Git adapter work, but publication is not usable before durable
state, signing and approval are complete. MVP includes generic Git
source/destination, Windows user service, OpenPGP, linear histories, all core
approval modes, local CLI and desktop client. Headless candidate is an earlier
gate, not a complete MVP. Provider-specific PR creation/CI, SSH, X.509,
hardware integration, regex, tags, distributed writers and arbitrary plugins
are not required for the headless candidate. Advanced features must not be
advertised until individually qualified.

## Definition of done

For each work package: link requirements, update ADRs as necessary, implement
without weakening invariants, add positive and negative tests, record exact
revision and results, review threats and documentation, and explicitly record
blocked/unimplemented features. Phase 0 pins toolchain and establishes
format/lint/build/test/advisory workflows. Phase 1 tests real Git/GnuPG with
synthetic keys. Phase 2 qualifies crash and concurrency boundaries. Phase 3
qualifies Windows packaging, service lifecycle and UI. Release requires
applicable acceptance evidence, security review, signed package and an
operational guide. No automatic publication of release artifacts before their
own approval and validation.

## Phase 0 resolutions and remaining qualification

Formal schemas, digest serialization, timestamp/reuse rules, IPC framing,
SQLite DDL, recovery/backup procedures, command boundaries, resource defaults
and candidate toolchain versions are now specified in Phase 0. Implement and
qualify them in CORE-01 onward. Windows named-pipe/ACL behavior, process and
disk quotas, credential helpers, real signing/publication, power-loss recovery,
dependency graph admission, adoption proofs and packaging still require direct
runtime evidence. Candidate versions are not advertised as qualified product
support. Material changes to accepted decisions still require an ADR.
