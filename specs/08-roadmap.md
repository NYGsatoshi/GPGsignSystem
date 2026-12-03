# 08 — Roadmap and execution backlog

Status: all work packages below are planned, not started. Specification baseline
is accepted; no implementation or CI success is claimed.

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

## Deferred engineering decisions

Formal schemas and canonical digest serialization; exact supported Git/GnuPG
versions and object formats; resource budget defaults; Windows named-pipe
implementation and ACL verification; candidate crate selection and dependency
audit; signing timestamp/retry strategy; adoption proof details; backup and
ledger anchoring procedure; compatibility and packaging matrix. These refine
approved decisions and do not reopen owner approval unless they change an
accepted trade-off or safety invariant.
