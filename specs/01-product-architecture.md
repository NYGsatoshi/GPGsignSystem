# 01 — Product and architecture

## 1. Purpose and scope

A provider-agnostic, agent-agnostic Git signing, approval and publication
gateway. AI or human writers push source commits; a locally controlled service
creates and verifies signed equivalents and publishes only authorized objects.
It does not certify that code is correct, safe, legally submit-able or human
authored. It is not a CI runner, code review replacement, key escrow service,
merge bot, or general-purpose VCS. Git tags, merge-DAG reconstruction, other
signature formats and provider-specific features are phased extensions.

## 2. Design principles

| ID | Principle | Requirement |
|---|---|---|
| DP-01 | Provider Agnostic | Core depends on standard Git, not GitHub APIs. |
| DP-02 | Agent Agnostic | No vendor-specific agent is required. |
| DP-03 | Local First | Keys and authorization remain local. |
| DP-04 | Policy Driven | Policies apply at global, repository, pattern and individual-ref scope. |
| DP-05 | Human Control | Automation can be tightened or paused at runtime. |
| DP-06 | Content Integrity | Each reconstructed commit has the same tree as its source. |
| DP-07 | Idempotency | Preserve valid existing mappings; retry without needless re-signing. |
| DP-08 | Fail Closed | Unexpected states block signing or publication. |
| DP-09 | Auditability | Record plans, approvals, signer and publication outcomes. |
| DP-10 | Non-Invasive | No required files in monitored repositories. |
| DP-11 | Least Privilege | Separate read, signing and publication capabilities. |
| DP-12 | Resource Efficiency | No checkout or build for normal signing; bound resource use. |

## 3. Component model

```mermaid
flowchart TD
  A[AI agents or human writers] --> S[Source Git repository]
  S --> W[Watcher and isolated fetch]
  W --> P[Snapshot and policy planner]
  P --> Q[Signing authorization]
  Q --> R[Commit reconstruction]
  R --> G[External GnuPG or signing provider]
  G --> V[Independent verification]
  V --> U[Publication authorization]
  U --> D[Destination Git repository]
  D --> C[Reconciliation and optional provider checks]
  P <--> L[(SQLite and audit)]
  V <--> L
  C <--> L
  H[Desktop client or CLI] <--> I[Authenticated local IPC]
  I <--> P
  I <--> Q
  I <--> U
```

Source and destination MAY be the same repository or independently configured
repositories. A source credential MUST NOT be implicitly used for destination
writes. Separate repositories/accounts or host-side ref permissions are needed
when strict write separation cannot be enforced by naming alone. Upstream
trusted base refs are separate from source work refs.

## 4. Technology baseline

| Area | Design |
|---|---|
| Core / daemon / CLI | Stable Rust, Cargo workspace, modular monolith, ports and adapters |
| Async scheduling | Tokio candidate; bounded tasks and cooperative cancellation |
| Git | Trusted Git CLI; no custom Git implementation in MVP |
| Signing | GnuPG + Pinentry; provider trait for future SSH/X.509/hardware |
| Secrets | Avoid private-key ingestion; zeroize/secrecy for unavoidable owned buffers |
| Persistence | SQLite; rusqlite candidate, single transactional writer where appropriate |
| CLI | clap candidate |
| Serialization / configuration | serde, JSON/YAML; strict validation; no secrets |
| Logging and tracing | tracing; local structured logs, optional later OpenTelemetry |
| IPC | Windows named pipes / Unix domain sockets with OS access controls |
| Desktop | Approved Avalonia thin client, separate process; no keys or passphrases |
| Testing | Rust unit/integration tests, temporary repos and disposable signing keys; Windows E2E |
| Autostart | Windows Task Scheduler at user logon; systemd user service / LaunchAgent later |

Candidates are not locked dependency versions; resolve, review and pin during
foundation work. Commit Cargo.lock for application builds; document MSRV,
toolchain and Git/GnuPG support matrix before first release. Prefer safe Rust;
forbid unsafe code in first-party core crates. Any required OS FFI must be
isolated, reviewed and justified. Do not replace established cryptography.

## 5. Proposed workspace

    crates/
      domain/
      application/
      contracts/
      git/
      policy/
      approval/
      signing/
      signing-openpgp/
      publication/
      persistence-sqlite/
      providers/
      ipc/
      daemon/
      cli/
    desktop/                 # optional Avalonia presentation only
    tests/                   # integration, security, recovery, compatibility, E2E
    specs/
    examples/
    packaging/windows/
    packaging/linux/
    packaging/macos/

Domain and application must not depend on GUI or a concrete remote provider.
Infrastructure adapters implement application ports. The worker is authoritative
for policies and state; CLI/GUI are clients, not alternative signing engines.
Split crates only when boundaries warrant it; no microservices. SSH, GitHub,
GitLab and further adapters may become independent crates when implemented.

## 6. Platform and provider matrix

Windows user-session daemon is the initial supported platform; the Rust core
must avoid hard-coded Windows paths or APIs. Linux/macOS support follows
qualification, not merely compilation. Generic Git transport is the MVP
contract for GitHub, GitHub Enterprise, GitLab, Bitbucket, Azure DevOps,
Gitea/Forgejo, self-hosted and local Git. Each host/transport combination must
be tested before being advertised as supported. GitHub provider integration is
first; PR/MR and check APIs are separate optional adapters. There is no required
cloud relay, external telemetry, or inbound public port.
