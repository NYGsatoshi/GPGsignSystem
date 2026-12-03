# GPGsignSystem

**Local-first Git commit signing, approval and publication gateway.**

GPGsignSystem monitors registered Git source refs, reconstructs eligible commits
with a local signing identity, verifies the resulting objects, and publishes
them to mapped destination refs. AI agents and human contributors can work
without receiving the private signing key. Automatic operation and explicit
human approval are independently configurable.

> Status: owner-approved specification baseline v0.1.0, 2026-12-03.
> No executable implementation, signed release or operational security claim exists yet.
> The working name AgentSigner used during design refers to GPGsignSystem.

## Example

    AgentFix/issue-20256 --> fix/issue-20256
    AgentSecurity/certifi --> security/certifi
    agent/topic --> signed/topic

A source and a destination may reside in the same repository or separate
repositories. New commits are processed incrementally; already published commit
IDs remain stable during ordinary append-only synchronization. GitHub is the
first integration target, not a requirement of the core.

## Design commitments

- Rust for the daemon, CLI, Git integration, policy, persistence and signing orchestration.
- Private keys and passphrase entry remain with GnuPG/Pinentry or an external signing provider.
- Manual approval by default; configurable automatic, sign-only and monitor-only operation.
- Independent signing and publication authorization; explicit DCO attestation.
- Dedicated bare repositories, verified tree identity and parent mapping, no execution of repository code.
- Destination compare-and-swap/lease checks, durable recovery and auditable plans.
- Windows-first user-session daemon; Linux/macOS planned. Avalonia is the approved optional, non-secret desktop client.

## Specifications

Start at [the specification index](specs/README.md).

| Document | Scope |
|---|---|
| [Product and architecture](specs/01-product-architecture.md) | Scope, design principles, components, platform strategy |
| [Repository and Git protocol](specs/02-git-protocol.md) | Registration, mapping, reconstruction, history and publication |
| [Policy and approval](specs/03-policy-approval.md) | Modes, authorization, DCO, CI gates |
| [Security and signing](specs/04-security-signing.md) | Trust boundaries, secret lifetimes, threat model |
| [State and recovery](specs/05-state-recovery.md) | Durable model, state machine, concurrency |
| [Interfaces and operations](specs/06-interfaces-operations.md) | Configuration, CLI, IPC, GUI, monitoring |
| [Acceptance](specs/07-acceptance.md) | Required acceptance and security tests |
| [Decisions](specs/decisions/0001-owner-baseline.md) | All 50 approved decisions, including Rust |
| [Roadmap](specs/08-roadmap.md) | Phases, dependencies and release gates |
| [Example configuration](examples/config.yaml) | Non-executable illustrative configuration |
| [Agent contribution rules](AGENTS.md) | Implementation and evidence requirements |

## License

New work is licensed under [Apache-2.0](LICENSE). The initial revision's
[MIT notice](LICENSE-MIT-LEGACY) is preserved. See [NOTICE](NOTICE).
