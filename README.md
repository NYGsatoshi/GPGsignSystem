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

**Phase 0 contract baseline v0.2.0 is now available.** Start with the
[detailed foundation contracts](specs/phase-0/README.md) for canonical approval
digests, Rust domain boundaries, IPC, SQLite, safe Git execution and configuration.
The repository includes executable offline contract checks; these do not
implement or qualify the signing daemon. See the
[validation record](specs/phase-0/validation-2026-12-03.md).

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
| [Phase 0 contracts](specs/phase-0/README.md) | Detailed schemas, vectors, SQLite migration, IPC and qualification |
| [Phase 0 decisions](specs/decisions/0002-phase-0-contracts.md) | Recorded implementation refinements |

## Validate the specification contracts

With Python 3.12 and Node 22 or later, run:

```sh
python -m pip install -r requirements-contracts.txt
python tools/check_contracts.py
```

This checks synthetic fixtures, strict schemas, canonical digests, configuration,
SQL constraints and documentation links. It does not contact a configured Git
remote, use a personal signing key, install a service or approve a real commit.

## License

New work is licensed under [Apache-2.0](LICENSE). The initial revision's
[MIT notice](https://github.com/NYGsatoshi/GPGsignSystem/blob/db2c1649ce4b2eecfe1ae75e01fd5f29048fb20396f20bd28f280da45c615e9e/LICENSE-MIT-LEGACY)
is available in repository history. See [NOTICE](NOTICE).
