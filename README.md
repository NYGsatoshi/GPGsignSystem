# GPGsignSystem

**Local-first Git commit signing, approval and publication gateway.**

GPGsignSystem monitors registered Git source refs, reconstructs eligible commits
with a local signing identity, verifies the resulting objects, and publishes
them to mapped destination refs. AI agents and human contributors can work
without receiving the private signing key. Automatic operation and explicit
human approval are independently configurable.

> Status: Rust foundation v0.3.0 in development, 2026-12-03.
> An offline contract/configuration CLI, managed Git inspection and durable pause-control libraries are implemented.
> Signing, live approval, publication, the daemon and desktop UI remain future work.
> The working name AgentSigner used during design refers to GPGsignSystem.

**Phase 0 contract baseline v0.2.0 is now available.** Start with the
[detailed foundation contracts](specs/phase-0/README.md) for canonical approval
digests, Rust domain boundaries, IPC, SQLite, safe Git execution and configuration.
The repository includes executable offline contract checks; these do not
implement or qualify the signing daemon. See the
[validation record](specs/phase-0/validation-2026-12-03.md).

The [CORE-01 implementation guide](specs/implementation/core-01.md) describes
the executable Rust increment, supported commands, tests and remaining admission
gates. CORE-01 is still in progress; this is not an installable signing service.

The [first CORE-03 increment](specs/implementation/core-03.md) adds daemon-owned
SQLite storage, durable pause receipts and audit verification. It remains a
library with a disposable demonstration; operational monitoring, approval,
signing and service installation are not yet implemented.

The [first AUTH-01 increment](specs/implementation/auth-01.md) adds strict JSON
configuration normalization and effective-policy document validation. These
checks prepare immutable documents for a future trusted host; they do not
activate configuration, establish enrollment or authorize signing.

The [second AUTH-01 increment](specs/implementation/policy-resolution.md)
derives effective policy from configuration and explicit revision snapshots,
including branch/binding precedence and final manual-approval gates. Snapshot
consistency is implemented; trusted registration and live activation still need
the [documented storage/admission work](specs/implementation/activation-prerequisites.md).

The [plan-bound verification increment](specs/implementation/plan-bound-verification.md)
checks real managed Git objects and native OpenPGP signatures against an
immutable plan for a restricted initial-binding batch. It is diagnostic;
trusted admission, live approval and signing remain incomplete.

The [unsigned preflight increment](specs/implementation/unsigned-preflight.md)
constructs the first planned output in a managed bare store and verifies its
exact unsigned bytes using real Git. It cannot invoke a signer or publish refs.

The [disposable-key qualification](specs/implementation/disposable-signing-qualification.md)
adds mandatory Rust integration coverage of fresh synthetic signing followed
by public-only verification. The signing helper is test-only; the production
approval, intent and signing path remains unimplemented.

The [diagnostic approval-record increment](specs/implementation/approval-records.md)
checks canonical evidence, policy gates, validity and revocation linkage
against an exact intent without granting operational approval authority.

The [initial signing-intent staging increment](specs/implementation/initial-intent-staging.md)
retains the first diagnostic approval/intent bundle in a fresh paused SQLite
profile with independent prepared checkpoints. It does not authorize dispatch.

The [initial-intent revocation increment](specs/implementation/initial-revocation-staging.md)
adds immutable diagnostic approval/plan revocations and independently anchored
historical denial checks without enabling live authority.

The [initial-intent renewal increment](specs/implementation/initial-renewal-staging.md)
preserves immutable manual reapproval lineage, with inherited plan revocation
and independent checkpoint validation. It does not grant live authority.

The [Linux owner-session control increment](specs/implementation/linux-owner-control.md)
connects actual Unix peer credentials and a bounded IPC session to durable
pause and receipt handling. It remains a pause-only library, not a signing service.

The [Linux owner-control client increment](specs/implementation/linux-owner-control-client.md)
adds peer/endpoint and response verification, typed pause/status/receipt calls,
and explicit uncertain-outcome handling without automatic retries.

The [shared control-wire and Windows pipe qualification increment](specs/implementation/windows-pipe-wire.md)
reuses the strict Linux wire validators in actual Windows test pipes. It does
not enable a Windows service or grant approval authority.

The [Windows pipe policy and descriptor increment](specs/implementation/windows-pipe-policy.md)
adds explicit logon-scoped DACL comparison, strict SID/token projections and
native handle readback tests. Production Windows authentication remains disabled.

## Build the Rust foundation

With the pinned Rust toolchain installed through rustup:

```sh
cargo build --workspace --locked
cargo run --locked --bin gpgsign -- validate-plan contracts/fixtures/plan-v1.json
```

The example validates a synthetic signing-plan document. Its result explicitly
reports that authorization, real Git object checks and signature verification
have not been performed. See the [validation evidence](specs/implementation/core-01-validation.md).

To exercise durable pause, retry and restart behavior in synthetic temporary
storage:

```sh
cargo run --locked -p gpgsign-state --example durable_pause
```

The workspace now builds its pinned SQLite C source, so a supported native C
compiler is required in addition to Rust. The example creates its own disposable
directory; it does not connect to a running daemon or open a user's state database.
See the [CORE-03 validation record](specs/implementation/core-03-validation.md).

To check the synthetic configuration or policy without activating either:

```sh
cargo run --locked --bin gpgsign -- validate-config examples/config.valid.json
cargo run --locked --bin gpgsign -- normalize-config examples/config.valid.json
cargo run --locked --bin gpgsign -- validate-policy contracts/fixtures/effective-policy-v1.json
```

These commands accept strict JSON only, with a 1 MiB input limit. Configuration
normalization returns canonical JSON without a trailing newline; validation
returns a digest and explicit false authority/verification flags. Restricted
YAML parsing and live configuration activation remain future work. See the
[first AUTH-01 validation record](specs/implementation/auth-01-validation.md).

To exercise policy derivation with the embedded synthetic configuration and
registration claims:

```sh
cargo run --locked -p gpgsign-config --example resolve_policy
```

The CLI also supports `gpgsign resolve-policy CONFIG.json CONTEXT.json`. It
returns the derived policy and retained input provenance with false activation,
authorization and registry-verification flags. See the
[resolver validation record](specs/implementation/policy-resolution-validation.md).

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
| [Rust foundation](specs/implementation/core-01.md) | Workspace, diagnostic CLI, managed reads and capability boundaries |
| [Dependency review](specs/implementation/core-01-dependencies.md) | Exact versions, lockfile, source/license/advisory policy |
| [Durable control](specs/implementation/core-03.md) | SQLite lifecycle, pause idempotency, verified audit and unsupported-state boundaries |
| [SQLite dependency review](specs/implementation/core-03-dependencies.md) | Bundled SQLite build, connection configuration and additional dependency admission |
| [Configuration and policy validation](specs/implementation/auth-01.md) | Immutable JSON staging, normalization, strict policy claims and offline CLI |
| [Unicode data review](specs/implementation/auth-01-dependencies.md) | Pinned Unicode 15.0 full folding, provenance and unchanged external Cargo graph |
| [Policy resolution](specs/implementation/policy-resolution.md) | Concrete routes, revision snapshots, scope precedence and final approval gates |
| [Activation prerequisites](specs/implementation/activation-prerequisites.md) | Proposed storage-v2 records, trusted admission, atomic activation and remaining gates |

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
