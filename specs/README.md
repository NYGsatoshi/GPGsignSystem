# Specification baseline

Version: 0.1.0. Owner approval: 2026-12-03.
Status: accepted design baseline; implementation and validation pending.

The [Phase 0 contract package v0.2.0](phase-0/README.md) refines this baseline
with exact schemas, digests, IPC and persistence contracts and reference checks.
Runtime implementation and product acceptance remain pending. See
[ADR-0002](decisions/0002-phase-0-contracts.md) and the
[validation evidence](phase-0/validation-2026-12-03.md).

The [first CORE-01 Rust increment](implementation/core-01.md) now implements
the domain/document foundation and controlled managed Git inspection. Its
[ADR](decisions/0003-rust-foundation.md) and
[validation record](implementation/core-01-validation.md) distinguish supported
diagnostics from the remaining runtime, endpoint and platform gates.

The [first CORE-03 increment](implementation/core-03.md) extends that foundation
with private SQLite lifecycle management, durable pause receipts and a verified
audit chain. [ADR-0004](decisions/0004-durable-control.md) records the deliberately
limited supported state profile. CORE-03 remains in progress; persistent control
does not establish configuration, approval, signing or publication authority.

The [first AUTH-01 increment](implementation/auth-01.md) adds immutable JSON
configuration normalization and effective-policy document validation.
[ADR-0005](decisions/0005-configuration-policy.md) records the offline boundary,
Unicode comparison version and reference-check corrections. AUTH-01 remains
in progress: validated claims are not authenticated enrollment, approval or
configuration activation, and restricted YAML input is not implemented.

The [second AUTH-01 increment](implementation/policy-resolution.md) implements
deterministic policy derivation from configuration and checked per-binding
snapshot claims. [ADR-0006](decisions/0006-policy-resolution.md) fixes the input
contract, precedence, defaults and retained provenance. Trusted registration,
historical revision immutability and activation remain future work; their
[concrete prerequisites](implementation/activation-prerequisites.md) do not
change the accepted storage-v1 migration or current paused/unconfigured profile.

The [CORE-02 verification increments](implementation/git-signed-commit-verification.md)
include native public-only signature verification, exact Git preflight
comparison and [plan-bound verification](implementation/plan-bound-verification.md)
for an initial-binding batch. These results are not authorization or product
acceptance.

The [disposable-key signing qualification](implementation/disposable-signing-qualification.md)
extends the mandatory native tests with a freshly generated synthetic key and
signature. It exercises the Rust unsigned preflight and verification APIs;
it does not expose a runtime signer or authorize production signing.

The owner chose Rust (J02) instead of the proposed C# core and approved the
remaining recommended decisions J01 and J03–J50. The existing approved
Avalonia desktop choice is retained as a non-secret presentation client; all
security decisions and key-related work belong to the Rust daemon and external
signers. This resolves the language change without silently replacing J04.

Read in numerical order: [product](01-product-architecture.md),
[Git protocol](02-git-protocol.md), [policy](03-policy-approval.md),
[security](04-security-signing.md), [state](05-state-recovery.md),
[interfaces](06-interfaces-operations.md), [acceptance](07-acceptance.md),
[roadmap](08-roadmap.md). The [decision register](decisions/0001-owner-baseline.md)
records every owner decision.

## Normative terms

MUST, MUST NOT and REQUIRED are mandatory; SHOULD is the recommended default
with documented exceptions; MAY is optional. A phase tag describes when a
requirement must be implemented, not a claim that it already works. When an
unsupported feature is encountered, the daemon MUST refuse the affected
operation, explain the reason, and preserve existing data. It MUST NOT silently
relax a policy, falsify evidence or substitute a weaker implementation.

The prior interactive mockups are represented by the GUI requirements and
workflow descriptions. Examples and interfaces are contracts, not executable
commands or implemented capabilities. Changes to accepted decisions require an
ADR that identifies impacted invariants and tests; implementation choices may be
refined without weakening this baseline.
