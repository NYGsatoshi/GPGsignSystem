# Phase 0 — Foundation contract baseline

Version: 0.2.0, 2026-12-03. Implementation refinement of the accepted
[J01–J50 decisions](../decisions/0001-owner-baseline.md), recorded in
[ADR-0002](../decisions/0002-phase-0-contracts.md).

This baseline fixes the contracts needed to start the Rust engine: identifiers,
immutable approval bytes/digests, verification and transformation evidence,
local IPC, SQLite, trusted Git execution, configuration and initial budgets.
Machine-readable artifacts and reference conformance tests accompany the text.
The Rust daemon, GUI, real signing/publication and OS trust boundary are still
unimplemented. A passing contract check is not a passed product acceptance test.

## Read order

| Document | Contract |
|---|---|
| [01-domain](01-domain.md) | Rust value/aggregate boundaries, application ports, dispatch fence |
| [02-approval-digest](02-approval-digest.md) | Canonical bytes, distinct digest domains, approval and renewal |
| [03-ipc](03-ipc.md) | Framing, requests/results, peer boundary, idempotency, errors |
| [04-persistence](04-persistence.md) | DDL, transaction rules, recovery, audit, backup/migration |
| [05-git-execution](05-git-execution.md) | Command/environment allowlist, object checks, leases, isolation |
| [06-configuration](06-configuration.md) | Parsing, normalization, inheritance, activation, budgets |
| [07-qualification](07-qualification.md) | Toolchain, test boundaries, platform gates, traceability |
| [Validation record](validation-2026-12-03.md) | Executed checks, artifact manifest and explicit untested scope |

## Machine-readable deliverables

- [Configuration schema](../../contracts/config.schema.json) and
  [effective-policy schema](../../contracts/policy.schema.json).
- [Signing-plan schema](../../contracts/plan.schema.json),
  [publication schema](../../contracts/publication.schema.json),
  [verification evidence](../../contracts/verification.schema.json),
  [verifier profile](../../contracts/verifier-profile.schema.json) and
  [commit transformation](../../contracts/transform.schema.json).
- [IPC schema](../../contracts/ipc.schema.json),
  [SQLite migration](../../contracts/sqlite/0001_initial.sql) and
  [limits](../../contracts/limits.v1.json).
- [Digest vector catalog](../../contracts/fixtures/digest-vectors.json),
  [policy fixture](../../contracts/fixtures/effective-policy-v1.json) and
  [normalized configuration fixture](../../contracts/fixtures/configuration-v1.json).
- [Offline checker](../../tools/check_contracts.py),
  [independent Node vector check](../../tools/check-digests.mjs) and
  [CI workflow](../../.github/workflows/contracts.yml).

Run from the repository root with Python 3.12 and Node 22 or later:

```sh
python -m pip install -r requirements-contracts.txt
python tools/check_contracts.py
```

These commands validate tracked contracts. They do not install a daemon,
connect to configured repositories, prompt for a passphrase or generate any
signature. All fixture OIDs, fingerprints, identities and endpoints are
synthetic. The SQL tests also use deliberately simplified storage blobs; those
blobs are not asserted to pass the production plan parser.

## Phase 0 exit and next work

FND-01's contract definition is delivered here. Its artifacts are ready for
CORE-01 implementation. Runtime/tool compatibility, exhaustive threat testing,
physical power-loss recovery, Windows ACLs, human/agent separation and resource
enforcement remain explicitly gated work. New material changes to a contract
require a version/ADR update and new vectors; an implementation cannot relax a
rule merely because a reference checker does not enforce every application
invariant.
