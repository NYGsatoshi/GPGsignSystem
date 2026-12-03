# Phase 0 validation record — 2026-12-03

Historical evidence for commit
[`9b14a1b`](https://github.com/NYGsatoshi/GPGsignSystem/tree/9b14a1bcaefa739a4dcdc20cb54dec01242179fbd27afb854f6b6d7af3dea8a6).
Its manifest/logs bind that revision, not subsequent Rust implementation changes.
Current implementation evidence is [recorded separately](../implementation/core-01-validation.md).

Status: **PASS for the local contract/reference scope below.** No product runtime
acceptance or release qualification is asserted.

## Revision and evidence binding

The accepted specification baseline is commit
`db2c1649ce4b2eecfe1ae75e01fd5f29048fb20396f20bd28f280da45c615e9e`.
The initial Phase 0 publication retained the concurrent removal of
LICENSE-MIT-LEGACY in `7ec100f92e4b46587f40a4ed94541e739d04217e8da2ba7f9f1f92ab2fb9b004`;
references to that notice now point to its historical revision. The CI checkout
follow-up starts from the published Phase 0 commit
`9bf3e69c6b767d1b402488cb5b485046dac48ae6cf63a3ee3df0b3949a6457aa`.
These earlier commits do not identify the new tested payload. The exact payload is
identified by the per-file SHA-256 values in the
[artifact manifest](evidence/artifact-manifest.json); the Git commit containing
this record binds the final published tree. The manifest excludes itself and
this record to avoid circular hashes. It includes the checkers, fixtures,
specifications, migration, workflow and captured test output.

The [complete checker output](evidence/contract-checks.txt) records the executed
test names and final result. All test identifiers, endpoints, OIDs, fingerprints
and identities are synthetic. No personal key, passphrase or credential was used.

## Executed environment and command

| Component | Observed value |
|---|---|
| Host | Linux; this is not a Windows runtime test |
| Python | 3.12.16 |
| Python SQLite library | 3.53.1 |
| Node | v24.22.3 |
| Git | 2.56.1 |
| jsonschema / PyYAML | 4.26.0 / 6.0.3 |
| Other Python dependencies | Exact installed versions match requirements-contracts.txt |

Command executed from the repository root:

```sh
python3 tools/check_contracts.py
```

The checker invokes the Python unittest suite, independent Node digest checker
and `git diff --check` for both staged and unstaged changes. Python and Node are specification reference tools; they
are not dependencies of the planned Rust signing runtime.

## Results

| Check | Outcome | What it establishes |
|---|---:|---|
| Approval/canonicalization | 29 tests passed | Exact bytes and digest domains, immutable metadata, prefix scope, verification/profile linkage, rejection cases |
| Configuration/policy | 20 tests passed | Strict JSON/YAML inputs, normalization, mapping conflicts/cycles, gates, profile/budget rules |
| IPC | 16 tests passed | Message/frame shape, bounded payloads, identifier/revision requirements and forbidden fields |
| Persistence | 23 tests passed | STRICT DDL, relational/immutability guards, intent/result staging, selected transactional recovery rules |
| Total Python reference suite | **88 tests passed** | No skipped tests reported |
| Independent Node vectors | **9 passed** | Positive canonical-byte and SHA-256 agreement through a separate implementation |
| JSON Schema 2020-12 | 8 schemas passed | Schema validity and unique schema identifiers |
| Baseline identifiers | Passed | All J01–J50, DP-01–DP-12, INV-01–INV-10, AT-01–AT-30 and ST-01–ST-18 retained |
| Relative documentation file links | Passed | Referenced local files exist; external URLs/heading rendering are outside this check |
| Rust toolchain declaration | Passed | Checked-in target is 1.100.1; this is not a compilation test |
| Whitespace | Passed | `git diff --check` and `git diff --cached --check` |

Separate narrow experiments on isolated temporary bare repositories with Git
2.56.1 confirmed the four message-byte round trips described in the
[Git contract](05-git-execution.md), and confirmed that `--no-deref` alone can
replace a symbolic ref whose resolved OID matches. Those experiments used
unsigned synthetic objects. They establish neither GPG behavior nor the
correctness of the required future local-publication lock guard.

## Review findings resolved before the final run

Cross-contract review aligned the IPC/state-machine enums, non-nil UUIDs,
root-at-depth-one limits, bounded revisions and public error names. It added
verifier-profile digest linkage and an explicit numbered operation-intent
digest. The persistence contract now stages per-commit results and recovery pins
before whole-plan verification/mappings. The Git contract requires fresh
numbered intents for reauthorized retries, and blocks local publication until
symbolic-ref exclusion is qualified under the ref lock. Regression coverage is
included for the executable contract properties; the local locking requirement
remains a runtime gate.

## Deliberately unqualified scope

- No Rust application, Cargo dependency graph, daemon, CLI or Avalonia UI has
  been implemented or compiled in Phase 0.
- No live GPG signature, Pinentry interaction, hardware device, real remote
  publication or production key custody has been tested.
- Windows named-pipe ACLs, human/agent OS separation, startup/packaging,
  credential helpers, quotas, process termination and physical power-loss
  behavior require implementation and platform tests.
- File-backed SQL reopen/rollback tests do not prove distributed exactly-once
  execution or recovery of external signing/push effects after a power failure.
- All AT/ST product acceptance cases remain unqualified; the
  [traceability table](07-qualification.md) maps supporting contract evidence
  without treating it as complete runtime acceptance.
- The Linux/Windows GitHub Actions workflow is included. Its hosted result is
  separate evidence available on the exact published commit's Actions/checks
  page; a local PASS does not assert a hosted CI PASS.

The first hosted run failed at checkout before executing any contract tests.
The [CI checkout evidence](evidence/ci-checkout.md) records the cause, isolated
reproduction and correction. A failed/skipped hosted step is not reported as
a passed test.

The next implementation package is CORE-01. It must port these contracts and
vectors into the real Rust workspace and provide its own compile/runtime
evidence before capability claims are expanded.
