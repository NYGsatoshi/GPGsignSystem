# CORE-01 validation record — 2026-12-03

Status: **PASS for the local Rust foundation scope below.** CORE-01 remains in
progress. This record does not qualify the automatic signing service or any
complete AT/ST product acceptance case.

## Revision and evidence binding

This increment starts from the published Phase 0 commit
[`9b14a1b`](https://github.com/NYGsatoshi/GPGsignSystem/tree/9b14a1bcaefa739a4dcdc20cb54dec01242179fbd27afb854f6b6d7af3dea8a6).
The [artifact manifest](evidence/core-01/artifact-manifest.json) records the
SHA-256 and byte length of every tracked payload file except itself and this
record. The Git commit containing the record binds the final published tree.
The historical Phase 0 manifest continues to describe its original revision;
it is not evidence for the new Rust code.

The [captured local output](evidence/core-01/local-checks.txt) contains the
commands, named test results and checker output; trailing terminal-formatting
whitespace is removed from the captured text. The
[environment record](evidence/core-01/environment.json) records tool versions.
All test repositories, identities, endpoints, fingerprints and object graphs are
synthetic. No signing key, passphrase, production credential or live GPG operation
was used.

The integrated local run below was executed for the initial implementation
commit `3758ceb0be32a04aac2b453a40a9201ae79962077f0a07c9fc3487127dcfe6fa`.
The subsequent runtime correction changes only the conditional mutability of a
Git store directory builder. The affected Git crate passed targeted formatting,
Clippy and all 21 active tests again on Linux; see the
[CI follow-up evidence](evidence/core-01/ci-followup.txt). The other runtime crates
and dependency graph are unchanged by that correction. A subsequent test-only
fixture correction and Windows-target cross-compilation check are recorded in the
[Windows fixture follow-up](evidence/core-01/ci-windows-fixture.txt). The targeted
wrong-OID rejection test passed (1 test; 15 unrelated cases filtered out).
`cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc --locked -- -D warnings`
also passed on Linux with the Windows standard library installed. This is
Windows-target compilation/lint evidence, not execution on Windows. A later
Windows runtime failure required a Git path serialization adapter; its initial
failure and targeted verification are captured in the
[Windows path evidence](evidence/core-01/ci-windows-paths.txt). The corrected Git
crate passed Linux formatting, all-target Clippy and 25 active tests, plus
Windows-target all-target Clippy. Those targeted checks do not replace native
Windows execution of the new same-file reopening case or the full read engine.

## Observed local environment

| Component | Observed value |
|---|---|
| Host | Linux x86_64, kernel 6.18.64, glibc 2.41 |
| Rust | 1.100.1, commit 20ddd0171, 2026-11-25 |
| Cargo | 1.100.1, commit 3acc79c0c, 2026-11-05 |
| Git | 2.56.1 |
| Python / SQLite | 3.12.16 / 3.53.1 |
| Node | v24.22.3 |
| cargo-deny | 0.22.2, archive checksum recorded in the dependency review |
| RustSec database | 95ffa3a6ea9f8b8b614bc6c85eff2937f9cc758b |
| Workspace graph | 4 first-party crates and 67 external locked packages |

Rustup and Cargo used task-specific tool directories outside the repository.
The command wrapper only set the toolchain/cache locations and executable PATH;
it did not modify compiler flags or skip checks. Python dependency versions match
[requirements-contracts.txt](../../requirements-contracts.txt).

## Executed gates

Commands were run from the repository root using the pinned toolchain:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --workspace --locked
cargo test --workspace --all-targets --locked
cargo test --workspace --doc --locked
python tools/check_contracts.py
python tools/check_rust_contracts.py
cargo build --release --workspace --locked
cargo deny --locked check advisories bans licenses sources
git diff --check
git diff --cached --check
```

| Gate | Observed local result |
|---|---:|
| Formatting and Clippy with warnings denied | Passed |
| Debug and release workspace builds | Passed |
| Domain values and real Git ref syntax parity | 25 tests passed |
| Strict JSON and typed document conformance | 34 tests passed |
| Managed Git reads and subprocess control | 21 active tests passed |
| Diagnostic CLI | 6 tests passed |
| Total active Rust unit/integration tests | **86 passed, 0 failed** |
| Compile-fail documentation tests | **3 passed** |
| Rust CLI interoperability | 9 vectors, 3 plans, 16 rejection cases and 4 boundary cases passed |
| Python reference suites | **88 passed**, no skipped tests reported |
| Independent Node digest vectors | **9 passed** |
| Schemas, baseline identifiers, local file links, toolchain declaration | Passed |
| Advisory, ban, license and source policy | All four categories passed |
| Staged and unstaged whitespace checks | Passed |

The Git unit-test harness reports **one intentionally ignored helper entry**,
`process_fixture`. Parent tests explicitly launch that entry in isolated child
processes to test bounded output, timeout and cancellation of descendants. It is
not counted as a passed standalone test or concealed as zero ignored entries.

The initial Linux run includes the Unix symlink fixture; the initial Windows
selection had 85 active Rust cases. The later path adapter adds four portable
spelling/ambiguity tests and one Windows-only real-file reopening test. The
current tree therefore selects 90 active Rust tests on each OS, plus 3
documentation tests; the platform-specific case selection differs. These counts
are not substitutes for execution evidence on the exact current revision.

The dependency checker reports one reviewed duplicate-version warning: syn 2.x
is selected through Windows bindings, while syn 3.x is selected by current derive
macros. No advisory is ignored and no gate was relaxed to suppress that warning.
The [dependency review](core-01-dependencies.md) explains the selected packages
and checksum-pinned checker.

## Hosted validation

The [Rust workflow](../../.github/workflows/rust.yml) defines independent Ubuntu
and Windows build, lint, runtime, documentation, CLI interoperability and release
build jobs. Its Linux dependency job checks the committed graph. The separate
[contract workflow](../../.github/workflows/contracts.yml) runs the Python/Node
reference checks on both operating systems.

The [first hosted Rust run](https://github.com/NYGsatoshi/GPGsignSystem/actions/runs/47066631536)
passed Ubuntu runtime validation and dependency policy. Windows failed at Clippy:
a mutable binding was required only by the Unix permission branch. Its later
build/test/release steps were skipped and are not counted as passing. The
correction uses platform-specific bindings without allowing the warning or
weakening the check. The
[reference run](https://github.com/NYGsatoshi/GPGsignSystem/actions/runs/47066631464)
passed on both operating systems, with 88 Python tests and 9 Node vectors each.

The [second hosted Rust run](https://github.com/NYGsatoshi/GPGsignSystem/actions/runs/47067132414)
passed Ubuntu and dependency checks, then identified a Windows-only lint in the
fixture that intentionally corrupts an object. The fixture's writable permissions
are now taken from a fresh synthetic temporary file without changing production
permission admission or disabling the lint. That failed Windows job also did not
execute downstream runtime tests.

The [third hosted Rust run](https://github.com/NYGsatoshi/GPGsignSystem/actions/runs/47067745299)
passed Windows formatting, Clippy and the debug build. It then exposed a shared
store-initialization failure in 14 Git integration cases, while domain, contract,
CLI and process-control tests passed. Canonical Windows paths were crossing into
Git arguments and environment values in a verbatim namespace. A narrow adapter
now retains canonical OS paths for validation and emits only equivalent, supported
ordinary drive paths at the Git boundary. It rejects ambiguous or unsupported
names instead of broadening the environment or disabling isolation. A separate
synthetic Windows probe compares the two spellings on the actual runner.

The [fourth hosted Rust run](https://github.com/NYGsatoshi/GPGsignSystem/actions/runs/47069462292)
confirmed the diagnosis: ordinary-path initialization returned 0, while verbatim
paths returned 128 with a configuration-read error. The corrected adapter let
all prior initialization failures proceed. One remaining exclusive-open assertion
received `Io` instead of `StoreBusy`, because the lock-file content read preceded
nonblocking lock acquisition under Windows mandatory locking. The correction
validates the empty regular file through metadata, acquires the lock, and checks
the held handle without a separate content read. Only a genuine would-block
result maps to `StoreBusy`; other locking I/O errors remain `Io`. The
[lock follow-up](evidence/core-01/ci-windows-lock.txt) retains the observation and
targeted validation. The existing contention test still requires `StoreBusy`
and now also verifies reopening after release and rejection of a nonempty lock.
It passed on Linux; formatting, Linux all-target Clippy and Windows-target
all-target Clippy passed as well. These are targeted follow-up results, with
native Windows runtime confirmation still required.

A new hosted run is required after the lock correction. Check the exact current
commit's Actions/checks and [PR #1](https://github.com/NYGsatoshi/GPGsignSystem/pull/1)
for its outcome; the earlier failed Windows jobs remain failure evidence.
Both workflows verify that checkout matches the immutable event revision and
this repository's SHA-256 storage format. The product's v1 execution format
remains SHA-1.

## Review corrections before the final gate

Review exposed Serde's alternate representations for records and string enums,
unknown members on unit variants, omitted required-null fields and missing
endpoint/transport checks. Strict visitors and semantic validation now reject
those forms, with regression coverage and unchanged independent positive vectors.

Git review found that normal ref enumeration can hide malformed or dangling
symbolic refs. Raw loose/packed-ref checks now reject them. Wrong-OID object
contents are rejected after recomputing identity. Filesystem traversal counts
empty directories, and an already-busy managed-store operation returns a bounded
busy error rather than waiting indefinitely.

The first dependency-policy run rejected unversioned workspace path dependencies;
exact workspace versions fixed the declarations without weakening policy. The
final whitespace gate also followed correction of trailing empty lines. These
earlier failures are not represented as passing runs.

## Remaining qualification and implementation gates

- The library reads objects already in a controlled managed store. It does not
  enroll or fetch arbitrary local repositories or remote endpoints. There is no
  cross-store ingestion, destination update or publication command.
- Windows owner/DACL admission, enforced storage quotas and production endpoint
  identity admission remain CORE-01 gates. Reparse-point checks and bounded
  traversal do not substitute for those guarantees.
- Synchronous filesystem operations have no physical-I/O hard deadline. The local
  one-shot CLI is not a hostile-filesystem sandbox; metadata/open races are not a
  production configuration admission mechanism.
- No Rust persistence actor, daemon/watch loop, automatic/manual approval actor,
  authenticated IPC, Avalonia client, Pinentry flow or live signature verifier is
  delivered in this increment.
- No packaging/startup installation, hardware signing device, real credential
  helper, live remote publication or power-loss recovery is qualified.
- Private keys remain outside the application model. No secret-memory erasure or
  real signing guarantee follows merely from choosing Rust.

The [implementation guide](core-01.md) maps these supporting checks to the
baseline requirements without promoting any complete AT/ST acceptance case.
