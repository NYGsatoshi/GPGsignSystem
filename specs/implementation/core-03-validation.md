# CORE-03 validation record — 2026-12-03

Status: **PASS for the local durable-control scope below.** CORE-03 remains in
progress. No complete AT/ST product acceptance case is claimed.

## Revision and evidence binding

This increment starts from the Rust foundation commit
[`4082133`](https://github.com/NYGsatoshi/GPGsignSystem/tree/4082133ddef60a0dc52cff3ef53f65e791e53205e224ea5040c94988a22cfeaa).
It is developed on `AgentFeature/core-03-durable-control`, stacked on the
unmerged foundation branch. The [artifact manifest](evidence/core-03/artifact-manifest.json)
records the SHA-256 and byte length of each tracked payload except itself and
this record. The Git commit containing this record binds the published tree;
the remote tree is checked against the staged local tree before publication.
The historical CORE-01 manifest remains evidence for its original increment,
not the added persistence code or dependency changes.

The [local command output](evidence/core-03/local-checks.txt) records the
integrated run, named cases and dependency checker output. Terminal color and
trailing terminal-formatting whitespace are removed from the captured text.
The [environment](evidence/core-03/environment.json) and
[dependency inventory](evidence/core-03/admitted-packages.json) retain the
observed tool/build/source identities.

All tests use disposable directories, synthetic actor IDs and local SQLite
files. No personal signing key, passphrase, real GPG signing, production
credential or remote Git publication is exercised.

## Observed local environment

| Component | Observed value |
|---|---|
| Host | Linux x86_64, kernel 6.18.64, glibc 2.41 |
| Rust | 1.100.1, commit 20ddd0171, 2026-11-25 |
| Cargo | 1.100.1, commit 3acc79c0c, 2026-11-05 |
| Native C compiler | GCC 14.2.0, Debian 14.2.0-19 |
| Application SQLite | Bundled 3.54.1, exact reviewed source ID |
| Python / reference SQLite | 3.12.16 / 3.53.1 |
| Git / Node | 2.56.1 / v24.22.3 |
| cargo-deny | 0.22.2, existing checksum-pinned checker |
| RustSec database revision | `95ffa3a6ea9f8b8b614bc6c85eff2937f9cc758b` |
| Locked graph | 5 first-party packages, 77 external packages |

Rustup/Cargo use task-specific tool/cache directories. The local wrapper sets
only their locations and executable PATH, without custom compiler flags or
skipped checks. The application SQLite is built from C through the locked
sys crate; Python's separate SQLite runtime is reported independently.

## Executed local gates

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --workspace --locked
cargo test --workspace --all-targets --locked
cargo test --workspace --doc --locked
python tools/check_contracts.py
python tools/check_rust_contracts.py
python crates/gpgsign-state/tests/fixtures/generate_pause_vectors.py --check
cargo run --locked -p gpgsign-state --example durable_pause
cargo build --release --workspace --locked
cargo deny --locked check advisories bans licenses sources
git diff --check
```

| Gate | Observed local result |
|---|---:|
| Formatting and all-target Clippy with warnings denied | Passed |
| Debug and release workspace builds | Passed |
| Existing Rust domain/contract/Git/CLI cases | 90 passed |
| State unit fault-injection cases | 2 passed |
| State integration cases | 34 passed |
| Total active Rust unit/integration cases | **126 passed, 0 failed** |
| Compile-fail documentation cases | **3 passed** |
| Python reference cases | **88 passed** |
| Independent Node vectors | **9 passed** |
| Existing Rust CLI interoperability | 9 vectors, 3 plans, 16 rejection inputs and 4 boundary cases passed |
| New Python-oracle pause vectors and IPC-schema checks | **2 chained vectors passed** |
| Disposable durable-pause example | SQLite 3.54.1; revision 1; audit sequence 1; retry and reopen verified |
| Advisory, ban, license and source policy | All four categories passed |
| Schema, relative-link and whitespace checks | Passed |

The unchanged Git process harness reports one intentionally ignored fixture
entry. Parent tests invoke that entry in isolated child processes; it is not
counted as a successful standalone test. The state crate introduces no ignored
tests. Six of its integration cases are Unix-only, and one different case is
Windows-only. The current Windows selection therefore contains 29 state
integration cases and 121 total active workspace cases. Those are inventory
counts, not a claim of Windows execution before the hosted checks finish.

The checker retains the reviewed syn 2.x/3.x duplicate warning. No advisory,
source, license, lint or test was disabled to pass this increment. The accepted
SQL migration and dependency policy are unchanged.

## What the new tests establish

Fresh-state, reopen and actual separate-process tests exercise initialization,
persistent paused control, writer contention and lock release. Receipt tests
exercise exact retry before stale CAS, the original timestamp/result after
later revisions and restart, actor isolation, conflicting bodies and failed
CAS without consuming an operation key.

The independent Python oracle uses the existing canonicalizer and hashlib,
without invoking Rust. Its two chained events include Unicode, combining
characters and escaped control characters. Synthetic transport envelopes are
validated against the accepted IPC schema. Rust compares the stored semantic
response, request digest, payload and chain hashes with frozen exact bytes.
The `--check` command compares the committed fixture without rewriting it.

Offline fixtures test unknown/newer/partial state, changed schema and seed
data, invalid migration metadata, noncanonical or mismatched receipts, modified
audit payloads and forged control projections. Checkpoint tests demonstrate
both rejection of an older snapshot with a later trusted anchor and acceptance
of that internally consistent snapshot without an independent anchor.

Unix fixtures cover symlinks, private modes, missing/rotated lock identity,
hardlinked database/lock files and unsafe live sidecar permissions. Portable
cases cover unexpected files/sidecars, nonempty locks, bounded diagnostics and
input scalar limits. The Windows junction case is selected only on Windows.

Two internal tests inject failures without exposing SQL through the public API:

1. Failure at the final audit insertion proves that earlier control and receipt
   writes roll back together.
2. A deferred temporary foreign-key violation lets the writes reach COMMIT,
   then forces commit failure. The handle blocks every subsequent state read or
   mutation until drop and verified reopen, which establishes the original
   revision with no accepted receipt/event.

These deterministic failures exercise software branches. They do not simulate
physical power loss, storage-controller failure or ambiguous I/O completion.

## Development review and corrections

Independent read-only review found the bundled SQLite C API's default extension
loading capability. The admitted feature now supplies the safe disable call on
every connection, and a constant SQL denial probe complements it. No extension
loading API is exposed and no first-party unsafe code was introduced.

Review also led to explicit rollback, handle blocking after commit/rollback
failure, a main-file logical page cap after admission, named lock-file presence
checks and Unix held-versus-named inode checks. Tests and documentation preserve
the distinction between these guards and full operating-system qualification.

During development, Rust compilation rejected unsigned SQLite parameter types;
checked conversions to signed SQL integers corrected the binding. Initial
integration fixtures used default Unix 0755 temporary roots and were correctly
rejected by private-root admission. The fixtures now explicitly request 0700;
production permission checks were preserved. The integrated successful run
recorded above includes all final regression additions.

## Hosted validation

The [Rust workflow](../../.github/workflows/rust.yml) runs native Ubuntu and
Windows formatting, Clippy, debug/release builds, runtime/documentation tests,
CLI interoperability, the independent pause-vector gate and the disposable
example. Its dependency job checks the locked graph. The separate
[reference workflow](../../.github/workflows/contracts.yml) runs Python/Node
contract checks on both operating systems.

Both workflows verify the immutable event revision and the repository's SHA-256
storage format. This repository format does not change the product's v1 SHA-1
Git execution boundary. The new draft PR targets the existing foundation
branch so the persistence diff can be reviewed separately while PR #1 is open.

This record is prepared from local execution before publishing its commit.
Hosted outcomes must be read from the exact current commit's Actions and the
increment's PR; that PR records final native results and run links after they
complete. Linux execution is not treated as Windows runtime evidence, and a
Windows Rust standard library alone does not qualify the bundled C build.

The [first hosted Rust run](https://github.com/NYGsatoshi/GPGsignSystem/actions/runs/47075583491)
passed Ubuntu and dependency policy. Windows passed formatting, Clippy and the
debug build, then both state unit tests failed at initial creation with
`SchemaMismatch`; the downstream state integration, documentation, vector,
example and release steps did not run. The
[reference run](https://github.com/NYGsatoshi/GPGsignSystem/actions/runs/47075583653)
passed 88 Python tests and 9 Node vectors on each OS. Those reference runtimes
use their own SQLite builds (Ubuntu 3.46.1, Windows 3.49.1); they do not qualify
the application's bundled runtime.

The failure matched the exact migration-byte check before filesystem work.
Actual Git checkout filtering with `core.autocrlf=true` reproduced a 40,743-byte
LF artifact becoming 41,335 bytes with a different SHA-256. Tracked, targeted
LF attributes now cover the accepted migration and newline-bearing frozen
pause vectors. A new pre-build gate compares working bytes, committed blobs
and Windows-style filtering, then checks the original approved migration hash.
The runtime pin and accepted migration were kept unchanged. The
[line-ending follow-up](evidence/core-03/ci-windows-line-endings.txt) records the
failure, reproduction and targeted local checks. Native Windows rerun results
belong to the exact updated commit's checks and PR; the original failed job is
not counted as passing.

## Remaining qualification and implementation gates

The tested surface is private SQLite lifecycle, the accepted schema, persistent
paused/unconfigured state, atomic pause receipts, CAS/idempotency, audit
cross-validation, external checkpoint comparison and explicit refusal of
unsupported or damaged state.

This does not qualify an installed daemon, live IPC authentication, human
approval, arbitrary-source ingestion, GnuPG, publication, Windows DACL/local
volume admission, physical disk quotas, power-loss recovery or cross-store
backup. The [implementation guide](core-03.md) records the remaining work.
