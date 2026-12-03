# AUTH-01 validation record — 2026-12-03

Status: **PASS for the local offline document-validation scope below.** AUTH-01
remains in progress; no complete C-01 or AT/ST product acceptance case is claimed.

## Revision and evidence binding

This increment starts from CORE-03 commit
[`f530231`](https://github.com/NYGsatoshi/GPGsignSystem/tree/f53023111329412004c4ba360eafddd23fc84824c239dc56a238233ca4ec60a0)
on `AgentFeature/auth-01-configuration-policy`, stacked on
`AgentFeature/core-03-durable-control`. The
[artifact manifest](evidence/auth-01/artifact-manifest.json) records the byte
length and SHA-256 of every tracked payload except itself and this record.
The Git commit containing the record binds the complete tree; publication
compares the remote tree with the staged local tree before creating the branch.
Earlier manifests remain historical evidence for their own increments.

The [captured local commands](evidence/auth-01/local-checks.txt) include named
test cases, the initial CLI-check failure and its corrected follow-up. Terminal
color and terminal-formatting trailing whitespace are removed from the log.
The [environment](evidence/auth-01/environment.json) and
[dependency inventory](evidence/auth-01/admitted-packages.json) record observed
tool identities, graph counts and selected external features.

All new fixtures contain synthetic endpoint, identity and revision data.
No personal key, passphrase, GPG signing, live activation, approved job,
authenticated IPC or product Git publication is exercised.

## Observed local environment

| Component | Observed value |
|---|---|
| Host | Linux x86_64, kernel 6.18.64, glibc 2.41 |
| Rust | 1.100.1, commit 20ddd0171, 2026-11-25 |
| Cargo | 1.100.1, commit 3acc79c0c, 2026-11-05 |
| Native C compiler | GCC 14.2.0, Debian 14.2.0-19 |
| Application SQLite | Existing bundled 3.54.1, unchanged admitted source |
| Python / Unicode / reference SQLite | 3.12.16 / 15.0.0 / 3.53.1 |
| Git / Node | 2.56.1 / v24.22.3 |
| cargo-deny | Existing checksum-pinned 0.22.2 |
| RustSec database | `181bf75f2fc981102dbe7e47bd398bf2048cb57d` |
| Locked graph | 6 first-party packages, 77 unchanged external packages |

The local wrapper sets only task-specific Rustup/Cargo locations and executable
PATH. It does not supply custom compiler flags or skip acceptance checks.
External lock entries and selected features match the prior CORE-03 graph.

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
python crates/gpgsign-config/tests/fixtures/generate_config_vectors.py --check
python tools/generate_casefold.py --check
python tools/check_rust_configuration.py
cargo run --locked -p gpgsign-config --example stage_documents
cargo run --locked -p gpgsign-state --example durable_pause
cargo build --release --workspace --locked
cargo deny --locked check advisories bans licenses sources
git diff --check
```

| Gate | Observed local result |
|---|---:|
| Formatting and all-target Clippy, warnings denied | Passed |
| Debug and release workspace builds | Passed |
| New configuration unit cases | **5 passed** |
| New independent configuration/policy integration cases | **28 passed** |
| CLI integration cases | **10 passed**, including 4 new cases |
| Total active Rust unit/integration cases | **163 passed, 0 failed** |
| Compile-fail documentation cases | **3 passed** |
| Python contract cases | **105 passed**, including 17 new semantic regressions |
| Independent Node vectors | **9 passed** |
| Existing CLI interoperability | 9 vectors, 3 plans, 16 rejections, 4 boundary cases passed |
| Configuration/policy reference corpus | 10 configuration, 11 policy, 48 rejection vectors passed |
| New actual CLI interoperability | 10 configuration, 11 policy, 48 configuration rejections, 9 policy rejections, 9 strict-JSON cases, 3 bounded-input checks passed |
| Unicode generator and compiled lookup | 1,530 mappings; all **1,112,064 valid scalars** checked |
| Existing pause vectors and synthetic durable example | Passed |
| New synthetic document example | Published configuration/policy digests matched |
| Advisory, ban, license and source policy | All four passed |
| Schema, relative-link and whitespace checks | Passed |

The unchanged Git-process harness retains one intentionally ignored helper
entry invoked by parent tests in isolated children. It is not counted as a
standalone success. This increment adds no ignored or platform-specific Rust
tests. The earlier state selection differs by five cases across platforms, so
the Windows inventory is 158 active unit/integration cases plus 3 documentation
cases. Inventory is separate from hosted execution evidence.

The existing reviewed syn 2.x/3.x duplicate dependency warning remains. No
advisory, lint, license, source or test exception was added. Accepted JSON
schemas, Phase 0 canonical fixtures/digests and SQL migration bytes remain
unchanged.

## Coverage and corrections

Tests compare actual Rust canonical bytes and typed digests with independently
generated Python/hashlib expectations. The generator's `--check` mode never
rewrites its committed fixture. Positive cases cover defaults, equivalent
durations, normalized URLs/fingerprints/refs, preserved local spelling and
inheritance, array order, all admitted mode/gate pairs and resource boundaries.

Rejection coverage includes malformed strict JSON, unknown/omitted properties,
array/tagged-enum substitutes, future capabilities, weakened hard denials,
profile reference and author requirements, every resource ceiling/floor,
inconsistent global/repository budgets, invalid refs, ambiguous rules,
protected namespaces, collisions and cycles. The policy suite enumerates the
mode/gate Cartesian product and tests enrollment/scope claims, all required
fields, exact UUIDs and ordered unique scope revisions.

Both constructors reject input over 1 MiB before parsing. A separately measured
normalization case has 1,047,689 raw bytes and expands to 1,048,773 canonical
bytes; Rust and the corrected reference refuse it. Error/debug and CLI tests
check that input markers and paths are not echoed. Success summaries explicitly
retain false authorization, enrollment/key/endpoint verification and activation
flags as appropriate.

Review corrected reference gaps in empty-repository/global budgets, effective
repository totals, default/override primary and subkey fingerprints, selected
author profiles, complete aliases including endpoint credential references,
ASCII controls, full UUID matches, strict policy scalars, protected-name case
folding and normalized output limits. These corrections have focused regression
tests; the implementation did not copy accidental regex `$` newline acceptance.

Independent review found no blocking Rust issue within this admitted offline
scope. The review did not claim a complete product security assessment or verify
live endpoint, key, enrollment or OS-service behavior.

## Integration follow-up

A preliminary local build caught a missing source delimiter, fixed before the
integrated run. Scoped lint feedback was also resolved before the final gates.

The first integrated run passed the Rust and reference gates but stopped at the
new CLI checker. Its negative gate mutations used the first corpus policy,
which was `Automatic`; changing an automatic gate to `automatic` was not an
invalid mutation. The independent oracle correctly rejected the test premise.
The checker now uses the frozen `ManualApproval` fixture for these negatives.
The failed CLI check and all remaining gates were rerun and passed; previously
passed unchanged gates were retained. The captured log preserves both attempts.
No product validator or expected rejection was weakened to pass the check.

## Native hosted validation and remaining gates

This committed record captures local validation before publication. The
increment's pull request records the exact final head, native Linux/Windows
push and pull-request run links, merge-preview SHA and observed counts after
those checks complete. Hosted jobs validate the immutable event revision and
run the full workspace, both independent oracles, the actual CLI checks,
synthetic examples, debug/release builds and dependency policy.

Exact-byte checks compare the committed blob, checked-out bytes and simulated
Windows `core.autocrlf=true` output for the SQL migration, pause/configuration
fixtures, generated Unicode source and vendored data/license/provenance. LF
attributes preserve these artifacts; validators do not silently normalize
changed input bytes to make a checksum pass.

Restricted YAML, physical endpoint/file identity, registered key availability,
trusted policy derivation, explicit enrollment, transactional activation,
approval persistence, authenticated IPC, signing, publication, monitoring,
Windows storage admission and service/desktop installation remain unqualified
or unimplemented. Fixed document bounds and semantic budget checks do not
constitute OS quotas, trusted time, independent DCO consent or live authority.
