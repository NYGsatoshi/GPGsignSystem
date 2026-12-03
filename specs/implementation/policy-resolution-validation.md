# Policy resolution validation — 2026-12-03

Status: **PASS for the deterministic offline derivation scope below.** AUTH-01
remains in progress; no complete C-01 or AT/ST product acceptance case is claimed.

## Revision and evidence binding

This second AUTH-01 increment starts from configuration-validation commit
[`6159f394`](https://github.com/NYGsatoshi/GPGsignSystem/tree/6159f394b9e714cf1be22201d8cd75a503b4642119e4e83f5d05e9f48255f983)
on `AgentFeature/auth-01-policy-resolution`, stacked on
`AgentFeature/auth-01-configuration-policy`.
The [artifact manifest](evidence/policy-resolution/artifact-manifest.json)
records the byte length and SHA-256 of every tracked payload except itself and
this record. The containing Git commit binds the complete tree; publication
compares the remote tree with the staged local tree before creating the branch.
Earlier manifests remain historical evidence for their own increments.

The [captured integrated commands](evidence/policy-resolution/local-checks.txt)
include named tests and the results of all 19 sequential gates. Terminal color
and terminal-formatting trailing whitespace are removed from the log. The
[environment](evidence/policy-resolution/environment.json) and
[dependency inventory](evidence/policy-resolution/admitted-packages.json)
record observed tool identities, locked graph counts and selected external
features. Preparation-stage failures are disclosed separately below; they were
not part of this captured final integrated run.

All new fixtures use synthetic endpoint, profile and revision data. Neither
the resolver nor its tests accesses a personal signing key, requests a
passphrase, performs GPG signing, activates configuration, approves a real job
or publishes product commits to a configured Git destination.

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
PATH. It supplies no custom compiler flags or skipped acceptance checks. Every
Cargo.lock package entry and all selected external features match the base
commit. No dependency, feature, license or advisory exception is introduced.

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
python crates/gpgsign-config/tests/fixtures/generate_policy_resolution_vectors.py --check
python tools/check_rust_policy_resolution.py
cargo run --locked -p gpgsign-config --example resolve_policy
cargo run --locked -p gpgsign-state --example durable_pause
cargo build --release --workspace --locked
cargo deny --locked check advisories bans licenses sources
git diff --check
```

| Gate | Observed local result |
|---|---:|
| Formatting and all-target Clippy, warnings denied | Passed |
| Debug and release workspace builds | Passed |
| New Rust resolution integration cases | **20 passed** |
| CLI integration cases | **13 passed**, including 3 new cases |
| Total active Rust unit/integration cases | **186 passed, 0 failed** |
| Compile-fail documentation cases | **3 passed** |
| Python contract cases | **123 passed**, including 18 new resolver cases |
| Independent Node vectors | **9 passed** |
| New independently generated resolution corpus | **27 accepted, 25 rejected** contexts and 2 example inputs reproduced |
| New actual CLI interoperability | 27 derivations, 25 semantic rejections, 9 strict-JSON cases and 2 operand-size checks passed |
| Existing CLI interoperability | 9 vectors, 3 plans, 16 rejections and 4 canonical boundary cases passed |
| Existing configuration/policy reference corpus | 10 configuration, 11 policy and 48 rejection vectors passed |
| Existing configuration CLI interoperability | 10 configurations, 11 policies, 48 configuration rejections, 9 policy rejections, 9 strict-JSON cases and 3 bounded-input checks passed |
| Unicode generator and compiled lookup | 1,530 mappings; all **1,112,064 valid scalars** checked |
| Existing pause vectors and disposable durable-control example | Passed |
| New synthetic resolution example | Existing published policy bytes and digest preserved |
| Advisory, ban, license and source policy | All four passed |
| Schema, relative-link and whitespace checks | Passed; 9 JSON schemas |

The new Rust cases increase the previous Linux inventory from 163 to 186. The
unchanged Git-process harness retains one intentionally ignored helper entry
invoked by parent tests in isolated children; it is not counted as a standalone
success. This increment adds no ignored or platform-specific Rust tests. The
earlier state selection differs by five cases across platforms, so the Windows
inventory is 181 active unit/integration cases plus 3 documentation cases.
Inventory is separate from the hosted execution evidence recorded by the PR.

The existing reviewed syn 2.x/3.x duplicate dependency warning remains. The
accepted configuration, policy and persistence schemas, prior canonical
fixtures/digests, Unicode data and SQL migration bytes are unchanged. This
increment adds a separate resolution-context schema, not a storage migration
or a new digest domain.

## Coverage and review conclusions

The Python oracle is independent of the Rust implementation. Rust integration
tests and the real CLI compare complete derived policy bytes and digests with
its expectations. The generator's `--check` mode checks the committed corpus
and both example inputs without rewriting them. The simplest pair resolves to
the previously published effective-policy fixture exactly, including digest
`sha256:be9882c3522d2af4b95ad4685c3b687e1793cd7ba14d4e9ac5b26924c9b0c269`.

Coverage includes global, repository, matching pattern and binding precedence;
all supported modes and final mandatory-manual gates; the disabled repository
floor; ordinary global-mode inheritance; binding lifecycle states; and required
automatic-scope claims. Tests recheck selected keys/subkeys, profile snapshots,
known-author constraints, complete normalized scope/endpoint values and ordered
unique scope revisions. Strict shape, redacted errors/debug output, both input
limits and route/profile/configuration drift have explicit rejection cases.

Concrete ref substitution is revalidated after capturing a nonempty suffix.
Tests preserve case and Unicode and include a valid `Agent*` / `fix/*` template
whose `.foo` capture would produce an invalid destination. A context cannot
choose a different matching pattern or bypass the configured destination.

Independent review preserved the accepted distinction between stable endpoint
identity and role-specific access revisions. A single resource can use separate
read/write credential references and access revision IDs. Reusing the same
access revision requires the identical full snapshot. Inconsistent stable
identity, ownership and cross-kind revision reuse are rejected within one
context. Unknown physical URL aliases remain outside the offline profile.

The output retains the complete context and configuration digest because the
existing policy digest binds revision IDs and settings, not every registration
or profile field. A regression explicitly demonstrates the stateless boundary:
historical reuse of a UUID with changed content cannot be authenticated across
separate resolutions. Validated claims, DCO selection and an enrolled flag do
not establish registry provenance, human consent or live authority.

Independent production and contract reviews found no blocking discrepancy in
this admitted scope. They did not constitute a complete product security
assessment or qualify a live key, endpoint, daemon or operating-system service.

## Preparation-stage corrections

The first scoped `cargo check -p gpgsign-config --locked` failed with three
E0521 diagnostics: borrowed revision identifiers and snapshot values escaped a
map-inserting closure. Replacing that closure with an explicit-lifetime helper
fixed the implementation; the identical check then passed. No revision
consistency check was removed or relaxed.

The test corpus generator initially retained mutable references across scenario
construction. Deep-copying each stored fixture corrected that test-generation
defect. Scoped test Clippy also required `expect_err` in place of an
`.err().expect()` expression. These preparation fixes preceded the final frozen
fixtures and integrated run and did not change production acceptance rules.

A preliminary actual-CLI comparison failed while CLI build and fixture
preparation were still in progress. After an explicit CLI build, the comparison
passed without a production-code change between those two checks. A definite
cause was not established for that preliminary comparison; the final captured
runner executes the workspace build before all interoperability checks and
passes with the frozen fixtures. Preparation diagnostics were observed in the
tool transcripts but were not saved as local log files. The committed log
contains the complete final integrated run, in which every gate passed.

## Native hosted validation and remaining gates

This committed record captures local validation before publication. The PR
records the final head/tree, native Linux/Windows push and pull-request run
links, merge-preview SHA and observed counts after hosted checks finish. Hosted
jobs validate the exact immutable event revision and run both independent
oracles, actual CLI checks, synthetic examples, debug/release builds and
dependency policy.

The hosted exact-byte check covers ten artifacts: the SQL migration, pause and
configuration fixtures, three new resolution fixtures, generated Unicode Rust
source and vendored data/license/provenance. It compares committed bytes,
checkout bytes and simulated Windows `core.autocrlf=true` output. Existing LF
attributes already cover the new JSON fixtures; no validator normalizes altered
bytes to make a checksum pass.

Trusted endpoint/key/profile registration, historical revision immutability,
explicit enrollment, durable manual-range holds, transactional configuration
activation, approval persistence, authenticated IPC, monitoring, signing and
publication remain future work. The
[activation prerequisites](activation-prerequisites.md) specify the proposed
storage-v2 admission/transaction/recovery design; they do not install a migration
or grant authority to a caller-provided context. Existing durable state remains
paused/unconfigured. Restricted YAML, Windows storage admission and desktop or
service installation are also not qualified by this increment.
