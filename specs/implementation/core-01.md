# CORE-01 — Rust foundation implementation

Version: 0.3.0 development foundation, 2026-12-03.

The first CORE-01 increment implements immutable contract values, strict
document validation, canonical digests, a local diagnostic CLI and bounded Git
inspection in managed bare stores. CORE-01 remains in progress: arbitrary-source
ingestion, production storage admission and all operational platform gates are
not complete. This is not a working automatic signing service.

The [Phase 0 contracts](../phase-0/README.md) remain normative. See
[ADR-0003](../decisions/0003-rust-foundation.md), the
[dependency review](core-01-dependencies.md) and the
[validation record](core-01-validation.md) for scope and evidence.

## Workspace

| Crate | Responsibility | Authority it does not provide |
|---|---|---|
| [gpgsign-domain](../../crates/gpgsign-domain/) | Private validated IDs, OIDs, refs, exact bytes, fingerprints, digest roles, endpoint locators, time/revision values | Enrollment, endpoint ownership or human approval |
| [gpgsign-contracts](../../crates/gpgsign-contracts/) | Bounded strict JSON, canonical bytes/digests, immutable plan/profile/evidence/publication/transform consistency | Actual object/signature verification or dispatch permission |
| [gpgsign-git](../../crates/gpgsign-git/) | Trusted Git process profile, managed bare stores, object/range inspection and internal snapshot pins | Arbitrary-source ingestion, signing or external publication |
| [gpgsign-cli](../../crates/gpgsign-cli/) | Local canonicalization, digest and signing-plan contract diagnostics | Daemon operation, approval, signing or push |

Rust 1.100.1 and edition 2024 are pinned. All workspace packages are unpublished;
the shared lockfile fixes the actual dependency graph. First-party crates forbid
unsafe Rust, and release builds retain integer overflow checks. This does not
claim that operating-system bindings or transitive dependencies contain no unsafe
code. Private signing keys and passphrases are not application values.

## Build and use the diagnostic CLI

Install the pinned toolchain using rustup, then run from the repository root:

```sh
cargo build --workspace --locked
cargo run --locked --bin gpgsign -- --help
cargo run --locked --bin gpgsign -- validate-plan contracts/fixtures/plan-v1.json
cargo run --locked --bin gpgsign -- digest signing-plan contracts/fixtures/plan-v1.json
cargo run --locked --bin gpgsign -- canonicalize contracts/fixtures/plan-v1.json
```

`canonicalize` writes exact canonical UTF-8 bytes, without a trailing newline.
`digest` writes one domain-separated digest and a newline. It hashes contract
data; it does not by itself validate a document's schema or grant consent.
`validate-plan` adds strict plan and cross-field checks. Its JSON result explicitly
sets `authorized`, `git_objects_verified` and `signature_verified` to `false`.

Input must be a readable regular file, at most 16 MiB. Files are read with a
bounded read even if they grow after metadata inspection. The CLI accepts only
the documented argument forms; error messages contain a stable bounded code,
not the file path, raw input, identity or arbitrary argument value. Exit codes
are 0 for success, 2 for usage, 3 for contract rejection and 4 for local I/O or
size failure. The CLI is a one-shot local diagnostic tool, not a hostile-filesystem
sandbox or a production configuration loader.

## Strict wire and immutable values

An allocation-free JSON preflight checks token classes and depth before Serde
constructs the document. Parsing rejects decoded duplicate keys, non-ASCII
member names, floating/exponent/non-finite numbers, negative zero, unsafe
integers, malformed Unicode, a BOM and excessive size/depth. Canonical output
preserves string values and array order and sorts ASCII member names.

Serde derives alone do not establish the required wire format. The implementation
also rejects positional arrays for object records, tagged-object aliases for
string enums, unexpected fields on unit variants, omitted required nullable
fields and noncanonical base64. Typed wrappers distinguish a syntactically
well-formed digest from a validated document and from future authorization.

Plan validation binds the selected contiguous prefix, observed head, anchors,
source/parent order, exact author/message bytes, fixed time, DCO transform and
policy scope. Profile/evidence/publication validators check document linkage;
they deliberately do not convert caller-supplied claims into cryptographic
verification. A future trusted signer must establish those facts independently.

## Managed Git inspection

The library exposes typed operations rather than an arbitrary command runner.
The host explicitly admits an absolute Git executable outside repository control;
the engine records its SHA-256 and rechecks the bytes before each launch. This
is executable identity continuity, not proof of vendor authenticity or OS trust.

Each managed store has exact controlled configuration, empty template/hook/helper
directories and an exclusive file lock. Operations reject unexpected control
state, config changes, alternates, replace refs, shallow/promisor state,
unsupported object formats, symbolic watched refs and path indirection.
Children receive an explicit minimal environment, argument arrays and a shared
capacity limit. Output drains and deadlines use complete process-group or Windows
Job Object control rather than relying only on termination of the leader.

Implemented operations create/open a managed store, enumerate/resolve typed
heads, read commits, inspect a fixed-base linear range and retain an immutable
head using a generated private ref. Object reads check declared size, raw type
and content identity; tree/blob closure is checked within bounds. Linear-range
inspection validates the entire observed suffix even when a shorter prefix is
selected. Merges in the eligible range, missing objects, invalid headers and
excessive ranges fail explicitly. The fixed base may be a pre-existing merge;
it is not reconstructed. Submodule gitlinks remain inert tree entries.

Snapshot capture pins objects already in the same managed store. The
advertisement-bound variant additionally requires an exact previously advertised
OID at the corresponding local managed ref; a different OID or absent
advertisement is refused before creating a pin. Both variants check the
observed ref inventory and use one Git update-ref transaction to verify the
source's exact old OID and create the new absent private ref without
dereferencing symbolic refs. They check that the resulting inventory differs
only by that pin. A post-commit failure may retain the original pin for
recovery, and an uncertain process outcome is never automatically retried.
This is not authenticated remote observation, complete history validation,
or signing approval. The actual Git integration regression covers stale,
non-advertised and matching observations and preservation of prior pins.
Snapshot capture does not fetch a user's worktree, clone a remote, transfer
credentials or update a source branch. Generic HTTP/SSH/file transport is not
admitted by this increment.

The read-only `inspect_snapshot_range` operation requires the existing
snapshot handle, independently selected managed store and fixed base. It
verifies the exact private ref target before the complete bounded linear
range and tree walk, then validates the store and unchanged ref inventory.
A missing pin returns MissingRef; retargeting returns
VerificationEvidenceMismatch. It does not require the live source branch
to remain at the old observation and never substitutes its current tip.
An invalid unselected suffix still fails the same range validation.
There is no pin repair, automatic replay or ref mutation. Regressions
check preservation after source growth, missing/retargeted pin rejection,
and invalid unselected history. The handle is not persisted enrollment,
remote freshness, store identity proof or dispatch permission; the
trusted host must independently select the correct store and base.

### Resource and filesystem boundaries

The initial read engine has narrower admission limits than future general
repository support: 128 commits by default (hard maximum 256), a 1 MiB message,
2 MiB commit object, 4 MiB tree/blob object and 16 MiB cumulative inspected bytes.
Limits can be lowered. Oversized assets or histories are rejected, not truncated.
The Git process operation deadline is 60 seconds by default, stderr is bounded
to 256 KiB, and the engine limits concurrent subprocess work.

The host must supply a private trusted application directory. Unix mode/owner
and symlink checks and Windows reparse-point rejection are implemented. Windows
owner/DACL admission remains a production gate; same-user unrestricted attackers
remain outside the approved trust boundary.

Windows filesystem validation retains the canonical OS path. At the external Git
boundary, supported local drive paths are rendered in an ordinary Win32 spelling
only after checking that namespace conversion cannot change their meaning.
Ambiguous components, device/UNC namespaces and unsupported lengths are rejected.
The initial adapter caps each rendered path at 247 UTF-16 code units; it does not
qualify general long-path or network-volume operation. See the
[Git crate boundary](../../crates/gpgsign-git/README.md) and the synthetic
[Windows path probe](../../tools/probe_windows_git_paths.py). The probe contrasts
ordinary and verbatim spellings without reading personal Git configuration.

Local metadata traversal and storage
inventory limits are not an OS-enforced disk quota or a physical-I/O deadline.
No arbitrary source fetch is enabled on the strength of a periodic size check.

## Verification commands

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --workspace --locked
cargo test --workspace --all-targets --locked
cargo test --workspace --doc --locked
python -m pip install -r requirements-contracts.txt
python tools/check_contracts.py
python tools/check_rust_contracts.py
cargo build --release --workspace --locked
cargo deny --locked check advisories bans licenses sources
```

The [Rust workflow](../../.github/workflows/rust.yml) executes the build/tests
on Ubuntu and Windows, and dependency policy on Linux. The independent
[contract workflow](../../.github/workflows/contracts.yml) retains the Phase 0
Python/Node checks. Checks run against the immutable workflow event revision,
including the repository's SHA-256 object format. This setting does not extend
the signing product's v1 SHA-1 execution capability.

## Remaining work and requirement mapping

| Supporting implementation | Baseline requirement groups | Remaining acceptance |
|---|---|---|
| Strict values, documents and digests | DP-01–DP-05; INV-02/05/09; AT-08/11/26; ST-02/08/12 | Persisted approvals, actors, expiry, policy and dispatch fence |
| Controlled managed Git reads and snapshots | INV-01/06/08/10; AT-01/12/19/24; ST-01/03/09/10/18 | Registered source ingestion, quotas, production filesystem admission, full large-repository qualification |
| Verification/publication document linkage | AT-02–AT-07; ST-07/14/16 | Real OpenPGP signature and object reconstruction, actual destination lease |
| Reproducible build and dependency checks | DP-11/12; security dependency policy | Release packaging, signed distribution and supported OS qualification |

No complete AT/ST product acceptance case is promoted to PASS by this increment.
The next CORE-01 work must admit real endpoint identities and bounded source
ingestion with the missing platform/storage guards. CORE-03 can build persistence
against the stable value/document contracts in parallel. CORE-02 signing,
AUTH-01 approval, PUB-01 publication and UX-01 remain separate later gates.
