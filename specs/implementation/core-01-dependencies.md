# CORE-01 dependency admission

Reviewed 2026-12-03 for the Rust foundation. This is a scoped engineering review,
not a guarantee that a library or platform contains no vulnerability. The
executed checker result and advisory database revision are recorded in the
[validation evidence](core-01-validation.md).

## Direct runtime and test dependencies

| Crate | Exact version | Purpose |
|---|---|---|
| serde | 1.0.229 | DTO serialization with additional strict wire visitors |
| serde_json | 1.0.157 | JSON value/token decoding after bounded preflight |
| sha2 | 0.11.3 | Established SHA-256 implementation for document/executable identity |
| base64 | 0.23.1 | Exact raw metadata encoding with canonical round-trip validation |
| tokio | 1.54.1 | Bounded concurrent subprocess I/O, deadlines and capacity control |
| process-wrap | 11.0.0 | Unix process groups and Windows Job Objects; no first-party unsafe bindings |
| rustix | 1.1.6 | Safe Unix effective-user identity for managed-store owner checks |
| tempfile | 3.27.0 | Private synthetic test stores and unique internal snapshot pin names |

Versions, upstream repositories, licenses and published archive checksums were
read from the official crates.io API. The actual transitive versions and checksums
are committed in [Cargo.lock](../../Cargo.lock). Runtime packages are not selected
through a git URL or an unknown registry. Workspace path dependencies also carry
the exact workspace package version. Unused candidate libraries are not admitted.

First-party crates forbid unsafe Rust. The process wrapper and OS dependencies
necessarily have a different implementation boundary. Review of the pinned
process-wrap source confirmed Windows suspended creation followed by Job Object
assignment/resume; the first-party cancellation guard owns the wrapped child so
Unix cancellation targets its process group. Behavior still requires direct tests
on the supported OS and is not inferred solely from those source descriptions.

## serde_json security update, 2026-12-08 (JST)

The post-merge dependency check for PR #26 rejected the previously pinned
`serde_json` 1.0.154 after retrieving two upstream advisories:
[RUSTSEC-2026-0649](https://github.com/RustSec/advisory-db/blob/main/crates/serde_json/RUSTSEC-2026-0649.md)
and [RUSTSEC-2026-0650](https://github.com/RustSec/advisory-db/blob/main/crates/serde_json/RUSTSEC-2026-0650.md).
They describe invalid JSON accepted through `RawValue` deserialization and
excessive recursion while parsing crafted nested values. Both advisories mark
1.0.157 as patched; the [upstream release](https://github.com/serde-rs/json/releases/tag/v1.0.157)
records both fixes.

The workspace pins exactly 1.0.157. Its published archive checksum is
`debc07d7854b58dfc9e9b75c1ed833dbc8fa7e5a1458fc0c7e33d217567eb9cc`,
read from the official crates.io index. The upstream runtime dependency
requirements, optional feature definitions, MIT/Apache-2.0 licensing and Rust
1.71 minimum are unchanged. No other locked package is upgraded.

The workspace does not request `raw_value` or `unbounded_depth` and has no
first-party `RawValue` deserialization path. Its strict JSON parser retains
the existing document/depth limits. These observations are not an advisory
exception or a proof that every future caller is unaffected: the patched
dependency is required, with the full locked Windows/Ubuntu runtime,
interoperability and dependency-policy gates. Historical admission snapshots
remain evidence of their original revisions and are not rewritten.

## Automated policy

[deny.toml](../../deny.toml) enables advisory, unmaintained/unsound, license,
source and dependency-ban checks. It has no advisory ignore entries. Wildcard
dependencies and unrecognized registry/git sources are denied. The license
allowlist covers the actual selected license expressions in this graph.

Multiple crate versions are reported as warnings for review. The current graph
contains syn 2.x through Windows bindings and syn 3.x through current derive
macros. These are distinct upstream macro dependency requirements, not an
ignored security advisory; no transitive version is forcibly replaced to hide
the diagnostic. A future graph change requires another review.

The CI checker is cargo-deny 0.22.2. Its Linux binary is downloaded only from
the fixed upstream release and verified before use against archive SHA-256
`9f831cfb5d03a5093c0810091a7bd3b5e4724a1288cbe5718d8ce8cef2590adf`.
The installer extracts one regular executable to a temporary tool directory;
it does not unpack arbitrary archive paths. Rustup separately verifies the
official pinned Rust toolchain distribution.

For a local Windows or Linux source installation of the same checker, use
`cargo install cargo-deny --version 0.22.2 --locked` before running the audit
command. The checksum-pinned Linux installer is an alternative for CI, not a
requirement to install a Linux binary on Windows.

The read-only CI jobs use no signing secret or production credential. Build
scripts/procedural macros still execute as part of compilation; dependency
pinning and isolated CI do not remove that supply-chain boundary. Artifact
signing and a release approval process are not introduced by this change.

## Primary references

- [crates.io API](https://crates.io/data-access)
- [Cargo lockfile](https://doc.rust-lang.org/cargo/guide/cargo-toml-vs-cargo-lock.html)
- [process-wrap](https://github.com/watchexec/process-wrap)
- [cargo-deny configuration](https://embarkstudios.github.io/cargo-deny/checks/cfg.html)
- [cargo-deny 0.22.2](https://github.com/EmbarkStudios/cargo-deny/releases/tag/0.22.2)
