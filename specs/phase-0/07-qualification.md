# Phase 0 / 07 — Toolchain, qualification and traceability

## Q-01. Reproducible inputs and target matrix

| Component | Phase 0 choice | Evidence / qualification state |
|---|---|---|
| Rust/Cargo | Pin 1.100.1; Rust 2024; future package MSRV 1.100.1 initially | Official release verified; no Rust application is compiled in Phase 0 |
| Git | Initial runtime qualification target 2.56.1 | Local version observed; limited unsigned plumbing experiment only |
| OpenPGP provider | Initial target GnuPG 2.5.24 / Windows Gpg4win 5.1.1 | Official releases verified; not installed or tested here |
| SQLite | Deployment candidate floor 3.53.1 | Local contract tests use 3.53.1; deployment requires platform qualification |
| Contract-check Python | 3.12.x, exact observed patch in evidence | Reference runner only; not a product runtime dependency |
| Contract-check Node | 22+; exact observed version in evidence | Independent positive canonical-byte/digest checker |
| Python dependencies | Exact versions in requirements-contracts.txt | Reference-only pins, including transitive packages |
| Application dependencies | Tokio, serde, rusqlite, clap, tracing, zeroize/secrecy remain candidates | No crate is admitted or claimed vulnerability-free before CORE-01 review/lockfile |

The pinned Rust version fixes the first implementation target. A future
`Cargo.toml` must declare the same `rust-version`, and a committed application
`Cargo.lock` must bind its dependency graph. There is intentionally no empty
Cargo application or fabricated build success in this specification change.
At CORE-01, add `cargo fmt --check`, clippy, build and Rust tests to CI for the
real workspace; run advisory/license checks against its actual lockfile.

SQLite's STRICT syntax floor is 3.37.0. The reference DDL tests can run on that
syntax-compatible floor, but successful schema tests do not qualify it for
production. The WAL fixes discussed by upstream must be included in any runtime
package. Candidate version numbers are starting points for qualification, not
a statement that all future versions or OS builds are automatically supported.
The locally observed GnuPG 2.4.7 was not used to sign or validate real commits;
its presence is not a production recommendation.

## Q-02. What the current checker establishes

The reference suite checks strict wire shape and rejected inputs, independent
canonical JSON/hash vectors, bounded prefix selection and immutable metadata,
configuration/mapping consistency, SQL structural relationships and selected
transactional recovery guards. It checks relative documentation links, schema
validity, original decision/acceptance ID completeness and whitespace errors.

The Node implementation independently serializes positive vectors and computes
SHA-256. Duplicate-key and hostile-input parsing checks belong to the Python
reference suite. Agreement on fixtures does not prove a future Rust parser
correct; the exact same vectors and rejection cases must be exercised by Rust
and the Avalonia client before interoperability is claimed.

The Git 2.56.1 unsigned experiment covers message-byte preservation for no final
newline, one LF, multiple LFs and CRLF. It does not establish GPG behavior,
all author encodings, arbitrary headers, trusted process spawning or Windows
behavior. No personal key, real passphrase or live destination was used.

## Q-03. CI definition

The contract workflow runs on Linux and Windows hosted runners for relevant
pushes and pull requests. It uses read-only repository permissions, pinned
action commits, exact Python dependency versions and no signing secrets. Every
job runs the complete contract checker; unsupported prerequisites fail the job
rather than silently marking tests skipped/passed. Python SQLite versions are
printed, and only the schema/constraint contract is asserted.

This specification repository itself uses SHA-256 Git objects. The checkout
step explicitly selects that initialization format and checks HEAD against the
immutable workflow event OID. This CI repository setting does not extend the
signing product's v1 SHA-1-only capability. The initial checkout failure and
its narrow correction are recorded in the [CI evidence](evidence/ci-checkout.md).

Hosted contract CI is separate from future product CI. It cannot satisfy the
Windows daemon, Pinentry, credential-helper, IPC ACL, process-group termination,
disk quota or crash qualification gates. Release signing must use an authorized
release process external to this secret-free workflow.

## Q-04. Requirement traceability

All DP-01–DP-12 and INV-01–INV-10 remain mandatory. All AT-01–AT-30 and
ST-01–ST-18 remain **not qualified as product behavior** until the corresponding
runtime exists and evidence is recorded. The mappings below identify supporting
contract evidence without promoting partial tests to full product PASS.

| Contract / evidence | Baseline requirements it supports | Remaining gate |
|---|---|---|
| Domain types and isolated ports | DP-01–DP-05, DP-10–DP-12 | Rust implementation / transport/platform integration |
| Plan and digest schema/vectors | INV-02, INV-05, INV-09; AT-08, AT-11, AT-26; ST-02, ST-08, ST-12 | Live authorization, expiry and actor verification |
| Transform/verification/publication records | INV-01–INV-04, INV-07, INV-09; AT-02–AT-07; ST-07, ST-14, ST-16 | Real Git object graph and cryptographic signatures |
| Git command/lease contract | INV-06, INV-08, INV-10; AT-12–AT-15, AT-20, AT-24, AT-27–AT-29; ST-01, ST-03, ST-09, ST-10 | Real race, transport, sandbox, large-repository tests |
| Config schema/reference validator | AT-01, AT-09, AT-10, AT-19, AT-25; ST-03, ST-08 | Runtime enrollment, policy resolver and dispatch race |
| IPC shape/framing tests | AT-08, AT-21, AT-22, AT-30; ST-04, ST-05, ST-12, ST-15 | OS peers/ACLs, reconnect, human/agent separation, actual client |
| SQLite constraints/transaction tests | AT-16–AT-18, AT-22, AT-23, AT-29; ST-11, ST-15, ST-17 | External side-effect crashes, power loss, backup and object closure |
| Explicit DCO transformation | AT-21; ST-12 | Actual attestor consent and per-repository contributor policy |
| Provider/CI disabled capability guard | ST-13, AT-14 | Trusted CI and provider adapters; separate validation publication |
| Key custody / Rust lifetime contract | DP-03, DP-11; AT-15; ST-05, ST-06 | Real provider/error/cancellation and secret-buffer review |
| Quotas, deadlines, bounded parsing | DP-12; AT-19, AT-24; ST-18 | Enforced OS resource budgets under adversarial input |

## Q-05. Ordered implementation handoff

1. **CORE-01:** Create the Rust workspace with typed parsing and canonicalization,
   port these vectors/negative cases, implement isolated Git read operations,
   bind real endpoint identities, and freeze admission/transport policy.
2. **CORE-03:** Implement durable state and single-instance ownership against the
   SQL contract; add deliberate filesystem/process faults and pin recovery.
3. **CORE-02:** Integrate trusted external signing using temporary test keyrings;
   verify bytes, parent graph, key identity and renewal reuse.
4. **AUTH-01/PUB-01:** Implement live approvals, serialized dispatch, pause races,
   actual leases and reconciliation. Qualify source/destination separation.
5. **UX-01:** Implement Windows IPC, user-session startup and Avalonia review UI;
   qualify local peer isolation, complete diff display and Pinentry behavior.

CORE-01 and CORE-03 may progress in parallel where ports are stable. Publication
remains disabled until all its prerequisite gates pass. Hardware devices,
SSH/X.509, merge DAGs, approved history rewriting, provider/CI adapters, Linux
and macOS product support retain their later milestones. Phase 0 does not need
another owner choice to begin these already approved work packages.

## Sources checked for this baseline

- [Rust 1.100.1 release](https://blog.rust-lang.org/2026/11/27/Rust-1.100.1/)
- [Cargo rust-version](https://doc.rust-lang.org/cargo/reference/rust-version.html)
- [Git distribution](https://git-scm.com/downloads/)
- [GnuPG/Gpg4win release notices](https://www.gnupg.org/)
- [SQLite 3.53.1](https://www.sqlite.org/releaselog/3_53_1.html)
- [SQLite WAL semantics and fixes](https://www.sqlite.org/wal.html)

Sources establish upstream behavior/releases. Choices, budgets and schedules
in this specification are project decisions; performance and compatibility
claims require direct evidence on the supported deployment.
