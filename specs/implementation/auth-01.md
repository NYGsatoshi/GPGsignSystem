# AUTH-01 — Offline configuration and policy documents

Version: 0.3.0 development foundation, 2026-12-03.

This first AUTH-01 increment implements strict JSON configuration validation,
normalization and effective-policy document checks in Rust. It adds three
offline CLI commands. AUTH-01 remains in progress; there is no live approval
flow, policy resolver, configuration activation or resident signing service.

This document records the first document-validation increment. The subsequent
[policy-resolution increment](policy-resolution.md) now implements derivation
over checked configuration and explicit revision snapshots. It adds no live
registration, approval or activation authority.

The [configuration contract](../phase-0/06-configuration.md),
[configuration schema](../../contracts/config.schema.json) and
[policy schema](../../contracts/policy.schema.json) remain normative.
[ADR-0005](../decisions/0005-configuration-policy.md) records the scope and
reference-check corrections. See the [validation record](auth-01-validation.md)
and [dependency/data review](auth-01-dependencies.md).

## Delivered interfaces

The [gpgsign-config crate](../../crates/gpgsign-config/) exposes two immutable
document types. Their constructors accept bytes, validate them and calculate
the appropriate domain-separated digest. Read-only `document()`,
`canonical_bytes()` and `digest()` accessors expose the result; no setter can
mutate a value while retaining its validated type or original digest.

| Interface | Result |
|---|---|
| `ValidatedConfiguration::from_json(bytes)` | Checked, normalized configuration; typed `ConfigurationDigest` |
| `ValidatedEffectivePolicy::from_json(bytes)` | Checked complete policy document; typed `PolicyDigest` |
| `ConfigError::code()` | Stable category without caller-supplied document contents |

No constructor reads a file, opens a database, resolves a host, accesses a
credential, executes a process or checks for a GPG key. `Debug` and errors omit
document values. Calling `document()` or `canonical_bytes()` deliberately gives
the caller that document; they are not redacted exports.

## Offline commands

Build with the pinned Rust toolchain and native C compiler required by the
existing SQLite workspace:

```sh
cargo build --workspace --locked
cargo run --locked --bin gpgsign -- validate-config examples/config.valid.json
cargo run --locked --bin gpgsign -- normalize-config examples/config.valid.json
cargo run --locked --bin gpgsign -- validate-policy contracts/fixtures/effective-policy-v1.json
```

| Command | Standard output |
|---|---|
| `validate-config INPUT.json` | JSON summary with configuration digest and `activated`, `authorized`, `endpoint_identity_verified`, `signing_key_verified` all false |
| `normalize-config INPUT.json` | Exact canonical normalized JSON bytes, without a trailing newline |
| `validate-policy INPUT.json` | JSON summary with policy digest and `authorized`, `enrollment_verified`, `automatic_scope_verified` all false |

The summaries use status `valid_contract`. They do not claim operational
readiness. Exit status is 0 on success, 2 for usage, 3 for invalid document
contracts and 4 for input/output or file-size failures. Errors do not echo input
paths, document values or supplied arguments. Normalization intentionally emits
the complete configuration, including configured endpoint and identity metadata.

Inputs must be readable regular files and at most 1 MiB. The read is bounded
again after opening. Existing `canonicalize`, `digest` and `validate-plan`
commands keep their separate 16 MiB input cap. The CLI does not establish trusted
file ownership, protected configuration location or an authenticated IPC peer.

**JSON is the only supported format here.** The illustrative YAML template still
belongs to the design contract, and the Python reference has a restricted YAML
loader. Rust rejects YAML rather than interpreting it with broader rules.

## Configuration checks and normalization

The constructor first uses the existing strict UTF-8 JSON parser. It rejects
BOMs, duplicate or non-ASCII member names, invalid Unicode, floats, negative zero,
out-of-range integers, excess depth and trailing documents. Explicit object,
array and scalar checks cover the published schema, including required fields,
unknown-field rejection, exact enum forms and collection/string bounds.

Cross-field checks include unique aliases, resolved profile references, exact
public fingerprint syntax, supported enabled primary/subkey fingerprints,
selected branch override identities and required author allowlists. Enabled
configuration is still a claim; actual profile availability and signing ability
are not checked. Recognized future capability selections are rejected where the
v1 contract requires refusal.

Global durations, concurrency settings, security flags, resource defaults and
hard bounds are validated. Retry ordering and related cache/fetch/preview limits
must be consistent even with an empty repository list. Repository limits may
lower ceilings and raise the free-disk floor. Relationships are checked after
applying the repository's own effective overrides, including its total cache
budget. These are document constraints, not an implemented disk quota or timer.
The offline parser always uses its fixed 1 MiB/depth-32 admission bounds;
configured lower `configBytes` or `maxJsonDepth` values are checked future policy
data, not instructions to reinterpret that same document while parsing it.

After successful validation, normalization:

1. Fills global defaults, hard security flags and all resource values.
2. Converts duration spellings to integer seconds with an `s` suffix.
3. Uppercases public fingerprints and expands short patterns to `refs/heads/`.
4. Canonicalizes admitted URL host/default-port spellings; preserves local path
   spelling and the case/Unicode bytes of branch names.
5. Fills empty repository limits/overrides and disabled publication defaults.
6. Preserves array order and omitted inheritable policy fields.

The normalized value is validated again and its canonical byte length must
remain at most 1 MiB. Normalization is idempotent. It does not fill a missing
schema-required `global.mode`, enroll a repository or turn inherited fields
into a resolved binding policy.

## Mapping and endpoint boundary

Mappings accept exact refs or one terminal `*`; source and destination capture
counts must agree. Validation rejects malformed Git refs, overlapping sources
within a repository,
ambiguous overrides, protected/default/base destinations, conflicting destination
namespaces and cycles through the configured lexical endpoint graph.

Full Unicode 15.0 case folding is used only for conservative comparisons.
Examples such as `Straße`/`STRASSE` and Greek sigma variants collide even when
simple lowercase conversion would miss them. No normalization is performed:
folding must not silently rewrite stored branch names, suffixes or canonical
configuration bytes. Protected/base comparisons use that same versioned rule.

The route collection is bounded by the schema (64 repositories, 128 mappings
each), and graph traversal does not allocate a dense adjacency matrix. Work
remains bounded; these are implementation limits, not a real-time guarantee.

The endpoint adapter applies the already admitted lexical HTTPS, SSH and
absolute-local-path profile. URL or normalized-path equality is not proof of
remote repository identity. Symlinks, junctions, filesystem case rules,
redirects, host keys, Git object format and credential availability still need
trusted registration. Concrete captures and global bindings must be checked
again at discovery.

## Effective-policy document checks

The policy constructor accepts the complete wire document, not a configuration
file. It requires all revision/binding UUIDs, ordered unique scope revisions,
mode/gates, enrollment claims, author/DCO/history settings, hard denials and all
19 resource values. Unsupported active provider/CI features and weakened hard
denials fail validation.

| Mode | Required signing/publication gates |
|---|---|
| Automatic | automatic / automatic |
| ManualApproval | manual / covered_by_signing_approval |
| ManualPublication | automatic / manual |
| FullyManual | manual / manual |
| SignOnly | manual or automatic / disabled |
| MonitorOnly, Disabled | disabled / disabled |

A signing-enabled document must claim enrollment; any automatic gate must
claim automatic scope authorization. Those consistency requirements do not
authenticate either claim. UUID syntax does not prove that a revision exists.
The document cannot establish the mandatory manual gate or pending holds from
external state merely by asserting corresponding values.

There is no resolver joining configuration aliases to trusted registration
revisions, computing ordered scope revisions or applying stored binding
overrides. That work must precede activation and must recheck a current trusted
snapshot at dispatch. A client-supplied valid policy document is not a substitute.

## Remaining work

Restricted YAML, real endpoint/profile admission, explicit enrollment, trusted
policy derivation, transactional activation/invalidation, resume/control fences,
approval persistence and authenticated IPC remain pending. The existing
`gpgsign-state` library still accepts only paused/unconfigured state. Its API
does not accept a configuration digest as permission to activate anything.

Signing, signature verification, publication, polling, OS service installation
and Avalonia UI remain separate work. No complete C-01 or AT/ST product
acceptance case is marked passed by these offline checks.
