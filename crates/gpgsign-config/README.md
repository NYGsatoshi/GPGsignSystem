# gpgsign-config

Strict JSON configuration normalization and immutable effective-policy document
validation for the first AUTH-01 increment. Successful validation establishes
document syntax and internal consistency. It does not activate configuration,
authenticate enrollment or an automatic scope, verify a signing key, resolve a
registered endpoint, or authorize an operation.

The crate follows the [configuration contract](../../specs/phase-0/06-configuration.md),
[configuration schema](../../contracts/config.schema.json), and
[effective-policy schema](../../contracts/policy.schema.json). The supported
ingress in this increment is **JSON only**. Restricted YAML remains future work;
there is no format sniffing, YAML fallback or environment interpolation. This
increment does not complete the broader C-01 ingestion/activation requirements.

## API

```rust
use gpgsign_config::{ValidatedConfiguration, ValidatedEffectivePolicy};

fn main() -> Result<(), gpgsign_config::ConfigError> {
    let configuration = ValidatedConfiguration::from_json(
        include_bytes!("../../../examples/config.valid.json")
    )?;
    let policy = ValidatedEffectivePolicy::from_json(
        include_bytes!("../../../contracts/fixtures/effective-policy-v1.json")
    )?;
    assert!(!configuration.canonical_bytes().is_empty());
    assert!(!policy.canonical_bytes().is_empty());
    Ok(())
}
```

Both types expose `document()` as an immutable JSON value, `canonical_bytes()`
and a role-specific `digest()`. There is no mutable document accessor, unchecked
constructor, policy resolver or execution capability. A caller may copy the
document for editing, but must validate the edited bytes to obtain another
validated value. Errors expose fixed `code()` strings and never echo parser
prose, paths, aliases or document fragments in their display/debug output.

## Configuration checks

Both APIs cap input at 1 MiB before the existing strict parser runs. The parser
rejects BOMs, duplicate members, non-ASCII member names,
invalid UTF-8/Unicode scalars, floating or non-finite numbers, negative zero,
unsafe integers, extra documents and depth beyond 32. This layer then checks
every published object, array, scalar and property constraint; structs cannot
be supplied as positional arrays and enum values must be actual strings.

The configuration must retain the schema-required `global.mode`; normalization
does not repair an invalid raw document by inserting required fields first.
Profile and repository aliases are exact, case-sensitive identifiers with no
duplicates within a collection. Profile references must resolve, including
references from pattern overrides. Endpoint and ref validation reuse existing
domain primitives and their explicitly narrow lexical profile.

Duration parsing is bounded and uses checked integer arithmetic. Polling,
approval expiry, retry delays and operational log retention use the published
ranges; initial retry delay cannot exceed maximum retry delay. The crate
validates the global limit relationships even with no repositories. Repository
overrides can only lower ceilings or raise the free-disk floor; their complete
effective limits must remain internally consistent, including their own total
cache value.

Only the supported provider, publication and security flags are accepted.
Recognized future DCO/history behavior is refused. Enabled repositories require
40-character primary and optional subkey fingerprints for their default and
every selected override profile. Disabled repositories may stage schema-valid
64-character fingerprints, without claiming runtime support. An enabled
effective selection that requires known authors must have a nonempty allowed
author profile. Person names/emails reject ASCII control characters anywhere
(U+0000–U+001F and U+007F),
including trailing newlines; aliases and fingerprints are fully anchored.

`AttestOnApproval` remains a policy selection. Neither an identity profile nor
configuration validation creates consent to add a DCO sign-off. Actual
attestation must be bound to the exact later plan and its authenticated approver.

## Normalization

After raw validation, normalization fills the published global defaults, hard
security flags and limits; converts durations to integer seconds followed by
`s`; uppercases hexadecimal fingerprints; expands branch templates to full
`refs/heads/` names; and normalizes remote URL hosts/default ports. Local locator
spelling, array order, suffix case and Unicode content are preserved.

Missing repository limits and overrides become empty collections. Publication
defaults remain disabled. Missing inheritable repository/pattern policy fields
remain absent. No endpoint file is opened and no alias is resolved through a
registry during normalization. The normalized value is validated again, capped
at 1 MiB after canonicalization, then hashed with the `configuration` domain.
Equivalent supported representations produce the same digest; normalization is
idempotent.

The diagnostic input uses fixed 1 MiB/depth-32 admission bounds. Configured
`configBytes` and `maxJsonDepth` values are checked policy data and do not
reconfigure the parser while that same document is being read. Their later
runtime enforcement requires the corresponding activated policy and host.

## Mapping graph

Mapping templates are literal head refs or one terminal `*`, with equal capture
counts. The suffix must be nonempty and may contain slashes. Source/override
matching is case-sensitive. The crate rejects overlapping sources within a
repository, overlapping pattern overrides, duplicate override mode locations,
protected/default/upstream-base targets, destination namespace/file-directory
conflicts, and cycles across canonical lexical endpoints.

Protected namespaces, destination collisions and cycle comparisons use pinned
Unicode 15.0 full default case folding. The original ref strings remain
unchanged. Case folding is not Unicode normalization or platform filesystem
identity resolution. The owned mapping table and its provenance are documented
in `data/`; it adds no runtime dependency or locale-dependent behavior.

Collections follow the schema's limits: at most 64 repositories, 128 mappings
and 128 overrides per repository, and 64 signing/identity profiles with at most
256 allowed authors each. At most 8,192 routes enter the graph. Folded patterns
are computed once and endpoint strings are interned. An iterative depth-first
traversal scans possible edges on demand; it allocates neither a dense adjacency
matrix nor a recursive attacker-selected call stack. A checked ceiling of
134,217,728 comparisons bounds each validation pass, covering the complete
schema-sized route set. This is an operation-count bound, not a wall-clock or
operating-system resource guarantee.

The protected names `main`, `master`, `development`, and any configured upstream
base are conservative lexical guards. Actual default/protected refs, endpoint
aliases, redirects, symlinks, junctions, filesystem case rules and discovered
suffixes still require trusted registration and runtime checks. Matching a
branch prefix grants no enrollment or signing permission.

## Effective-policy documents

The effective-policy validator checks the complete frozen schema, all non-nil
UUIDs, 1–4 unique ordered scope revisions, exact mode/gate combinations, complete
limits and fixed hard denials. Enabled signing gates require an `enrolled`
claim; any automatic gate requires an `automatic_scope_authorized` claim.
Neither boolean is authenticated by this library. The validator computes the
distinct `effective-policy` digest and does not trust a caller-supplied digest.

This API validates an already constructed policy document. It does not derive
one from configuration or claim to connect its IDs to a real registry. The
global mandatory manual flag, emergency pause, policy revision freshness,
existing manual holds, real enrollment and automatic scope authorization must
be enforced by later resolution/activation/dispatch components. No database,
state revision, approval, live actor or remote ref is changed here.

## Verification

```sh
cargo test -p gpgsign-config --locked
cargo run -p gpgsign-config --example stage_documents --locked
```

The example validates embedded synthetic fixtures and prints their digests; it
does not read a user configuration path. Integration tests compare normalized
bytes/digests and policy documents against the independent Python reference,
exercise malformed representations and semantic regressions, and verify strict
resource/collision behavior. Full daemon, filesystem, YAML, enrollment, signer,
publication and power-loss qualification remain outside this increment.
