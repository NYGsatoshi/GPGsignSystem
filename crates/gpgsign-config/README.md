# gpgsign-config

Strict JSON configuration normalization, immutable effective-policy document
validation and deterministic policy resolution over snapshot claims for AUTH-01.
Successful validation establishes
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
constructor or execution capability. A caller may copy the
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

`ValidatedEffectivePolicy` checks an already constructed policy document. The
separate resolver below derives such a document from a checked configuration
and explicit snapshot context. Neither API connects its IDs to a real registry.
Emergency pause, policy revision freshness, existing manual holds, real
enrollment and automatic scope authorization still need trusted
activation/dispatch components. No database, state revision, approval, live
actor or remote ref is changed here.

## Deterministic policy resolution

`ValidatedResolutionContext::from_json(bytes)` parses the strict bounded
[resolution-context wire contract](../../contracts/policy-resolution-context.schema.json).
It exposes read-only `document()`, `canonical_bytes()` and
`configuration_digest()` accessors. Its UUIDs, registration identity, binding
state and automatic-scope authorization are **claims supplied by the caller**.
The constructor checks their representation; it does not authenticate them.

`resolve_policy(&configuration, &context)` returns an immutable `ResolvedPolicy`
only after checking:

- The configuration digest and the complete normalized global/repository
  snapshots agree with the supplied `ValidatedConfiguration`.
- The exact source ref matches one mapping, its nonempty capture is substituted
  without case/Unicode changes, and the resulting destination is a valid,
  unprotected head ref equal to the claimed binding destination.
- The pattern scope is present exactly when one configured override matches
  the source; its full value equals that selected normalized override.
- Endpoint snapshots equal the selected source/destination configuration,
  including credential references. Selected profile values equal the complete
  normalized profiles derived after all overrides.
- Scope revisions occur in global, repository, optional pattern, optional
  binding order, with no duplicates. A revision UUID cannot identify conflicting
  snapshot contents, owners or record kinds within this context.

Global mode and approval expiration supply ordinary defaults. Missing policy
values resolve to `PatternDiscovery`, `RequireApproval`, `Preserve` DCO, known
authors required, and manual SignOnly approval. Resolution applies repository
policy, the matching branch override, then the explicit binding override.
Binding overrides have the existing mode/profile/policy vocabulary without a
branch selector or new resource overrides. An empty binding override is a valid
explicit revision scope. Repository limits remain the only overrides of the
global limit ceilings/floor in this version.

The mandatory manual flag is applied after every ordinary override:
`Automatic` becomes `ManualApproval`, `ManualPublication` becomes `FullyManual`,
and automatic `SignOnly` becomes manual signing. A disabled repository always
produces `Disabled`, regardless of more permissive lower scopes. Global `mode`
is an inherited default, not an authenticated emergency-pause command.

Binding state uses the persistence vocabulary `pending`, `enrolled`,
`suspended`, `retired`. Suspended/retired bindings fail resolution. A pending
binding may yield a disabled signing mode, but cannot yield a signing-enabled
policy. An automatic gate without the automatic-scope claim fails explicitly;
it is not silently converted into another mode. These consistency checks are
not actual enrollment or consent.

Selected signing primary/subkey fingerprints and author requirements are
rechecked after the binding override. Hard denials, preserved authors, blocked
merges, disabled CI/provider features and the manual-hold invariant are fixed
by the resolver, never copied from a caller-supplied effective-policy document.
The result is validated again by `ValidatedEffectivePolicy` and hashed in the
unchanged `effective-policy` domain.

### Endpoint and revision consistency

One endpoint ID denotes one repository ID and one canonical lexical resource
identity within the context. Equal lexical resource identities cannot claim
different stable endpoint IDs. The same resource may have distinct source and
destination access revisions and credential references, as the accepted
persistence contract permits. Reusing an access revision UUID itself requires
an identical complete snapshot. Other cross-kind or conflicting revision reuse
is rejected. Same-resource source/destination self-routes are also rejected
under the pinned conservative case comparison.

This lexical comparison does not establish that distinct URLs/transports name
the same physical resource. Such aliases are unsupported by this diagnostic
profile until trusted registration resolves them. Actual protected/default refs,
global destination reservations and other registered bindings are not consulted.

`ResolvedPolicy` retains `policy()`, `configuration_digest()` and `context()`.
The complete context is deliberately retained because the published effective
policy schema hashes revision IDs and resolved settings, not every endpoint,
profile, ref or registration field. Its digest alone is not a complete registry
proof. A future trusted registry must prevent reusing an ID for changed contents
across calls and retain the corresponding immutable records. This stateless
resolver only proves consistency of the supplied pair of documents.

All APIs use fixed 1 MiB input/canonical-context bounds and the existing strict
depth-32 parser. Snapshot collections inherit the existing schema bounds;
resolving one binding scans only the bounded mappings, overrides and profiles.
No identifier is generated, registry accessed, database changed, human
authenticated, plan approved, key loaded or operation dispatched.

## Verification

```sh
cargo test -p gpgsign-config --locked
cargo run -p gpgsign-config --example stage_documents --locked
cargo run -p gpgsign-config --example resolve_policy --locked
```

The examples use embedded synthetic fixtures and print their digests; they do
not read a user configuration path. The resolver example also prints derived
mode/gates. Integration tests compare normalized
bytes/digests and policy documents against the independent Python reference,
exercise malformed representations and semantic regressions, and verify strict
resource/collision behavior and deterministic resolution against independent
Python vectors. Full daemon, filesystem, YAML, enrollment, signer,
publication and power-loss qualification remain outside this increment.
