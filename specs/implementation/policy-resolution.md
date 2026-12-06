# AUTH-01 — Deterministic policy resolution

Version: 0.3.0 development foundation, 2026-12-03.

This second AUTH-01 increment derives an immutable effective policy from a
validated configuration and explicit per-binding snapshot claims. It implements
scope precedence, concrete routing, selected profile linkage and final approval
gates. It does not activate configuration, authenticate registrations or create
an approval.

[ADR-0006](../decisions/0006-policy-resolution.md) records the refinements. The
[context schema](../../contracts/policy-resolution-context.schema.json) freezes
the new diagnostic input; the existing
[configuration](../phase-0/06-configuration.md),
[policy](../../contracts/policy.schema.json) and
[persistence](../phase-0/04-persistence.md) contracts remain authoritative.
See the [validation record](policy-resolution-validation.md) and concrete
[activation prerequisites](activation-prerequisites.md).

## API and command

`gpgsign-config` exposes:

```rust
ValidatedResolutionContext::from_json(bytes)
resolve_policy(&configuration, &context)
```

The constructor checks strict bounded context syntax and supported field shapes.
The resolver checks its relationship to the actual normalized configuration.
The returned `ResolvedPolicy` has private fields and read-only `policy()`,
`configuration_digest()` and `context()` accessors. The context exposes its
read-only document, canonical bytes and claimed configuration digest.

To run the embedded synthetic example:

```sh
cargo run --locked -p gpgsign-config --example resolve_policy
```

The CLI accepts two regular JSON files, each at most 1 MiB:

```sh
gpgsign resolve-policy CONFIG.json CONTEXT.json
```

For the committed synthetic pair:

```sh
cargo run --locked --bin gpgsign -- resolve-policy crates/gpgsign-config/tests/fixtures/policy-resolution-config-v1.json crates/gpgsign-config/tests/fixtures/policy-resolution-context-v1.json
```

Success returns status `resolved_contract`, `configuration_digest`,
`effective_policy_digest`, the complete `effective_policy` and the complete
`resolution_context`. `activated`, `authorized` and `registry_verified` are all
false. The output intentionally contains configured endpoint/profile metadata;
error and debug output omit input paths, values and parser prose.

Exit codes retain the CLI contract: 0 success, 2 usage, 3 invalid document or
inconsistent resolution, 4 file-size/input/output failure. There is no YAML
fallback, network request, credential access, database mutation or key prompt.

## Resolution context v1

All top-level fields are required and unknown fields are rejected. UUIDs are
canonical lowercase, non-nil and exactly 36 ASCII bytes. Ref fields are full
valid bounded `refs/heads/` names. The existing strict parser excludes duplicate
members, invalid Unicode, floats, negative zero, unsafe numbers, non-ASCII
member names, extra documents and depth beyond 32.

| Field | Meaning and consistency rule |
|---|---|
| `contract_version` | Exactly 1 |
| `configuration_digest` | Must equal the supplied normalized configuration's computed digest |
| `policy_revision_id` | Proposed immutable output revision; a checked claim, not a generated ID |
| `repository_alias` | Selects one configuration repository entry |
| `registration_id` | Stable route registration claim; separate from source/destination repository IDs |
| `binding_id` | Concrete binding claim retained in the derived policy |
| `source_ref`, `destination_ref` | Exact claimed route; destination must equal the configured mapping's result |
| `source_endpoint`, `destination_endpoint` | Each contains `repository_id`, `endpoint_id`, access `revision_id` and full selected endpoint `value` |
| `signing_profile`, `identity_profile` | Each contains stable `profile_id`, `revision_id` and complete selected normalized profile `value` |
| `scopes` | Required global/repository snapshots and explicit null-or-snapshot pattern/binding entries |
| `binding_state` | One of pending, enrolled, suspended, retired |
| `automatic_scope_authorized` | Supplied claim; required for a derived automatic gate, not authenticated by this API |

Each scope snapshot has exactly `revision_id` and `value`. Global/repository
values must equal the complete selected normalized configuration fragments.
Pattern value must equal the actual matching normalized override. A missing
match requires `pattern: null`; the caller cannot add, omit or select a different
pattern scope. Binding may be null or an explicit override with only `mode`,
`signingProfile`, `identityProfile` and `policy`. A value of `{}` still records
an explicit binding revision. Both outer and nested mode at the same override
are ambiguous and rejected.

The context's profile values must equal the profiles selected after applying
all settings. Credential references must match their configured endpoint role.
Matching a revision UUID while substituting different key/identity/locator
content is insufficient. Arrays retain their order, and equivalent object-key
order is handled by canonical JSON.

The context itself is canonical JSON, not a configuration-normalization command.
Its non-binding snapshots must already contain the normalized selected values.
A binding's partial settings use the admitted configuration vocabulary and
duration grammar; no missing inheritance is filled into the input snapshot.

## Deterministic precedence and defaults

Apply ordinary settings in this order:

1. Normalized global mode and approval expiration, plus fixed policy defaults.
2. Repository policy and default signing/identity profile aliases.
3. The single matching branch-pattern override.
4. The explicit binding override, if present.
5. Mandatory global manual approval and disabled-repository constraints.

| Missing policy setting | Derived value |
|---|---|
| Enrollment method | PatternDiscovery |
| Source rewrite behavior | RequireApproval; unsupported reconstruction still blocks |
| DCO | Preserve; no new attestation |
| Known-author requirement | true |
| SignOnly signing approval | Manual |
| Destination conflict / merge handling | Block / Block |

Source pattern matching is case-sensitive, and a terminal wildcard captures a
nonempty suffix that may contain slashes. The same suffix is substituted once
into the destination without rewriting case or Unicode. The actual resulting
ref is checked again: a valid template can still produce an invalid concrete
ref for some suffixes. Protected/default/base lexical guards apply again, and
the final destination must match the context exactly.

Resource limits use normalized globals plus repository overrides. This version
does not introduce pattern/binding limit overrides. Existing global ceilings,
reserve floors, relationship checks and supported capability rules remain in
force. A binding override cannot make an otherwise invalid configuration valid.
The final selected key/subkey widths and author allowlist requirements are
checked again after binding-level profile selection.

### Final gates

The global `mandatoryManualApproval` flag is applied after all ordinary scopes:

| Requested mode | Effective mode/gates with mandatory manual approval |
|---|---|
| Automatic | ManualApproval: manual / covered_by_signing_approval |
| ManualPublication | FullyManual: manual / manual |
| SignOnly with automatic signing | SignOnly: manual / disabled |
| Already manual or disabled modes | Remain at least as restrictive |

An entry with `enabled: false` always becomes Disabled. Global `mode` is an
inherited default; the separate trusted emergency-pause fence must stop dispatch
regardless of ordinary settings.

Suspended or retired bindings fail resolution. Pending bindings can produce
only policies with disabled signing gates, such as MonitorOnly or Disabled.
Signing-enabled output requires the enrolled claim. An automatic gate requires
the automatic-scope claim; absent claims cause rejection without changing the
requested mode silently. These claims are consistency inputs, not enrollment
events or evidence of user consent.

The resolver sets hard denials, preserved authors, blocked merges, disabled CI,
report-only host verification and `pending_manual_hold: true` itself. It then
revalidates the complete output through `ValidatedEffectivePolicy` and computes
the existing domain-separated policy digest. It never accepts a ready-made
policy as the authority for its derivation.

## Resource identity, revisions and provenance

A stable endpoint denotes a repository/resource; an endpoint access revision
denotes the exact selected role/credential snapshot. The same stable endpoint
may use different read and write credentials. Within one context:

- Shared endpoint ID requires the same repository ID and canonical lexical
  resource identity.
- Equal lexical resources require consistent stable endpoint/repository IDs.
- Shared access revision UUID requires identical complete snapshots.
- Scope revisions are unique and ordered global, repository, optional pattern,
  optional binding. Conflicting revision UUID reuse across kinds/owners/values
  is rejected; identical endpoint access revision reuse remains allowed.

Unknown aliases across different URLs/transports are not inferred to be the
same physical resource. They require trusted registration beyond this admitted
lexical diagnostic profile. Actual host identity, repository object format,
protected-ref inventory and global destination reservations remain unchecked.

The output retains the complete context and configuration digest. The accepted
effective-policy schema hashes revision IDs and resolved policy settings; its
digest does not separately hash every context field. A different invocation
could claim the same UUID with different content. Only a trusted durable
registry can enforce historical identity/content immutability and freshness.
Do not discard context provenance or treat a policy digest as that proof.

Input and canonical-context bounds are fixed at 1 MiB/depth 32. Mapping,
override, profile and identity collections inherit the existing configuration
bounds. Resolution scans only one selected binding's bounded collections and
uses checked configuration values; no new unbounded graph or external process
is introduced.

## Activation boundary

This API does not change the SQLite control revision or active configuration,
enroll a binding, verify a key, authenticate a human, create/revoke approvals,
inspect manual-range holds or dispatch work. In particular, an automatic output
does not convert any pending manual work into automatic work.

The [activation prerequisites](activation-prerequisites.md) specify the proposed
immutable snapshot records, typed derivation links, atomic transition, audit,
manual-hold and migration requirements. That document is an implementation
design, not an applied storage-v2 migration. Existing state admission remains
paused/unconfigured, and no complete AUTH-01/C-01 or AT/ST acceptance is claimed.
