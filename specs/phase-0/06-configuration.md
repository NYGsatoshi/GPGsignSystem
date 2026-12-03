# Phase 0 / 06 — Configuration, effective policy and resource limits

Status: normative v1 input contract and reference checks; no configuration is
being applied to a live signer. See [config schema](../../contracts/config.schema.json),
[policy schema](../../contracts/policy.schema.json) and the inert
[valid JSON example](../../examples/config.valid.json). The original
[YAML template](../../examples/config.yaml) deliberately contains replacement
placeholders and must fail activation until completed.

## C-01. Parsing and activation

Load a user-owned local file, outside watched repositories, as UTF-8 without a
BOM. Limit it to 1 MiB and nesting depth 32 before costly construction. Count
the root value as depth 1 and each nested member/array value, including scalar
leaves, as one additional level. Accept
one JSON document or a restricted YAML 1.2 document. Reject duplicate keys,
unknown properties, floating/non-finite values, negative zero, unpaired Unicode
surrogates, non-string/non-ASCII member names, YAML anchors/aliases/merge keys,
explicit tags, multiple documents and implicit environment interpolation.
Booleans are `true`/`false`; `on`, `off`, `yes` and `no` are strings, never
implicit booleans. The reference loader restricts YAML scalar resolution and
does not claim support for every YAML feature. YAML text is never hashed.

Validation proceeds through syntax, JSON Schema 2020-12, cross-field checks,
capability support, real endpoint/file identity resolution, credential/profile
availability and trusted local enrollment. Schema success is insufficient for
activation. Resolving local paths, authenticating Git hosts and verifying a key
are runtime operations; the reference validator performs none of them.

`configuration.validate` stages a normalized immutable value and returns its
digest and diagnostics. It performs no signing/publication. Activating it
requires the same staged digest, current global revision and authorized peer.
Within one transaction: store the configuration, bump the control generation,
recompute affected effective policies, invalidate incompatible authorizations,
and append audit evidence. Resume/dispatch occurs only through the control
fence. No partial activation, silent fallback, or automatic restart into a
more permissive policy is allowed.

## C-02. Defaults and normalization

Keep the existing camelCase local-file vocabulary. Plan/IPC top-level wire
fields use snake_case; the embedded limits object retains the published
configuration names. Configuration aliases resolve to immutable UUID-backed
registrations; names alone confer no authority.

The staged normalized configuration:

1. Fills the global defaults below, all hard security flags and resource values.
2. Converts configured durations to canonical positive integer seconds followed
   by `s` (for example `24h` becomes `86400s`).
3. Uppercases public GPG fingerprints and expands short branch patterns to
   `refs/heads/…`, without changing suffix case or Unicode bytes.
4. Canonicalizes approved HTTPS/SSH URL host case and default ports. It does not
   rewrite case-sensitive local paths or resolve new files during hashing.
5. Fills empty repository overrides/limits and the disabled publication defaults.
   Missing inheritable policy fields stay missing until binding-level resolution.
6. Keeps array order. YAML comments and JSON whitespace do not affect the value.
   Normalization must be idempotent and the result must still validate.

Hash the restricted canonical JSON bytes of that value using:

```text
configuration_digest = "sha256:" + lowercase_hex(
    SHA256(b"GPGsignSystem\0configuration\0v1\0" + canonical_configuration)
)
```

The canonical JSON rules are specified in [02-approval-digest.md](02-approval-digest.md).
An equivalent duration or YAML/JSON representation produces the same staged
digest; a semantic change produces a different value. The file's credentials
are only opaque helper references; never usernames with HTTPS tokens,
passphrases, private keys, arbitrary helper commands or executable paths from
the watched repository.

| Global setting | Default | Validation |
|---|---|---|
| `mode` | `ManualApproval` | Seven baseline modes |
| `pollingInterval` | 30 s | 5–3,600 s |
| Concurrent fetch/sign/publish | 2 / 1 / 2 | 1–8 / 1–4 / 1–8 |
| `approvalExpiration` | 24 h | 60 s–7 d; checked again at dispatch |
| Initial/max retry delay | 10 s / 5 min | 1–3,600 s; initial <= max |
| Operational log retention | 90 d | 1–3,650 d; never deletes active mapping/approval evidence |
| `startupReconciliation` | true | Cannot be disabled in v1 |
| `idleBackoff` | true | Adjustable |
| `telemetry` | false | No telemetry feature in v1 |
| `mandatoryManualApproval` | false | true adds a non-overridable signing gate |
| PR creation / automatic merge | false / false | Both disabled in v1; merge remains unsupported |

## C-03. Policy resolution and capability checks

Resolve global defaults, repository policy, the single matching branch pattern,
then a stored explicit binding override. Overlapping pattern overrides are
rejected in v1; there is no hidden first/last-match precedence. Ordinary fields
may override their inherited default. Hard denials, pause, the mandatory manual
gate and global budget ceilings cannot be relaxed.

The mandatory manual flag maps an otherwise `Automatic` policy to effective
`ManualApproval`, and `ManualPublication` to effective `FullyManual`.
`SignOnly` retains its mode but gets a manual signing gate. Other already manual
or disabled modes stay at least as strict. Effective mode and gates must agree:

| Effective mode | Signing gate | Publication gate |
|---|---|---|
| Automatic | automatic | automatic |
| ManualApproval | manual | covered by the same exact signing-and-publication approval |
| ManualPublication | automatic | manual |
| FullyManual | manual | manual |
| SignOnly | manual or explicitly authorized automatic | disabled |
| MonitorOnly / Disabled | disabled | disabled |

Serialize the complete immutable effective policy according to `policy.schema.json`.
It binds the binding, source/destination endpoint revisions, signing/identity
profile revisions, ordered scope revisions, mode/gates, enrollment, DCO,
history policy, resolved limits and mandatory denials. Its distinct digest is
SHA-256 over `GPGsignSystem\0effective-policy\0v1\0` plus canonical bytes.
The signing plan must reference that exact revision and digest. Lookup and
recompute it when resuming; never trust a client-supplied `mode` or digest.

An enabled automatic gate requires recorded enrollment and explicit automatic
scope authorization. A permissive file value cannot enroll itself. Switching
manual to automatic leaves previously pending ranges on manual hold. A changed
plan ID, repeated discovery or restart cannot evade the hold; an authorized
user must deliberately abandon/replan that exact pending range.

Recognized future vocabulary does not imply implemented support. `ExternalPolicy`,
history reconstruction modes `CreateNewBranch`/`AllowControlledRewrite`, SSH or
X.509 signing, automatic PRs and active CI/provider gates fail v1 activation.
`RequireApproval` accepts the future behavior selection but currently blocks a
source rewrite; it does not enable unimplemented reconstruction. Plan v1 preserves
authors and supports only explicitly planned DCO message changes. Other transforms
need a new qualified contract version.

## C-04. Mapping and endpoint validation

The source and destination templates are exact refs or one terminal `*`, with
a nonempty captured suffix that may contain slashes. Both templates have the
same number of captures. Reject malformed Git refs, source overlap, ambiguous
overrides, protected/default/base targets, destination namespace overlap,
ref file/directory conflicts (`fix` versus `fix/topic`), case collisions and
mapping cycles across endpoints. Re-check the actual suffix and global binding
table at discovery. Preventing cycles requires graph analysis, not only a test
that source and destination strings differ.

The v1 lexical endpoint profile accepts absolute local paths, HTTPS URLs without
userinfo, or SSH URLs with a public transport username and no password. It
rejects `ext::` and arbitrary helpers, cleartext Git/HTTP, query/fragment,
backslashes in URLs, non-ASCII URLs, percent-encoded URLs, traversal components
and SCP shorthand. This deliberately narrow registration syntax avoids
ambiguous decoding. Use a simple canonical URL or a local registration; future
broader URI support needs explicit identity tests. Host/path equality in a text
checker does not prove remote repository identity. Actual registration must
resolve aliases/redirects, host keys, local symlinks/junctions, platform case
rules and Git object format without trusting the repository configuration.

## C-05. Resource budgets

[`limits.v1.json`](../../contracts/limits.v1.json) records defaults and hard
schema bounds. These are initial design budgets, not measured performance
claims. Repository overrides may lower global ceilings, never raise them;
`minimumFreeDiskBytes` is a floor and can only be raised. A global edit may
change values within hard bounds and creates a policy revision.

| Limit | Default | Enforcement point |
|---|---:|---|
| Pending commits / complete plan | 128 (hard maximum 256) | Before plan construction; larger range blocks without truncation |
| Observed refs per repository | 1,024 | Streamed discovery, before queue insertion |
| Configuration / canonical plan | 1 MiB / 16 MiB | Before decode and serialization |
| Raw commit message | 1 MiB per field | Before decoding/copying; aggregate plan cap also applies |
| Captured stderr | 256 KiB | Bounded subprocess ring buffer with explicit truncation marker |
| Diff page / displayed preview | 64 KiB / 4 MiB | Paging; incomplete review is visible and never called complete |
| IPC frame | 1 MiB | Four-byte header checked before allocation |
| Per-repository / total object cache | 20 GiB / 40 GiB | Before and during fetch; filesystem quota is required for a strict bound |
| Free disk reserve | 2 GiB | Before writes and periodically while fetching |
| Growth per fetch | 4 GiB | Staged object directory/quota; overflow blocks promotion |
| Git metadata operation | 60 s | Process group deadline |
| Fetch / publication | 600 s / 600 s | Publication timeout becomes an unknown outcome if dispatched |
| Signing / Pinentry wait | 120 s | No prompt loop; user may retry a still-valid plan |
| Pending jobs per repository | 256 | Coalesce append notifications and preserve manual holds |
| JSON nesting | 32 | Pre-construction parser and canonical serializer |

Polling alone cannot enforce a strict disk-growth cap because an external Git
process can grow between samples. The implementation must use an enforceable
quota/staging strategy or report that profile as unsupported for strict limits.
Likewise, killing only the immediate process is not proof that a helper stopped;
Windows job objects/process groups and OS-specific tests are required. A timeout
or budget failure never grants permission to skip an integrity/approval gate.

## References

- [JSON Schema 2020-12](https://json-schema.org/draft/2020-12)
- [YAML 1.2.2](https://yaml.org/spec/1.2.2/)
- [Git check-ref-format](https://git-scm.com/docs/git-check-ref-format)

Reference tests exercise serialization, validation and synthetic mappings only.
They do not establish credential isolation, remote identity or runtime quotas.
