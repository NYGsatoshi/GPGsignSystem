# Phase 0: immutable approval and digest contracts

Status: implementation contract, version 1. The JSON Schemas and Python reference
oracles validate examples of this contract. They are not a signer, authorization
service, security certification or evidence that the runtime acceptance cases pass.

## 1. Artifacts and validation order

| Artifact | Authority |
|---|---|
| [Signing plan schema](../../contracts/plan.schema.json) | Exact proposed transformation, identity, routing and authorization window |
| [Verification schema](../../contracts/verification.schema.json) | Daemon-generated verification results for every resulting commit |
| [Verifier profile schema](../../contracts/verifier-profile.schema.json) | Exact verification programs and public configuration snapshot |
| [Publication schema](../../contracts/publication.schema.json) | Exact verified destination update |
| [Transform schema](../../contracts/transform.schema.json) | Per-commit cache identity after resolving its actual signed parent |
| [Golden vectors](../../contracts/fixtures/digest-vectors.json) | Expected canonical bytes and SHA-256 digests for synthetic documents |
| [Reference oracle](../../tests/contracts/canonical.py) | Executable serialization and cross-field constraints |
| [Contract tests](../../tests/contracts/test_approval.py) | Positive, mutation and rejection examples |

The required sequence is: bounded UTF-8 parse; duplicate/type/profile checks;
JSON Schema validation; cross-field semantic checks; actual Git object and trusted
registry validation; canonical serialization; digest; authenticated authorization;
revalidation at dispatch. Hashing invalid input does not make it an acceptable plan.
A JSON Schema alone cannot establish ancestry, authenticate an actor, verify a
signature, validate a DCO attestation or make the remote update atomic.

## 2. Primitive representations

- IDs are non-nil lowercase hyphenated UUID text. Clients cannot mint an ID that grants
  authority; the daemon generates and resolves IDs in its own registry.
- A Git OID is an object with `algorithm` and `hex`. Hex is lowercase and must
  have the algorithm's exact length. The wire type reserves SHA-256; v1 runtime
  operations accept SHA-1 only and reject mixed or unsupported object formats.
  Actual objects must exist and match the expected Git object type. An all-zero
  string must not stand in for a missing ref.
- SHA-256 digests use `sha256:` followed by exactly 64 lowercase hexadecimal
  characters. This representation is distinct from a Git OID. Database projections
  must round-trip the wire form without dropping its algorithm or domain/version.
- Operational times use nonnegative UTC Unix seconds, integer range
  `0..9007199254740991`. Approval expiration is exclusive. Dates must also be in
  the supported runtime clock range; range checks must never overflow a duration.
- Ref names are full `refs/heads/...` strings, at most 1,024 characters. Apply
  Git's complete ref validation and the registered mapping/protected-ref policy;
  the schema pattern is only an initial lexical bound. No case folding or Unicode
  normalization may silently change a ref.
- Raw Git author header values and messages use RFC 4648 standard base64 with
  padding, no whitespace, canonical zero pad bits, and at most 1 MiB decoded per
  field. Decode and re-encode to reject noncanonical aliases. Base64 carries exact
  bytes; it does not imply UTF-8, safety for display or executable content.
- OpenPGP fingerprints are complete uppercase 40-hex fingerprints in v1. A
  future fingerprint format needs explicitly qualified support. Both the primary
  fingerprint and actual signing subkey fingerprint are bound, even when equal.

## 3. Canonical JSON and digest construction

Version 1 adopts a restricted input profile whose serialized output is compatible
with RFC 8785. All object member names are ASCII; values may contain valid Unicode
scalars. There are no floating-point, exponent, non-finite or negative-zero number
tokens. Integers are limited to the exact safe-integer range. Reject duplicate
member names after escape decoding, unknown schema properties, invalid UTF-8, a
BOM, lone surrogates, and nesting deeper than 32. Count the root value as depth 1
and each child value, including a scalar leaf, as one additional level. Object
member names do not add another level. No defaults are inserted during
hashing. A missing member differs from an explicit `null` and normally fails the
schema. Canonical and accepted input documents are bounded to 16 MiB.

Sort object members lexicographically by their ASCII names; preserve array order.
Emit compact UTF-8 JSON with no BOM, inter-token whitespace or trailing newline.
Encode control characters using the JSON short escape where defined and lowercase
`\u00xx` otherwise. Escape quote and backslash; do not escape `/` or otherwise
normalize string values. These restrictions eliminate floating-point formatting
and UTF-16 key-order differences from this contract. A generic serializer is
acceptable only after it passes these exact restricted-profile vectors; merely
sorting a general-purpose JSON map is not a complete JCS implementation.

The digest bytes are:

```text
SHA256(ASCII("GPGsignSystem") || 0x00 || ASCII(domain) || 0x00
       || ASCII("v1") || 0x00 || canonical_json_utf8)
```

The domain is one of the following exact, case-sensitive strings:

| Domain | Document |
|---|---|
| `signing-plan` | Entire signing plan |
| `verification` | Successful verification record |
| `verifier-profile` | Immutable public verification profile |
| `publication` | Entire publication manifest |
| `commit-transform` | Resolved per-commit transformation descriptor |
| `operation-intent` | Immutable external-operation dispatch request defined by the persistence contract |
| `effective-policy` | Resolved immutable policy snapshot defined by the configuration contract |
| `configuration` | Complete normalized configuration staged for activation, defined by the configuration contract |
| `audit-event` | Audit envelope excluding its own event hash, defined by the persistence contract |
| `ipc-request` | Mutation request content defined by the IPC contract |

Do not hash a document containing its own digest. Store the digest alongside the
canonical document. Domain/version changes require new fixtures and a protocol
migration; do not reinterpret existing approved digests. The digest is a content
commitment, not a digital signature or proof of consent.

## 4. Signing plan fields and linear ranges

All properties are required unless the schema explicitly permits `null`.

| Field | Meaning |
|---|---|
| `contract_version`, `transform_version` | Wire and transform semantics, both 1 |
| `plan_id`, `binding_id`, `history_epoch_id` | Immutable plan, enrolled route and fixed-base generation |
| `source` | Source repository/endpoint IDs and revision, canonical endpoint identity, transport, credential-profile reference and full ref |
| `destination` | Equivalent destination identity plus explicit expected ref state |
| `base_oid` | Owner-approved unchanged upstream base for the history epoch |
| `source_anchor_oid` | Last previously handled source commit, or the base |
| `destination_anchor_oid` | Its verified signed counterpart, or the same unchanged base |
| `observed_source_head_oid` | Source head at snapshot observation |
| `eligible_source_oids` | Complete parent-first linear range after source anchor through observed head |
| `selected_source_head_oid` | Last source commit in the selected prefix |
| `commits` | Exact ordered prefix selected for this operation, maximum 256 |
| `signing` | Immutable profile/revision, OpenPGP format and exact primary/signing fingerprints |
| `identity` | Immutable committer profile/revision and exact name/email |
| `policy` | Resolved policy revision, its digest and effective mode |
| `authorization` | `sign` or `sign_and_publish` scope, creation and exclusive expiration |
| `dco` | Independent DCO mode and planned attestor identity bytes, when relevant |
| `ci` | v1 supports only `{"kind":"disabled"}`; future gates need qualified contracts |
| `author_policy`, `message_policy` | v1 author preservation; message preservation or planned DCO append |

`endpoint_identity` is the exact canonical transport locator accepted during
registration, not a mutable display label. Its record revision binds transport,
credential capability and remote identity. An approved URL string is not proof
of ownership: registration and dispatch must check the trusted endpoint registry,
HTTPS certificate/SSH host identity and credential separation. A matching prefix
or author email is never endpoint authorization.

Destination expectation is exactly `{"kind":"absent"}` for create-if-absent,
or `{"kind":"present","oid":...}` for replacement of a known head. `null`, an
empty string and an all-zero OID are not interchangeable forms of absence. For a
new destination, both anchors equal the unchanged base. For normal incremental
updates, the expected destination OID equals `destination_anchor_oid`, and the
source anchor must have a verified mapping to it.

For a snapshot `base -> A -> B -> C -> D` with `A -> A'` already persisted, the
eligible range is `[B,C,D]`. Approving `[B,C]` creates an immutable plan with
observed head D and selected head C. `[C]`, `[B,D]` or a child without approved
ancestry is invalid. Selecting fewer commits creates a new plan ID/digest; it
never edits a previously approved plan. Each entry binds source parent, tree,
source/output author bytes, source/output message bytes, fixed committer time
and timezone, action, and destination-parent descriptor. The first descriptor is
`{"kind":"anchor"}`; each subsequent descriptor identifies the immediately
preceding selected source OID as `{"kind":"prior","source_oid":...}`.

The runtime must verify the complete eligible source chain from objects,
including unselected observed suffixes, and the anchors' relationship to the
fixed base. If the complete unprocessed range exceeds the configured budget
(default 128, hard maximum 256), v1 blocks with a budget diagnostic; it must not
truncate the list or pretend an older commit is the observed ref head. Larger
ranges require an explicit policy adjustment within the hard limit or a separately
designed import workflow. No implicit range-splitting bypass exists in v1. The reference oracle validates selected-chain consistency but does
not contain a Git object database. Added source commits never enter this plan.
An append after observation may leave the exact old prefix eligible if current
policy permits and ancestry is proven; a source rewrite/deletion supersedes it.
Observation validation is independent of the destination's atomic lease.

## 5. Transform identity, time and reuse

For a new reconstruction, set each `committer_time` once when the transformation
is planned; default to plan creation time and use `+0000`. Later retries reuse
that timestamp. A later plan may retain an earlier fixed timestamp only when
reusing an exact persisted transformation or artifact. A rebuild timestamp must
not be later than plan creation. The time of actual cryptographic signing is a
separate signer fact and is not claimed to equal the Git committer date.

`action: rebuild` authorizes the exact new commit fields; it does not demand a
new cryptographic operation if an already generated object satisfies that exact
transformation. Such an object may be reused only after checking all metadata,
parents, signature and current key policy. A mapping key must cover source OID,
output tree/author/message/committer fields, actual destination parents, signer
profile and transform version. A plan ID or approval timestamp alone is not a
transformation identity. Preserving transformations during renewal avoids
needlessly changing already produced signed OIDs.

The exact cache descriptor is defined by `transform.schema.json`. It contains
`contract_version`, `transform_version`, source/tree OIDs, the ordered
`parent_oids` array (one element in v1), output author/message bytes, complete
identity and signing profile snapshots, fixed committer time/timezone, action
and nullable reuse OID. Compute its digest in the `commit-transform` domain.
It excludes plan/binding/epoch IDs, approval time/expiry and mutable job state;
the SQL unique mapping key supplies binding/epoch context separately. Resolve
the parent from the verified anchor or immediately preceding signed mapping
before computing it; the client must not supply that parent. A cached child
with a different parent or signer/profile revision has a different descriptor.
The descriptor's digest is a cache key and cannot itself authorize signing or
publication. Retain its exact canonical bytes as part of mapping evidence or a
referenced immutable artifact so future verification can recompute it.

`action: reuse` specifically retains the original source object itself.
`reuse_oid` must equal `source_oid`, and source/output metadata, committer fields,
actual signature and parent OIDs must already meet the approved destination
policy. If an earlier parent was reconstructed, its OID changes and this
original-object reuse is unavailable for its descendants. A copied `gpgsig`
header never repairs a changed parent or message. Ordinary previously published
mappings are represented by anchors and are not reprocessed as a new batch.

Version 1 author transformations are `preserve` only. Other owner-approved
exceptional transforms and provenance trailers remain future features and must
block until their byte-level transformations and explicit approvals are defined.

## 6. DCO transformation and consent

`Disabled`, `Preserve` and `RequireExisting` never change message bytes.
`AttestOnApproval` binds the exact planned attestor identity as base64 of UTF-8
`Name <email>`, without newline or NUL. It still requires a distinct positive
attestation by the authenticated person with that registered identity. The
signing plan describes proposed bytes; it contains no fabricated consent.

If `message_policy` is `dco_append`, derive output deterministically from raw
source message S and the exact identity I:

1. Set separator to empty if S is empty or ends with two LF bytes, one LF if S
   ends with exactly one LF, and two LF bytes otherwise.
2. Output `S || separator || "Signed-off-by: " || I || LF`.
3. If the exact sign-off already exists, propose `preserve` after validating the
   existing trailer instead of appending a duplicate. Ambiguous trailer syntax,
   conflicting contributor policy or unsupported message encoding blocks the
   operation. Trailer validity and submission rights remain separate checks.

All selected entries use the same planned DCO mode. Per-commit mixed transforms
require separate plans in v1. The explicit attestation record must bind the
signing digest, exact identity and selected set, as described by the IPC and
persistence contracts. Automatic mode cannot supply this human consent.

## 7. Verification and publication envelopes

After signing or locating a reusable artifact, the Rust daemon verifies raw
commit fields and actual signatures using the pinned verification profile.
The successful verification record binds the signing plan ID/digest, profile
digest, verification time, and an ordered result for every selected source OID.
Each result binds signed OID, tree, signed parent, actual primary/subkey
fingerprints, format, signature validity and metadata match. No client method
may submit or set these results; the fixture's strings are synthetic examples,
not trusted security evidence. Failures are job observations, not successful
verification records.

The public verification profile binds exact Git/GnuPG executable SHA-256 hashes
and version strings, raw SHA-256 hashes of the trusted Git/GnuPG configuration
snapshots and public-keyring snapshot, plus `verification_rules_version: 1`.
These member hashes use ordinary SHA-256 over the exact referenced artifact
bytes, while the profile's own digest uses the `verifier-profile` domain.
Snapshots are retained as immutable public validation inputs; credentials,
private keys and passphrases are forbidden. Changes to binaries, configuration,
revocation material or verification rules require a new profile and fresh
verification. Registration must establish trusted paths and ownership; a hash
alone cannot make an untrusted executable safe.

The reference validation functions require the immutable verifier profile as an
explicit argument and compare its canonical digest with the evidence's
`verifier_profile_digest`. A profile mutation or substituted digest is rejected
with `VERIFIER_PROFILE_MISMATCH`. The caller must obtain that profile from the
trusted registry; passing matching untrusted documents does not establish trust.
The reference oracle does not inspect installed executables, reconstruct the
referenced public artifact bytes, or perform cryptographic verification. Those
checks remain required runtime behavior.

The publication manifest binds the original signing plan digest, same route,
epoch, destination and expected old state, exact ordered mappings, signed head,
successful verification digest, policy revision and publication validity window.
Its mapping list must equal the verification results and cover precisely the
selected batch. Signed parents form the approved chain from the destination
anchor. Publication expiration cannot exceed the original plan expiration;
extending consent requires a newly reviewed plan/manifest. Before dispatch,
recheck actual local objects/signatures and all live policy/approval state;
a previously stored `valid` record is not permission to ignore a later revocation.

| Mode | Authorization use |
|---|---|
| `ManualApproval` | One human approval with `sign_and_publish` authorizes signing and the exact manifest derived from that plan, conditional on verification and unchanged conditions. The daemon still records and checks the publication gate. |
| `FullyManual` | Human `sign` approval first; a separate human publication approval binds the derived publication digest and exact result OID. |
| `ManualPublication` | Policy permits signing; human publication approval binds the derived manifest. |
| `Automatic` | Explicit enrolled policy authorizes each operation; records identify the rule/revision rather than invent a human actor. |
| `SignOnly` | `sign` scope only; no publication capability can be derived. |
| `MonitorOnly`, `Disabled` | No signing plan dispatch; neither mode appears as an executable signing mode. |

An existing `sign_and_publish` approval is not automatically permission to use
another manifest after changing destination, scope, key, policy or transform.
A cryptographic signing retry may produce different signature bytes; once a
verified candidate is selected and its publication intent is durable, do not
substitute another OID under the same operation. Use reconciliation or a new
manifest/authorization as required. Remote compare-and-swap remains necessary
regardless of all local digest checks.

## 8. Expiry, cancellation and replay

At signing/publication dispatch, read the persisted job revision, plan digest,
authorization status, DCO attestation, current policy and pause generation under
the same local serialization barrier used to persist the intent. Reject expired,
revoked, rejected, cancelled or superseded records and mismatched expected state
revisions. Dispatch only the persisted operation intent and exact resulting
candidate, never client-provided Git arguments. A crash after external dispatch
requires reconciliation before retry; a digest cannot provide exactly-once
external signing or roll back a remote push.

A pending manual plan keeps its human gate when the default switches to automatic.
It must not be auto-abandoned and recreated just to acquire policy approval.
Tightening policy immediately blocks future dispatch. Already accepted remote
updates cannot be recalled; record the uncertain state and reconcile it.

## 9. Error categories and executable coverage

The reference oracle uses stable detailed codes such as `DUPLICATE_MEMBER`,
`SCHEMA_INVALID`, `NONCONTIGUOUS_SELECTION`, `SOURCE_PARENT_MISMATCH`,
`DESTINATION_ANCHOR_MISMATCH`, `SIGNER_FINGERPRINT_MISMATCH` and
`VERIFICATION_DIGEST_MISMATCH`. IPC translates them into its public error
categories with a bounded diagnostic code; it must not expose secret/raw metadata
in an error. A structural failure must not be retried with fewer checks.

Run the contract examples with:

```sh
python3 -m unittest discover -s tests/contracts -p test_approval.py -v
```

The fixtures include full-batch, selected-prefix and absent-destination plans,
verification profile/evidence, resolved transform and publication manifest, with exact canonical
byte files and expected digests. Tests mutate every document leaf, reordering,
unknown/duplicate fields, Unicode/numeric representation, expiration bounds,
parent chains, raw-byte transforms, signer identity and publication linkage.
These tests cover the design of AT-05/07/08/10/11/21/26 and ST-02/08/12/15/16;
real authorization, clocks, IPC peers, Git graphs, GPG and crash/replay behavior
remain mandatory integration tests before claiming those acceptance cases pass.

## References

- [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785), sections 3.1–3.2: the
  canonical JSON serialization framework used by the restricted profile.
- [RFC 4648](https://www.rfc-editor.org/rfc/rfc4648), sections 3–4: the base64
  representation used for exact Git metadata bytes.
- [Git commit-tree](https://git-scm.com/docs/git-commit-tree): commit construction
  and explicit author/committer fields; its actual output still requires validation.
