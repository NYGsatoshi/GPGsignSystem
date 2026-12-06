# AUTH-01 — staged registry identity and independent checkpoint

This increment hardens the existing non-authorizing storage-v2 profile. It
does not authenticate endpoints or people and does not activate settings.

## Stable resource identities

In addition to the immutable revision check, the complete bounded staging
history must retain these relationships:

- An endpoint ID has one lexical canonical locator and repository owner.
  A lexical locator has one endpoint ID. Distinct access revisions and
  credential references remain permitted for the same endpoint.
- A registration ID retains its source/destination endpoint IDs. Within
  one configuration digest, repository and selected profile aliases and
  their stable IDs are bijective in their separate kind namespaces.
- A binding ID retains its registration, source endpoint/ref and destination
  endpoint/ref. Different historical policy revisions may reuse that exact
  binding. This initial append-only staging profile reserves every observed
  destination, including case-fold and directory-prefix conflicts; it also
  blocks a destination being used as a source across staged routes, and
  conflicting source bindings within one registration. Retirement, reservation
  release and chained routes are not supported by this profile.

These checks run before insertion and when reloading all persisted contexts.
They do not establish physical filesystem identity, provider repository
identity, credential authorization, key status, human consent or the current
enrollment state. They are deliberately conservative; later registry lifecycle
rules must replace the permanent staging reservations, not silently drop them.

## Exact catalog checkpoint v1

The host may call `StateStore::staging_checkpoint()` and retain the returned
`sha256:<64 lowercase hex>` independently of the SQLite directory.
`StagingCheckpoint::parse` validates the representation, and
`StateStore::open_staging_checked` checks the exact catalog during both the
read-only preflight and writer admission, together with the independent pause
audit checkpoint when supplied.

The digest is SHA-256 over the ASCII domain prefix
`GPGsignSystem\\0staging-checkpoint\\0v1\\0` (each escaped zero is one
NUL byte), followed by the existing restricted canonical JSON encoding of:

```json
{
  "contract_version": 1,
  "configuration_records": [
    ["configuration digest", 0]
  ],
  "resolution_records": [
    ["policy revision UUID", "configuration digest", "policy digest", "raw context SHA-256 digest", 0]
  ]
}
```

Arrays are sorted by configuration digest and policy revision UUID respectively,
using SQLite's binary primary-key ordering. The final integer in each row is
the original stored creation time in UTC seconds. Context hash is raw SHA-256
of the exact canonical context bytes, expressed in the same digest text format.
Configuration and effective policy digests retain their existing domain
separation. Typed projections and links are completely rederived and compared
before hashing; they are not independent authority. The new checkpoint is a
storage-specific digest, not an additional signing-plan domain.

A checkpoint represents the entire exact catalog, not a prefix. Legitimate
append changes it; replay does not. A host must update its separately protected
anchor after accepted changes, and treat an unexpected mismatch as a recovery
case, never silently re-anchor. This API does not automate anchor persistence
or its crash coordination. A coherent replacement of both the DB and anchor
is not detected. The pause audit checkpoint remains separate. No migration
bytes, signing permissions, live approval APIs or external dependencies change.

## Verification boundary

The new tests cover valid reuse, changed stable IDs/owners, overlapping
destination reservations, exact replay, append, a coherent rollback to an
earlier internally valid catalog, and independent checkpoint vectors.
A complete registry admission, persistent enrollment/revocation, actor and
endpoint authentication and activation generation fence remain required.
