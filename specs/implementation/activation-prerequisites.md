# Configuration activation — prerequisites and storage-v2 design

Status: **implementation design, not an implemented storage migration or an
activation API**. Version: 0.3.0 development, 2026-12-03.

The current Rust configuration and policy values establish document consistency.
A policy resolver can additionally establish that a policy follows a particular
configuration and resolution snapshot. Neither result authenticates the snapshot
or permits the daemon to activate it. This document specifies the remaining
storage and admission work needed to connect those values to live control.

The [configuration contract](../phase-0/06-configuration.md),
[IPC contract](../phase-0/03-ipc.md) and
[persistence contract](../phase-0/04-persistence.md) remain normative. The accepted
[storage-v1 migration](../../contracts/sqlite/0001_initial.sql) is unchanged.
The proposed table names below are a concrete design for a future reviewed
storage-v2 contract; no SQL artifact is declared accepted by this document.

## 1. Existing boundaries

Storage v1 contains `daemon_control.active_configuration_digest` and immutable
`policy_revision` rows. It has no place for normalized configuration bytes,
role-specific endpoint/profile revisions, the configuration-to-policy derivation
record or the current policy selected for each binding. A digest-shaped string
in the control row cannot reconstruct or verify these missing records.

The current `gpgsign-state` implementation also deliberately admits only paused,
unconfigured state. It requires every business table to be empty, recognizes
only `service.pause` receipts and `service.paused` audit events, and verifies
that the global control revision equals the audit sequence and receipt count.
These are checked implementation invariants, not holes that a new caller may
bypass. Changing a predicate to accept nonempty tables would remove validation
without supplying the missing semantics.

The SQLite version marker has an additional compatibility constraint:
`schema_migration.version` is constrained to `1`, `user_version` is `1`, and
the runtime compares the complete schema against its compiled migration. Adding
tables while keeping the original marker/checksum would not be a compatible
implementation of storage v1.

Do not repurpose `policy_revision` for configuration or registry documents.
Their digest domains and validation rules differ. Do not use the audit ledger
as an untyped configuration blob store: its per-event limit is 1 MiB, which
cannot contain every admitted 1 MiB configuration plus an event envelope.

## 2. Required trusted admission

Before activation, a future host must obtain the following facts through its
trusted local admission path. Deserializing a context document, constructing a
UUID, claiming `binding_state: "enrolled"` in a context or receiving
`enrolled: true` in a policy supplies none of these facts.

| Admission | Required evidence and linkage |
|---|---|
| Configuration origin | Fixed owner-controlled location outside watched repositories; ownership, access restrictions, file identity and exact normalized bytes |
| Local actor | Authenticated peer and permission for configuration activation; an `ActorId` string is a projection, not authentication |
| Repository/endpoint | Stable registered resource identity, role-specific access revision, approved transport, resolved aliases, admitted local paths/host identity and supported Git object format |
| Signing profile | Registered provider and exact primary/subkey fingerprint, available supported key and current key-status/admission generation |
| Identity profile | Immutable committer, allowed-author and optional DCO-identity snapshot; no implied DCO attestation |
| Binding | Existing concrete source/destination endpoint IDs and head refs, destination reservation, current enrollment state and no retirement |
| Automatic scope | Explicit locally authorized scope covering this binding, selected profiles and operation; current revocation and validity state |
| State freshness | Current control/registry generations, pending manual ranges, relevant plan/approval state and pause fence |

Endpoint lexical normalization is useful for comparison but does not establish
physical or remote identity. Configuration aliases must resolve to the registered
records above. The same revision UUID must never name different snapshot bytes,
incompatible record kinds or different owners. Existing record reuse requires
exact content and linkage equality; conflicting reuse must fail without
replacement. A stable endpoint ID is different from an access revision ID:
source and destination may share a registered resource while using distinct
role-specific revisions or credential profiles, as the storage-v1 contract
already permits. Do not require those distinct access snapshots to be identical
merely because they refer to the same endpoint.

Registration, enrollment, automatic-scope and profile changes that can affect
authorization must participate in the authoritative generation/fence protocol.
External key revocation or remote identity changes still require fresh checks
at dispatch; a successful earlier activation is not an indefinite admission.

## 3. Proposed durable records

The following additions keep authoritative snapshots separate from mutable
selection projections. Every canonical document needs a frozen schema, byte
limit, digest domain/version and projection validator before its SQL definition
is admitted. Reuse an existing domain only for that exact existing contract.

| Proposed record | Key, links and retention rule |
|---|---|
| `configuration_snapshot` | Configuration digest primary key; normalized canonical bytes capped at 1 MiB, contract version and creation time. Immutable. Recompute normalization, canonical encoding and digest on insertion/load. |
| `endpoint_access_revision` | Revision UUID; stable `remote_endpoint.id`; exact role/access locator, transport and opaque credential-profile reference in immutable canonical bytes. Does not contain a secret or select access solely from the endpoint row. |
| `signing_profile_revision` | Revision UUID and stable registration ID; immutable provider, full primary/subkey fingerprints and associated admission reference. |
| `identity_profile_revision` | Revision UUID and stable registration ID; immutable committer, complete author allowlist and optional DCO identity. |
| `policy_scope_revision` | Revision UUID; explicit global/repository/pattern/binding role, owner/selector, canonical partial policy and configuration origin. Ordered scope membership is checked against the resolver's actual selection. |
| Configuration selection links | Typed links from configuration digest and alias/role to exact repository, endpoint, signing, identity and scope revisions. Use foreign keys to the corresponding typed tables, not an unchecked polymorphic UUID column. |
| Enrollment and scope facts | Append-only local enrollment/automatic-scope decisions and revocations, bound to the concrete binding, authenticated actor, authority scope and applicable generation. Existing `branch_binding.enrollment` is a checked current projection of those facts. |
| `policy_derivation` | Effective `policy_revision.id` plus configuration digest, concrete binding, ordered input revision links and exact resolver-input provenance. The policy bytes remain in the existing `policy_revision` table. |
| `binding_policy_state` | One current selection for each binding: active configuration digest, effective policy revision and control generation. Mutable only within the activation/control transaction. |
| `configuration_activation` | Append-only activation fact: actor/operation, prior and resulting control revisions, configuration digest, admitted input generation and the complete policy-selection set or its typed immutable manifest. |
| Manual-range facts | Append-only held range and separately authorized disposition, linked to binding/history epoch, exact source range and original manual policy. They survive replacement plan IDs and policy changes. |

The active control digest must resolve to a stored configuration snapshot and
activation fact. Each current binding policy must derive from that activation's
exact configuration and admitted inputs. An existing policy revision may be
reused only when its complete inputs and provenance still match; otherwise
materialize a new immutable revision. Matching a mode name is insufficient.

The configuration includes aliases rather than authoritative registrations.
Store both the canonical configuration and its typed resolution links so that
reopen can verify the relationship. Effective-policy bytes contain revision IDs;
those IDs require the retained snapshot records to make them independently
checkable after restart.

### Staging lifetime

The smallest staging implementation may keep immutable validated documents in a
bounded host-owned memory cache keyed by configuration digest. Losing that cache
on restart requires validation again and grants no authority. The IPC caller
continues to request the exact staged configuration digest.

Durable staging is optional additional work. If implemented, it must explicitly
record validation/admission provenance and freshness, and distinguish staged
documents from activated documents. A stored document or old successful
validation result must never bypass current admission. No direct CLI database
write command is part of this design.

## 4. Activation transaction and API boundary

The future internal API should accept a private host-produced activation
preparation plus the authenticated actor, operation ID, expected global revision
and trusted current time. A preparation binds the exact validated configuration,
complete affected-binding inventory, admitted registry generation and resolved
policies. Its public construction must not be available through a raw snapshot
parser. It is an internal data structure, not a bearer credential.

The IPC request remains `configuration.activate` with `configuration_digest`,
`operation_id` and `expected_state_revision` as specified by the accepted
contract. The server finds the staged bytes and creates/rechecks its preparation
from trusted state; it does not accept a client-supplied preparation, enrollment
boolean or replacement policy digest.

Perform expensive filesystem/provider admission before the short write
transaction. Under the host's control fence, begin `IMMEDIATE` and then:

1. Verify durable state and check `(actor_id, operation_id)` first. An identical
   semantic request returns its original receipt before today's revision check;
   different semantics for that key are an idempotency conflict.
2. Check the current global revision, preparation generation, actor permission,
   exact staged digest and complete affected-binding inventory. Abort if any
   input changed while admission was being performed. Do not hold the SQLite
   transaction across network work, GnuPG or a human prompt.
3. Insert or compare the exact immutable configuration, registration, scope and
   policy snapshots and their derivation links. Existing UUIDs/digests must match
   both bytes and typed ownership links; never use `REPLACE` to conceal conflict.
4. Reconcile all current policy selections, disabled/removed repositories and
   bindings, manual-range facts and incompatible unconsumed authorizations.
   A retired binding cannot become enrolled merely because a file names it.
5. Advance the global control generation exactly once and update the active
   configuration and per-binding selections together. Preserve the existing
   emergency-pause state. Activation does not implicitly resume dispatch.
6. Append the activation audit fact and canonical semantic operation receipt in
   the same transaction. Return a completed result only after successful commit.

On a known pre-commit failure, roll back explicitly. A failed commit or rollback
blocks the handle as recovery-required, following the current state behavior.
Reopen through full validation and query/retry the same operation ID; never
assume an I/O error proves that the transaction did or did not persist.

The first persistence implementation may admit only paused activation with no
jobs, approvals or dispatched intents, and explicitly reject richer state. That
is a bounded implementation profile, not permission to omit snapshot/admission
checks or to advertise general policy changes. Supporting active work requires
the invalidation rules below before that profile can be widened.

## 5. Invalidation and manual holds

For a changed effective revision or admission provenance, conservatively revoke
incompatible unconsumed authorizations and prevent new dispatch. The comparison
must include exact source/destination, key, identity, scope, transform and policy
facts rather than a broad mode ordering. Completed historical records remain
immutable. Already-dispatched operations enter reconciliation; revocation does
not assert that a remote side effect was undone.

Manual-to-automatic changes apply only to new eligible work. A manual backlog
must be identified by its binding, epoch and exact source range, with durable
overlap checks; a plan UUID alone cannot identify that obligation. A new plan,
discovery event, restart, cancellation or supersession must not erase it.
Disposition of a held range needs the distinct authorized action specified by
the approval contract. Merely setting an automatic-scope claim is insufficient.

The fixed `pending_manual_hold: true` policy field describes this rule. It is
not evidence that all relevant range records exist. Their creation, lookup,
overlap handling and authorized disposition need their own contract and tests
before active policy changes are implemented.

## 6. Audit and reopen validation

Generalize audit verification by event type and affected resource. The current
identity `audit sequence == global revision == receipt count` must not be
retained once job mutations, validation events or other resource revisions can
occur. Keep old pause events verifiable with their original bytes and hashes.
Validate each new event's schema, digest, projections, operation linkage and
resource revision transitions; unknown types remain unsupported.

Reopen must reconstruct and verify the current projections from authoritative
records: configuration bytes/digests, immutable revision identity, typed links,
policy derivation, activation history, active selections, enrollment/revocation
facts and manual-range state. Check all records needed for the admitted profile,
including orphan or extra records, not only the current active pointer.

Audit payloads should bind bounded identifiers/digests and typed manifest records
rather than duplicate an unbounded activation set. The manifest must prove exact
coverage of affected bindings. An independently retained checkpoint is still
required to detect database rollback/replacement; an internally consistent
snapshot and audit chain are not independent authenticity evidence.

## 7. Migration and acceptance gates

Keep `0001_initial.sql` and its accepted checksum unchanged. A reviewed version-2
migration must deliberately replace the version-1-only migration metadata
constraint, add the necessary records/guards, record its own identity, and set
the new schema version atomically. Compile and compare a trusted schema for
every admitted version; do not infer compatibility from a few table names.

Opening an old store must not silently upgrade it. An explicit protected upgrade
operation needs validated v1 input, a verified backup/recovery procedure,
exclusive ownership, interruption handling and a post-migration full check.
Old binaries must reject v2 without migrating or changing stored records; new
binaries must either support a verified v1 read/upgrade path or clearly refuse
it. Read-only SQLite admission can still access shared-memory sidecars under
the existing storage contract. A failed/partial upgrade is
never a reason to recreate or discard the existing state.

Required evidence before claiming activation includes:

- Deterministic resolver vectors with exact registration/profile/scope linkage
  and rejection of mismatched or reused revision identities.
- Trusted-file, peer, endpoint, key and enrollment admission tests, including
  changes between staging, preparation, commit and dispatch.
- Real SQLite transaction tests for activation, retry after later revisions,
  stale revisions, conflicting operation reuse and late-write/commit failures.
- Reopen rejection of altered snapshots, projections, missing/extra policies,
  incomplete binding coverage, stale profile/scope facts and ledger rollback.
- Manual-to-automatic backlog preservation and tightening/revocation tests
  across restart and replacement plans before admitting active-job state.
- Native Windows/Linux migration, backup and interrupted-upgrade tests, with
  existing unqualified filesystem and physical-durability gates reported.

Until these requirements are implemented and verified, the current state library
must remain paused/unconfigured. Policy resolution and snapshot comparison can
be completed independently and tested without claiming live activation.
