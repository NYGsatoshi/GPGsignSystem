# 05 — Persistence, state and recovery

## 1. Durable lifecycle

```mermaid
stateDiagram-v2
    [*] --> Discovered
    Discovered --> Fetched
    Fetched --> Analyzed
    Analyzed --> AwaitingSigningApproval
    AwaitingSigningApproval --> Approved
    Approved --> Signing
    Signing --> Verifying
    Verifying --> AwaitingPublicationApproval
    AwaitingPublicationApproval --> Publishing
    Publishing --> Published
    Verifying --> SignedOnly
    AwaitingSigningApproval --> Rejected
    AwaitingPublicationApproval --> Rejected
    Signing --> KeyLocked
    Publishing --> Conflict
    Publishing --> RetryPending
    RetryPending --> Publishing
```

Logical pipeline states may be traversed immediately for automatically approved
plans, but gates and evidence must still exist. Monitor-only stops before any
signing; SignOnly ends at SignedOnly. Other states include Blocked, Failed,
Cancelled and Superseded, with typed reason, previous durable checkpoint and
permitted recovery transition. Terminal outcomes cannot silently return to
active state. A retry of a recoverable failure is not a new approval. Rejection,
supersession, cancellation and expiry invalidate unused authorization.
A blocked plan can resume only after its cause is resolved and plan remains
valid; otherwise generate a new plan. A crash in Signing or Publishing requires
reconciliation, not blindly jumping to the next state.

## 2. Data model (SQLite)

All IDs are local stable typed IDs. OIDs include hash algorithm. Public
fingerprints only; no key data or passwords in storage.

| Entity | Principal fields / relationships |
|---|---|
| Repository | id, display_name, enabled |
| RemoteEndpoint | id, repository_id, role, canonical_identity, transport, credential_reference |
| BranchMappingRule | id, repository_id, pattern, target_template, revision |
| BranchBinding | id, rule_id, source_endpoint/ref, destination_endpoint/ref, enrollment_status, active_epoch |
| HistoryEpoch | id, binding_id, base_oid, source_head, signed_head, status |
| CommitMapping | epoch_id, source_oid, transform_id, signed_oid, source_tree, signer, verification |
| SigningJob | id, epoch_id, plan_id, state, reason, attempt, checkpoint, timestamps |
| SigningPlan | id, epoch_id, snapshot, ordered commits, transform, policy_revision, digest, expiry |
| ApprovalRecord | id, plan_id, actor/rule, gate, digest, decision, timestamps, use/revocation |
| SigningKeyProfile | id, format, public fingerprint, key constraints, provider_ref |
| IdentityProfile | id, allowed authors, committer, DCO identity |
| PolicyRevision | id, scope, parent revision, canonical policy, digest |
| PublicationRecord | id, plan_id, expected_old, signed_head, intent/status, observed_oid |
| AuditEvent | id, sequence, event_type, actor, plan/job, payload digest, previous_hash, hash, time |
| Notification | id, job_id, kind, severity, acknowledgement |

Unique destination identity/ref among active bindings; unique mapping key
(binding/epoch, source OID, transform ID, including mapped parent context);
one active mutation per destination; unique plan digest within appropriate
scope and digest version; foreign keys and transactional state checks. A
mapping is reusable only when actual object, parents, transform and signature
policy verify; not merely because a row exists.

```mermaid
erDiagram
    REPOSITORY ||--o{ REMOTE_ENDPOINT : owns
    REPOSITORY ||--o{ BRANCH_MAPPING_RULE : defines
    BRANCH_MAPPING_RULE ||--o{ BRANCH_BINDING : discovers
    BRANCH_BINDING ||--o{ HISTORY_EPOCH : tracks
    HISTORY_EPOCH ||--o{ COMMIT_MAPPING : contains
    HISTORY_EPOCH ||--o{ SIGNING_JOB : schedules
    HISTORY_EPOCH ||--o{ SIGNING_PLAN : plans
    POLICY_REVISION ||--o{ SIGNING_PLAN : binds
    SIGNING_PLAN ||--o{ APPROVAL_RECORD : requires
    SIGNING_PLAN ||--o{ PUBLICATION_RECORD : produces
    SIGNING_JOB ||--o{ AUDIT_EVENT : records
```

## 3. Consistency and crash recovery

Store objects in the managed bare Git object database and durable metadata in
SQLite. SQLite and Git/network mutations are not one atomic transaction.
Use durable intent/result records plus reconciliation; write each required
object and its managed ref before marking a mapping available. Record intent
before dispatching a non-idempotent signing or publication side effect. Maintain
recovery refs for all outstanding plans, mappings and audit-required objects;
do not allow Git GC to remove them. Recovery refs are never pushed implicitly.
Test interruptions before and after every external mutation and DB commit.

At startup acquire a user-instance writer lock, migrate/validate storage,
validate objects and ledger, read destination refs and reconcile pending
intents. If push happened before DB recording, exact remote signed head
proves the desired state; record observed result without re-signing. If signing
completed but its OID was not durably captured, reuse only a verifiably matching
object/record; otherwise require safe reauthorization or regenerate before any
publication. Never claim exactly-once external signing; provide idempotent
observable publication and stable published mappings. On DB corruption or
missing objects, enter read-only/blocked recovery, not automatic overwrite.

Use SQLite transactions, foreign keys and durable settings, versioned forward
migrations and backups; qualify journal mode and crash behavior on supported
filesystems. Document backup/restore of DB, configuration and managed objects
as a consistent unit; backup excludes private keys. Bounded retention and
cleanup must not delete pending intent or active mapping dependencies.

## 4. Concurrency and audit

Serialize per destination globally across bindings; sign concurrency default
one, fetch/publication two. Separate repositories may run concurrently subject
to limits. Single Writer per destination across PCs in MVP: local locks do not
enforce distributed exclusion; remote lease prevents lost updates, and conflicts
stop. No distributed failover.

Append structured audit events for registration, policy changes, approvals,
rejections, job transitions, signer verification, conflict, publish and recovery.
Hash canonical event representation with previous hash and sequence; version
the format. Audit is tamper-evident relative to a trusted checkpoint, not
tamper-proof against an administrator who can rewrite the whole ledger. Export
requires explicit user action, redaction and a verification tool. Default
90-day operational log retention; durable mapping, authorization and active
recovery records are not purged by that rule. Rotation must preserve verifiable
chain anchors and document gaps. Use local timestamps plus UTC representation,
and reject suspicious clock regressions for expiration-sensitive actions.
