# Phase 0: local IPC contract v1

Status: normative design contract; only the JSON shape/framing reference tests
exist. No Windows pipe server, Unix socket server, CLI, GUI, authenticated
session, or approval engine is implemented by this document.

The wire schema is [ipc.schema.json](../../contracts/ipc.schema.json).
The immutable document/digest contract is
[02-approval-digest.md](02-approval-digest.md). Its schema, application checks,
and this protocol are cumulative requirements; passing a JSON Schema validator
alone never authorizes an operation.

## 1. Identity and the manual-approval boundary

The daemon obtains the actor from the OS peer identity, then maps it to the
locally registered owner profile. An actor ID, identity name, approval claim,
client name, process name, signature-valid flag, or human-verified flag supplied
by a client is never proof of authority. Request fields for those assertions
are rejected. The desktop and CLI use the same narrow API; neither receives a
signing key or passphrase.

**An authenticated local OS user is not evidence of human presence.** An AI
agent or malicious program running with the owner's unrestricted OS privileges
can call the same IPC or CLI, alter owner-writable files, or access the user's
external signer. A confirmation dialog, random connection ID, obscured pipe
name, or client executable name does not remove that risk. The MVP boundary is
an otherwise trusted user session. Manual mode provides explicit recorded
workflow approval inside that boundary; it MUST NOT be advertised as preventing
an untrusted program under the same user from approving its own work.

For that stronger requirement, run the untrusted agent on a separate remote
machine or under a separately enforced OS account/sandbox with no access to
the approval socket/pipe, configuration, state, credentials or signing agent.
The signing worker still runs as the owner's user service. Enrolling an agent
branch does not grant the agent IPC rights. Local sandbox and cross-account
isolation require platform qualification before being claimed supported.
A future trusted user-presence authenticator requires a separate reviewed
contract. Signing-key touch/PIN requirements alone do not attest review of a
particular code diff.

### Windows

Use a local named pipe with an explicit security descriptor, scoped to the
owner SID and appropriate owner logon session. Do not inherit a default pipe
DACL. Use PIPE_REJECT_REMOTE_CLIENTS and verify the peer access token/SID.
Protect the first server instance against name squatting and reject an
unexpected existing server instead of connecting or granting it authority.
Validate endpoint ownership on both client and server sides; the actual
Windows ACL, token and instance code must be integration tested. A namespace
containing the SID is a naming convention, not authentication. Administrators
and same-user compromise remain outside this security claim. [R1, R2]

### Unix

Use a pathname Unix domain socket inside an owner-controlled runtime directory
(mode 0700; socket mode 0600), with ownership checked before connect/listen.
Reject symlinks, insecure ancestors, unexpected endpoint owners and stale
endpoints that cannot safely be attributed to this instance. Check OS peer UID
using the qualified peer-credential API; do not trust a PID in a JSON message.
An abstract socket without the equivalent verified ACL boundary is unsupported
in v1. Peer credential APIs vary by platform and must be qualified separately.
Tokio exposes peer credentials, but using that API does not implement these
policy checks by itself. [R3]

## 2. Transport and strict parsing

Each frame is a four-byte unsigned big-endian body length followed by exactly
that many UTF-8 JSON bytes. The length excludes its own four bytes. Body length
is 1 through the configured maximum, with 1,048,576 bytes as the default and
hard ceiling; validate it before allocating the body. The decoder
must handle fragmented headers/bodies and multiple consecutive frames. EOF
inside a frame is an incomplete request, never an implicit approval.

The body must be a single object, with no BOM, trailing second JSON value,
invalid UTF-8, duplicate member names at any depth, or unpaired Unicode
surrogates. All member names are ASCII. Maximum document depth is 32, counting the root as depth 1. A
production decoder must enforce depth while parsing, before unbounded nesting
is constructed. Numbers use integer lexical form only,
within the interoperable range -9,007,199,254,740,991 through
9,007,199,254,740,991; individual fields further restrict to nonnegative values.
Reject decimals, exponent notation, negative zero, NaN and infinity before
schema validation.
Reject unknown fields and methods. Base64 uses canonical padded RFC 4648
encoding, including re-encode equality after decode. Schema patterns are only
a first check; decoded size and canonical encoding are application checks.

A connection must complete hello within 10 seconds. Once any frame byte has
arrived, allow at most 5 seconds to finish that frame. Control requests have a
30-second response deadline; expensive work returns a durable operation/job ID
and proceeds through job status. Do not keep a request open for Git fetch,
Pinentry, signing, or publication. Permit at most one request awaiting a reply
per connection in v1, at most eight connections per user, and no unbounded
buffering. A slow/unresponsive reader is disconnected after a 5-second blocked
write. Stream deadlines and resource caps must be tested on both pipe and
socket implementations. These are proposed operational limits, not measured
performance claims.

Malformed framing, invalid UTF-8, duplicate keys, invalid request identity, or
unrecoverable parse errors close the connection without echoing the payload.
A structurally valid correlated request may receive a bounded typed error.
An unsupported protocol version receives UNSUPPORTED_VERSION only when its
request identity can be safely parsed, then the server closes the connection.
No automatic downgrade is permitted.

## 3. Session and request envelope

The first request is hello and contains version=1, type=request, request_id,
method=hello and params with client_name/client_version. Those display strings
are untrusted metadata. The daemon responds with a newly generated session_id,
instance_id, protocol_version=1, the configured max_frame_bytes (4096 through
1048576; default 1048576), and
manual_authorization_boundary=trusted_user_session.

All subsequent requests carry the exact session_id and a new request_id, both
non-nil canonical lowercase UUID strings. Session IDs are connection correlation,
not bearer credentials or proof of human approval. The daemon derives peer
identity independently for every accepted connection. It rejects requests
before hello, repeated hello, wrong session IDs, or reused request IDs within
a session. A daemon restart generates a new instance_id; a reconnect always
requires hello and a fresh session_id.

A successful response uses type=success, the request_id and session_id, and one
strict result variant identified by result.kind. An error response uses
type=error and an error object. Clients verify request/session correlation and
that the result kind matches the request method. A response is never accepted
as an incoming request. No unsolicited event push is supported in v1; events
are retrieved by events.read.

All mutations additionally require operation_id and expected_state_revision.
The revision belongs to the resource specified in the method table. A plan
review revision is the row_version of its owning active signing_job, not a
mutable revision of the hashed plan bytes. Approval/revocation and relevant job
state changes increment it transactionally. Global mutations use the singleton
daemon_control revision. UUID syntax is defined in the schema; production IDs must be unpredictably generated
and collision checked, without treating unpredictability as access control.

## 4. Methods and response contracts

| Method | Parameters | Result kind | Revision / effect |
|---|---|---|---|
| hello | Client display name/version | hello | Establish authenticated connection context. |
| status.get | Empty | status | Global worker state and counts; no side effect. |
| plan.inspect | plan_id, document_kind=signing/publication | document | Exact immutable stored document descriptor; no signing. |
| plans.list | cursor or null, page_size 1..100 | plans | Stable snapshot page; cursor bound to actor and filter. |
| job.inspect | job_id | job | Current durable state/revision and typed reason. |
| jobs.list | cursor or null, page_size 1..100 | jobs | Stable snapshot page; no hidden unlimited result. |
| operation.get | operation_id | operation | Same actor's durable mutation outcome. |
| document.read | read_handle, offset, length 1..262144 | chunk | Exact immutable bytes; no arbitrary path access. |
| events.read | after_sequence, page_size 1..100 | events | Bounded invalidation/status events, not raw audit export. |
| configuration.validate | Empty | document | Read fixed owner configuration location, validate and stage immutable effective configuration; no activation. |
| configuration.activate | configuration_digest | operation | Global revision; activate exactly staged configuration in a transaction. |
| approval.decide | Exact plan/gate/digest, approve/reject, reason, optional distinct DCO attestation | operation | Plan revision; record decision, never trust client verification. |
| approval.revoke | approval_id, reason | operation | Owning plan revision; revoke unconsumed authorization and stop future dispatch. |
| service.pause | scope=all, reason | operation | Global revision; prevent new signing/publication dispatch. |
| service.resume | scope=all | operation | Global revision; revalidate jobs, never revive rejected/expired approvals. |
| reconcile.request | job_id | operation | Job revision; schedule safe reconciliation, not blind retry. |
| discovery.hint | Registered endpoint_id and fully qualified branch ref | hint | Rate-limited hint only; never grants enrollment, signing or publication rights. |

Configuration editors behind repo/mapping/policy CLI commands update only the
registered local configuration and use validation/activation above. This API
accepts no client-selected file path, shell command, Git argv, signer program,
raw private key, passphrase, free-form payload to sign, or claimed verification
result. Provider webhook or remote approvals require a later protocol.

Client-facing events carry only sequence, type, resource ID and state revision.
They tell clients to refresh the authoritative resource. List cursors are
opaque, bounded, actor-scoped, expire after 10 minutes, and are not durable
authorizations. Lost/pruned events return CURSOR_EXPIRED and require a rescan;
do not imply a complete audit trail from the UI event feed.

### Exact document retrieval

A descriptor contains document_kind, optional plan_id, digest, read_handle,
size_bytes and state_revision. Signing/publication bytes are the canonical
bytes whose domain-separated digest is defined in the approval contract;
configuration bytes are the validated configuration with explicit defaults and
normalized fingerprint case, using the configuration digest domain. Its exact
formula is SHA256(ASCII("GPGsignSystem") || NUL || ASCII("configuration") || NUL
|| ASCII("v1") || NUL || canonical_json_utf8). The wire prefix is sha256:. The body is bounded
at 16 MiB and is fetched in chunks of at most 256 KiB decoded bytes. A read
handle is bound to its immutable document, OS actor and connection session,
expires after 10 minutes, and is invalid after reconnect. The client must
re-inspect to obtain a new handle; no plan changes are made by that operation.

Each chunk echoes read_handle and offset and contains bytes_b64 and eof.
The server may return fewer decoded bytes than requested to fit the effective
frame limit, accounting for base64 expansion and envelope overhead. It must
never silently drop the remainder; the client advances by the actual decoded
byte count. Offset
is a byte offset into the stored canonical document. The server validates
range and emits eof only at the exact end; empty chunks are allowed only for
an offset equal to total size. The client must verify contiguous offsets,
exact total length and the relevant domain-separated digest before presenting
approval controls. Duplicate/out-of-order chunks must not silently produce a
different document. Incomplete or truncated review data is shown as incomplete.
A UI may display an abbreviated diff, but must not label it fully reviewed or
infer approval from mere successful retrieval. Diff pages are capped at 64 KiB;
4 MiB total is a preview budget, not permission to hide remaining changes.

### Approval and DCO

A signing decision carries plan_id, plan_digest, gate=signing, decision and
reason. A publication decision also carries publication_digest and uses
gate=publication. The daemon compares every digest against its own stored,
validated document and required gate. It never signs bytes supplied in the
request. It checks plan state, expiration, policy/key revision, destination
expectation and prior decisions in the same decision transaction.

For AttestOnApproval, an approving signing request additionally requires:

    "dco_attestation": {
      "accepted": true,
      "identity_b64": "<canonical base64 of the planned attestor identity>",
      "plan_digest": "sha256:<the exact signing-plan digest>"
    }

The daemon compares the identity bytes and digest to the plan and the actual
actor's registered identity. Rejecting a plan has no attestation; publication
approval does not retroactively attest DCO. Missing or mismatched consent
blocks. Same-user process authentication has the limits described in section 1;
the record is an explicit authenticated local request, not cryptographic proof
that a human read the contribution.

## 5. Optimistic concurrency, replay and cancellation

Before accepting a new mutation, resolve its actor, look up the durable
(actor_id, operation_id), and validate the request's semantic fingerprint. The
fingerprint binds method, params and expected_state_revision using the
canonical JSON profile and a separate request-fingerprint domain; it excludes
request_id/session_id so a reconnect can safely query/repeat the same intent.
Use the registered ipc-request domain: SHA256(ASCII("GPGsignSystem") || NUL
|| ASCII("ipc-request") || NUL || ASCII("v1") || NUL || canonical_json_utf8).
The exact fingerprint document has only method, params and
expected_state_revision. Prefix the resulting SHA-256 as sha256: on the wire.

Persist the semantic operation result without old request/session correlation
fields; wrap it in the current request/session response on replay.
An identical existing key returns the recorded operation outcome without
performing the mutation again, even if the resource has since advanced. A
different fingerprint with the same key returns IDEMPOTENCY_CONFLICT. An
existing key is not permission to rerun signing/publication. For a new key,
compare the resource revision and authorization, then atomically persist
operation intent, state transition/approval and audit event before replying.
Use conditional update/transaction checks to reject a stale revision; never
silently apply a decision to the next plan version. Retain a tombstone for a
used operation key when payload retention expires; never make a used key
fresh again. Database responsibility is detailed in
[04-persistence.md](04-persistence.md).

Connection loss after acceptance leaves the durable operation in effect. On
reconnect the client queries operation.get using the same operation_id, rather
than issuing a fresh approval. Socket close, UI close or control-request timeout
does not cancel an accepted signing/publication job. service.pause prevents new
dispatch and may request safe cancellation, while in-flight external effects
must be reconciled. Approval revocation cannot unsign an object or undo a push
already accepted by a remote. Responses distinguish accepted work from completed
work; the absence of a success response never proves a push did not occur.

## 6. Error vocabulary

| Code | Meaning / client action |
|---|---|
| UNSUPPORTED_VERSION | No compatible protocol; reconnect only after supported upgrade. |
| INVALID_REQUEST | Invalid known envelope/parameters; fix input. |
| UNAUTHENTICATED / FORBIDDEN | Missing/unauthorized OS peer or operation rights; no sensitive details. |
| NOT_FOUND | Resource not accessible in this actor's scope. |
| STALE_REVISION | Refresh authoritative resource; review a new decision if necessary. |
| STALE_PLAN | Digest, source, policy/key, or destination no longer fits required plan. |
| APPROVAL_EXPIRED | Obtain a fresh review/plan; no automatic extension. |
| POLICY_BLOCKED / DCO_REQUIRED | Explain the policy or missing explicit attestation. |
| KEY_LOCKED | Availability status only; no passphrase in IPC. |
| BUDGET_EXCEEDED / BUSY | Bounded capacity reached; wait or change locally authorized limits. |
| RECOVERY_REQUIRED | Reconciliation must finish before more effects. |
| IDEMPOTENCY_CONFLICT | Operation ID reused with different semantics; never auto-retry. |
| CURSOR_EXPIRED | Rescan/paginate from current state. |
| INTERNAL_ERROR | Redacted failure with local diagnostic reference; no secret output. |

Errors contain code, a sanitized message of at most 512 Unicode scalar values,
retryable, optional resource_id and optional state_revision. retryable concerns
the control call only; it never authorizes an external-effect retry. Do not
return raw Git/GnuPG stderr, credential-bearing endpoints, stack traces,
private diff content or SQL to an unauthenticated client. Size limits apply
even when generating errors.

## 7. Validation and sources

The reference tests in tests/contracts/test_ipc.py validate strict framing and
JSON syntax, versioned message shape, bounded chunking/pagination, mandatory
mutation identity/revision, separate publication digest, and rejection of
client authority/verification assertions. They do not test named-pipe ACLs,
Unix credentials, human presence, persistent idempotency, actual daemon
concurrency, signing or network publication. Those remain runtime acceptance
gates ST-04, ST-05, ST-08, ST-09, ST-12 and ST-15.

- R1: [Microsoft named-pipe security](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights).
- R2: [Microsoft CreateNamedPipeW](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createnamedpipew).
- R3: [Tokio UnixStream peer credentials](https://docs.rs/tokio/latest/tokio/net/struct.UnixStream.html#method.peer_cred).
- R4: [JSON Schema 2020-12](https://json-schema.org/draft/2020-12).

Protocol restrictions and numerical limits above are project design decisions,
not defaults claimed for those external libraries.
