# 06 — Interfaces and operations

## 1. Configuration

Configuration is local, versioned, user-access-controlled, validated before
activation and never trusted from a monitored repository. See
[example YAML](../examples/config.yaml). JSON/YAML are intended input formats;
a formal schema and migration rules are foundation deliverables. Unknown
fields, unsupported modes/features, invalid mappings and conflicting profiles
must fail validation. Reload atomically, record policy revision and invalidate
affected authorization; do not silently fall back to a less strict policy.
Do not store credentials or real keys.

| Setting | Initial value |
|---|---|
| Mode | ManualApproval |
| Polling interval | 30 seconds |
| Concurrent fetches / signing / publication | 2 / 1 / 2 |
| Approval expiry | 24 hours |
| Retry initial / max delay | 10 seconds / 5 minutes |
| Operational log retention | 90 days |
| Startup reconciliation | On |
| Idle backoff | On |
| Telemetry | Off |
| PR auto-create / auto-merge | Off / prohibited |

Set resource budgets for refs, object storage, fetch/output sizes, commit range,
message size and process duration; establish tested numerical defaults during
Phase 0/1 (no unlimited production defaults). Retry only transient failures
with bounded exponential backoff/jitter; not policy errors, ambiguous writes
or user-cancelled prompts. Provide explainable status and manual reconciliation.
Polling detects observed refs, not every intermediate push; no promise of a
complete event history.

## 2. Discovery and host integration

MVP: generic Git polling and local filesystem notifications as hints plus
rescan (including packed refs). P1: provider API polling and explicit CLI
notification. P2: authenticated webhook ingestion as an untrusted discovery
hint, never an authorization; no inbound network listener in MVP. Respect
provider limits and user bandwidth; use backoff when idle or offline.
Provider PR/check APIs are optional and must not weaken core gates.

## 3. CLI contract (proposed)

    gpgsignsystem start
    gpgsignsystem stop
    gpgsignsystem status
    gpgsignsystem repo add <repository-url>
    gpgsignsystem repo list
    gpgsignsystem repo remove <repository-id>
    gpgsignsystem mapping add o3de --source "AgentFix/*" --destination "fix/*"
    gpgsignsystem policy set o3de --mode automatic
    gpgsignsystem policy set o3de --mode manual
    gpgsignsystem approval list
    gpgsignsystem approval inspect <plan-id>
    gpgsignsystem approval approve <plan-id>
    gpgsignsystem approval reject <plan-id>
    gpgsignsystem job list
    gpgsignsystem job inspect <job-id>
    gpgsignsystem audit list
    gpgsignsystem audit export --format json
    gpgsignsystem audit verify <export-file>
    gpgsignsystem pause --all
    gpgsignsystem resume --all

These commands are not implemented. Explicit inspect/approve must show and bind
exact plan digest, gate and scope; DCO consent is a distinct explicit input.
Support machine-readable output, stable errors/exit codes and noninteractive
status, but no noninteractive bypass of a required human decision. Start/stop
must respect single-instance ownership and safe cancellation. Removing a
repository disables monitoring; destructive cache deletion is separate.
CLI agent notifications are discovery hints, not approval.

## 4. IPC and GUI

Versioned local IPC with authenticated OS peer, ACLs, bounded messages, request
IDs, schema validation, and no secret material. Rust daemon is authoritative
for every state mutation. Avalonia presentation client can close independently.
No browser page, network listener or remote approval endpoint in MVP.
The UI must display daemon connection/status and cannot fake completion.

Dashboard: tray icon, running/paused/blocked status; registered repositories,
signed/pending counts, branch mappings and last sync, public key availability,
polling status, failure reasons. Per-global/repository/pattern/individual
mode selectors with inherited and effective values, non-overridable denies,
confirmation of automation changes, emergency pause/resume, key-profile
selection and notification acknowledgement. Notify on approval, conflicts,
locked keys, failed checks or policy blocks; avoid noisy repeated prompts.

Approval view: source/destination and expected head, base, immutable plan
digest, signing identity/public fingerprint, ordered commits, per-commit diff,
file/addition/deletion counts, binary/submodule/mode/workflow changes, signed
graph preview, CI/DCO/identity findings and expiry. Contiguous prefix selection
creates a replacement exact plan. Show all effective gates and required
consents; separate signing and publishing where configured. Confirm approval
or reject; show durable result from daemon. Never render commit content as
active HTML or execute repository code. Preserve the user's ability to review
large/binary changes; flag incomplete views rather than report them reviewed.

## 5. Operations

Windows: launch daemon at user logon through Task Scheduler, not LocalSystem;
tray client optional, GnuPG/Pinentry interacts with the user session. Stop,
suspend, sleep, restart, network transitions and locked keys must be safe.
Linux: systemd user service; macOS: LaunchAgent after qualification.
No operation while the PC is off; reconcile when it returns. Package signed
releases, document install/uninstall, dependency versions, logs and backup.
No telemetry by default, no automated external data upload. Optional signed
update feature later, never mandatory or unsigned. Internal adapters first,
no arbitrary DLL/plugin loading from watched repositories.
