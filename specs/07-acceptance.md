# 07 — Acceptance specification

All 30 original acceptance cases remain required before the full MVP is
declared operational. The headless core milestone does not imply GUI acceptance.
Tests must use isolated temporary repositories, disposable credentials and test
signers, with no live personal key. Mark each case Not Run, Pass, Fail or
Blocked, include exact revision, platform, Git/GnuPG version, test command
and evidence. The [Phase 0 reference checks](phase-0/validation-2026-12-03.md)
exercise selected contract properties only. None of the following AT/ST cases
is claimed fully qualified as product runtime behavior by those checks.

| ID | Required observable result |
|---|---|
| AT-01 | Detect new matching ref; enrollment prevents unregistered signing. |
| AT-02 | Sign multiple eligible linear commits in parent order. |
| AT-03 | Append D after A–C; sign only D. |
| AT-04 | A'–C' OIDs remain unchanged across append/restart. |
| AT-05 | Compare tree OIDs per source/signed commit; mismatches block. |
| AT-06 | Verify actual expected fingerprint; wrong key/invalid signature blocks. |
| AT-07 | Preserve author bytes, email, date/timezone and allowed message fields. |
| AT-08 | Manual gate prevents signing before exact approval. |
| AT-09 | Auto -> manual immediately prevents new unauthorized dispatch. |
| AT-10 | Manual -> auto affects new plans only; existing pending plans stay manual. |
| AT-11 | Appended commit is not covered by an earlier approval. |
| AT-12 | Detect amend/rebase; halt automatic path without changing destination. |
| AT-13 | Concurrent destination modification/deletion produces conflict. |
| AT-14 | Unregistered/default/base/other refs are not pushed. |
| AT-15 | Locked key blocks/queues safely; no passphrase ingestion or bypass. |
| AT-16 | Recover from offline/transient network error with bounded retry. |
| AT-17 | Restart from each durable checkpoint without unsafe publication. |
| AT-18 | Push accepted but DB not updated: reconcile exact OID, no duplicate signing. |
| AT-19 | Monitor multiple registered repos with bounded parallelism. |
| AT-20 | Malicious hook, config, filter, helper and repository scripts are not executed. |
| AT-21 | No unapproved DCO addition; required missing consent blocks. |
| AT-22 | Emergency pause prevents new dispatch, reconciles in-flight operations. |
| AT-23 | Audit chain verification detects changed/reordered/missing records relative to anchor. |
| AT-24 | Large repository processing without checkout, within qualified budgets. |
| AT-25 | Mapping conflicts, cycles, collisions and protected targets rejected. |
| AT-26 | Expired/stale/revoked approval or changed policy blocks. |
| AT-27 | Separate source/destination repositories preserve required object graph and tree. |
| AT-28 | Unknown headers, unsupported encoding and non-lossless transform block. |
| AT-29 | Managed refs retain objects through GC and restart. |
| AT-30 | Closing desktop UI does not stop worker or lose pending approval. |

## Additional security and protocol gates

| ID | Required result |
|---|---|
| ST-01 | Exact old OID/absence lease rejects a race between check and push; no unconditional force. |
| ST-02 | Approval digest golden vectors and mutation tests bind all required fields. |
| ST-03 | Reject unsafe refs, path/argument injection, unapproved transports and helper/config overrides. |
| ST-04 | Same-user authenticated IPC only; reject unauthorized peer, oversized/invalid request and replay across plans. |
| ST-05 | No raw private key/passphrase in daemon/client, argv, env, logs, DB, exported audit or fixtures. |
| ST-06 | Test unavoidable owned secret-buffer wiping on normal/error/cancellation paths; document abort/OS limits; no absolute erasure claim. |
| ST-07 | Verification rejects wrong subkey, revoked/expired keys according to policy, malformed output and provider/local mismatch. |
| ST-08 | SignOnly/MonitorOnly/Disabled and both independent approval gates prohibit disallowed effects. |
| ST-09 | Untrusted commit/filename content is inert in CLI and GUI; no external diff or textconv execution. |
| ST-10 | Cross-repository missing base, incompatible object format, merge commit or unsupported adoption blocks. |
| ST-11 | Concurrent processes, DB failure, object loss, GC and interrupted intent recover or fail closed. |
| ST-12 | DCO consent is separate and bound to exact authorizing person, plan and commit set. |
| ST-13 | CI evidence is bound to exact source/signed OID and trusted policy; validation-ref publication separately approved. |
| ST-14 | Source deletion, key rotation and destination adoption never silently rewrite prior signed history. |
| ST-15 | Pause/policy-change race tested at signing and publication dispatch; ambiguous remote outcome reconciled. |
| ST-16 | Non-UTF-8/extra header/line-ending fixtures preserve approved bytes or block before publish. |
| ST-17 | In-flight objects and durable audit anchors survive retention and backup/restore. |
| ST-18 | Budget exhaustion and malformed/oversized Git input produce bounded failures without credential exposure. |

Unit tests cover domain rules, property tests exercise ref mapping and canonical
digests, integration tests use real Git and disposable GnuPG keyrings, recovery
tests inject faults at durable boundaries, compatibility tests cover supported
transport/OS/toolchain combinations, and E2E covers real client/daemon IPC.
Use CI with rustfmt, clippy, build, tests, dependency/license/advisory checks,
and Windows packaging smoke tests when implemented. No unreviewed relaxation
of gates to make CI pass. Distinguish real Git tests from mocked provider tests.
Phase 0 establishes fixture/tool versions, measurable resource budgets,
platform matrix and traceability. Public releases require all applicable cases
passing, reviewed security limitations and reproducible evidence; deferred
features must be disabled and explicitly documented.
