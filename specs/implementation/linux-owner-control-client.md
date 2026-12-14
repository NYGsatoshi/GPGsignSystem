# AUTH-01 — Linux owner-control client

The typed client connects to the existing
[Linux owner-session control server](linux-owner-control.md). It requires
a trusted runtime-directory path and an independently obtained expected
server instance UUID. Before sending hello it checks the owner, ancestors,
0700 runtime directory, 0600 pathname socket, device/inode and kernel peer
UID. It rechecks endpoint identity and peer UID around exchanges. Linux
nonblocking connect fails immediately if it cannot establish the connection;
there is no automatic reconnect or retry. Client hello uses a shared
10-second deadline for request/response; control exchanges use a shared
30-second deadline after endpoint admission. Writes retain the five-second
cap, and a reply that has missed the exchange deadline is not accepted.
These deadlines do not cancel synchronous filesystem or state work.

Only hello, status.get, service.pause and operation.get are represented.
Requests use the existing bounded canonical frame decoder, OS-generated
correlation IDs, one in-flight request and 64 control requests per session.
Hello must match the expected instance, version, negotiated 4096-byte
profile and nested session ID. Responses are strict closed objects with
exact request/session IDs, expected result kind and typed projections.
Pause receipts must match the operation ID and the original expected
revision plus one, including exact replays. Receipt lookup is separate
and cannot establish current state. Remote prose is not retained. The response projection is shared with the
portable control-wire layer and has independent cross-platform unit tests.
This extraction does not add a transport or authenticate a Windows peer.

Before a pause, the caller must retain the operation ID and exact request.
If a response is lost, malformed, mismatched, or indicates internal or
recovery-required failure, close the connection and report OutcomeUnknown,
not success or definite rejection. Resolve the operation through a newly
admitted connection and the original operation ID. No automatic replay,
new operation ID or retry follows an uncertain effect. Valid bounded
rejections such as stale revision and idempotency conflict are distinct.

This is the narrow paused-only library profile, not a CLI, installation,
signing authority or proof against same-UID compromise, privileged peers,
or delegated file descriptors. The expected instance must come from the
trusted host, not the server hello or untrusted file. Windows transport,
real cross-account qualification, protected service identity discovery,
live approvals and hard bounded SQLite execution remain outside scope.
