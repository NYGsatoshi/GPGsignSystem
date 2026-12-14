# AUTH-01 — Shared control wire and native Windows pipe qualification

The Linux control implementation now shares its length/body codec,
closed request validation and bounded session correlation with a platform-neutral
private wire module. Representation and correlation are not authentication.
The existing Linux endpoint/UID checks and SQLite dispatch boundary are unchanged.

Windows-only unit tests use the already pinned Tokio runtime, its named-pipe
API and a randomly named, disposable test pipe. First-instance creation,
remote-client rejection and a single-instance limit are explicit. The tests
exercise fragmented frames, consecutive frames, exact request/session IDs,
oversized headers, truncated bodies and an absolute read deadline over real
Windows byte pipes. The CI runs both named cases individually and refuses
zero-test or ignored results. The test adapter never creates or receives an
actor, opens SQLite, dispatches a request or accepts approval. All wire data
is synthetic. Tokio net is enabled only for Windows dev-dependencies; its
socket2 transitive package is pinned in Cargo.lock. Existing runtime dependency
features and storage migrations are not changed for release builds.

## Shared response projections

The same private Rust response validators are used by the admitted Linux
client and cross-platform test builds. They check the closed hello, status,
operation receipt and error envelopes, correlation IDs, revision and exact
pause-only result profile. Tests exercise mismatched instance/session IDs,
forged result fields, unsupported state, wrong receipts and inconsistent
retry flags. They grant no new authority. Linux retains its existing
transport, endpoint checks, deadline handling and uncertain-effect rules.
The Windows client remains unimplemented.

## Production boundary

The safe Tokio ServerOptions::create API uses a default security descriptor.
Its explicit security-attributes entry point is unsafe. The IPC contract
requires a deliberate owner/logon-session DACL and token-based peer validation
on both sides, not just a pipe name or PID. Therefore the test pipe is not
an admitted service, and no production Windows listener or client is exposed.
The workspace prohibition on first-party unsafe code remains unchanged.
A reviewed, checksum-pinned safe OS adapter must provide explicit DACL creation
and readback, token SID/logon-session verification, fail-closed impersonation
reversion, endpoint owner verification and native negative isolation tests.
Do not use a default-DACL pipe for live state or signing, and do not replace
token validation with a PID or caller-provided SID.

References: [local IPC contract](../phase-0/03-ipc.md),
[Tokio named-pipe options](https://docs.rs/tokio/1.54.1/tokio/net/windows/named_pipe/struct.ServerOptions.html),
[Microsoft named-pipe access control](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights),
[peer impersonation](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-impersonatenamedpipeclient).
