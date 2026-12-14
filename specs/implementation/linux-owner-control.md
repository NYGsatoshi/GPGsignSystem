# AUTH-01 / CORE-03 — Linux owner-session control transport

This increment connects actual Linux pathname Unix-domain socket peer
credentials to the existing durable pause-only v1 SQLite writer. It uses
the pinned Rustix safe SO_PEERCRED API, and OS randomness from the already
locked getrandom package for instance/session correlation IDs. No new
third-party package version is introduced. Only the Linux target enables
these APIs.

The trusted host supplies an existing, private 0700 runtime directory and
an admitted v1 StateStore. The fixed control.sock name is never adopted or
silently deleted. Check owner, ancestor permissions, socket type, 0600
mode, device/inode and peer effective UID; recheck the named endpoint
and peer after receiving hello, before dispatch, and before returning a
control response. A root-owned sticky ancestor is admitted, but writable
non-sticky ancestors are refused. The peer UID becomes the durable actor
ID (unix-uid:<number>); client display names and request claims do not
authenticate an actor. The host and its owner-controlled files must be
protected from same-user compromise, privileged attackers and descriptor
delegation. Filesystem mount locality is not newly qualified.

Implement the v1 hello, status.get, service.pause and operation.get methods
over strict framed JSON with a fixed 4096-byte maximum, 10-second hello and
idle deadlines, five-second absolute frame/write limits, one accepted
connection at a time and at most 64 control requests per session. Retain
at most 4096 random session IDs per instance, rejecting collisions and
further admission at the bound. The host can explicitly shut down the
listener; a stale endpoint after failure is not automatically removed.
Responses preserve durable semantic pause receipts and correlate them
with the current connection. No actor field, verification claim, arbitrary
path, key, command, approval, activation, resume or signing method is
accepted. A malformed request closes without echoing untrusted input.

The hello write and read share the applicable absolute hello deadline.
The server's 30-second control response budget starts after receipt of a
complete control frame. Each write is capped by both the remaining
exchange budget and the existing five-second write limit. An expired
deadline does not start a frame write. The synchronous state call is
not interrupted mid-transaction. If it outlasts the response budget the
connection is closed rather than retrying a potentially committed
mutation. These are I/O and response admission deadlines, not a hard
bound on synchronous filesystem or SQLite calls. Hard bounded SQLite execution,
client-side endpoint admission, concurrent service scheduling, protected
installation, real cross-account isolation, Windows named pipes,
authenticated approval, live activation and the dispatch fence remain
unqualified/unimplemented. The only admitted database profile is v1;
the v2-v8 diagnostic profiles are unchanged. There is no assertion of
independent human presence or production signing authority.

See [the local IPC contract](../phase-0/03-ipc.md) and
[Rustix peer credentials](https://docs.rs/rustix/latest/rustix/net/sockopt/fn.socket_peercred.html).
