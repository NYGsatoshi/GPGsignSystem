# AUTH-01 — Explicit Windows pipe policy and descriptor readback

This increment implements a bounded, safe Rust comparison layer for the
Windows local pipe authentication adapter. It does not authenticate a live
peer. The proposed narrow profile requires a traditional local/domain user
SID, a distinct logon SID, and an exact token session ID. Unsupported SID
forms are rejected. The host must eventually derive all these facts from OS
tokens; none may come from request metadata or a user-controlled pipe name.

The explicit SDDL names the account as owner and protects a single
noninherited allow ACE for the logon SID. The mask is 0x0012019b:
individual read/write data, EA, attributes, READ_CONTROL and SYNCHRONIZE.
It excludes FILE_CREATE_PIPE_INSTANCE (also FILE_APPEND_DATA), generic
write, WRITE_DAC, WRITE_OWNER and all other rights. An actual client
adapter must request these individual rights rather than GENERIC_WRITE.
Only the first/single server instance is intended. Windows grants normal
implicit owner rights; this does not protect against same-user compromise,
administrators or privileged token delegation. Token matching is also
required; a DACL or terminal session number alone is insufficient.

The descriptor checker accepts only a bounded self-relative projection
containing the exact owner, optional structurally valid primary group,
protected explicit DACL and one ordinary noninherited allow ACE. It checks
SID structure, offsets, nonoverlapping regions, ACE length, access mask and
trustee. No SACL is requested in this projection. Null/missing/default
DACLs, inherited/extra/unknown ACEs, noncanonical SID input and excess
rights fail closed. The peer-projection check requires exact user/logon
SIDs, an enabled logon-group flag (not deny-only), and the expected
TokenSessionId. It assumes a future adapter verifies exactly one logon
group and uses the actual peer token.

Cross-platform Rust tests cover fixed binary vectors, every truncation,
region reordering, corrupted offsets and mask mutations, SID injection
and cross-logon claims. Windows CI additionally uses a bounded test-only
PowerShell/.NET oracle to create a disposable explicit-DACL pipe and read
the descriptor from the actual object handle. The Rust checker compares
both requested and actual descriptors and rejects an independently built
overbroad descriptor. The test-only managed token probe queries TokenLogonSid and TokenSessionId
with bounded GetTokenInformation calls on the current test-process token.
WindowsIdentity.Groups omits logon IDs and cannot supply this projection.
Native logon attributes are checked by the Rust policy. The oracle does not
accept connections, carry live data, open SQLite or test token impersonation;
its IDs are not logged. The small managed P/Invoke is confined to the
disposable test oracle; no production native adapter or Rust unsafe code is
introduced.
This is native owner/DACL readback evidence, not full isolation or
production service admission. No runtime dependency or storage migration
is introduced.

The [wire-only increment](windows-pipe-wire.md) remains test-only on
Windows. A safe audited OS adapter is still required for actual token
acquisition, fail-closed impersonation reversion, remote-client rejection,
creation and connection rights, and both endpoint and token verification.
No PID-based substitute, unreviewed FFI or relaxation of unsafe_code=forbid
is introduced. The production Windows listener and client remain absent.

References: [pipe access rights](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights),
[security descriptor control flags](https://learn.microsoft.com/en-us/windows/win32/secauthz/security-descriptor-control),
[SDDL](https://learn.microsoft.com/en-us/windows/win32/secauthz/security-descriptor-string-format),
[NamedPipeServerStreamAcl.Create](https://learn.microsoft.com/en-us/dotnet/api/system.io.pipes.namedpipeserverstreamacl.create).
