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
overbroad descriptor. The test-only managed token probe queries TokenLogonSid
and TokenSessionId with bounded GetTokenInformation calls on the current
test-process token. WindowsIdentity.Groups omits logon IDs and cannot supply
this projection. Native logon attributes are checked by the Rust policy.

The same disposable native oracle additionally attempts real client opens
with identification-only security quality of service. Each of the three
attempts uses an independent fresh single-instance pipe created with the
same explicit policy; Rust checks all three actual handle descriptors.
The exact individual rights must connect, and requests including
GENERIC_WRITE or FILE_CREATE_PIPE_INSTANCE must return ERROR_ACCESS_DENIED.
A successful broader open is reported as zero and fails the Rust assertion.
Busy, missing-pipe or other errors do not count as denial evidence.
The test additionally reads the actual GrantedAccess mask of each successful
disposable client handle using ObjectBasicInformation (NtQueryObject,
resolved dynamically in the test oracle). The exact connection must receive
the exact individual mask. Both broader open results and their granted
masks are evaluated together, without printing identities or pipe names.
A broader client open is not itself proof that a second server instance
can be created. An independent test uses two disposable server fixtures
with capacity for two instances, keeping the first handle alive while
attempting the second creation. The restricted descriptor must be read
back and the second creation must return access denied. A separate
positive-control fixture deliberately grants the additional instance bit
and must allow the second creation. Its descriptor must fail the
restricted policy. Both fixtures must match their requested owner and
DACL. Neither fixture is an application endpoint.
The two-instance capacity and positive control avoid treating an exhausted
instance quota as evidence of ACL enforcement. Both outcomes are evaluated
with the existing strict client access checks; none of those checks are
relaxed.

Both Windows jobs at adabcded reproduced the exact client mask and
successful broader client opens while the restricted second server creation
was denied and the positive control succeeded. Both server owner/DACL
readbacks matched their requested policies. These results qualify the
server-creation distinction in the disposable same-logon fixture only;
the strict client-denial requirement is still unmet.

An additional candidate fixture compares an explicit deny ACE for the
excluded bit followed by the same narrow allow ACE. It independently
checks the actual descriptor, exact client connection, broader request
outcomes, granted access masks and second server denial. Candidate results
are diagnostic only: they cannot satisfy or bypass the current
single-allow-ACE qualification gate. No accepted policy or runtime
descriptor validator is changed. Keep production Windows admission
blocked pending resolution. The successful exact handle remains alive
while the server completes connection,
with a five-second cancellation deadline and the existing outer Rust probe
timeout. Rust checks all three reported outcomes in the existing mandatory
named native test. Fixed stage names, exception type, HRESULT and native
error code distinguish probe failures without logging identity data.
No application bytes, SQLite access, token impersonation or credential use
occur. The managed P/Invoke remains confined to the disposable test oracle.

This is same-logon access-rights and owner/DACL qualification when the native
test passes, not cross-account isolation, production endpoint admission or
peer-token authentication. No runtime dependency, storage migration or
first-party Rust unsafe code is introduced.

The [wire-only increment](windows-pipe-wire.md) remains test-only on
Windows. A safe audited OS adapter is still required for actual token
acquisition, fail-closed impersonation reversion, remote-client rejection,
creation and connection rights, and both endpoint and token verification.
No PID-based substitute, unreviewed FFI or relaxation of unsafe_code=forbid
is introduced. The production Windows listener and client remain absent.

References: [pipe access rights](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights),
[security descriptor control flags](https://learn.microsoft.com/en-us/windows/win32/secauthz/security-descriptor-control),
[SDDL](https://learn.microsoft.com/en-us/windows/win32/secauthz/security-descriptor-string-format),
[NamedPipeServerStreamAcl.Create](https://learn.microsoft.com/en-us/dotnet/api/system.io.pipes.namedpipeserverstreamacl.create),
[NtQueryObject test-only observation](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntqueryobject).
