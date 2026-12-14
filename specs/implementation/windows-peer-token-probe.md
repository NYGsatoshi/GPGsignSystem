# AUTH-01 — Disposable Windows peer token and thread restoration probe

Status: test-only native qualification candidate; not a production adapter.

The probe supplements the existing [Windows pipe policy](windows-pipe-policy.md)
and [wire qualification](windows-pipe-wire.md). It creates two independent
disposable same-process, same-logon pipes using the existing explicit owner and
DACL profile. The client requests the exact individual mask and identification
SQOS, and sends one fixed synthetic byte. The server reads that byte before
querying the actual connected peer token. This is not an application message.

The managed CI oracle checks that there is no thread token before the
operation, obtains the identification-level peer context, checks the presence
of the thread token, and queries user/logon SIDs, logon group attributes and
session ID. It uses the existing bounded token reader. The query section is
synchronous and contains no application callbacks, file/database operations,
signing or credential use. Both the normal and deliberately rejected
projection paths execute restoration in a finally block. If restoration
fails or absence of a thread token cannot be confirmed, the isolated probe
process exits rather than returning to the script. The Rust test checks
actual descriptor readback, the actual peer projections against the policy,
wrong-session rejection, the identification level and verified restoration.
Only bounded redacted diagnostics are emitted by Rust.

No original descriptor or access-rights test is removed or weakened. The
new named Windows integration test also has an explicit CI gate, requiring
one successful execution rather than an empty filter result. The existing
unresolved broader client-access qualification remains separate and blocked.
No production authentication is enabled by this work. Same-process evidence
does not qualify distinct accounts, logons, remote rejection, peer server
identity, token delegation, or production failure injection. Actual
restoration failure is not forced in this fixture; the fatal error path is
implemented but not yet independently exercised. No new runtime dependency
or first-party Rust unsafe code is introduced.

References:
- [ImpersonateNamedPipeClient](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-impersonatenamedpipeclient)
- [RevertToSelf](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-reverttoself)
- [WindowsIdentity.GetCurrent](https://learn.microsoft.com/dotnet/api/system.security.principal.windowsidentity.getcurrent)
