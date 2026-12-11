# Native test oracle only. Creates a disposable pipe with no accepted client,
# no payload, no live state and no signing access. No token SID is printed to CI
# logs by the Rust caller. Do not use this script for production admission.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Add-Type -AssemblyName System.IO.Pipes.AccessControl
Add-Type -AssemblyName System.Security.Principal.Windows
$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $owner = $identity.User.Value
    $logons = @($identity.Groups | Where-Object { $_.Value -match '^S-1-5-5-[0-9]+-[0-9]+$' })
    if ($logons.Count -ne 1) { throw 'Expected one native logon SID' }
    $logon = $logons[0].Value
    $session = [System.Diagnostics.Process]::GetCurrentProcess().SessionId
    # Independent mask computation: read/write data + EA + attributes,
    # READ_CONTROL + SYNCHRONIZE. No FILE_CREATE_PIPE_INSTANCE grant.
    $mask = 1 -bor 2 -bor 8 -bor 16 -bor 128 -bor 256 -bor 0x20000 -bor 0x100000
    $sddl = 'O:{0}D:P(A;;0x{1:x8};;;{2})' -f $owner, $mask, $logon
    $security = [System.IO.Pipes.PipeSecurity]::new()
    $security.SetSecurityDescriptorSddlForm($sddl)
    $requested = $security.GetSecurityDescriptorBinaryForm()
    $name = 'gpgsign-policy-test-' + [Guid]::NewGuid().ToString('N')
    $pipe = [System.IO.Pipes.NamedPipeServerStreamAcl]::Create(
        $name,
        [System.IO.Pipes.PipeDirection]::InOut,
        1,
        [System.IO.Pipes.PipeTransmissionMode]::Byte,
        [System.IO.Pipes.PipeOptions]::Asynchronous,
        4096, 4096,
        $security,
        [System.IO.HandleInheritability]::None,
        [System.IO.Pipes.PipeAccessRights]0
    )
    try {
        # Actual kernel object, not merely the requested security descriptor.
        $actualSecurity = [System.IO.Pipes.PipesAclExtensions]::GetAccessControl($pipe)
        $actual = $actualSecurity.GetSecurityDescriptorBinaryForm()
    } finally {
        $pipe.Dispose()
    }
    # Independent negative descriptor: add FILE_CREATE_PIPE_INSTANCE.
    # Never install this ACL or create a pipe with it.
    $broadSecurity = [System.IO.Pipes.PipeSecurity]::new()
    $broadSddl = 'O:{0}D:P(A;;0x{1:x8};;;{2})' -f $owner, ($mask -bor 4), $logon
    $broadSecurity.SetSecurityDescriptorSddlForm($broadSddl)
    @{
        owner = $owner
        logon = $logon
        session = $session
        sddl = $sddl
        requested = [Convert]::ToBase64String($requested)
        actual = [Convert]::ToBase64String($actual)
        broad = [Convert]::ToBase64String($broadSecurity.GetSecurityDescriptorBinaryForm())
    } | ConvertTo-Json -Compress
} finally {
    $identity.Dispose()
}
