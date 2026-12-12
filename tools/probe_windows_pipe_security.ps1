# Native test oracle only. Creates a disposable pipe and tests one same-logon
# client connection. No payload, live state or signing access. No token SID is
# printed to CI logs by the Rust caller. Not for production admission.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$stage = 'load-assemblies'
$identity = $null
try {
    Add-Type -AssemblyName System.IO.Pipes.AccessControl
    Add-Type -AssemblyName System.Security.Principal.Windows
    $stage = 'current-identity'
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $owner = $identity.User.Value
    # WindowsIdentity.Groups intentionally filters out logon-ID groups.
    # Query TokenLogonSid and TokenSessionId from the actual token instead.
    $stage = 'compile-token-probe'
    Add-Type -Path (Join-Path $PSScriptRoot 'WindowsPipeTokenProbe.cs')
    $stage = 'token-projection'
    $projection = [GpgsignPipeTokenProbe]::ReadCurrent()
    $logon = $projection.Logon
    $session = $projection.Session
    # Independent mask computation: read/write data + EA + attributes,
    # READ_CONTROL + SYNCHRONIZE. No FILE_CREATE_PIPE_INSTANCE grant.
    $mask = 1 -bor 2 -bor 8 -bor 16 -bor 128 -bor 256 -bor 0x20000 -bor 0x100000
    $sddl = 'O:{0}D:P(A;;0x{1:x8};;;{2})' -f $owner, $mask, $logon
    $stage = 'requested-descriptor'
    $security = [System.IO.Pipes.PipeSecurity]::new()
    $security.SetSecurityDescriptorSddlForm($sddl)
    $requested = $security.GetSecurityDescriptorBinaryForm()
    $name = 'gpgsign-policy-test-' + [Guid]::NewGuid().ToString('N')
    $stage = 'create-pipe'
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
        $stage = 'readback'
        $actualSecurity = [System.IO.Pipes.PipesAclExtensions]::GetAccessControl($pipe)
        $actual = $actualSecurity.GetSecurityDescriptorBinaryForm()
        $stage = 'client-access'
        $access = [GpgsignPipeTokenProbe]::CheckClientAccess($pipe, $name, [uint32]$mask)
    } finally {
        $pipe.Dispose()
    }
    # Independent negative descriptor: add FILE_CREATE_PIPE_INSTANCE.
    # Never install this ACL or create a pipe with it.
    $stage = 'negative-descriptor'
    $broadSecurity = [System.IO.Pipes.PipeSecurity]::new()
    $broadSddl = 'O:{0}D:P(A;;0x{1:x8};;;{2})' -f $owner, ($mask -bor 4), $logon
    $broadSecurity.SetSecurityDescriptorSddlForm($broadSddl)
    $stage = 'serialize'
    @{
        owner = $owner
        logon = $logon
        session = $session
        logon_attributes = $projection.Attributes
        sddl = $sddl
        requested = [Convert]::ToBase64String($requested)
        actual = [Convert]::ToBase64String($actual)
        broad = [Convert]::ToBase64String($broadSecurity.GetSecurityDescriptorBinaryForm())
        client_access = @{
            generic_write_error = $access.GenericWriteError
            create_instance_error = $access.CreateInstanceError
            connected = $access.Connected
        }
    } | ConvertTo-Json -Compress
} catch {
    # Never emit native exception messages, which can contain identities or paths.
    $exception = $_.Exception
    while ($null -ne $exception.InnerException) {
        $exception = $exception.InnerException
    }
    [Console]::Error.WriteLine(('PROBE_FAILURE:{0}:{1}:{2:x8}' -f $stage, $exception.GetType().FullName, $exception.HResult))
    exit 1
} finally {
    if ($null -ne $identity) { $identity.Dispose() }
}
