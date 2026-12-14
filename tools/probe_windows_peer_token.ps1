# Disposable native peer-token oracle. Same process/logon only; one fixed
# fixture byte, no application request, state, signer, or credential.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$stage = 'load'
$identity = $null
try {
    Add-Type -AssemblyName System.IO.Pipes.AccessControl
    Add-Type -AssemblyName System.Security.Principal.Windows
    Add-Type -Path @(
        (Join-Path $PSScriptRoot 'WindowsPipeTokenProbe.cs')
        (Join-Path $PSScriptRoot 'WindowsPipePeerProbe.cs')
    )
    $stage = 'baseline'
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $baseline = [GpgsignPipeTokenProbe]::ReadCurrent()
    $owner = $identity.User.Value
    $mask = 1 -bor 2 -bor 8 -bor 16 -bor 128 -bor 256 -bor 0x20000 -bor 0x100000
    $security = [System.IO.Pipes.PipeSecurity]::new()
    $sddl = 'O:{0}D:P(A;;0x{1:x8};;;{2})' -f $owner, $mask, $baseline.Logon
    $security.SetSecurityDescriptorSddlForm($sddl)

    function Test-DisposablePeer([bool]$Reject) {
        $name = 'gpgsign-peer-test-' + [Guid]::NewGuid().ToString('N')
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
            $descriptor = [System.IO.Pipes.PipesAclExtensions]::GetAccessControl($pipe)
            $actual = $descriptor.GetSecurityDescriptorBinaryForm()
            $observation = [GpgsignPipePeerProbe]::Probe($pipe, $name, $Reject)
            @{
                owner = $observation.Owner
                logon = $observation.Logon
                attributes = $observation.Attributes
                session = $observation.Session
                level = $observation.Level
                rejected = $observation.Rejected
                restored = $observation.Restored
                descriptor = [Convert]::ToBase64String($actual)
            }
        } finally {
            $pipe.Dispose()
        }
    }

    $stage = 'normal'
    $normal = Test-DisposablePeer $false
    $stage = 'rejected'
    $rejected = Test-DisposablePeer $true
    $stage = 'serialize'
    @{
        owner = $owner
        logon = $baseline.Logon
        session = $baseline.Session
        normal = $normal
        rejected = $rejected
    } | ConvertTo-Json -Depth 5 -Compress
} catch {
    # Do not print exception messages, actual SIDs or fixture paths.
    $failure = $_.Exception
    while ($null -ne $failure.InnerException) { $failure = $failure.InnerException }
    [Console]::Error.WriteLine(('PEER_PROBE_FAILURE:{0}:{1}:{2:x8}' -f $stage, $failure.GetType().FullName, $failure.HResult))
    exit 1
} finally {
    if ($null -ne $identity) { $identity.Dispose() }
}
