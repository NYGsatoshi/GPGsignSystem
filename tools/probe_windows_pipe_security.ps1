# Native test oracle only. Uses independent disposable pipes for exact and
# broader same-logon access requests. No payload, live state or signing access.
# No token SID is logged by Rust. Not for production admission.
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
    # Each probe gets a fresh single-instance pipe. An unexpectedly successful
    # negative open cannot leave the positive fixture busy or disconnected.
    function New-DisposablePipe(
        [string]$Name,
        [System.IO.Pipes.PipeSecurity]$Policy = $security,
        [int]$MaxInstances = 1
    ) {
        if ($Name -cnotmatch '^gpgsign-policy-test-[0-9a-f]{32}$' -or
            $MaxInstances -notin @(1, 2)) {
            throw [System.InvalidOperationException]::new('Invalid disposable server fixture')
        }
        [System.IO.Pipes.NamedPipeServerStreamAcl]::Create(
            $Name,
            [System.IO.Pipes.PipeDirection]::InOut,
            $MaxInstances,
            [System.IO.Pipes.PipeTransmissionMode]::Byte,
            [System.IO.Pipes.PipeOptions]::Asynchronous,
            4096, 4096,
            $Policy,
            [System.IO.HandleInheritability]::None,
            [System.IO.Pipes.PipeAccessRights]0
        )
    }
    function Get-ActualDescriptor($Pipe) {
        [System.IO.Pipes.PipesAclExtensions]::GetAccessControl($Pipe).GetSecurityDescriptorBinaryForm()
    }

    $stage = 'generic-write-create'
    $name = 'gpgsign-policy-test-' + [Guid]::NewGuid().ToString('N')
    $pipe = New-DisposablePipe $name
    try {
        $stage = 'generic-write-readback'
        $genericDescriptor = [byte[]](Get-ActualDescriptor $pipe)
        $stage = 'generic-write-open'
        $genericObservation = [GpgsignPipeTokenProbe]::ProbeBroaderOpen($pipe, $name, [uint32]$mask, $true)
    } finally {
        $pipe.Dispose()
    }

    $stage = 'create-instance-create'
    $name = 'gpgsign-policy-test-' + [Guid]::NewGuid().ToString('N')
    $pipe = New-DisposablePipe $name
    try {
        $stage = 'create-instance-readback'
        $instanceDescriptor = [byte[]](Get-ActualDescriptor $pipe)
        $stage = 'create-instance-open'
        $instanceObservation = [GpgsignPipeTokenProbe]::ProbeBroaderOpen($pipe, $name, [uint32]$mask, $false)
    } finally {
        $pipe.Dispose()
    }

    $stage = 'exact-client-create'
    $name = 'gpgsign-policy-test-' + [Guid]::NewGuid().ToString('N')
    $pipe = New-DisposablePipe $name
    try {
        $stage = 'exact-client-readback'
        $actual = [byte[]](Get-ActualDescriptor $pipe)
        $stage = 'exact-client-connect'
        $exactObservation = [GpgsignPipeTokenProbe]::CheckExactConnection($pipe, $name, [uint32]$mask)
    } finally {
        $pipe.Dispose()
    }
    # Independent negative descriptor: add FILE_CREATE_PIPE_INSTANCE.
    # Install only on a separate disposable positive-control pipe below.
    # Never use this ACL on an application endpoint.
    $stage = 'negative-descriptor'
    $broadSecurity = [System.IO.Pipes.PipeSecurity]::new()
    $broadSddl = 'O:{0}D:P(A;;0x{1:x8};;;{2})' -f $owner, ($mask -bor 4), $logon
    $broadSecurity.SetSecurityDescriptorSddlForm($broadSddl)
    # Use two slots so a one-instance limit cannot mask a missing ACL
    # restriction. Keep the first handle alive during the second attempt.
    # No application endpoint, payload, or signing state is involved.
    function Test-SecondDisposableInstance([System.IO.Pipes.PipeSecurity]$Policy) {
        $fixtureName = 'gpgsign-policy-test-' + [Guid]::NewGuid().ToString('N')
        $first = New-DisposablePipe $fixtureName $Policy 2
        try {
            $actualSecurity = [System.IO.Pipes.PipesAclExtensions]::GetAccessControl($first)
            $descriptor = $actualSecurity.GetSecurityDescriptorBinaryForm()
            $sections = [System.Security.AccessControl.AccessControlSections]::Owner -bor
                [System.Security.AccessControl.AccessControlSections]::Access
            $matches = $actualSecurity.GetSecurityDescriptorSddlForm($sections) -ceq
                $Policy.GetSecurityDescriptorSddlForm($sections)
            $second = $null
            try {
                $second = New-DisposablePipe $fixtureName $Policy 2
                $result = 'created'
            } catch {
                $failure = $_.Exception
                while ($null -ne $failure.InnerException) {
                    $failure = $failure.InnerException
                }
                $result = 'hresult-{0:x8}' -f $failure.HResult
            } finally {
                if ($null -ne $second) { $second.Dispose() }
            }
            @{
                descriptor = [Convert]::ToBase64String($descriptor)
                policy_matches = $matches
                result = $result
            }
        } finally {
            $first.Dispose()
        }
    }

    $stage = 'server-instance-restricted'
    $restrictedServer = Test-SecondDisposableInstance $security
    $stage = 'server-instance-positive-control'
    $positiveServer = Test-SecondDisposableInstance $broadSecurity
    # Candidate only: test an explicit deny for the additional bit, followed
    # by the same narrow allow ACE. Do not admit this alternative into the
    # production policy or use it on any non-disposable endpoint.
    $stage = 'explicit-deny-policy'
    $denySecurity = [System.IO.Pipes.PipeSecurity]::new()
    $denySddl = 'O:{0}D:P(D;;0x00000004;;;{2})(A;;0x{1:x8};;;{2})' -f $owner, $mask, $logon
    $denySecurity.SetSecurityDescriptorSddlForm($denySddl)
    $sections = [System.Security.AccessControl.AccessControlSections]::Owner -bor
        [System.Security.AccessControl.AccessControlSections]::Access
    $denyMatches = $true
    $denyObservations = @{}
    foreach ($kind in @('exact', 'generic', 'instance')) {
        $stage = 'explicit-deny-' + $kind
        $fixtureName = 'gpgsign-policy-test-' + [Guid]::NewGuid().ToString('N')
        $fixture = New-DisposablePipe $fixtureName $denySecurity
        try {
            $readback = [System.IO.Pipes.PipesAclExtensions]::GetAccessControl($fixture)
            $denyMatches = $denyMatches -and (
                $readback.GetSecurityDescriptorSddlForm($sections) -ceq
                    $denySecurity.GetSecurityDescriptorSddlForm($sections))
            if ($kind -ceq 'exact') {
                $denyObservations[$kind] = [GpgsignPipeTokenProbe]::CheckExactConnection(
                    $fixture, $fixtureName, [uint32]$mask)
            } else {
                $denyObservations[$kind] = [GpgsignPipeTokenProbe]::ProbeBroaderOpen(
                    $fixture, $fixtureName, [uint32]$mask, ($kind -ceq 'generic'))
            }
        } finally {
            $fixture.Dispose()
        }
    }
    $stage = 'explicit-deny-server'
    $denyServer = Test-SecondDisposableInstance $denySecurity

    $stage = 'serialize'
    @{
        owner = $owner
        logon = $logon
        session = $session
        logon_attributes = $projection.Attributes
        sddl = $sddl
        requested = [Convert]::ToBase64String($requested)
        actual = [Convert]::ToBase64String($actual)
        generic_descriptor = [Convert]::ToBase64String($genericDescriptor)
        instance_descriptor = [Convert]::ToBase64String($instanceDescriptor)
        broad = [Convert]::ToBase64String($broadSecurity.GetSecurityDescriptorBinaryForm())
        restricted_server = $restrictedServer
        positive_server = $positiveServer
        explicit_deny = @{
            policy_matches = $denyMatches
            connected = $denyObservations['exact'].Connected
            exact_granted = $denyObservations['exact'].GrantedAccess
            generic_error = $denyObservations['generic'].Error
            generic_granted = $denyObservations['generic'].GrantedAccess
            instance_error = $denyObservations['instance'].Error
            instance_granted = $denyObservations['instance'].GrantedAccess
            server_matches = $denyServer.policy_matches
            server_result = $denyServer.result
        }
        client_access = @{
            generic_write_error = $genericObservation.Error
            generic_write_granted = $genericObservation.GrantedAccess
            create_instance_error = $instanceObservation.Error
            create_instance_granted = $instanceObservation.GrantedAccess
            exact_granted = $exactObservation.GrantedAccess
            connected = $exactObservation.Connected
        }
    } | ConvertTo-Json -Compress
} catch {
    # Never emit native exception messages, which can contain identities or paths.
    $exception = $_.Exception
    while ($null -ne $exception.InnerException) {
        $exception = $exception.InnerException
    }
    $nativeError = 0
    if ($exception -is [System.ComponentModel.Win32Exception]) {
        $nativeError = $exception.NativeErrorCode
    }
    [Console]::Error.WriteLine(('PROBE_FAILURE:{0}:{1}:{2:x8}:{3}' -f $stage, $exception.GetType().FullName, $exception.HResult, $nativeError))
    exit 1
} finally {
    if ($null -ne $identity) { $identity.Dispose() }
}
