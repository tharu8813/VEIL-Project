# SPDX-License-Identifier: MPL-2.0
#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess,ConfirmImpact='High')]
param(
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{40}\z')][string]$Commit,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{64}\z')][string]$IndependentlyVerifiedManifestSha256,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{40}\z')][string]$CandidateSignerThumbprint,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{64}\z')][string]$OwnerManifestSha256,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{40}\z')][string]$OwnerSignerThumbprint,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{64}\z')][string]$OriginalConfigSha256,
    [Parameter(Mandatory)][guid]$ExpectedGuest,
    [Parameter(Mandatory)][guid]$ExpectedMachine,
    [Parameter(Mandatory)][switch]$ConfirmDisposableOfflineVm
)
$ErrorActionPreference = 'Stop'
if (-not $ConfirmDisposableOfflineVm -or $ExpectedGuest -eq [guid]::Empty -or $ExpectedMachine -eq [guid]::Empty -or
    -not [Environment]::Is64BitProcess -or $PSVersionTable.PSEdition -ne 'Desktop') { throw 'Native disposable VM required.' }
$src = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
. (Join-Path $src 'scripts\package-common.ps1')
. (Join-Path $src 'tests\phase3\phase34-guest-identity.ps1')
. (Join-Path $PSScriptRoot 'cef-recovery-vm-publication.ps1')
. (Join-Path $PSScriptRoot 'cef-recovery-owner-vm-publication.ps1')
. (Join-Path $PSScriptRoot 'cef-recovery-owner-vm-trial.ps1')
$work = 'C:\VEIL-Batch'
$data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'VEIL'
$broker = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'VEIL\Broker'
$exe = Join-Path $broker 'Veil.VolumeBroker.exe'
$command = '"{0}" --service' -f $exe
$journal = Join-Path $data 'library-recovery-vm-publication'
$marker = Join-Path $data 'cef-recovery-vm-validation.sha256'
$trial = Join-Path $work 'recovery-vm-owner-trial'
$pf = [Environment]::GetFolderPath('ProgramFiles')
$desktop = Join-Path $pf 'VEIL\Desktop'
$client = Join-Path $desktop 'Veil.Desktop.exe'
$ownerJournal = Join-Path $data 'library-recovery-vm-owner-publication'
$config = Join-Path $data 'broker.json'
$serviceName = 'Veil.VolumeBroker'

function Assert-Guest {
    $guest = Get-VeilPhase34Guest
    $machine = [guid](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid).MachineGuid
    if (-not $guest.virtualBox -or -not $guest.noDefaultRoute -or -not $guest.elevated -or
        [guid]$guest.uuid -ne $ExpectedGuest -or $machine -ne $ExpectedMachine) { throw 'Guest identity mismatch.' }
    $adapters = @([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces())
    if (-not $adapters.Count -or @($adapters | Where-Object {
        $_.NetworkInterfaceType -ne 'Loopback' -and $_.OperationalStatus -notin @('Down','NotPresent')
    }).Count) { throw 'Offline VM adapter isolation required.' }
    Assert-VeilAdminPath $work
    $batch = Join-Path $work 'MANIFEST.JSON'
    Assert-VeilAdminPath $batch
    if ((Get-Content -LiteralPath $batch -Raw | ConvertFrom-Json).commit -cne $Commit) { throw 'Batch commit mismatch.' }
}

function Read-ExactService {
    $service = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
    if (-not $service -or $service.PathName -cne $command -or $service.StartName -ne 'LocalSystem' -or
        $service.ServiceType -ne 'Own Process') { throw 'Unexpected SCM service; do not modify it.' }
    return $service
}

function Assert-Detached {
    Assert-VeilAdminPath $data
    $path = Join-Path $data 'broker.json'
    Assert-VeilAdminPath $path
    $registered = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
    if ($registered.development -eq $true -or $registered.backend -ne 'bitlocker') { throw 'Expected installed BitLocker registration.' }
    $image = (Get-Item -LiteralPath $registered.imagePath -Force).FullName
    Assert-VeilAdminPath $image
    Assert-VeilAdminPath (Split-Path -Parent $image)
    if ([IO.Path]::GetExtension($image) -ne '.vhdx' -or (Get-DiskImage -ImagePath $image).Attached) {
        throw 'Expected detached image at owner trial boundary.'
    }
    if (@(Get-Process -Name 'Veil.Desktop','veil-vault' -ErrorAction SilentlyContinue).Count) {
        throw 'Close all desktop and vault processes.'
    }
}

function Assert-Idle {
    Assert-Guest
    $service = Read-ExactService
    if ($service.State -ne 'Stopped' -or $service.StartMode -ne 'Disabled' -or $service.ProcessId -ne 0 -or
        @(Get-Process -Name 'Veil.VolumeBroker' -ErrorAction SilentlyContinue).Count) { throw 'Expected disabled stopped broker.' }
    Assert-Detached
}

function Assert-Candidate {
    Assert-Guest
    Assert-VeilAdminPath $journal
    Assert-VeilAdminPath $marker
    $intentPath = Join-Path $journal '01-intent.json'
    $verifiedPath = Join-Path $journal '02-candidate-verified.json'
    Assert-VeilAdminPath $intentPath
    Assert-VeilAdminPath $verifiedPath
    $intent = Get-Content -LiteralPath $intentPath -Raw | ConvertFrom-Json
    $verified = Get-Content -LiteralPath $verifiedPath -Raw | ConvertFrom-Json
    if ($intent.kind -cne 'VEIL-CEF-RECOVERY-VM-PUBLICATION-1' -or $intent.state -cne 'intent' -or
        $intent.commit -cne $Commit -or $intent.guest -cne $ExpectedGuest.ToString('D') -or
        $intent.machine -cne $ExpectedMachine.ToString('D') -or $intent.manifestSha256 -cne $IndependentlyVerifiedManifestSha256 -or
        $intent.startupEnabled -isnot [bool] -or $intent.startupEnabled -or
        $verified.state -cne 'candidate-verified' -or $verified.startupEnabled -isnot [bool] -or $verified.startupEnabled) {
        throw 'Publication record mismatch.'
    }
    $hashes = Get-VeilRecoveryVmCandidate $broker $CandidateSignerThumbprint $Commit $IndependentlyVerifiedManifestSha256
    foreach ($name in $script:VeilRecoveryVmFiles) {
        if ($intent.files.$name -cne $hashes[$name]) { throw 'Publication inventory mismatch.' }
    }
    $expected = New-VeilRecoveryVmBinding $ExpectedMachine $hashes['Veil.VolumeBroker.exe'] $hashes['Veil.VolumeBroker.dll']
    if ((Get-Item -LiteralPath $marker).Length -ne 88 -or
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($marker)) -cne [Convert]::ToBase64String($expected)) {
        throw 'VM binding mismatch.'
    }
}
function Assert-OwnerCandidate {
    Assert-Candidate
    foreach ($path in @($ownerJournal,(Join-Path $pf 'VEIL.recovery-vm-original-desktop'))) {
        Assert-VeilAdminPath $path
        if (-not (Test-Path -LiteralPath $path -PathType Container)) { throw 'Missing owner publication.' }
    }
    if (Test-Path -LiteralPath (Join-Path $pf 'VEIL.recovery-vm-owner-staging')) { throw 'Partial owner publication.' }
    $candidate = Get-VeilOwnerVmCandidate $desktop $OwnerSignerThumbprint $Commit $OwnerManifestSha256
    $old = Read-VeilOwnerVmRegistration (Join-Path $ownerJournal 'broker.previous.json') $OriginalConfigSha256
    $registration = [Text.UTF8Encoding]::new($false,$true).GetString($old) | ConvertFrom-Json
    $plan = New-VeilOwnerVmClientPinPlan $registration $client $registration.clientSha256 $candidate
    $next = New-VeilOwnerVmRegistrationBytes $old $plan
    $digest = Get-VeilOwnerVmDigest $next
    [void](Read-VeilOwnerVmRegistration $config $digest)
    $record = Join-Path $ownerJournal '03-binding.bin'
    Assert-VeilAdminPath $record
    $expected = [byte[]]([Text.Encoding]::ASCII.GetBytes('VEILVMO1') +
        (Convert-VeilRecoveryVmHex $digest) + (Convert-VeilRecoveryVmHex $plan.candidateSha256))
    if ((Get-Item -LiteralPath $record).Length -ne 72 -or
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($record)) -cne [Convert]::ToBase64String($expected)) {
        throw 'Owner binding mismatch.'
    }
}
function Wait-State([string]$State) {
    $controller = Get-Service -Name $serviceName
    try {
        $controller.WaitForStatus([ServiceProcess.ServiceControllerStatus]$State,[TimeSpan]::FromSeconds(60))
    } finally { $controller.Dispose() }
}
function Observe-Running {
    Assert-Guest
    $service = Read-ExactService
    if ($service.State -ne 'Running' -or $service.StartMode -ne 'Manual' -or $service.ProcessId -le 0) {
        throw 'Manual running broker not observed.'
    }
    return [int]$service.ProcessId
}
# Do not launch as administrator or collect a password. The registered
# standard user starts the signed owner app in their interactive session.
function Observe-Owner([int]$BrokerId) {
    $registered = Get-Content -LiteralPath $config -Raw | ConvertFrom-Json
    $registeredSid = [Security.Principal.SecurityIdentifier]::new([string]$registered.userSid)
    $adminSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
    if ($registeredSid.Equals($adminSid)) { throw 'Independent administrator required.' }
    $image = (Get-Item -LiteralPath $registered.imagePath -Force).FullName
    Assert-VeilAdminPath $image
    $arguments = ' --cef-recovery-hold-owner --confirm-disposable-vm'
    Write-Host ('As the registered standard user, start: "{0}"{1}' -f $client,$arguments)
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $owner = $null
    $serviceProcess = $null
    try {
        $serviceProcess = Get-Process -Id $BrokerId
        [void]$serviceProcess.Handle
        if ($serviceProcess.HasExited -or $serviceProcess.Path -ine $exe -or $serviceProcess.SessionId -ne 0) {
            throw 'Unexpected retained broker process.'
        }
        $brokerCreated = $serviceProcess.StartTime.ToUniversalTime().ToFileTimeUtc()
        $intentPath = Join-Path $trial '01-intent.json'
        Assert-VeilAdminPath $intentPath
        $intentBytes = [IO.File]::ReadAllBytes($intentPath)
        if ($intentBytes.Length -le 0 -or $intentBytes.Length -gt 65536) { throw 'Invalid trial intent size.' }
        $intentDigest = Get-VeilOwnerVmDigest $intentBytes
        while ($clock.Elapsed.TotalSeconds -lt 120) {
            if ((Observe-Running) -ne $BrokerId) { throw 'Broker changed.' }
            $items = @(Get-CimInstance Win32_Process -Filter "Name='Veil.Desktop.exe'")
            if ($items.Count -gt 1) { throw 'Multiple owner processes.' }
            if ($items.Count -eq 1) {
                $item = $items[0]
                $owner = Get-Process -Id $item.ProcessId
                # Keep the process object/handle until exit; do not follow a recycled PID.
                [void]$owner.Handle
                if ($owner.HasExited -or $owner.Path -ine $client -or $item.ExecutablePath -ine $client -or
                    $owner.SessionId -le 0 -or $item.SessionId -ne $owner.SessionId -or
                    $item.CommandLine -ine ('"'+$client+'"'+$arguments)) { throw 'Unexpected owner process.' }
                $sid = Invoke-CimMethod -InputObject $item -MethodName GetOwnerSid
                if ($sid.ReturnValue -ne 0 -or $sid.Sid -ne $registeredSid.Value) { throw 'Wrong owner account.' }
                $ownerCreated = $owner.StartTime.ToUniversalTime().ToFileTimeUtc()
                $ownerSession = $owner.SessionId
                break
            }
            Start-Sleep -Seconds 1
        }
        if ($null -eq $owner) { throw 'Owner launch not observed.' }
        $clock.Restart()
        $attached = $false
        $diskNumber = $null
        $receiptPath = Join-Path $trial 'broker-owner-observed.json'
        while ($clock.Elapsed.TotalSeconds -lt 600) {
            if ($serviceProcess.HasExited -or (Observe-Running) -ne $BrokerId) { throw 'Broker changed.' }
            if ($owner.HasExited) { break }
            if (@(Get-Process -Name 'Veil.Desktop' -ErrorAction SilentlyContinue).Count -ne 1) { throw 'Unexpected desktop count.' }
            $images = @(Get-DiskImage -ImagePath $image)
            if ($images.Count -ne 1) { throw 'Ambiguous disk image observation.' }
            if ($images[0].Attached) { $attached = $true }
            if ($images[0].Attached -and (Test-Path -LiteralPath $receiptPath -PathType Leaf)) {
                $disks = @($images[0] | Get-Disk)
                $paths = @(($disks | Get-Partition).AccessPaths)
                $sample = Get-VeilOwnerTrialDiskNumber $images[0] $disks $paths $registered.volumeGuid
                if ($null -ne $diskNumber -and $sample -ne $diskNumber) { throw 'Observed disk number changed.' }
                # Require a live mounted-device sample after the broker
                # has emitted its authenticated-owner receipt.
                if ($null -eq $diskNumber -and (Test-Path -LiteralPath $receiptPath -PathType Leaf)) {
                    $diskNumber = $sample
                    Write-Host 'Authenticated owner and mounted device observed. Close the owner window normally now.'
                }
            }
            Start-Sleep -Seconds 2
        }
        if (-not $owner.HasExited -or $owner.ExitCode -ne 0 -or -not $attached -or $null -eq $diskNumber) {
            throw 'Owner exit or attachment observation incomplete; do not force-kill owner.'
        }
        Assert-Detached
        Assert-OwnerCandidate
        if ($serviceProcess.HasExited -or (Observe-Running) -ne $BrokerId) { throw 'Broker changed.' }
        [void](Read-VeilOwnerVmRegistration $intentPath $intentDigest)
        Assert-VeilAdminPath $receiptPath
        if ((Get-Item -LiteralPath $receiptPath).Length -gt 65536) { throw 'Oversized broker evidence.' }
        $receiptBytes = [IO.File]::ReadAllBytes($receiptPath)
        if ($receiptBytes.Length -le 0 -or $receiptBytes.Length -gt 65536) { throw 'Invalid broker evidence size.' }
        $receipt = [Text.UTF8Encoding]::new($false,$true).GetString($receiptBytes) | ConvertFrom-Json
        Assert-VeilRecoveryOwnerVmEvidence $receipt $intentDigest $BrokerId $brokerCreated $owner.Id $ownerCreated $ownerSession $diskNumber
        return [pscustomobject]@{ownerPid=$owner.Id;exitCode=$owner.ExitCode;attachedObserved=$true;detachedObserved=$true
            brokerCreatedFileTime=$brokerCreated;ownerCreatedFileTime=$ownerCreated;ownerSessionId=$ownerSession;diskNumber=$diskNumber
            brokerEvidenceSha256=(Get-VeilOwnerVmDigest $receiptBytes)}
    } finally {
        if ($null -ne $owner) { $owner.Dispose() }
        if ($null -ne $serviceProcess) { $serviceProcess.Dispose() }
    }
}

$mutex = [Threading.Mutex]::new($false,'Global\VEIL.PackageMaintenance')
$held = $false
try {
    try { $held = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] {
        $held = $true
        throw 'Abandoned maintenance mutex; preserve state.'
    }
    if (-not $held) { throw 'Maintenance already active.' }
    Assert-Idle
    Assert-OwnerCandidate
    if (Test-Path -LiteralPath $trial) { throw 'Existing service trial; preserve evidence.' }
    if (-not $PSCmdlet.ShouldProcess($ExpectedGuest.ToString('D'),'Run bounded VM owner lifecycle observation without recovery dispatch')) { return }
    New-VeilRestrictedDirectory $trial
    Invoke-VeilRecoveryOwnerVmTrial { Assert-Idle } { Assert-OwnerCandidate } {
        [void](Read-ExactService)
        Set-Service -Name $serviceName -StartupType Manual
        $service = Read-ExactService
        if ($service.StartMode -ne 'Manual' -or $service.State -ne 'Stopped') { throw 'Manual transition failed.' }
    } {
        [void](Read-ExactService)
        Assert-Detached
        # Start via SCM without waiting indefinitely in Start-Service.
        $controller = Get-Service -Name $serviceName
        try { $controller.Start() } finally { $controller.Dispose() }
        Wait-State Running
    } {
        Observe-Running
    } {
        param($brokerId)
        Observe-Owner $brokerId
    } {
        [void](Read-ExactService)
        Set-Service -Name $serviceName -StartupType Disabled
        if ((Read-ExactService).StartMode -ne 'Disabled') { throw 'Disable unconfirmed.' }
    } {
        $service = Read-ExactService
        if ($service.State -ne 'Stopped') {
            $controller = Get-Service -Name $serviceName
            try { $controller.Stop() } finally { $controller.Dispose() }
            Wait-State Stopped
        }
    } {
        param($name,$record)
        $record.Add('commit',$Commit)
        $record.Add('guest',$ExpectedGuest.ToString('D'))
        $record.Add('manifestSha256',$IndependentlyVerifiedManifestSha256)
        $record.Add('ownerManifestSha256',$OwnerManifestSha256)
        $record.Add('machine',$ExpectedMachine.ToString('D'))
        if ($name -eq '03-stopped-verified.json') {
            $observedPath = Join-Path $trial '02-owner-observed.json'
            Assert-VeilAdminPath $observedPath
            $record.Add('ownerObservationSha256',(Get-FileHash -LiteralPath $observedPath -Algorithm SHA256).Hash.ToLowerInvariant())
        }
        Write-VeilRecoveryVmRecord (Join-Path $trial $name) ([Text.Encoding]::UTF8.GetBytes(($record | ConvertTo-Json -Depth 5 -Compress)))
    }
    Write-Host 'Owner lifecycle and broker evidence correlated; disabled/stopped state verified. Independent review and recovery tests NOT RUN.'
} finally {
    if ($held) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
