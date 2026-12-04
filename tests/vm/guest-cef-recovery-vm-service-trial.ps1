# SPDX-License-Identifier: MPL-2.0
#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess,ConfirmImpact='High')]
param(
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{40}\z')][string]$Commit,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{64}\z')][string]$IndependentlyVerifiedManifestSha256,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{40}\z')][string]$CandidateSignerThumbprint,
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
. (Join-Path $PSScriptRoot 'cef-recovery-vm-service-trial.ps1')
$work = 'C:\VEIL-Batch'
$data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'VEIL'
$broker = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'VEIL\Broker'
$exe = Join-Path $broker 'Veil.VolumeBroker.exe'
$command = '"{0}" --service' -f $exe
$journal = Join-Path $data 'library-recovery-vm-publication'
$marker = Join-Path $data 'cef-recovery-vm-validation.sha256'
$trial = Join-Path $work 'recovery-vm-service-trial'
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
        throw 'Expected detached image; no owner exercise in this trial.'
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
function Wait-State([string]$State) {
    $controller = Get-Service -Name $serviceName
    try {
        $controller.WaitForStatus([ServiceProcess.ServiceControllerStatus]$State,[TimeSpan]::FromSeconds(60))
    } finally { $controller.Dispose() }
}
function Observe-Running {
    Assert-Guest
    Assert-Detached
    $service = Read-ExactService
    if ($service.State -ne 'Running' -or $service.StartMode -ne 'Manual' -or $service.ProcessId -le 0) {
        throw 'Manual running broker not observed.'
    }
    return [int]$service.ProcessId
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
    Assert-Candidate
    if (Test-Path -LiteralPath $trial) { throw 'Existing service trial; preserve evidence.' }
    if (-not $PSCmdlet.ShouldProcess($ExpectedGuest.ToString('D'),'Run bounded VM service identity-only trial')) { return }
    New-VeilRestrictedDirectory $trial
    Invoke-VeilRecoveryVmServiceTrial { Assert-Idle } { Assert-Candidate } {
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
        $child = Start-Process -FilePath $exe -ArgumentList '--cef-recovery-probe-server --confirm-maintenance' -PassThru
        try {
            if (-not $child.WaitForExit(15000)) {
                # Only the request-free probe client, never the service, may be terminated.
                $child.Kill()
                throw 'Identity probe timed out.'
            }
            if ($child.ExitCode -ne 0) { throw 'Authenticated maintenance server identity not observed.' }
        } finally { $child.Dispose() }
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
        Write-VeilRecoveryVmRecord (Join-Path $trial $name) ([Text.Encoding]::UTF8.GetBytes(($record | ConvertTo-Json -Depth 5 -Compress)))
    }
    Write-Host 'Service identity observed and disabled/stopped state verified. Owner/recovery tests NOT RUN.'
} finally {
    if ($held) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
