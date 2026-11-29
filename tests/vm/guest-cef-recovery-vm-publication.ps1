# SPDX-License-Identifier: MPL-2.0
#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess,ConfirmImpact='High')]
param(
    [Parameter(Mandatory)][string]$Candidate,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{40}\z')][string]$Commit,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{64}\z')][string]$IndependentlyVerifiedManifestSha256,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{40}\z')][string]$CandidateSignerThumbprint,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{40}\z')][string]$InstalledSignerThumbprint,
    [Parameter(Mandatory)][guid]$ExpectedGuest,
    [Parameter(Mandatory)][guid]$ExpectedMachine,
    [Parameter(Mandatory)][switch]$ConfirmDisposableOfflineVm
)
$ErrorActionPreference = 'Stop'
if (-not $ConfirmDisposableOfflineVm -or $ExpectedGuest -eq [guid]::Empty -or $ExpectedMachine -eq [guid]::Empty -or
    -not [Environment]::Is64BitProcess -or $PSVersionTable.PSEdition -ne 'Desktop') { throw 'Native disposable VM confirmation required.' }
$src = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
. (Join-Path $src 'scripts\package-common.ps1')
. (Join-Path $src 'tests\phase3\phase34-guest-identity.ps1')
. (Join-Path $PSScriptRoot 'cef-recovery-vm-publication.ps1')
$programFiles = [Environment]::GetFolderPath('ProgramFiles')
$bin = Join-Path $programFiles 'VEIL'
$data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'VEIL'
$broker = Join-Path $bin 'Broker'
$stage = Join-Path $programFiles 'VEIL.recovery-vm-staging'
$original = Join-Path $programFiles 'VEIL.recovery-vm-original-broker'
$journal = Join-Path $data 'library-recovery-vm-publication'
$marker = Join-Path $data 'cef-recovery-vm-validation.sha256'
$command = '"{0}" --service' -f (Join-Path $broker 'Veil.VolumeBroker.exe')
$source = (Get-Item -LiteralPath $Candidate -Force).FullName
$work = 'C:\VEIL-Batch'
Assert-VeilAdminPath $work
$batch = Join-Path $work 'MANIFEST.JSON'
Assert-VeilAdminPath $batch
if ((Get-Content -LiteralPath $batch -Raw | ConvertFrom-Json).commit -cne $Commit) { throw 'VM batch source mismatch.' }
if (-not $source.StartsWith($work+'\',[StringComparison]::OrdinalIgnoreCase)) { throw 'Expected candidate in protected VM batch directory.' }

function Assert-Idle {
    $guest = Get-VeilPhase34Guest
    $machine = [guid](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid).MachineGuid
    if (-not $guest.virtualBox -or -not $guest.noDefaultRoute -or -not $guest.elevated -or
        [guid]$guest.uuid -ne $ExpectedGuest -or $machine -ne $ExpectedMachine) { throw 'Disposable VM identity mismatch.' }
    $adapters = @([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces())
    if (-not $adapters.Count -or @($adapters | Where-Object {
        $_.NetworkInterfaceType -ne 'Loopback' -and $_.OperationalStatus -notin @('Down','NotPresent')
    }).Count) { throw 'Disable every non-loopback adapter.' }
    $service = Get-CimInstance Win32_Service -Filter "Name='Veil.VolumeBroker'"
    if (-not $service -or $service.PathName -cne $command -or $service.State -ne 'Stopped' -or
        $service.StartMode -ne 'Disabled' -or $service.StartName -ne 'LocalSystem' -or
        $service.ServiceType -ne 'Own Process' -or $service.ProcessId -ne 0) { throw 'Exact disabled broker service required.' }
    if (@(Get-Process -Name 'Veil.Desktop','Veil.VolumeBroker','veil-vault' -ErrorAction SilentlyContinue).Count) {
        throw 'Close all VEIL processes.'
    }
    Assert-VeilAdminPath $bin
    Assert-VeilAdminPath $data
    $config = Join-Path $data 'broker.json'
    Assert-VeilAdminPath $config
    $registered = Get-Content -LiteralPath $config -Raw | ConvertFrom-Json
    if ($registered.development -eq $true -or ($registered.backend -and $registered.backend -ne 'bitlocker')) {
        throw 'Production-shaped BitLocker test registration required.'
    }
    $image = (Get-Item -LiteralPath $registered.imagePath -Force).FullName
    Assert-VeilAdminPath $image
    Assert-VeilAdminPath (Split-Path -Parent $image)
    if ([IO.Path]::GetExtension($image) -ne '.vhdx' -or (Get-DiskImage -ImagePath $image).Attached) {
        throw 'Expected detached disposable VHDX.'
    }
}

# Same maintenance mutex as the normal package path. The service remains
# stopped and disabled; an interrupted operation is never resumed implicitly.
$mutex = [Threading.Mutex]::new($false,'Global\VEIL.PackageMaintenance')
$held = $false
try {
    try { $held = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] {
        $held = $true
        throw 'Abandoned package maintenance; preserve all state.'
    }
    if (-not $held) { throw 'Another maintenance operation is active.' }
    Assert-Idle
    foreach ($path in @($stage,$original,$journal,$marker,(Join-Path $data 'update-transaction'),
        (Join-Path $programFiles 'VEIL.package-staging'),(Join-Path $programFiles 'VEIL.update-previous'),
        (Join-Path $programFiles 'VEIL.update-failed'))) {
        if (Test-Path -LiteralPath $path) { throw 'Existing or interrupted maintenance; preserve state.' }
    }
    $verifyStage = { param($root)
        Get-VeilRecoveryVmCandidate $root $CandidateSignerThumbprint $Commit $IndependentlyVerifiedManifestSha256
    }
    $verifyInstalled = {
        $manifest = Read-VeilPackage $bin $InstalledSignerThumbprint
        if ($manifest.sourceCommit -cne $Commit) { throw 'Installed base and candidate commit differ.' }
    }
    [void](& $verifyStage $source)
    & $verifyInstalled
    if (-not $PSCmdlet.ShouldProcess($ExpectedGuest.ToString('D'),'Publish VM-only broker and instance-bound marker; leave service disabled')) { return }
    Assert-Idle
    New-VeilRestrictedDirectory $stage
    foreach ($name in ($script:VeilRecoveryVmFiles + @('candidate.json','candidate.p7s'))) {
        [IO.File]::Copy((Join-Path $source $name),(Join-Path $stage $name),$false)
    }
    Publish-VeilRecoveryVmCandidate $stage $broker $original $journal $marker $ExpectedMachine $Commit $ExpectedGuest $IndependentlyVerifiedManifestSha256 { Assert-Idle } $verifyStage $verifyInstalled { param($path,$bytes) Write-VeilRecoveryVmRecord $path $bytes }
    Write-Host 'VM candidate published; service remains disabled. No recovery or activation test performed.'
} finally {
    if ($held) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
