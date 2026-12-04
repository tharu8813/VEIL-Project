# SPDX-License-Identifier: MPL-2.0
#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Before','After','AfterReboot')][string]$Stage,
    [Parameter(Mandatory)][guid]$Trial,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{40}\z')][string]$Commit,
    [Parameter(Mandatory)][guid]$ExpectedGuest,
    [Parameter(Mandatory)][switch]$ConfirmDisposableOfflineVm
)
$ErrorActionPreference = 'Stop'
if (-not $ConfirmDisposableOfflineVm -or $Trial -eq [guid]::Empty -or
    $ExpectedGuest -eq [guid]::Empty -or -not [Environment]::Is64BitProcess -or
    $PSVersionTable.PSEdition -ne 'Desktop') { throw 'Disposable native x64 VM required.' }
$src = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
. (Join-Path $src 'tests\phase3\phase34-guest-identity.ps1')
. (Join-Path $src 'scripts\package-common.ps1')
. (Join-Path $PSScriptRoot 'cef-recovery-evidence.ps1')
$guest = Get-VeilPhase34Guest
if (-not $guest.virtualBox -or -not $guest.noDefaultRoute -or -not $guest.elevated -or
    [guid]$guest.uuid -ne $ExpectedGuest) { throw 'Offline disposable VirtualBox identity mismatch.' }
if (-not ('Veil.Vm.RecoveryRegistrySnapshot' -as [type])) {
    Add-Type -Path (Join-Path $PSScriptRoot 'CefRecoveryRegistrySnapshot.cs')
}
$data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'VEIL'
$brokerPath = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'VEIL\Broker\Veil.VolumeBroker.exe'
$work = 'C:\VEIL-Batch'
Assert-VeilAdminPath $work
$manifestPath = Join-Path $work 'MANIFEST.JSON'
Assert-VeilAdminPath $manifestPath
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
if ($manifest.commit -cne $Commit) { throw 'VM batch commit mismatch.' }
$prefix = Join-Path $work ('cef-recovery-' + $Trial.ToString('N'))
$baseline = $prefix + '-Before.json'
$output = $prefix + '-' + $Stage + '.json'
if (Test-Path -LiteralPath $output) { throw 'Existing observation retained; use a new trial.' }

function Get-DetachedImageDigest {
    Assert-VeilAdminPath $data
    $configPath = Join-Path $data 'broker.json'
    Assert-VeilAdminPath $configPath
    $config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
    $service = Get-CimInstance Win32_Service -Filter "Name='Veil.VolumeBroker'"
    if ($service -and ($service.State -ne 'Stopped' -or $service.StartMode -ne 'Disabled' -or
        $service.StartName -ne 'LocalSystem' -or $service.PathName -cne ('"{0}" --service' -f $brokerPath))) {
        throw 'Stop and disable the exact registered service before observation.'
    }
    if (@(Get-Process -Name 'Veil.Desktop','Veil.VolumeBroker','veil-vault' -ErrorAction SilentlyContinue).Count) {
        throw 'Close all VEIL processes before observation.'
    }
    $image = (Get-Item -LiteralPath $config.imagePath -Force).FullName
    Assert-VeilAdminPath $image
    Assert-VeilAdminPath (Split-Path -Parent $image)
    if ([IO.Path]::GetExtension($image) -ne '.vhdx' -or (Get-DiskImage -ImagePath $image).Attached) {
        throw 'Expected detached registered VHDX.'
    }
    # Full encrypted image hash, never mount or decrypt; potentially slow.
    return (Get-FileHash -LiteralPath $image -Algorithm SHA256).Hash.ToLowerInvariant()
}
$image = Get-DetachedImageDigest
$files = @(Get-VeilRecoveryFileRows $data)
$registry = @([Veil.Vm.RecoveryRegistrySnapshot]::Capture())
Assert-VeilRecoveryRowsEqual $files @(Get-VeilRecoveryFileRows $data)
Assert-VeilRecoveryRowsEqual $registry @([Veil.Vm.RecoveryRegistrySnapshot]::Capture())
if ((Get-DetachedImageDigest) -cne $image) { throw 'Encrypted image changed during observation.' }
$snapshot = [ordered]@{
    schema='VEIL-RECOVERY-VM-SNAPSHOT-1'; commit=$Commit; guest=$ExpectedGuest.ToString('D')
    trial=$Trial.ToString('N'); boot=$guest.boot; detached=$true; image=$image
    files=$files; registry=$registry
}
# Preserve observations even when comparison fails. Never overwrite prior evidence.
Write-VeilRecoverySnapshot $output $snapshot
if ($Stage -ne 'Before') {
    Assert-VeilAdminPath $baseline
    $previous = Get-Content -LiteralPath $baseline -Raw | ConvertFrom-Json
    Assert-VeilRecoveryPreserved $previous $snapshot -RequireReboot:($Stage -eq 'AfterReboot')
    Write-Host 'Recovery preservation comparison PASS. Not activation approval.'
} else {
    Write-Host 'Baseline captured. No preservation or activation verdict.'
}
