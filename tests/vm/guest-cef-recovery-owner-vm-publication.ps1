# SPDX-License-Identifier: MPL-2.0
#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess,ConfirmImpact='High')]
param(
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{40}\z')][string]$Commit,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{64}\z')][string]$BrokerManifestSha256,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{40}\z')][string]$BrokerSignerThumbprint,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{64}\z')][string]$OwnerManifestSha256,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{40}\z')][string]$OwnerSignerThumbprint,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{40}\z')][string]$OriginalSignerThumbprint,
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
. (Join-Path $PSScriptRoot 'cef-recovery-owner-vm-publication.ps1')
$work = 'C:\VEIL-Batch'
$pf = [Environment]::GetFolderPath('ProgramFiles')
$data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'VEIL'
$bin = Join-Path $pf 'VEIL'
$broker = Join-Path $bin 'Broker'
$exe = Join-Path $broker 'Veil.VolumeBroker.exe'
$command = '"{0}" --service' -f $exe
$journal = Join-Path $data 'library-recovery-vm-publication'
$marker = Join-Path $data 'cef-recovery-vm-validation.sha256'
$serviceName = 'Veil.VolumeBroker'
$desktop = Join-Path $bin 'Desktop'
$client = Join-Path $desktop 'Veil.Desktop.exe'
$original = Join-Path $pf 'VEIL.recovery-vm-original-desktop'
$stage = Join-Path $pf 'VEIL.recovery-vm-owner-staging'
$ownerJournal = Join-Path $data 'library-recovery-vm-owner-publication'
$config = Join-Path $data 'broker.json'
$source = Join-Path $work 'recovery-owner-vm-candidate'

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
        throw 'Expected detached image before owner publication.'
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

function Assert-BrokerCandidate {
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
        $intent.machine -cne $ExpectedMachine.ToString('D') -or $intent.manifestSha256 -cne $BrokerManifestSha256 -or
        $intent.startupEnabled -isnot [bool] -or $intent.startupEnabled -or
        $verified.state -cne 'candidate-verified' -or $verified.startupEnabled -isnot [bool] -or $verified.startupEnabled) {
        throw 'Publication record mismatch.'
    }
    $hashes = Get-VeilRecoveryVmCandidate $broker $BrokerSignerThumbprint $Commit $BrokerManifestSha256
    foreach ($name in $script:VeilRecoveryVmFiles) {
        if ($intent.files.$name -cne $hashes[$name]) { throw 'Publication inventory mismatch.' }
    }
    $expected = New-VeilRecoveryVmBinding $ExpectedMachine $hashes['Veil.VolumeBroker.exe'] $hashes['Veil.VolumeBroker.dll']
    if ((Get-Item -LiteralPath $marker).Length -ne 88 -or
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($marker)) -cne [Convert]::ToBase64String($expected)) {
        throw 'VM binding mismatch.'
    }
}

# The ordinary manifest is intentionally unchanged after broker publication.
# Authenticate its signature and exact original Desktop subset, not the
# already replaced Broker directory.
function Read-OriginalDesktopManifest {
    Assert-VeilAdminPath $bin
    $path = Join-Path $bin 'manifest.json'
    $sig = Join-Path $bin 'manifest.p7s'
    foreach ($file in @($path,$sig)) {
        Assert-VeilAdminPath $file
        if ((Get-Item -LiteralPath $file).Length -gt 4MB) { throw 'Original manifest exceeds bound.' }
    }
    $bytes = [IO.File]::ReadAllBytes($path)
    $cms = [Security.Cryptography.Pkcs.SignedCms]::new([Security.Cryptography.Pkcs.ContentInfo]::new($bytes),$true)
    $cms.Decode([IO.File]::ReadAllBytes($sig))
    if ($cms.SignerInfos.Count -ne 1 -or $cms.SignerInfos[0].Certificate.Thumbprint -ine $OriginalSignerThumbprint) {
        throw 'Original package signer mismatch.'
    }
    $cms.CheckSignature($false)
    $manifest = [Text.UTF8Encoding]::new($false,$true).GetString($bytes) | ConvertFrom-Json
    if ($manifest.format -ne 1 -or $manifest.channel -cne 'internal' -or $manifest.architecture -cne 'win-x64' -or
        $manifest.profileFormat -ne 1 -or $manifest.sourceCommit -cne $Commit) { throw 'Original package manifest mismatch.' }
    return $manifest
}
function Assert-OriginalDesktop([string]$Root) {
    $manifest = Read-OriginalDesktopManifest
    $expected = @{}
    foreach ($entry in @($manifest.files)) {
        Assert-VeilRelativeFile $entry.path
        if ($entry.path.StartsWith('Desktop/',[StringComparison]::Ordinal)) {
            $name = $entry.path.Substring(8)
            if ($expected.ContainsKey($name) -or $entry.sha256 -notmatch '\A[0-9a-fA-F]{64}\z') { throw 'Ambiguous original desktop inventory.' }
            $expected.Add($name,$entry)
        }
    }
    foreach ($required in @('Veil.Desktop.exe','Veil.Desktop.dll','veil-vault.exe')) {
        if (-not $expected.ContainsKey($required)) { throw 'Original desktop incomplete.' }
    }
    $actual = @(Get-VeilTreeFiles $Root -Restricted -WithRelativePath)
    if ($actual.Count -ne $expected.Count) { throw 'Original desktop inventory count mismatch.' }
    foreach ($record in $actual) {
        $entry = $expected[$record.Relative]
        if (-not $entry -or $entry.bytes -ne $record.File.Length -or
            $entry.sha256 -ine (Get-FileHash -LiteralPath $record.File.FullName -Algorithm SHA256).Hash) {
            throw 'Original desktop file mismatch.'
        }
        $expected.Remove($record.Relative)
    }
    if ($expected.Count -ne 0) { throw 'Original desktop incomplete.' }
    Assert-VeilSignedImage (Join-Path $Root 'Veil.Desktop.exe') $OriginalSignerThumbprint
    Assert-VeilSignedImage (Join-Path $Root 'veil-vault.exe') $OriginalSignerThumbprint
}

$mutex = [Threading.Mutex]::new($false,'Global\VEIL.PackageMaintenance')
$held = $false
try {
    try { $held = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] {
        $held = $true
        throw 'Abandoned maintenance; preserve state.'
    }
    if (-not $held) { throw 'Maintenance already active.' }
    Assert-Idle
    Assert-BrokerCandidate
    foreach ($path in @($stage,$original,$ownerJournal,(Join-Path $data 'update-transaction'),
        (Join-Path $pf 'VEIL.package-staging'),(Join-Path $pf 'VEIL.update-previous'),(Join-Path $pf 'VEIL.update-failed'))) {
        if (Test-Path -LiteralPath $path) { throw 'Existing or interrupted owner publication; preserve state.' }
    }
    Assert-OriginalDesktop $desktop
    $oldPin = (Get-FileHash -LiteralPath $client -Algorithm SHA256).Hash.ToLowerInvariant()
    $old = Read-VeilOwnerVmRegistration $config $OriginalConfigSha256
    $registered = [Text.UTF8Encoding]::new($false,$true).GetString($old) | ConvertFrom-Json
    $verify = { param($root) Get-VeilOwnerVmCandidate $root $OwnerSignerThumbprint $Commit $OwnerManifestSha256 }
    $candidate = & $verify $source
    [void](New-VeilOwnerVmClientPinPlan $registered $client $oldPin $candidate)
    if (-not $PSCmdlet.ShouldProcess($ExpectedGuest.ToString('D'),'Publish VM-only owner desktop and replace only the verified client pin; service remains disabled')) { return }
    Assert-Idle
    New-VeilRestrictedDirectory $stage
    Copy-VeilOwnerVmPayload $source $stage $candidate.files
    foreach ($name in @('candidate.json','candidate.p7s')) {
        [IO.File]::Copy((Join-Path $source $name),(Join-Path $stage $name),$false)
    }
    Publish-VeilOwnerVmDesktop $stage $desktop $original $ownerJournal $config $client $OriginalConfigSha256 $oldPin {
        Assert-Idle
        Assert-BrokerCandidate
    } $verify { param($root) Assert-OriginalDesktop $root } {
        param($path,$bytes)
        Write-VeilRecoveryVmRecord $path $bytes
    }
    Write-Host 'VM owner desktop and pin verified. Service remains disabled. No owner or recovery test performed.'
} finally {
    if ($held) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
