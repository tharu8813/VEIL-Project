# SPDX-License-Identifier: MPL-2.0
#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{40}\z')][string]$Commit,
    [Parameter(Mandatory)][string]$OutputDirectory
)
$ErrorActionPreference = 'Stop'
if (-not [Environment]::Is64BitProcess -or $PSVersionTable.PSEdition -ne 'Desktop') {
    throw 'Use native Windows PowerShell 5.1.'
}
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$out = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $out) { throw 'Use a fresh output directory.' }
if ($out -eq $repo -or $out.StartsWith($repo.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)) {
    throw 'Use an output outside the source tree.'
}
$head = git -C $repo rev-parse HEAD
if ($LASTEXITCODE -ne 0 -or $head -cne $Commit) { throw 'Source commit mismatch.' }
$dirty = @(git -C $repo status --porcelain)
if ($LASTEXITCODE -ne 0 -or $dirty.Count) { throw 'Build only from a clean committed source tree.' }

. (Join-Path $repo 'scripts\package-common.ps1')
. (Join-Path $PSScriptRoot 'cef-recovery-owner-vm-packaging.ps1')
[void][IO.Directory]::CreateDirectory($out)
$broker = Join-Path $out 'broker'
$owner = Join-Path $out 'owner'
& (Join-Path $PSScriptRoot 'build-cef-recovery-vm-candidate.ps1') -Commit $Commit -OutputDirectory $broker
& (Join-Path $PSScriptRoot 'build-cef-recovery-owner-vm-candidate.ps1') -Commit $Commit -OutputDirectory $owner

$brokerPayload = Join-Path $broker 'unsigned'
$ownerPayload = Join-Path $owner 'unsigned'
$brokerManifest = Join-Path $brokerPayload 'unsigned.json'
$ownerManifest = Join-Path $ownerPayload 'unsigned.json'
$brokerBytes = [IO.File]::ReadAllBytes($brokerManifest)
$ownerBytes = [IO.File]::ReadAllBytes($ownerManifest)
$brokerNames = $script:VeilRecoveryVmFiles + @('unsigned.json')
$brokerItems = @(Get-ChildItem -LiteralPath $brokerPayload -Force)
if ($brokerItems.Count -ne $brokerNames.Count -or @($brokerItems | Where-Object {
    $_.PSIsContainer -or $_.Name -cnotin $brokerNames -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)
}).Count) { throw 'Unexpected unsigned broker inventory.' }
if ([Convert]::ToBase64String($brokerBytes) -cne [Convert]::ToBase64String(
    (Get-VeilRecoveryVmManifestBytes $brokerPayload $Commit -Unsigned))) { throw 'Broker manifest mismatch.' }
if ([Convert]::ToBase64String($ownerBytes) -cne [Convert]::ToBase64String(
    (Get-VeilOwnerVmManifest $ownerPayload $Commit -Unsigned))) { throw 'Owner manifest mismatch.' }

$record = [ordered]@{
    kind = 'VEIL-CEF-RECOVERY-VM-UNSIGNED-PAIR-1'
    commit = $Commit
    brokerUnsignedManifestSha256 = (Get-FileHash -LiteralPath $brokerManifest -Algorithm SHA256).Hash.ToLowerInvariant()
    ownerUnsignedManifestSha256 = (Get-FileHash -LiteralPath $ownerManifest -Algorithm SHA256).Hash.ToLowerInvariant()
    signed = $false
    independentReview = $false
    installed = $false
    recoveryTest = 'NOT RUN'
    startupEnabled = $false
}
$bytes = [Text.UTF8Encoding]::new($false).GetBytes(($record | ConvertTo-Json -Compress))
$file = [IO.File]::Open((Join-Path $out 'build-observation.json'),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
try { $file.Write($bytes,0,$bytes.Length); $file.Flush($true) }
finally { $file.Dispose() }
Write-Host 'Unsigned candidate pair built. No signing, installation, independent review or VM execution performed.'
