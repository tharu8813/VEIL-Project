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
. (Join-Path $PSScriptRoot 'cef-recovery-vm-packaging.ps1')
$out = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $out) { throw 'Use a fresh output directory.' }
if ($out -eq $repo -or $out.StartsWith($repo.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)) {
    throw 'Use an output outside the source tree.'
}
function Assert-Source {
    $head = (git -C $repo rev-parse HEAD)
    if ($LASTEXITCODE -ne 0 -or $head -cne $Commit) { throw 'Source commit mismatch.' }
    $dirty = @(git -C $repo status --porcelain)
    if ($LASTEXITCODE -ne 0 -or $dirty.Count) { throw 'Build only from a clean committed source tree.' }
}
Assert-Source
[void][IO.Directory]::CreateDirectory($out)
$build = Join-Path $out 'build'
$payload = Join-Path $out 'unsigned'
$project = Join-Path $repo 'apps\broker\Veil.VolumeBroker\Veil.VolumeBroker.csproj'
dotnet restore $project --locked-mode
if ($LASTEXITCODE -ne 0) { throw 'Locked restore failed.' }
dotnet publish $project -c CefRecoveryVm --no-restore --self-contained false -o $build
if ($LASTEXITCODE -ne 0) { throw 'VM-only publish failed.' }
Assert-Source
if ([Diagnostics.FileVersionInfo]::GetVersionInfo((Join-Path $build 'Veil.VolumeBroker.dll')).ProductName -cne
    'VEIL CEF Recovery VM Validation Only') { throw 'Wrong candidate build marker.' }
[void][IO.Directory]::CreateDirectory($payload)
foreach ($name in $script:VeilRecoveryVmFiles) {
    [IO.File]::Copy((Join-Path $build $name),(Join-Path $payload $name),$false)
}
$bytes = Get-VeilRecoveryVmManifestBytes $payload $Commit -Unsigned
$path = Join-Path $payload 'unsigned.json'
$stream = [IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
try { $stream.Write($bytes,0,$bytes.Length); $stream.Flush($true) }
finally { $stream.Dispose() }
$digest = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Host "Unsigned VM candidate: $payload"
Write-Host "Unsigned manifest SHA-256: $digest"
Write-Host 'Transfer only the unsigned directory into the protected offline VM batch. No signing, installation or activation performed.'
