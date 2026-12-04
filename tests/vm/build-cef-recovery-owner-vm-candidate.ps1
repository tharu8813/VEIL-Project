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
. (Join-Path $repo 'scripts\package-common.ps1')
. (Join-Path $PSScriptRoot 'cef-recovery-owner-vm-packaging.ps1')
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
$project = Join-Path $repo 'apps\desktop\Veil.Desktop.csproj'
dotnet restore $project --locked-mode
if ($LASTEXITCODE -ne 0) { throw 'Locked restore failed.' }
dotnet publish $project -c CefRecoveryOwnerVm --no-restore --self-contained false -o $build
if ($LASTEXITCODE -ne 0) { throw 'VM-only publish failed.' }
Assert-Source
if ([Diagnostics.FileVersionInfo]::GetVersionInfo((Join-Path $build 'Veil.Desktop.dll')).ProductName -cne
    'VEIL CEF Recovery Owner VM Only') { throw 'Wrong candidate build marker.' }
[void][IO.Directory]::CreateDirectory($payload)
$files = @(Get-VeilOwnerVmPayload $build)
Copy-VeilOwnerVmPayload $build $payload $files
$bytes = Get-VeilOwnerVmManifest $payload $Commit -Unsigned
$path = Join-Path $payload 'unsigned.json'
$stream = [IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
try { $stream.Write($bytes,0,$bytes.Length); $stream.Flush($true) }
finally { $stream.Dispose() }
$digest = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Host "Unsigned owner VM candidate: $payload"
Write-Host "Unsigned manifest SHA-256: $digest"
Write-Host 'Transfer only the unsigned directory to protected C:\VEIL-Batch\recovery-owner-vm-unsigned. No signing, installation or activation performed.'
