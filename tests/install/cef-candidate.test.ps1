# SPDX-License-Identifier: MPL-2.0
$ErrorActionPreference = 'Stop'
$checker = Join-Path $PSScriptRoot '..\..\scripts\check-cef-candidate.ps1'
$work = Join-Path ([IO.Path]::GetTempPath()) ('veil-cef-candidate-test-' + [guid]::NewGuid().ToString('N'))
$root = Join-Path $work 'candidate'
[void][IO.Directory]::CreateDirectory($root)
try {
    foreach ($name in @('veil-cef-product.exe','veil-cef-product.dll','libcef.dll','icudtl.dat')) {
        [IO.File]::WriteAllText((Join-Path $root $name),'synthetic')
    }
    $inventory = Join-Path $work 'inventory.json'
    & $checker -CandidateRoot $root -InventoryPath $inventory
    $result = Get-Content -LiteralPath $inventory -Raw | ConvertFrom-Json
    if ($result.kind -cne 'cef-build-candidate-only' -or $result.installable -ne $false -or
        $result.startupEnabled -ne $false -or @($result.files).Count -ne 4) {
        throw 'Invalid candidate inventory.'
    }
    function Reject([string]$Name) {
        $path = Join-Path $root $Name
        [IO.File]::WriteAllText($path,'synthetic')
        $rejected = $false
        try { & $checker -CandidateRoot $root -InventoryPath (Join-Path $work 'bad.json') }
        catch { $rejected = $true }
        finally { Remove-Item -LiteralPath $path -Force }
        if (-not $rejected -or (Test-Path -LiteralPath (Join-Path $work 'bad.json'))) {
            throw 'Unexpected candidate accepted.'
        }
    }
    Reject 'veil-cef-smoke.dll'
    Reject 'veil-cef-wpf.dll'
    Reject 'Veil.Cef.WpfSmoke.dll'
    Reject 'veil-cef-registration-test.exe'
    Reject 'other.exe'
    Reject 'other.ps1'
    # Detached build observation: use a separate synthetic distribution,
    # not an installed or signed candidate.
    . (Join-Path $PSScriptRoot '..\..\scripts\cef-candidate-common.ps1')
    $dist = Join-Path $work 'distribution'
    foreach ($folder in @('Release','Resources/locales')) {
        [void][IO.Directory]::CreateDirectory((Join-Path $dist $folder))
    }
    [void][IO.Directory]::CreateDirectory((Join-Path $root 'locales'))
    foreach ($entry in @(
        @{ Source='Release/bootstrap.exe'; Target='veil-cef-product.exe' },
        @{ Source='Release/libcef.dll'; Target='libcef.dll' },
        @{ Source='Resources/icudtl.dat'; Target='icudtl.dat' },
        @{ Source='Resources/resources.pak'; Target='resources.pak' },
        @{ Source='Resources/locales/en-US.pak'; Target='locales/en-US.pak' }
    )) {
        [IO.File]::WriteAllText((Join-Path $dist $entry.Source), $entry.Source)
        [IO.File]::Copy((Join-Path $dist $entry.Source), (Join-Path $root $entry.Target), $true)
    }
    $license = Join-Path $dist 'LICENSE.txt'
    [IO.File]::WriteAllText($license,'synthetic license, not for redistribution')
    $observation = Get-VeilCefCandidateBuildObservation $root $dist
    $payload = @(Get-VeilCefCandidateFiles $root)
    $expectedBytes = ($payload | Measure-Object -Property bytes -Sum).Sum
    $ownBytes = (Get-Item -LiteralPath (Join-Path $root 'veil-cef-product.dll')).Length
    if ($observation.kind -cne 'cef-unsigned-build-observation' -or $observation.installable -ne $false -or
        $observation.startupEnabled -ne $false -or $observation.runtimeStatus -cne 'NOT RUN' -or
        $observation.completeSbom -ne $false -or $observation.licenseReview -cne 'NOT RUN' -or
        $observation.fileCount -ne 6 -or $observation.payloadBytes -ne $expectedBytes -or
        $observation.distributionPayloadBytes -ne ($expectedBytes - $ownBytes) -or
        $observation.license.sha256 -ne (Get-FileHash -LiteralPath $license -Algorithm SHA256).Hash -or
        @($observation.files | Where-Object { $_.origin -ceq 'veil-build' }).Count -ne 1 -or
        @($observation.files | Where-Object { $_.path -ceq 'veil-cef-product.exe' -and $_.distributionPath -ceq 'Release/bootstrap.exe' }).Count -ne 1) {
        throw 'Invalid build observation.'
    }
    function Reject-Observation {
        $denied = $false
        try { $null = Get-VeilCefCandidateBuildObservation $root $dist }
        catch { $denied = $true }
        if (-not $denied) { throw 'Invalid build observation accepted.' }
    }
    $binary = Join-Path $root 'libcef.dll'
    $original = [IO.File]::ReadAllBytes($binary)
    $changed = [byte[]]$original.Clone()
    $changed[0] = $changed[0] -bxor 1
    [IO.File]::WriteAllBytes($binary,$changed)
    Reject-Observation
    [IO.File]::WriteAllBytes($binary,$original)
    $ambiguous = Join-Path $dist 'Resources/libcef.dll'
    [IO.File]::Copy($binary,$ambiguous)
    Reject-Observation
    Remove-Item -LiteralPath $ambiguous
    $foreign = Join-Path $root 'unmapped.dll'
    [IO.File]::WriteAllText($foreign,'synthetic')
    Reject-Observation
    Remove-Item -LiteralPath $foreign
    $locale = Join-Path $root 'locales/en-US.pak'
    Remove-Item -LiteralPath $locale
    Reject-Observation
    [IO.File]::Copy((Join-Path $dist 'Resources/locales/en-US.pak'),$locale)
    Remove-Item -LiteralPath $license
    Reject-Observation
    [IO.File]::WriteAllText($license,'')
    Reject-Observation
    [IO.File]::WriteAllText($license,'synthetic license, not for redistribution')
    $null = Get-VeilCefCandidateBuildObservation $root $dist
    Write-Host 'PASS: synthetic candidate build observation and six refusal cases'
    Remove-Item -LiteralPath (Join-Path $root 'libcef.dll')
    $rejected=$false
    try { & $checker -CandidateRoot $root -InventoryPath (Join-Path $work 'missing.json') }
    catch { $rejected=$true }
    if (-not $rejected) { throw 'Missing runtime accepted.' }
    Write-Host 'PASS: synthetic CEF candidate inventory refusals'
}
finally { Remove-Item -LiteralPath $work -Recurse -Force }
