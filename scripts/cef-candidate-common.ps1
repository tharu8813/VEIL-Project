# SPDX-License-Identifier: MPL-2.0
# Shared candidate inventory. No execution, installation or writes.
function Get-VeilCefCandidateFiles([string]$CandidateRoot) {
    $root = Get-Item -LiteralPath $CandidateRoot -Force
    if (-not $root.PSIsContainer -or ($root.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Invalid candidate root.'
    }
    $pending = [Collections.Generic.Stack[object]]::new()
    $pending.Push(@{ FullName=$root.FullName; Relative='' })
    $seen = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
    while ($pending.Count -gt 0) {
        $current = $pending.Pop()
        foreach ($item in Get-ChildItem -LiteralPath $current.FullName -Force) {
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Candidate link refused.' }
            if ($item.Name -notmatch '\A[A-Za-z0-9_.-]+\z' -or $item.Name.EndsWith('.') -or
                $item.Name.Split('.')[0] -match '\A(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])\z') {
                throw 'Invalid candidate entry name.'
            }
            $relative = if ($current.Relative) { $current.Relative + '/' + $item.Name } else { $item.Name }
            if ($relative.Length -gt 240 -or $relative -match '(^|/)(veil-cef-smoke|veil-cef-wpf|Veil\.Cef\.WpfSmoke|veil-cef-.*-test)([./-]|$)') {
                throw 'Development fixture refused in product candidate.'
            }
            if ($item.PSIsContainer) {
                $pending.Push(@{ FullName=$item.FullName; Relative=$relative })
                continue
            }
            if ($item.Extension -eq '.exe' -and $relative -cne 'veil-cef-product.exe') {
                throw 'Unexpected executable in product candidate.'
            }
            if ($item.Extension -notin @('.exe','.dll','.pak','.dat','.bin','.json','.txt')) {
                throw 'Unexpected file type in product candidate.'
            }
            if ($item.Length -le 0 -or $seen.ContainsKey($relative)) { throw 'Empty or duplicate candidate file.' }
            $seen.Add($relative,[pscustomobject]@{
                path=$relative; bytes=$item.Length; sha256=(Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash
            })
        }
    }
    foreach ($required in @('veil-cef-product.exe','veil-cef-product.dll','libcef.dll','icudtl.dat')) {
        if (-not $seen.ContainsKey($required)) { throw 'Required candidate binary or resource missing.' }
    }
    return @($seen.Values | Sort-Object path)
}


# Unsigned build observation only. This is not a release manifest or a
# replacement for the protected, signed evidence and runtime pin checks.
function Get-VeilCefCandidateBuildObservation([string]$CandidateRoot,[string]$DistributionRoot) {
    $distribution = Get-Item -LiteralPath $DistributionRoot -Force
    if (-not $distribution.PSIsContainer -or ($distribution.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Invalid CEF distribution root.'
    }
    $files = @(Get-VeilCefCandidateFiles $CandidateRoot)
    foreach ($required in @('veil-cef-product.exe','veil-cef-product.dll','libcef.dll','icudtl.dat','resources.pak','locales/en-US.pak')) {
        if (@($files | Where-Object { $_.path -ceq $required }).Count -ne 1) {
            throw "Required exact build payload missing: $required"
        }
    }
    [long]$totalBytes = 0
    [long]$runtimeBytes = 0
    $observed = @()
    foreach ($file in $files) {
        $totalBytes += [long]$file.bytes
        if ($file.path -ceq 'veil-cef-product.dll') {
            $observed += [ordered]@{ path=$file.path; bytes=$file.bytes; sha256=$file.sha256; origin='veil-build'; distributionPath=$null }
            continue
        }
        $paths = if ($file.path -ceq 'veil-cef-product.exe') {
            @('Release/bootstrap.exe')
        } else {
            @("Release/$($file.path)", "Resources/$($file.path)")
        }
        $matchesFound = @($paths | Where-Object {
            Test-Path -LiteralPath (Join-Path $distribution.FullName $_) -PathType Leaf
        })
        if ($matchesFound.Count -ne 1) { throw "Missing or ambiguous CEF source for $($file.path)" }
        $relativeSource = $matchesFound[0]
        $source = Get-Item -LiteralPath (Join-Path $distribution.FullName $relativeSource) -Force
        if ($source.PSIsContainer -or ($source.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $source.Length -ne $file.bytes -or
            (Get-FileHash -LiteralPath $source.FullName -Algorithm SHA256).Hash -ne $file.sha256) {
            throw "CEF candidate differs from distribution: $($file.path)"
        }
        $runtimeBytes += [long]$file.bytes
        $observed += [ordered]@{ path=$file.path; bytes=$file.bytes; sha256=$file.sha256; origin='cef-distribution'; distributionPath=$relativeSource }
    }
    $license = Get-Item -LiteralPath (Join-Path $distribution.FullName 'LICENSE.txt') -Force
    if ($license.PSIsContainer -or ($license.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $license.Length -le 0) {
        throw 'Invalid CEF distribution license.'
    }
    return [ordered]@{
        kind='cef-unsigned-build-observation'; format=1; architecture='win-x64'
        installable=$false; startupEnabled=$false; runtimeStatus='NOT RUN'
        fileCount=$files.Count; payloadBytes=$totalBytes; distributionPayloadBytes=$runtimeBytes
        license=[ordered]@{ path='CEF-LICENSE.txt'; bytes=$license.Length; sha256=(Get-FileHash -LiteralPath $license.FullName -Algorithm SHA256).Hash }
        licenseReview='NOT RUN'; completeSbom=$false
        files=$observed
    }
}
