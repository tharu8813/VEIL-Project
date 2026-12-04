# SPDX-License-Identifier: MPL-2.0
# Candidate preparation is separate from publication and service startup.
. (Join-Path $PSScriptRoot 'cef-recovery-vm-publication.ps1')

function Get-VeilRecoveryVmManifestBytes([string]$Root,[string]$Commit,[switch]$Unsigned,[switch]$Restricted) {
    if ($Commit -cnotmatch '\A[0-9a-f]{40}\z') { throw 'Exact source commit required.' }
    if ($Restricted) { Assert-VeilAdminPath $Root }
    $entries = @(foreach ($name in $script:VeilRecoveryVmFiles) {
        $path = Join-Path $Root $name
        if ($Restricted) { Assert-VeilAdminPath $path }
        $file = Get-Item -LiteralPath $path -Force
        if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $file.Length -le 0 -or $file.Length -gt 16MB) { throw 'Invalid VM runtime file.' }
        [ordered]@{ name=$name; bytes=$file.Length; sha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() }
    })
    $kind = if ($Unsigned) { 'VEIL-CEF-RECOVERY-VM-UNSIGNED-1' } else { 'VEIL-CEF-RECOVERY-VM-1' }
    $manifest = [ordered]@{kind=$kind;commit=$Commit;files=$entries}
    return ,([Text.UTF8Encoding]::new($false).GetBytes(($manifest | ConvertTo-Json -Depth 5 -Compress)))
}

function Get-VeilRecoveryVmUnsigned([string]$Root,[string]$Commit,[string]$ExpectedSha256) {
    if ($ExpectedSha256 -cnotmatch '\A[0-9a-f]{64}\z') { throw 'Independent unsigned manifest digest required.' }
    Assert-VeilAdminPath $Root
    $names = $script:VeilRecoveryVmFiles + @('unsigned.json')
    $items = @(Get-ChildItem -LiteralPath $Root -Force)
    if ($items.Count -ne $names.Count -or @($items | Where-Object {
        $_.PSIsContainer -or $_.Name -cnotin $names -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)
    }).Count) { throw 'Unexpected unsigned candidate inventory.' }
    $manifest = Join-Path $Root 'unsigned.json'
    Assert-VeilAdminPath $manifest
    if ((Get-Item -LiteralPath $manifest).Length -gt 65536) { throw 'Oversized unsigned manifest.' }
    $actual = [IO.File]::ReadAllBytes($manifest)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $observed = [BitConverter]::ToString($sha.ComputeHash($actual)).Replace('-','') }
    finally { $sha.Dispose() }
    if ($actual.Length -gt 65536 -or $observed -ine $ExpectedSha256) { throw 'Unsigned manifest digest mismatch.' }
    $expected = Get-VeilRecoveryVmManifestBytes $Root $Commit -Unsigned -Restricted
    if ([Convert]::ToBase64String($actual) -cne [Convert]::ToBase64String($expected)) {
        throw 'Unsigned candidate source or file digest mismatch.'
    }
    return $ExpectedSha256
}

function New-VeilRecoveryVmCms([byte[]]$Bytes,[Security.Cryptography.X509Certificates.X509Certificate2]$Certificate) {
    $cms = [Security.Cryptography.Pkcs.SignedCms]::new([Security.Cryptography.Pkcs.ContentInfo]::new($Bytes),$true)
    $signer = [Security.Cryptography.Pkcs.CmsSigner]::new($Certificate)
    $signer.DigestAlgorithm = [Security.Cryptography.Oid]::new('2.16.840.1.101.3.4.2.1')
    $cms.ComputeSignature($signer)
    return ,($cms.Encode())
}

# The caller supplies an explicit disposable signing identity. The output
# must be fresh; partial signing or publication is retained, never retried.
function New-VeilRecoveryVmSignedCandidate([string]$Source,[string]$Destination,[string]$Commit,
    [string]$UnsignedSha256,[scriptblock]$RequireGuest,[scriptblock]$SignImage,[scriptblock]$SignManifest,
    [scriptblock]$VerifyCandidate,[scriptblock]$WriteRecord) {
    & $RequireGuest
    [void](Get-VeilRecoveryVmUnsigned $Source $Commit $UnsignedSha256)
    if ((Test-Path -LiteralPath $Destination) -or (Test-Path -LiteralPath ($Destination + '.unsigned.json'))) { throw 'Existing VM candidate output; preserve for review.' }
    New-VeilRestrictedDirectory $Destination
    # Verify copied bytes against the independently pinned unsigned manifest.
    foreach ($name in ($script:VeilRecoveryVmFiles + @('unsigned.json'))) {
        [IO.File]::Copy((Join-Path $Source $name),(Join-Path $Destination $name),$false)
    }
    [void](Get-VeilRecoveryVmUnsigned $Destination $Commit $UnsignedSha256)
    # Keep the unsigned manifest outside the eventual six-file inventory.
    # Rename it to an evidence sidecar in the protected parent, never delete it.
    $sidecar = $Destination + '.unsigned.json'
    [IO.File]::Move((Join-Path $Destination 'unsigned.json'),$sidecar)
    foreach ($name in @('Veil.VolumeBroker.exe','Veil.VolumeBroker.dll')) {
        & $RequireGuest
        & $SignImage (Join-Path $Destination $name)
    }
    & $RequireGuest
    $bytes = Get-VeilRecoveryVmManifestBytes $Destination $Commit -Restricted
    Assert-VeilAdminPath $sidecar
    $unsigned = [IO.File]::ReadAllBytes($sidecar)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $observed = [BitConverter]::ToString($sha.ComputeHash($unsigned)).Replace('-','') }
    finally { $sha.Dispose() }
    if ($unsigned.Length -gt 65536 -or $observed -ine $UnsignedSha256) { throw 'Retained unsigned manifest changed.' }
    $unsignedRecord = [Text.UTF8Encoding]::new($false,$true).GetString($unsigned) | ConvertFrom-Json
    $signedRecord = [Text.UTF8Encoding]::new($false,$true).GetString($bytes) | ConvertFrom-Json
    foreach ($name in @('Veil.VolumeBroker.deps.json','Veil.VolumeBroker.runtimeconfig.json')) {
        $before = @($unsignedRecord.files | Where-Object { $_.name -ceq $name })[0]
        $after = @($signedRecord.files | Where-Object { $_.name -ceq $name })[0]
        if ($before.sha256 -cne $after.sha256 -or $before.bytes -ne $after.bytes) { throw 'Non-image candidate file changed during signing.' }
    }
    $signature = & $SignManifest $bytes
    & $WriteRecord (Join-Path $Destination 'candidate.json') $bytes
    & $WriteRecord (Join-Path $Destination 'candidate.p7s') $signature
    $digest = (Get-FileHash -LiteralPath (Join-Path $Destination 'candidate.json') -Algorithm SHA256).Hash.ToLowerInvariant()
    & $RequireGuest
    [void](& $VerifyCandidate $Destination $digest)
    return $digest
}
