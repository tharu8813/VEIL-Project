# SPDX-License-Identifier: MPL-2.0
# Owner payload has a distinct manifest domain and a complete recursive inventory.
. (Join-Path $PSScriptRoot 'cef-recovery-vm-packaging.ps1')
function Get-VeilOwnerVmPayload([string]$Root,[switch]$Restricted,[switch]$Unsigned,[switch]$Signed) {
    $entries = @(Get-VeilTreeFiles $Root -Restricted:$Restricted -WithRelativePath)
    if ($entries.Count -gt 512) { throw 'Owner payload inventory exceeds bound.' }
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $total = 0L
    foreach ($entry in $entries) {
        $name = $entry.Relative
        if (($Unsigned -and $name -ceq 'unsigned.json') -or
            ($Signed -and $name -cin @('candidate.json','candidate.p7s'))) { continue }
        Assert-VeilRelativeFile ('Desktop/' + $name)
        if (-not $seen.Add($name) -or $entry.File.Length -le 0 -or $entry.File.Length -gt 64MB -or
            $entry.File.Extension -notin @('.exe','.dll','.json','.pdb','.xml','.txt','.md') -or
            ($entry.File.Extension -eq '.exe' -and $name -cne 'Veil.Desktop.exe')) {
            throw 'Unexpected owner runtime file.'
        }
        $total += $entry.File.Length
        if ($total -gt 256MB) { throw 'Owner runtime exceeds byte bound.' }
        [ordered]@{name=$name;bytes=$entry.File.Length;sha256=(Get-FileHash -LiteralPath $entry.File.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}
    }
    foreach ($required in @('Veil.Desktop.exe','Veil.Desktop.dll','Veil.Desktop.deps.json','Veil.Desktop.runtimeconfig.json')) {
        if (-not $seen.Contains($required)) { throw 'Missing owner runtime file.' }
    }
}
function Get-VeilOwnerVmManifest([string]$Root,[string]$Commit,[switch]$Unsigned,[switch]$Restricted,[switch]$Signed) {
    if ($Commit -cnotmatch '\A[0-9a-f]{40}\z') { throw 'Exact commit required.' }
    $map = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    foreach ($entry in @(Get-VeilOwnerVmPayload $Root -Restricted:$Restricted -Unsigned:$Unsigned -Signed:$Signed)) {
        $map.Add($entry.name,$entry)
    }
    [string[]]$names = @($map.Keys)
    [Array]::Sort($names,[StringComparer]::Ordinal)
    $files = @(foreach ($name in $names) { $map[$name] })
    $kind = if ($Unsigned) { 'VEIL-CEF-RECOVERY-OWNER-UNSIGNED-1' } else { 'VEIL-CEF-RECOVERY-OWNER-1' }
    return ,([Text.UTF8Encoding]::new($false).GetBytes(([ordered]@{kind=$kind;commit=$Commit;files=$files} | ConvertTo-Json -Depth 5 -Compress)))
}
function Read-VeilOwnerVmManifest([string]$Root,[string]$Commit,[string]$Pin,[switch]$Unsigned) {
    if ($Pin -cnotmatch '\A[0-9a-f]{64}\z') { throw 'Independent manifest digest required.' }
    Assert-VeilAdminPath $Root
    $name = if ($Unsigned) { 'unsigned.json' } else { 'candidate.json' }
    $path = Join-Path $Root $name
    Assert-VeilAdminPath $path
    if ((Get-Item -LiteralPath $path).Length -gt 262144) { throw 'Manifest exceeds bound.' }
    $bytes = [IO.File]::ReadAllBytes($path)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $digest = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','') }
    finally { $sha.Dispose() }
    if ($bytes.Length -gt 262144 -or $digest -ine $Pin) { throw 'Owner manifest digest mismatch.' }
    $expected = Get-VeilOwnerVmManifest $Root $Commit -Restricted -Unsigned:$Unsigned -Signed:(-not $Unsigned)
    if ([Convert]::ToBase64String($bytes) -cne [Convert]::ToBase64String($expected)) { throw 'Owner inventory mismatch.' }
    return ,$bytes
}
function Get-VeilOwnerVmCandidate([string]$Root,[string]$Thumbprint,[string]$Commit,[string]$Pin) {
    $bytes = Read-VeilOwnerVmManifest $Root $Commit $Pin
    $signature = Join-Path $Root 'candidate.p7s'
    Assert-VeilAdminPath $signature
    if ((Get-Item -LiteralPath $signature).Length -gt 65536) { throw 'Signature exceeds bound.' }
    $cms = [Security.Cryptography.Pkcs.SignedCms]::new([Security.Cryptography.Pkcs.ContentInfo]::new($bytes),$true)
    $cms.Decode([IO.File]::ReadAllBytes($signature))
    if ($cms.SignerInfos.Count -ne 1 -or $cms.SignerInfos[0].Certificate.Thumbprint -ine $Thumbprint) { throw 'Owner signer mismatch.' }
    $cms.CheckSignature($false)
    foreach ($name in @('Veil.Desktop.exe','Veil.Desktop.dll')) { Assert-VeilSignedImage (Join-Path $Root $name) $Thumbprint }
    if ([Diagnostics.FileVersionInfo]::GetVersionInfo((Join-Path $Root 'Veil.Desktop.dll')).ProductName -cne
        'VEIL CEF Recovery Owner VM Only') { throw 'Wrong owner build marker.' }
    $record = [Text.UTF8Encoding]::new($false,$true).GetString($bytes) | ConvertFrom-Json
    return $record
}
function Copy-VeilOwnerVmPayload([string]$Source,[string]$Destination,$Files) {
    foreach ($file in $Files) {
        Assert-VeilRelativeFile ('Desktop/' + $file.name)
        $relative = $file.name.Replace('/','\')
        $target = Join-Path $Destination $relative
        [void][IO.Directory]::CreateDirectory((Split-Path -Parent $target))
        [IO.File]::Copy((Join-Path $Source $relative),$target,$false)
    }
}
function New-VeilOwnerVmSignedCandidate([string]$Source,[string]$Destination,[string]$Commit,
    [string]$UnsignedPin,[scriptblock]$RequireGuest,[scriptblock]$SignImage,[scriptblock]$SignManifest,
    [scriptblock]$VerifyCandidate,[scriptblock]$WriteRecord) {
    & $RequireGuest
    $original = Read-VeilOwnerVmManifest $Source $Commit $UnsignedPin -Unsigned
    $before = [Text.UTF8Encoding]::new($false,$true).GetString($original) | ConvertFrom-Json
    $sidecar = $Destination + '.unsigned.json'
    if ((Test-Path -LiteralPath $Destination) -or (Test-Path -LiteralPath $sidecar)) { throw 'Existing owner candidate evidence.' }
    New-VeilRestrictedDirectory $Destination
    Copy-VeilOwnerVmPayload $Source $Destination $before.files
    $copied = Get-VeilOwnerVmManifest $Destination $Commit -Unsigned -Restricted
    if ([Convert]::ToBase64String($copied) -cne [Convert]::ToBase64String($original)) { throw 'Copied owner inventory mismatch.' }
    & $WriteRecord $sidecar $original
    foreach ($name in @('Veil.Desktop.exe','Veil.Desktop.dll')) {
        & $RequireGuest
        & $SignImage (Join-Path $Destination $name)
    }
    & $RequireGuest
    $bytes = Get-VeilOwnerVmManifest $Destination $Commit -Restricted
    $after = [Text.UTF8Encoding]::new($false,$true).GetString($bytes) | ConvertFrom-Json
    if (@($before.files).Count -ne @($after.files).Count) { throw 'Owner signing inventory changed.' }
    foreach ($entry in $before.files) {
        $match = @($after.files | Where-Object { $_.name -ceq $entry.name })
        if ($match.Count -ne 1 -or ($entry.name -cnotin @('Veil.Desktop.exe','Veil.Desktop.dll') -and
            ($match[0].sha256 -cne $entry.sha256 -or $match[0].bytes -ne $entry.bytes))) { throw 'Non-image owner payload changed.' }
    }
    $signature = & $SignManifest $bytes
    & $WriteRecord (Join-Path $Destination 'candidate.json') $bytes
    & $WriteRecord (Join-Path $Destination 'candidate.p7s') $signature
    $digest = (Get-FileHash -LiteralPath (Join-Path $Destination 'candidate.json') -Algorithm SHA256).Hash.ToLowerInvariant()
    & $RequireGuest
    [void](& $VerifyCandidate $Destination $digest)
    return $digest
}

# Read-only plan: only the apphost pin may change, never account/volume/path.
# Publication must independently recheck the old config bytes and candidate.
function New-VeilOwnerVmClientPinPlan($Registration,[string]$ExpectedClient,[string]$OldPin,$Candidate) {
    if ($Registration.development -eq $true -or $Registration.backend -ne 'bitlocker' -or
        $Registration.allowUnsignedClients -eq $true -or @($Registration.clientImages).Count -ne 1 -or
        $Registration.clientImages[0] -ine $ExpectedClient -or $Registration.clientSha256 -ine $OldPin -or
        $OldPin -cnotmatch '\A[0-9a-f]{64}\z' -or $Candidate.kind -cne 'VEIL-CEF-RECOVERY-OWNER-1') {
        throw 'Expected existing single-client protected registration.'
    }
    $image = @($Candidate.files | Where-Object { $_.name -ceq 'Veil.Desktop.exe' })
    if ($image.Count -ne 1 -or $image[0].sha256 -cnotmatch '\A[0-9a-f]{64}\z' -or $image[0].sha256 -ieq $OldPin) {
        throw 'Distinct owner apphost pin required.'
    }
    return [ordered]@{clientImage=$ExpectedClient;previousSha256=$OldPin;candidateSha256=$image[0].sha256}
}
