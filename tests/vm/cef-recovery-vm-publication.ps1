# SPDX-License-Identifier: MPL-2.0
# VM-only broker publication helpers. No service or registry writes.
$script:VeilRecoveryVmFiles = @('Veil.VolumeBroker.deps.json','Veil.VolumeBroker.dll',
    'Veil.VolumeBroker.exe','Veil.VolumeBroker.runtimeconfig.json')

function Get-VeilRecoveryVmCandidate([string]$Root,[string]$Thumbprint,[string]$Commit,[string]$ManifestSha256) {
    Assert-VeilAdminPath $Root
    $items = @(Get-ChildItem -LiteralPath $Root -Force)
    $names = $script:VeilRecoveryVmFiles + @('candidate.json','candidate.p7s')
    if ($items.Count -ne $names.Count -or @($items | Where-Object {
        $_.PSIsContainer -or $_.Name -cnotin $names -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)
    }).Count) { throw 'Unexpected VM candidate inventory.' }
    foreach ($item in $items) {
        Assert-VeilAdminPath $item.FullName
        if ($item.Length -le 0 -or $item.Length -gt 16MB) { throw 'VM candidate file size refused.' }
    }
    $path = Join-Path $Root 'candidate.json'
    if ((Get-Item -LiteralPath $path).Length -gt 65536 -or
        (Get-Item -LiteralPath (Join-Path $Root 'candidate.p7s')).Length -gt 65536) { throw 'VM candidate manifest too large.' }
    $bytes = [IO.File]::ReadAllBytes($path)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $observed = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','') }
    finally { $sha.Dispose() }
    if ($observed -ine $ManifestSha256) { throw 'Independently supplied manifest digest mismatch.' }
    $cms = [Security.Cryptography.Pkcs.SignedCms]::new([Security.Cryptography.Pkcs.ContentInfo]::new($bytes),$true)
    $cms.Decode([IO.File]::ReadAllBytes((Join-Path $Root 'candidate.p7s')))
    if ($cms.SignerInfos.Count -ne 1 -or $cms.SignerInfos[0].Certificate.Thumbprint -ine $Thumbprint) {
        throw 'VM candidate manifest signer mismatch.'
    }
    $cms.CheckSignature($false)
    $record = [Text.UTF8Encoding]::new($false,$true).GetString($bytes) | ConvertFrom-Json
    if ($record.kind -cne 'VEIL-CEF-RECOVERY-VM-1' -or $record.commit -cne $Commit -or
        @($record.files).Count -ne $script:VeilRecoveryVmFiles.Count) { throw 'VM candidate manifest contract mismatch.' }
    $hashes = [ordered]@{}
    foreach ($name in $script:VeilRecoveryVmFiles) {
        $entry = @($record.files | Where-Object { $_.name -ceq $name })
        $file = Join-Path $Root $name
        if ($entry.Count -ne 1 -or $entry[0].sha256 -cnotmatch '\A[0-9a-f]{64}\z' -or
            ($entry[0].bytes -isnot [int] -and $entry[0].bytes -isnot [long]) -or
            $entry[0].bytes -ne (Get-Item -LiteralPath $file).Length -or
            $entry[0].sha256 -ine (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash) {
            throw 'VM candidate file binding mismatch.'
        }
        $hashes.Add($name,$entry[0].sha256)
    }
    foreach ($name in @('Veil.VolumeBroker.exe','Veil.VolumeBroker.dll')) {
        Assert-VeilSignedImage (Join-Path $Root $name) $Thumbprint
    }
    if ([Diagnostics.FileVersionInfo]::GetVersionInfo((Join-Path $Root 'Veil.VolumeBroker.dll')).ProductName -cne
        'VEIL CEF Recovery VM Validation Only') { throw 'Expected VM-only broker product marker.' }
    return $hashes
}

function Convert-VeilRecoveryVmHex([string]$Hex) {
    if ($Hex -cnotmatch '\A[0-9a-f]{64}\z') { throw 'Invalid SHA-256.' }
    $bytes = [byte[]]::new(32)
    for ($i=0; $i -lt 32; $i++) { $bytes[$i] = [Convert]::ToByte($Hex.Substring($i*2,2),16) }
    return ,$bytes
}

function New-VeilRecoveryVmBinding([guid]$Machine,[string]$ExeSha256,[string]$DllSha256) {
    if ($Machine -eq [guid]::Empty) { throw 'Empty machine identity.' }
    $bytes = [byte[]]([Text.Encoding]::ASCII.GetBytes('VEILVMR1') + $Machine.ToByteArray() +
        (Convert-VeilRecoveryVmHex $ExeSha256) + (Convert-VeilRecoveryVmHex $DllSha256))
    if ($bytes.Length -ne 88) { throw 'Unexpected VM binding size.' }
    return ,$bytes
}

function Write-VeilRecoveryVmRecord([string]$Path,[byte[]]$Bytes) {
    if ($Bytes.Length -le 0 -or $Bytes.Length -gt 65536) { throw 'VM record size refused.' }
    Assert-VeilAdminPath (Split-Path -Parent $Path)
    $acl = [Security.AccessControl.FileSecurity]::new()
    $acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)')
    $stream = [IO.FileStream]::new($Path,[IO.FileMode]::CreateNew,
        [Security.AccessControl.FileSystemRights]::FullControl,[IO.FileShare]::Read,4096,[IO.FileOptions]::None,$acl)
    try {
        $stream.Write($Bytes,0,$Bytes.Length)
        $stream.Flush($true)
        $stream.Position = 0
        $observed = [byte[]]::new($Bytes.Length)
        if ($stream.Read($observed,0,$observed.Length) -ne $observed.Length -or $stream.ReadByte() -ne -1 -or
            [Convert]::ToBase64String($observed) -cne [Convert]::ToBase64String($Bytes)) { throw 'VM record readback mismatch.' }
        Assert-VeilAdminPath $Path
    } finally { $stream.Dispose() }
}

# Testable transaction ordering. The production caller supplies fixed paths
# and authenticated source/installed-state checks. No deletion or rollback.
function Publish-VeilRecoveryVmCandidate([string]$Stage,[string]$Broker,[string]$Original,[string]$Journal,
    [string]$Marker,[guid]$Machine,[string]$Commit,[guid]$Guest,[string]$ManifestSha256,
    [scriptblock]$RequireIdle,[scriptblock]$VerifyStage,[scriptblock]$VerifyInstalled,[scriptblock]$WriteRecord) {
    foreach ($path in @($Original,$Journal,$Marker)) {
        if (Test-Path -LiteralPath $path) { throw 'Existing or partial VM publication; preserve state.' }
    }
    & $RequireIdle
    $hashes = & $VerifyStage $Stage
    & $VerifyInstalled
    New-VeilRestrictedDirectory $Journal
    $intent = [ordered]@{kind='VEIL-CEF-RECOVERY-VM-PUBLICATION-1';state='intent';commit=$Commit
        guest=$Guest.ToString('D');machine=$Machine.ToString('D');manifestSha256=$ManifestSha256;files=$hashes;startupEnabled=$false}
    & $WriteRecord (Join-Path $Journal '01-intent.json') ([Text.Encoding]::UTF8.GetBytes(($intent | ConvertTo-Json -Depth 6 -Compress)))
    & $RequireIdle
    & $VerifyInstalled
    $again = & $VerifyStage $Stage
    if (($hashes | ConvertTo-Json -Compress) -cne ($again | ConvertTo-Json -Compress)) { throw 'VM candidate changed.' }
    [IO.Directory]::Move($Broker,$Original)
    & $RequireIdle
    [IO.Directory]::Move($Stage,$Broker)
    $installed = & $VerifyStage $Broker
    if (($hashes | ConvertTo-Json -Compress) -cne ($installed | ConvertTo-Json -Compress)) { throw 'Installed VM candidate changed.' }
    & $RequireIdle
    $binding = New-VeilRecoveryVmBinding $Machine $hashes['Veil.VolumeBroker.exe'] $hashes['Veil.VolumeBroker.dll']
    & $WriteRecord (Join-Path $Journal '02-candidate-verified.json') ([Text.Encoding]::UTF8.GetBytes('{"state":"candidate-verified","startupEnabled":false}'))
    & $RequireIdle
    & $WriteRecord $Marker $binding
    & $RequireIdle
}
