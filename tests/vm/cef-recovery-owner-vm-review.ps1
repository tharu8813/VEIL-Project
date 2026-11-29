# SPDX-License-Identifier: MPL-2.0
. (Join-Path $PSScriptRoot 'cef-recovery-owner-vm-trial.ps1')

function Get-VeilOwnerReviewDigest([byte[]]$Bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-','').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Read-VeilOwnerReviewRecord([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $item.Length -le 0 -or $item.Length -gt 65536) { throw 'Invalid owner review record.' }
    $stream = [IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        if ($stream.Length -le 0 -or $stream.Length -gt 65536) { throw 'Invalid owner review size.' }
        $bytes = [byte[]]::new([int]$stream.Length)
        $offset = 0
        while ($offset -lt $bytes.Length) {
            $count = $stream.Read($bytes,$offset,$bytes.Length-$offset)
            if ($count -le 0) { throw 'Incomplete owner review record.' }
            $offset += $count
        }
        if ($stream.ReadByte() -ne -1) { throw 'Owner review record changed.' }
    } finally { $stream.Dispose() }
    $record = [Text.UTF8Encoding]::new($false,$true).GetString($bytes) | ConvertFrom-Json
    return [pscustomobject]@{record=$record;sha256=(Get-VeilOwnerReviewDigest $bytes)}
}

function Assert-VeilOwnerReviewFields($Record,[string[]]$Names) {
    if ($null -eq $Record -or $Record -isnot [pscustomobject]) { throw 'Expected owner review object.' }
    $actual = @($Record.PSObject.Properties.Name)
    if ($actual.Count -ne $Names.Count -or @($actual | Where-Object { $_ -cnotin $Names }).Count) {
        throw 'Unexpected owner review fields.'
    }
}

# Review copies only. A trusted independently obtained final-record pin is
# required; consistency is not origin authentication or approval.
function Test-VeilOwnerReviewBundle([string]$Root,[string]$FinalSha256,[string]$Commit,
    [guid]$Guest,[guid]$Machine,[string]$BrokerManifestSha256,[string]$OwnerManifestSha256) {
    if ($Commit -cnotmatch '\A[0-9a-f]{40}\z' -or $Guest -eq [guid]::Empty -or $Machine -eq [guid]::Empty) {
        throw 'Exact review identity required.'
    }
    foreach ($pin in @($FinalSha256,$BrokerManifestSha256,$OwnerManifestSha256)) {
        if ($pin -cnotmatch '\A[0-9a-f]{64}\z') { throw 'Exact review digest required.' }
    }
    $directory = Get-Item -LiteralPath $Root -Force
    if (-not $directory.PSIsContainer) { throw 'Expected review directory.' }
    for ($ancestor=$directory; $null -ne $ancestor; $ancestor=$ancestor.Parent) {
        if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked review directory refused.' }
    }
    $names = @('01-intent.json','02-owner-observed.json','03-stopped-verified.json','broker-owner-observed.json')
    $items = @(Get-ChildItem -LiteralPath $directory.FullName -Force)
    if ($items.Count -ne $names.Count -or @($items | Where-Object { $_.Name -cnotin $names }).Count) {
        throw 'Unexpected owner review inventory.'
    }
    $intent = Read-VeilOwnerReviewRecord (Join-Path $directory.FullName '01-intent.json')
    $receipt = Read-VeilOwnerReviewRecord (Join-Path $directory.FullName 'broker-owner-observed.json')
    $observed = Read-VeilOwnerReviewRecord (Join-Path $directory.FullName '02-owner-observed.json')
    $final = Read-VeilOwnerReviewRecord (Join-Path $directory.FullName '03-stopped-verified.json')
    if ($final.sha256 -cne $FinalSha256) { throw 'Independent final digest mismatch.' }
    $common = @('state','startupEnabled','recoveryTest','commit','guest','manifestSha256','ownerManifestSha256','machine')
    Assert-VeilOwnerReviewFields $intent.record $common
    Assert-VeilOwnerReviewFields $observed.record ($common + @('brokerPid','ownerPid','exitCode','attachedObserved','detachedObserved',
        'brokerCreatedFileTime','ownerCreatedFileTime','ownerSessionId','diskNumber','brokerEvidenceSha256','brokerAuthorityCorrelated','independentAuthorityProof'))
    Assert-VeilOwnerReviewFields $final.record ($common + @('independentAuthorityProof','ownerObservationSha256'))
    foreach ($entry in @($intent.record,$observed.record,$final.record)) {
        if ($entry.commit -cne $Commit -or $entry.guest -cne $Guest.ToString('D') -or
            $entry.machine -cne $Machine.ToString('D') -or $entry.manifestSha256 -cne $BrokerManifestSha256 -or
            $entry.ownerManifestSha256 -cne $OwnerManifestSha256 -or $entry.startupEnabled -isnot [bool] -or
            $entry.startupEnabled -or $entry.recoveryTest -cne 'NOT RUN') { throw 'Trial context mismatch.' }
    }
    $o = $observed.record
    if ($intent.record.state -cne 'intent' -or $o.state -cne 'owner-lifecycle-observed' -or
        $final.record.state -cne 'stopped-verified' -or $final.record.ownerObservationSha256 -cne $observed.sha256 -or
        $o.brokerEvidenceSha256 -cne $receipt.sha256 -or $o.exitCode -isnot [int] -or $o.exitCode -ne 0 -or
        $o.attachedObserved -isnot [bool] -or -not $o.attachedObserved -or
        $o.detachedObserved -isnot [bool] -or -not $o.detachedObserved -or
        $o.brokerAuthorityCorrelated -isnot [bool] -or -not $o.brokerAuthorityCorrelated -or
        $o.independentAuthorityProof -isnot [bool] -or $o.independentAuthorityProof -or
        $final.record.independentAuthorityProof -isnot [bool] -or $final.record.independentAuthorityProof -or
        $o.brokerPid -isnot [int] -or $o.ownerPid -isnot [int] -or
        $o.brokerCreatedFileTime -isnot [long] -or $o.ownerCreatedFileTime -isnot [long] -or
        $o.ownerSessionId -isnot [int] -or $o.diskNumber -isnot [int] -or $o.diskNumber -lt 0) { throw 'Owner observation chain mismatch.' }
    Assert-VeilRecoveryOwnerVmEvidence $receipt.record $intent.sha256 $o.brokerPid $o.brokerCreatedFileTime $o.ownerPid $o.ownerCreatedFileTime $o.ownerSessionId $o.diskNumber
    # A second read rejects changes during collection; no live VM claims.
    foreach ($entry in @(@('01-intent.json',$intent.sha256),@('02-owner-observed.json',$observed.sha256),
        @('03-stopped-verified.json',$final.sha256),@('broker-owner-observed.json',$receipt.sha256))) {
        if ((Read-VeilOwnerReviewRecord (Join-Path $directory.FullName $entry[0])).sha256 -cne $entry[1]) {
            throw 'Review evidence changed during collection.'
        }
    }
    return [pscustomobject]@{consistent=$true;finalSha256=$final.sha256;independentAuthorityProof=$false;
        recoveryTest='NOT RUN';startupEnabled=$false}
}
