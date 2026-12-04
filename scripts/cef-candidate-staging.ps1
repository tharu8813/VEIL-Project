# SPDX-License-Identifier: MPL-2.0
# Only stages a non-installable candidate. No service, installed tree,
# registry, broker configuration or user profile mutations.
. (Join-Path $PSScriptRoot 'cef-candidate-evidence.ps1')

function Get-VeilCandidateStageProofHashes([string]$Evidence) {
    Assert-VeilAdminPath $Evidence
    $hashes = [ordered]@{}
    foreach ($name in @('cef-candidate.json','cef-candidate.p7s')) {
        $path = Join-Path $Evidence $name
        Assert-VeilAdminPath $path
        $item = Get-Item -LiteralPath $path -Force
        if ($item.PSIsContainer -or $item.Length -le 0 -or $item.Length -gt 4MB) { throw 'Invalid staging proof file.' }
        $hashes.Add($name,(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant())
    }
    return [pscustomobject]$hashes
}

function Assert-VeilCandidateStageProofHashes($Actual,$Expected) {
    foreach ($name in @('cef-candidate.json','cef-candidate.p7s')) {
        if ($Actual.$name -cne $Expected.$name) { throw 'Signed candidate proof bytes changed during staging.' }
    }
}

function Copy-VeilCefVerifiedCandidate {
    param(
        [Parameter(Mandatory)][string]$Source,
        [Parameter(Mandatory)][string]$Evidence,
        [Parameter(Mandatory)][string]$Stage,
        [Parameter(Mandatory)][string]$Thumbprint,
        [Parameter(Mandatory)][string]$ExpectedCommit
    )
    $stagePath = [IO.Path]::GetFullPath($Stage).TrimEnd('\')
    $parent = Split-Path -Parent $stagePath
    $parentItem = Get-Item -LiteralPath $parent -Force
    if (-not $parentItem.PSIsContainer) { throw 'Invalid staging parent.' }
    Assert-VeilAdminPath $parent
    foreach ($inputRoot in @($Source,$Evidence)) {
        $inputPath = (Get-Item -LiteralPath $inputRoot -Force).FullName.TrimEnd('\')
        if ($inputPath -eq $stagePath -or
            $stagePath.StartsWith($inputPath + '\',[StringComparison]::OrdinalIgnoreCase) -or
            $inputPath.StartsWith($stagePath + '\',[StringComparison]::OrdinalIgnoreCase)) {
            throw 'Candidate inputs must be separate from staging.'
        }
    }
    if (Test-Path -LiteralPath $stagePath) { throw 'Staging already exists; preserve it for administrator inspection.' }
    $proofHashes = Get-VeilCandidateStageProofHashes $Evidence
    $manifest = Read-VeilCefCandidateEvidence $Source $Evidence $Thumbprint $ExpectedCommit
    Assert-VeilCandidateStageProofHashes (Get-VeilCandidateStageProofHashes $Evidence) $proofHashes
    # Only create the directory after the complete signed source passes.
    # Failure after creation preserves partial staging, never auto-deletes
    # potentially ambiguous evidence or touches the existing installation.
    New-VeilRestrictedDirectory $stagePath
    $payload = Join-Path $stagePath 'candidate'
    $proof = Join-Path $stagePath 'evidence'
    New-VeilRestrictedDirectory $payload
    New-VeilRestrictedDirectory $proof
    # Enumerate actual source names again, not unchecked manifest paths.
    $files = @(Get-VeilCefRestrictedFiles $Source)
    foreach ($file in $files) {
        $relative = $file.path.Replace('/','\')
        $target = Join-Path $payload $relative
        $directory = Split-Path -Parent $target
        # All components are enumerated, constrained names from the inventory.
        [void][IO.Directory]::CreateDirectory($directory)
        Assert-VeilAdminPath $directory
        [IO.File]::Copy((Join-Path $Source $relative),$target,$false)
    }
    foreach ($name in @('cef-candidate.json','cef-candidate.p7s')) {
        [IO.File]::Copy((Join-Path $Evidence $name),(Join-Path $proof $name),$false)
    }
    # Revalidate the copied signature and bytes. Bind this copy to the exact
    # original signed manifest, not merely another signature by the same key.
    Assert-VeilCandidateStageProofHashes (Get-VeilCandidateStageProofHashes $proof) $proofHashes
    Assert-VeilCandidateStageProofHashes (Get-VeilCandidateStageProofHashes $Evidence) $proofHashes
    $copied = Read-VeilCefCandidateEvidence $payload $proof $Thumbprint $ExpectedCommit
    if (($manifest | ConvertTo-Json -Depth 8 -Compress) -cne ($copied | ConvertTo-Json -Depth 8 -Compress)) {
        throw 'Signed candidate manifest changed during staging.'
    }
    $sourceAgain = Read-VeilCefCandidateEvidence $Source $Evidence $Thumbprint $ExpectedCommit
    if (($manifest | ConvertTo-Json -Depth 8 -Compress) -cne ($sourceAgain | ConvertTo-Json -Depth 8 -Compress)) {
        throw 'Signed candidate source changed during staging.'
    }
    Assert-VeilCandidateStageProofHashes (Get-VeilCandidateStageProofHashes $Evidence) $proofHashes
    Assert-VeilCandidateStageProofHashes (Get-VeilCandidateStageProofHashes $proof) $proofHashes
    return $copied
}
