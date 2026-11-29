# SPDX-License-Identifier: MPL-2.0
#requires -Version 5.1
[CmdletBinding(SupportsShouldProcess,ConfirmImpact='High')]
param(
    [Parameter(Mandatory)][guid]$StoreId,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{64}\z')][string]$RegistrationSha256,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{64}\z')][string]$ImageSha256,
    [Parameter(Mandatory)][string]$HistoricalEvidencePath,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{64}\z')][string]$IndependentlyVerifiedEvidenceSha256,
    [Parameter(Mandatory)][string]$OutputDirectory
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'cef-library-review.ps1')
# Reviewer workstation only. Never sign, publish an approval or infer freshness.
$root = Get-Item -LiteralPath $OutputDirectory -Force
if (-not $root.PSIsContainer) { throw 'Existing review workspace required.' }
for ($dir=$root; $null -ne $dir; $dir=$dir.Parent) {
    if ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked output directory refused.' }
}
if ($root.FullName -match '\A\\\\') { throw 'Local review workspace required.' }
$inputFile = Get-Item -LiteralPath $HistoricalEvidencePath -Force
if ($inputFile.PSIsContainer -or ($inputFile.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Ordinary evidence file required.'
}
for ($dir=$inputFile.Directory; $null -ne $dir; $dir=$dir.Parent) {
    if ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked evidence directory refused.' }
}
$path = Join-Path $root.FullName 'enrollment-review.unsigned'
$stream = [IO.File]::Open($inputFile.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
try {
    if ($stream.Length -le 0 -or $stream.Length -gt 16MB) { throw 'Evidence summary exceeds bound.' }
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $digest = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','').ToLowerInvariant()
        if ($digest -cne $IndependentlyVerifiedEvidenceSha256) { throw 'Independent evidence digest mismatch.' }
        $record = New-VeilUnsignedLibraryReview $StoreId $RegistrationSha256 $ImageSha256 $digest
        if (-not $PSCmdlet.ShouldProcess($path,'Create unsigned review signing input only')) { return }
        $output = [IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
        try {
            $output.Write($record,0,$record.Length)
            $output.Flush($true)
            $readback = Read-VeilLibraryReviewBytes $output 120
            if ([Convert]::ToBase64String($record) -cne [Convert]::ToBase64String($readback)) {
                throw 'Unsigned record readback failed; preserve state.'
            }
            [pscustomobject]@{path=$path;sha256=[BitConverter]::ToString($sha.ComputeHash($readback)).Replace('-','').ToLowerInvariant();
                signed=$false;historicalFreshnessVerified=$false;approvalIssued=$false;startupEnabled=$false}
        } finally { $output.Dispose() }
    } finally { $sha.Dispose() }
} finally { $stream.Dispose() }
