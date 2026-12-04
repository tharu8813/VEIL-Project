# SPDX-License-Identifier: MPL-2.0
# Offline reviewer tool: prepares an UNSIGNED record and signing message.
# Never treats the exported bytes alone as proof of their origin.
[CmdletBinding(SupportsShouldProcess,ConfirmImpact='High')]
param(
    [Parameter(Mandatory)][string]$EvidencePath,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$IndependentReviewSha256,
    [Parameter(Mandatory)][switch]$ConfirmIndependentReview,
    [Parameter(Mandatory)][string]$OutputDirectory
)
$ErrorActionPreference = 'Stop'
if (-not $ConfirmIndependentReview) { throw 'Independently authenticate the evidence origin and complete a separate review first.' }
$file = [IO.File]::Open((Get-Item -LiteralPath $EvidencePath).FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
try {
    if ($file.Length -ne 89) { throw 'Invalid detached review size.' }
    $bytes = [byte[]]::new(89)
    $offset = 0
    while ($offset -lt $bytes.Length) {
        $count = $file.Read($bytes,$offset,$bytes.Length-$offset)
        if ($count -le 0) { throw 'Truncated detached review.' }
        $offset += $count
    }
    if ($file.ReadByte() -ne -1 -or $file.Length -ne 89) { throw 'Changed detached review.' }
}
finally { $file.Dispose() }
if ([Text.Encoding]::ASCII.GetString($bytes,0,8) -cne 'VEILREX1' -or $bytes[24] -ne 4) {
    throw 'Only independently reviewed anchored evidence is eligible.'
}
$storeBytes = [byte[]]::new(16)
[Array]::Copy($bytes,8,$storeBytes,0,16)
$store = [guid]::new($storeBytes)
if ($store -eq [guid]::Empty -or -not ($bytes[25..56] | Where-Object { $_ -ne 0 }) -or
    -not ($bytes[57..88] | Where-Object { $_ -ne 0 })) { throw 'Invalid detached identity.' }
$review = [byte[]]::new(32)
for ($i=0; $i -lt 32; $i++) { $review[$i] = [Convert]::ToByte($IndependentReviewSha256.Substring(2*$i,2),16) }
if (-not ($review | Where-Object { $_ -ne 0 })) { throw 'Missing independent review digest.' }
$approval = [byte[]]::new(120)
[Array]::Copy([Text.Encoding]::ASCII.GetBytes('VEILREC1'),0,$approval,0,8)
[Array]::Copy($bytes,8,$approval,8,16)
[Array]::Copy($bytes,25,$approval,24,32)
[Array]::Copy($bytes,57,$approval,56,32)
[Array]::Copy($review,0,$approval,88,32)
$message = [byte[]]([Text.Encoding]::ASCII.GetBytes('VEIL-CEF-RECOVERY-REVIEW-SIGNATURE-v1') + $approval)
$directory = Get-Item -LiteralPath $OutputDirectory -Force
if (-not $directory.PSIsContainer -or ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Require an existing ordinary reviewer output directory.'
}
$stem = $store.ToString('N') + '-' + [BitConverter]::ToString($bytes,57,32).Replace('-','').ToLowerInvariant()
$approvalPath = Join-Path $directory.FullName ($stem + '.unsigned')
$messagePath = Join-Path $directory.FullName ($stem + '.signing-message')
if (-not $PSCmdlet.ShouldProcess($directory.FullName,'Create unsigned approval and exact signing message (no signature or recovery)')) { return }
if ((Test-Path -LiteralPath $approvalPath) -or (Test-Path -LiteralPath $messagePath)) { throw 'Existing review output refused.' }
foreach ($item in @(@{ Path=$approvalPath; Bytes=$approval },@{ Path=$messagePath; Bytes=$message })) {
    $out = [IO.File]::Open($item.Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $out.Write($item.Bytes,0,$item.Bytes.Length); $out.Flush($true) }
    finally { $out.Dispose() }
}
Write-Host 'Unsigned approval prepared; independently sign the exact signing-message with ECDSA P-256 SHA-256 (64-byte IEEE P1363 signature).'
