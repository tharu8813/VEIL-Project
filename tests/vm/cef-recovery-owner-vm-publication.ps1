# SPDX-License-Identifier: MPL-2.0
. (Join-Path $PSScriptRoot 'cef-recovery-owner-vm-packaging.ps1')

function Get-VeilOwnerVmDigest([byte[]]$Bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-','').ToLowerInvariant() }
    finally { $sha.Dispose() }
}
function Read-VeilOwnerVmRegistration([string]$Path,[string]$ExpectedDigest) {
    Assert-VeilAdminPath $Path
    if ((Get-Item -LiteralPath $Path).Length -gt 65536) { throw 'Registration exceeds bound.' }
    $bytes = [IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -gt 65536 -or (Get-VeilOwnerVmDigest $bytes) -cne $ExpectedDigest) { throw 'Registration digest mismatch.' }
    return ,$bytes
}
function New-VeilOwnerVmRegistrationBytes([byte[]]$Bytes,$Plan) {
    # Preserve every other byte, including whitespace. Refuse ambiguous or
    # escaped property names rather than normalize an arbitrary JSON document.
    $utf8 = [Text.UTF8Encoding]::new($false,$true)
    $text = $utf8.GetString($Bytes)
    $regex = [regex]::new('("clientSha256"\s*:\s*")([0-9a-fA-F]{64})(")')
    $pinMatches = $regex.Matches($text)
    if ($pinMatches.Count -ne 1 -or $pinMatches[0].Groups[2].Value -ine $Plan.previousSha256 -or
        $Plan.candidateSha256 -cnotmatch '\A[0-9a-f]{64}\z') { throw 'Ambiguous client pin.' }
    $old = $text | ConvertFrom-Json
    if ($old.clientSha256 -ine $Plan.previousSha256) { throw 'Registration pin mismatch.' }
    $group = $pinMatches[0].Groups[2]
    $next = $text.Substring(0,$group.Index) + $Plan.candidateSha256 + $text.Substring($group.Index+$group.Length)
    $parsed = $next | ConvertFrom-Json
    if ($parsed.clientSha256 -cne $Plan.candidateSha256) { throw 'Replacement pin mismatch.' }
    return ,($utf8.GetBytes($next))
}

# Callbacks are supplied by a fixed-path offline guest entry. Preserve
# original directory and registration bytes; no auto-rollback or startup.
function Publish-VeilOwnerVmDesktop([string]$Stage,[string]$Desktop,[string]$Original,[string]$Journal,
    [string]$Config,[string]$Client,[string]$OldDigest,[string]$OldPin,
    [scriptblock]$RequireIdle,[scriptblock]$VerifyCandidate,[scriptblock]$VerifyOriginal,[scriptblock]$WriteRecord) {
    foreach ($path in @($Original,$Journal)) {
        if (Test-Path -LiteralPath $path) { throw 'Existing owner publication; preserve state.' }
    }
    & $RequireIdle
    $candidate = & $VerifyCandidate $Stage
    & $VerifyOriginal $Desktop
    $old = Read-VeilOwnerVmRegistration $Config $OldDigest
    $registration = [Text.UTF8Encoding]::new($false,$true).GetString($old) | ConvertFrom-Json
    $plan = New-VeilOwnerVmClientPinPlan $registration $Client $OldPin $candidate
    $next = New-VeilOwnerVmRegistrationBytes $old $plan
    $nextDigest = Get-VeilOwnerVmDigest $next
    New-VeilRestrictedDirectory $Journal
    & $WriteRecord (Join-Path $Journal 'broker.previous.json') $old
    $pending = Join-Path $Journal 'broker.next.json'
    & $WriteRecord $pending $next
    & $WriteRecord (Join-Path $Journal '01-intent.json') ([Text.Encoding]::UTF8.GetBytes(([ordered]@{
        state='intent'; previousConfigSha256=$OldDigest; candidateConfigSha256=$nextDigest
        previousClientSha256=$OldPin; candidateClientSha256=$plan.candidateSha256; startupEnabled=$false
    } | ConvertTo-Json -Compress)))
    & $RequireIdle
    & $VerifyOriginal $Desktop
    [void](Read-VeilOwnerVmRegistration $Config $OldDigest)
    [void](& $VerifyCandidate $Stage)
    [IO.Directory]::Move($Desktop,$Original)
    & $RequireIdle
    [IO.Directory]::Move($Stage,$Desktop)
    $installed = & $VerifyCandidate $Desktop
    $installedPlan = New-VeilOwnerVmClientPinPlan $registration $Client $OldPin $installed
    if ($installedPlan.candidateSha256 -cne $plan.candidateSha256) { throw 'Installed owner pin changed.' }
    & $RequireIdle
    [void](Read-VeilOwnerVmRegistration $Config $OldDigest)
    [void](Read-VeilOwnerVmRegistration $pending $nextDigest)
    [IO.File]::Replace($pending,$Config,[NullString]::Value)
    [void](Read-VeilOwnerVmRegistration $Config $nextDigest)
    [void](Read-VeilOwnerVmRegistration (Join-Path $Journal 'broker.previous.json') $OldDigest)
    & $RequireIdle
    & $VerifyOriginal $Original
    [void](& $VerifyCandidate $Desktop)
    & $WriteRecord (Join-Path $Journal '02-completed.json') ([Text.Encoding]::UTF8.GetBytes(([ordered]@{
        state='pin-replaced-verified'; configSha256=$nextDigest; clientSha256=$plan.candidateSha256; startupEnabled=$false
    } | ConvertTo-Json -Compress)))
    & $RequireIdle
    $binding = [byte[]]([Text.Encoding]::ASCII.GetBytes('VEILVMO1') +
        (Convert-VeilRecoveryVmHex $nextDigest) + (Convert-VeilRecoveryVmHex $plan.candidateSha256))
    & $WriteRecord (Join-Path $Journal '03-binding.bin') $binding
}
