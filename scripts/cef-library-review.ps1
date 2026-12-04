# SPDX-License-Identifier: MPL-2.0
# Pure format and signature verification. Never sign or infer historical freshness.
function New-VeilLibraryApprovalBytes([byte[]]$Registration,[guid]$StoreId,[byte[]]$ImageDigest,
    [byte[]]$Review,[byte[]]$Signature,[string]$ReviewerThumbprint) {
    if ($StoreId -eq [guid]::Empty -or $Registration.Length -lt 1 -or $Registration.Length -gt 16384 -or
        $ImageDigest.Length -ne 32 -or $Review.Length -ne 120 -or $Signature.Length -lt 1 -or
        $Signature.Length -gt 65536 -or $ReviewerThumbprint -notmatch '\A[0-9a-fA-F]{40}\z') {
        throw 'Invalid independent review inputs.'
    }
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $registrationDigest = $sha.ComputeHash($Registration)
        $expected = New-Object byte[] 88
        [Array]::Copy([Text.Encoding]::ASCII.GetBytes('VEILREV1'),0,$expected,0,8)
        [Array]::Copy($StoreId.ToByteArray(),0,$expected,8,16)
        [Array]::Copy($registrationDigest,0,$expected,24,32)
        [Array]::Copy($ImageDigest,0,$expected,56,32)
        if ([Convert]::ToBase64String($Review,0,88) -cne [Convert]::ToBase64String($expected) -or
            @($Review[88..119] | Where-Object { $_ -ne 0 }).Count -eq 0) {
            throw 'Reviewed store, registration, image or evidence digest does not match.'
        }
        $cms = [Security.Cryptography.Pkcs.SignedCms]::new([Security.Cryptography.Pkcs.ContentInfo]::new($Review),$true)
        $cms.Decode($Signature)
        if ($cms.SignerInfos.Count -ne 1 -or $null -eq $cms.SignerInfos[0].Certificate -or
            $cms.SignerInfos[0].Certificate.Thumbprint -ne $ReviewerThumbprint -or
            $cms.SignerInfos[0].DigestAlgorithm.Value -ne '2.16.840.1.101.3.4.2.1') {
            throw 'Expected independent review signer and SHA-256.'
        }
        $cms.CheckSignature($false)
        $approval = New-Object byte[] 88
        [Array]::Copy([Text.Encoding]::ASCII.GetBytes('VEILNEW1'),0,$approval,0,8)
        [Array]::Copy($StoreId.ToByteArray(),0,$approval,8,16)
        [Array]::Copy($registrationDigest,0,$approval,24,32)
        [Array]::Copy($sha.ComputeHash($Review),0,$approval,56,32)
        return ,$approval
    }
    finally { $sha.Dispose() }
}

function Read-VeilLibraryReviewBytes([IO.FileStream]$Stream,[int]$Limit) {
    if ($Stream.Length -le 0 -or $Stream.Length -gt $Limit) { throw 'Invalid review input size.' }
    $bytes = New-Object byte[] ([int]$Stream.Length)
    $Stream.Position = 0
    $offset = 0
    while ($offset -lt $bytes.Length) {
        $read = $Stream.Read($bytes,$offset,$bytes.Length-$offset)
        if ($read -eq 0) { throw 'Review input truncated.' }
        $offset += $read
    }
    if ($Stream.ReadByte() -ne -1 -or $Stream.Length -ne $bytes.Length) { throw 'Review input changed.' }
    return ,$bytes
}


# Public review inputs only. A detached image hash and an empty prepared
# namespace cannot prove that the image has no historical library data.
function Get-VeilLibraryReviewInputs([byte[]]$Registration,[guid]$StoreId,[byte[]]$ImageDigest) {
    if ($StoreId -eq [guid]::Empty -or $Registration.Length -lt 1 -or $Registration.Length -gt 16384 -or
        $ImageDigest.Length -ne 32 -or @($ImageDigest | Where-Object { $_ -ne 0 }).Count -eq 0) {
        throw 'Invalid enrollment review input.'
    }
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        return [pscustomobject]@{
            kind='VEIL-CEF-ENROLLMENT-REVIEW-INPUTS-1'
            storeId=$StoreId.ToString('N')
            registrationSha256=[BitConverter]::ToString($sha.ComputeHash($Registration)).Replace('-','').ToLowerInvariant()
            imageSha256=[BitConverter]::ToString($ImageDigest).Replace('-','').ToLowerInvariant()
            historicalFreshnessVerified=$false
            approvalIssued=$false
            startupEnabled=$false
        }
    } finally { $sha.Dispose() }
}


# Construct only the unsigned VEILREV1 signing input from independently
# supplied pins. Neither this format nor a digest proves historical facts.
function New-VeilUnsignedLibraryReview([guid]$StoreId,[string]$RegistrationSha256,
    [string]$ImageSha256,[string]$HistoricalEvidenceSha256) {
    if ($StoreId -eq [guid]::Empty) { throw 'Nonempty store required.' }
    $record = [byte[]]::new(120)
    [Array]::Copy([Text.Encoding]::ASCII.GetBytes('VEILREV1'),0,$record,0,8)
    [Array]::Copy($StoreId.ToByteArray(),0,$record,8,16)
    $offset = 24
    foreach ($digest in @($RegistrationSha256,$ImageSha256,$HistoricalEvidenceSha256)) {
        if ($digest -cnotmatch '\A[0-9a-f]{64}\z' -or $digest -ceq ('0'*64)) {
            throw 'Exact nonzero lowercase SHA-256 required.'
        }
        for ($i=0; $i -lt 32; $i++) {
            $record[$offset+$i] = [Convert]::ToByte($digest.Substring($i*2,2),16)
        }
        $offset += 32
    }
    return ,$record
}


# Compare the retained historical summary with both the independently
# supplied pin and the exact signed record. This validates bytes, not facts.
function Assert-VeilLibraryHistoricalEvidence([byte[]]$Review,[IO.FileStream]$Evidence,[string]$IndependentSha256) {
    if ($Review.Length -ne 120 -or
        [Text.Encoding]::ASCII.GetString($Review,0,8) -cne 'VEILREV1' -or
        $IndependentSha256 -cnotmatch '\A[0-9a-f]{64}\z' -or $IndependentSha256 -ceq ('0'*64)) {
        throw 'Invalid historical review binding.'
    }
    $bytes = Read-VeilLibraryReviewBytes $Evidence 16777216
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $digest = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','').ToLowerInvariant()
        $signedDigest = [BitConverter]::ToString($Review,88,32).Replace('-','').ToLowerInvariant()
        if ($digest -cne $IndependentSha256 -or $signedDigest -cne $digest) {
            throw 'Historical evidence does not match signed review and independent pin.'
        }
    } finally { $sha.Dispose() }
}
