# SPDX-License-Identifier: MPL-2.0
$ErrorActionPreference = 'Stop'
# Synthetic bytes and ephemeral CMS key; no trust-store changes or real installation.
$dir = (Resolve-Path (Join-Path $PSScriptRoot '..\..\scripts')).Path
foreach ($name in @('cef-candidate-evidence.ps1','cef-preflight-package.ps1')) {
    $source = [IO.File]::ReadAllText((Join-Path $dir $name))
    $source = $source.Replace('$PSScriptRoot',("'" + $dir.Replace("'","''") + "'"))
    if ($name -eq 'cef-preflight-package.ps1') {
        $source = $source.Replace(". (Join-Path '$dir' 'cef-candidate-evidence.ps1')",'')
    }
    if (-not $source.Contains('$cms.CheckSignature($false)')) { throw 'CMS contract changed.' }
    . ([scriptblock]::Create($source.Replace('$cms.CheckSignature($false)','$cms.CheckSignature($true)')))
}
$stageSource = [IO.File]::ReadAllText((Join-Path $dir 'cef-preflight-staging.ps1'))
$import = ". (Join-Path " + '$PSScriptRoot' + " 'cef-preflight-package.ps1')"
if (-not $stageSource.Contains($import)) { throw 'Staging import changed.' }
. ([scriptblock]::Create($stageSource.Replace($import,'')))
$registration = [IO.File]::ReadAllText((Join-Path $dir 'cef-preflight-registration.ps1'))
foreach ($name in @('cef-preflight-staging.ps1','cef-registration-plan.ps1')) {
    $import = ". (Join-Path " + '$PSScriptRoot' + " '$name')"
    if (-not $registration.Contains($import)) { throw 'Registration import changed.' }
    $registration = $registration.Replace($import,'')
}
. (Join-Path $dir 'cef-registration-plan.ps1')
. ([scriptblock]::Create($registration))
$publication = [IO.File]::ReadAllText((Join-Path $dir 'cef-preflight-publication.ps1'))
$import = ". (Join-Path " + '$PSScriptRoot' + " 'cef-preflight-registration.ps1')"
if (-not $publication.Contains($import)) { throw 'Publication import changed.' }
. ([scriptblock]::Create($publication.Replace($import,'')))
$serviceSource = [IO.File]::ReadAllText((Join-Path $dir 'cef-preflight-service.ps1'))
$import = ". (Join-Path " + '$PSScriptRoot' + " 'cef-preflight-publication.ps1')"
if (-not $serviceSource.Contains($import)) { throw 'Service import changed.' }
. ([scriptblock]::Create($serviceSource.Replace($import,'')))
$script:proofSwapTarget = $null
$script:proofSwapAction = $null
function New-VeilRestrictedDirectory([string]$Path) {
    if (Test-Path -LiteralPath $Path) { throw 'Already exists.' }
    [void][IO.Directory]::CreateDirectory($Path)
    if ($null -ne $script:proofSwapAction -and $Path -ceq $script:proofSwapTarget) {
        & $script:proofSwapAction
    }
}
function Assert-VeilAdminPath([string]$Path) { }
function Assert-VeilSignedImage([string]$Path,[string]$Thumbprint) { }
$script:markerAccepted = $true
function Assert-VeilPreflightDesktopMarker([string]$Root) {
    if (-not $script:markerAccepted) { throw 'Synthetic wrong build marker.' }
}
$script:diagnosticMarker = $false
function Assert-VeilPreflightBrokerMarker([string]$Root,[switch]$Diagnostic) {
    if ([bool]$Diagnostic -ne $script:diagnosticMarker) { throw 'Synthetic broker marker mismatch.' }
}
$rsa = [Security.Cryptography.RSA]::Create(2048)
$req = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=VEIL preflight test',$rsa,
    [Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)
$cert = $req.CreateSelfSigned([DateTimeOffset]::Now.AddMinutes(-5),[DateTimeOffset]::Now.AddHours(1))
$work = Join-Path ([IO.Path]::GetTempPath()) ('veil-preflight-package-' + [guid]::NewGuid().ToString('N'))
$root = Join-Path $work 'payload'
$cefEvidence = Join-Path $work 'cef-evidence'
$packageEvidence = Join-Path $work 'package-evidence'
$commit = 'a'*40
foreach ($folder in @((Join-Path $root 'Desktop'),(Join-Path $root 'Broker'),(Join-Path $root 'Cef'),$cefEvidence,$packageEvidence)) {
    [void][IO.Directory]::CreateDirectory($folder)
}
function Verify { Read-VeilPreflightPackageEvidence $root $cefEvidence $packageEvidence $cert.Thumbprint $commit }
function Reject([scriptblock]$Action) {
    $rejected = $false
    try { [void](& $Action) } catch { $rejected = $true }
    if (-not $rejected) { throw ('Invalid preflight package accepted at line {0}: {1}' -f $Action.Ast.Extent.StartLineNumber,$Action.ToString()) }
}
try {
    # Pure registration/ACL checks only: never invoke the installed preparation
    # or any native directory/registry mutation on the CI runner.
    . (Join-Path $dir 'cef-library-preparation.ps1')
    Add-Type -Path (Join-Path $dir 'CefLibraryPreparation.cs')
    Add-Type -Path (Join-Path $dir 'CefLibraryRecoveryReviewerEnrollment.cs')
    Add-Type -Path (Join-Path $dir 'CefLibraryRecoveryPackageIssuer.cs')
    # Synthetic offline reviewer only; no installed key, registry or package publication.
    $reviewKey = [Security.Cryptography.ECDsaCng]::new(256)
    $reviewKey.HashAlgorithm = [Security.Cryptography.CngAlgorithm]::Sha256
    $reviewSha = [Security.Cryptography.SHA256]::Create()
    try {
        $reviewStore = [guid]::NewGuid()
        $reviewRegistration = [Text.Encoding]::UTF8.GetBytes('synthetic recovery registration')
        $reviewApproval = [byte[]]::new(120)
        [Array]::Copy([Text.Encoding]::ASCII.GetBytes('VEILREC1'),0,$reviewApproval,0,8)
        [Array]::Copy($reviewStore.ToByteArray(),0,$reviewApproval,8,16)
        [Array]::Copy($reviewSha.ComputeHash($reviewRegistration),0,$reviewApproval,24,32)
        [Array]::Copy($reviewSha.ComputeHash([Text.Encoding]::ASCII.GetBytes('evidence')),0,$reviewApproval,56,32)
        [Array]::Copy($reviewSha.ComputeHash([Text.Encoding]::ASCII.GetBytes('review')),0,$reviewApproval,88,32)
        $reviewBlob = $reviewKey.Key.Export([Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
        $reviewSpki = [byte[]]::new(91)
        $prefix = [byte[]]@(0x30,0x59,0x30,0x13,0x06,0x07,0x2a,0x86,0x48,0xce,0x3d,0x02,0x01,0x06,0x08,0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07,0x03,0x42,0x00,0x04)
        [Array]::Copy($prefix,0,$reviewSpki,0,27)
        [Array]::Copy($reviewBlob,8,$reviewSpki,27,64)
        $reviewPin = $reviewSha.ComputeHash($reviewSpki)
        $message = [byte[]]([Text.Encoding]::ASCII.GetBytes('VEIL-CEF-RECOVERY-REVIEW-SIGNATURE-v1') + $reviewApproval)
        $export = [byte[]]::new(89)
        [Array]::Copy([Text.Encoding]::ASCII.GetBytes('VEILREX1'),0,$export,0,8)
        [Array]::Copy($reviewApproval,8,$export,8,16)
        $export[24] = 4
        [Array]::Copy($reviewApproval,24,$export,25,32)
        [Array]::Copy($reviewApproval,56,$export,57,32)
        $exportPath = Join-Path $work 'review-export.bin'
        $reviewOutput = Join-Path $work 'review-output'
        [void][IO.Directory]::CreateDirectory($reviewOutput)
        [IO.File]::WriteAllBytes($exportPath,$export)
        $reviewDigestHex = [BitConverter]::ToString($reviewApproval,88,32).Replace('-','')
        $reviewScript = Join-Path $dir 'prepare-cef-recovery-review.ps1'
        & $reviewScript -EvidencePath $exportPath -IndependentReviewSha256 $reviewDigestHex -ConfirmIndependentReview -OutputDirectory $reviewOutput -Confirm:$false
        $unsigned = @(Get-ChildItem -LiteralPath $reviewOutput -Filter '*.unsigned')
        $signing = @(Get-ChildItem -LiteralPath $reviewOutput -Filter '*.signing-message')
        if ($unsigned.Count -ne 1 -or $signing.Count -ne 1 -or
            [Convert]::ToBase64String([IO.File]::ReadAllBytes($unsigned[0].FullName)) -cne [Convert]::ToBase64String($reviewApproval) -or
            [Convert]::ToBase64String([IO.File]::ReadAllBytes($signing[0].FullName)) -cne [Convert]::ToBase64String($message)) {
            throw 'Offline reviewer outputs differ from signed approval.'
        }
        Reject { & $reviewScript -EvidencePath $exportPath -IndependentReviewSha256 $reviewDigestHex -ConfirmIndependentReview -OutputDirectory $reviewOutput -Confirm:$false }
        $export[24] = 3
        [IO.File]::WriteAllBytes($exportPath,$export)
        Reject { & $reviewScript -EvidencePath $exportPath -IndependentReviewSha256 $reviewDigestHex -ConfirmIndependentReview -OutputDirectory $reviewOutput -Confirm:$false }
        $reviewSignature = $reviewKey.SignData($message)
        $package = [Veil.Install.RecoveryPackageIssuer]::AssembleVerified($reviewApproval,$reviewSignature,$reviewSpki,$reviewRegistration,$reviewStore,$reviewPin)
        if ($package.Length -ne 283 -or [Text.Encoding]::ASCII.GetString($package,0,8) -cne 'VEILRPK1') { throw 'Invalid recovery package format.' }
        $reviewSignature[0] = $reviewSignature[0] -bxor 1
        Reject { [Veil.Install.RecoveryPackageIssuer]::AssembleVerified($reviewApproval,$reviewSignature,$reviewSpki,$reviewRegistration,$reviewStore,$reviewPin) }
    }
    finally { $reviewSha.Dispose(); $reviewKey.Dispose() }

    # Invalid inputs must be refused before opening any installed registry key.
    Reject { [Veil.Install.RecoveryReviewerEnrollment]::EnrollRecoveryReviewer([byte[]]::new(31)) }
    Reject { [Veil.Install.RecoveryReviewerEnrollment]::EnrollRecoveryReviewer([byte[]]::new(32)) }
    $libraryId = [guid]::NewGuid()
    $libraryVolume = '\\?\Volume{' + [guid]::NewGuid().ToString() + '}\'
    $libraryProfile = Join-Path $work 'profile'
    $libraryPlan = New-VeilLibraryPreparationPlan 'synthetic' $libraryVolume $libraryProfile $libraryId
    if ($libraryPlan.Count -ne 5 -or $libraryPlan.version -ne 1 -or
        $libraryPlan.storeId -cne $libraryId.ToString('N') -or $libraryPlan.volumeId -cne 'synthetic' -or
        $libraryPlan.volumeGuid -cne $libraryVolume -or $libraryPlan.profilePath -cne $libraryProfile) {
        throw 'Library preparation plan mismatch.'
    }
    Reject { New-VeilLibraryPreparationPlan 'synthetic' $libraryVolume $libraryProfile ([guid]::Empty) }
    Reject { New-VeilLibraryPreparationPlan 'bad id' $libraryVolume $libraryProfile $libraryId }
    Reject { New-VeilLibraryPreparationPlan 'synthetic' 'bad-volume' $libraryProfile $libraryId }
    Reject { New-VeilLibraryPreparationPlan 'synthetic' $libraryVolume 'relative' $libraryId }
    Reject { New-VeilLibraryPreparationPlan 'synthetic' $libraryVolume ($libraryProfile + '\') $libraryId }
    foreach ($registryAcl in @($false,$true)) {
        $rights = if ($registryAcl) { 'KA' } else { 'FA' }
        $descriptor = 'O:BAG:BAD:P(A;;' + $rights + ';;;SY)(A;;' + $rights + ';;;BA)'
        foreach ($bad in @($false,$true)) {
            $sddl = if ($bad) { $descriptor + '(A;;GR;;;BU)' } else { $descriptor }
            $raw = [Security.AccessControl.RawSecurityDescriptor]::new($sddl)
            $descriptorBytes = New-Object byte[] $raw.BinaryLength
            $raw.GetBinaryForm($descriptorBytes,0)
            if ($bad) { Reject { [Veil.Install.LibraryPreparation]::ValidateDescriptor($descriptorBytes,$registryAcl) } }
            else { [Veil.Install.LibraryPreparation]::ValidateDescriptor($descriptorBytes,$registryAcl) }
        }
    }
    Write-Host 'PASS: library preparation identity and strict descriptor policy (pure)'
    # Ephemeral certificate only; production still verifies the trust chain.
    $reviewSource = [IO.File]::ReadAllText((Join-Path $dir 'cef-library-review.ps1'))
    if (-not $reviewSource.Contains('$cms.CheckSignature($false)')) { throw 'Review chain check missing.' }
    . ([scriptblock]::Create($reviewSource.Replace('$cms.CheckSignature($false)','$cms.CheckSignature($true)')))
    $registrationBytes = [Text.UTF8Encoding]::new($false).GetBytes(($libraryPlan | ConvertTo-Json -Compress))
    $reviewHash = [Security.Cryptography.SHA256]::Create()
    try {
        $imageDigest = $reviewHash.ComputeHash([Text.Encoding]::ASCII.GetBytes('synthetic detached image'))
        $reviewRecord = New-Object byte[] 120
        [Array]::Copy([Text.Encoding]::ASCII.GetBytes('VEILREV1'),0,$reviewRecord,0,8)
        [Array]::Copy($libraryId.ToByteArray(),0,$reviewRecord,8,16)
        [Array]::Copy($reviewHash.ComputeHash($registrationBytes),0,$reviewRecord,24,32)
        [Array]::Copy($imageDigest,0,$reviewRecord,56,32)
        [Array]::Copy($reviewHash.ComputeHash([Text.Encoding]::ASCII.GetBytes('synthetic review record')),0,$reviewRecord,88,32)
        $registrationPin = [BitConverter]::ToString($reviewHash.ComputeHash($registrationBytes)).Replace('-','').ToLowerInvariant()
        $imagePin = [BitConverter]::ToString($imageDigest).Replace('-','').ToLowerInvariant()
        $evidencePin = [BitConverter]::ToString($reviewHash.ComputeHash([Text.Encoding]::ASCII.GetBytes('synthetic review record'))).Replace('-','').ToLowerInvariant()
        $unsigned = New-VeilUnsignedLibraryReview $libraryId $registrationPin $imagePin $evidencePin
        if ($unsigned.Length -ne 120 -or [Convert]::ToBase64String($unsigned) -cne [Convert]::ToBase64String($reviewRecord)) {
            throw 'Unsigned review layout differs from existing verifier.'
        }
        Reject { New-VeilUnsignedLibraryReview ([guid]::Empty) $registrationPin $imagePin $evidencePin }
        Reject { New-VeilUnsignedLibraryReview $libraryId ('0'*64) $imagePin $evidencePin }
        Reject { New-VeilUnsignedLibraryReview $libraryId $registrationPin ('0'*64) $evidencePin }
        Reject { New-VeilUnsignedLibraryReview $libraryId $registrationPin $imagePin ('0'*64) }
        Reject { New-VeilUnsignedLibraryReview $libraryId ('A'*64) $imagePin $evidencePin }
        Reject { New-VeilUnsignedLibraryReview $libraryId $registrationPin ('a'*63) $evidencePin }
        Reject { New-VeilUnsignedLibraryReview $libraryId $registrationPin $imagePin ('g'*64) }
        $reviewRecord = $unsigned
        $reviewCms = [Security.Cryptography.Pkcs.SignedCms]::new([Security.Cryptography.Pkcs.ContentInfo]::new($reviewRecord),$true)
        $reviewSigner = [Security.Cryptography.Pkcs.CmsSigner]::new($cert)
        $reviewSigner.DigestAlgorithm = [Security.Cryptography.Oid]::new('2.16.840.1.101.3.4.2.1')
        $reviewCms.ComputeSignature($reviewSigner)
        $reviewSignature = $reviewCms.Encode()
        $approvalBytes = New-VeilLibraryApprovalBytes $registrationBytes $libraryId $imageDigest $reviewRecord $reviewSignature $cert.Thumbprint
        if ($approvalBytes.Length -ne 88 -or [Text.Encoding]::ASCII.GetString($approvalBytes,0,8) -cne 'VEILNEW1' -or
            [Convert]::ToBase64String($approvalBytes,8,48) -cne [Convert]::ToBase64String($reviewRecord,8,48) -or
            [Convert]::ToBase64String($approvalBytes,56,32) -cne [Convert]::ToBase64String($reviewHash.ComputeHash($reviewRecord))) {
            throw 'Review approval binary layout mismatch.'
        }
        Reject { New-VeilLibraryApprovalBytes $registrationBytes ([guid]::NewGuid()) $imageDigest $reviewRecord $reviewSignature $cert.Thumbprint }
        Reject { New-VeilLibraryApprovalBytes ([byte[]]@(1)) $libraryId $imageDigest $reviewRecord $reviewSignature $cert.Thumbprint }
        Reject { New-VeilLibraryApprovalBytes $registrationBytes $libraryId (New-Object byte[] 32) $reviewRecord $reviewSignature $cert.Thumbprint }
        Reject { New-VeilLibraryApprovalBytes $registrationBytes $libraryId $imageDigest $reviewRecord $reviewSignature ('0'*40) }
        $altered = [byte[]]$reviewRecord.Clone()
        $altered[119] = $altered[119] -bxor 1
        Reject { New-VeilLibraryApprovalBytes $registrationBytes $libraryId $imageDigest $altered $reviewSignature $cert.Thumbprint }
        [Array]::Clear($altered,88,32)
        Reject { New-VeilLibraryApprovalBytes $registrationBytes $libraryId $imageDigest $altered $reviewSignature $cert.Thumbprint }
        Reject { New-VeilLibraryApprovalBytes $registrationBytes $libraryId $imageDigest $reviewRecord ([byte[]]@(1,2,3)) $cert.Thumbprint }
    }
    finally { $reviewHash.Dispose() }
    Write-Host 'PASS: independent review signature and exact store/image binding (synthetic)'

    foreach ($file in @('Desktop/Veil.Desktop.exe','Desktop/Veil.Desktop.dll','Desktop/Veil.Desktop.deps.json','Desktop/Veil.Desktop.runtimeconfig.json',
        'Broker/Veil.VolumeBroker.exe','Broker/Veil.VolumeBroker.dll','Broker/Veil.VolumeBroker.deps.json','Broker/Veil.VolumeBroker.runtimeconfig.json',
        'Cef/veil-cef-product.exe','Cef/veil-cef-product.dll','Cef/libcef.dll','Cef/icudtl.dat')) {
        [IO.File]::WriteAllText((Join-Path $root $file),'synthetic')
    }
    Write-VeilCefCandidateEvidence (Join-Path $root 'Cef') $cefEvidence $commit $cert
    Write-VeilPreflightPackageEvidence $root $cefEvidence $packageEvidence $commit $cert
    $manifest = Verify
    if ($manifest.kind -cne 'cef-preflight-vm-package' -or $manifest.installable -or $manifest.startupEnabled -or
        $manifest.files.Count -ne 12) { throw 'Unexpected package manifest.' }
    # Distinct signed diagnostic inventory: ordinary paths must refuse it.
    $diagEvidence = Join-Path $work 'diagnostic-evidence'
    [void][IO.Directory]::CreateDirectory($diagEvidence)
    $baseline = Join-Path $root 'Broker/cef-system-baseline.json'
    $detached = Join-Path $root 'Broker/cef-system-baseline.sig'
    Reject { Read-VeilPreflightPackageEvidence $root $cefEvidence $packageEvidence $cert.Thumbprint $commit -Diagnostic }
    $script:diagnosticMarker = $true
    Reject { Verify }
    Reject { Write-VeilPreflightPackageEvidence $root $cefEvidence $diagEvidence $commit $cert -Diagnostic }
    [IO.File]::WriteAllText($baseline,'synthetic baseline bytes; not trusted')
    [IO.File]::WriteAllBytes($detached,(New-Object byte[] 383))
    Reject { Write-VeilPreflightPackageEvidence $root $cefEvidence $diagEvidence $commit $cert -Diagnostic }
    [IO.File]::WriteAllBytes($detached,(New-Object byte[] 384))
    Reject { Verify }
    $script:diagnosticMarker = $false
    Reject { Write-VeilPreflightPackageEvidence $root $cefEvidence $diagEvidence $commit $cert -Diagnostic }
    $script:diagnosticMarker = $true
    Write-VeilPreflightPackageEvidence $root $cefEvidence $diagEvidence $commit $cert -Diagnostic
    $diag = Read-VeilPreflightPackageEvidence $root $cefEvidence $diagEvidence $cert.Thumbprint $commit -Diagnostic
    if ($diag.kind -cne 'cef-diagnostic-vm-package' -or $diag.configuration -cne 'CefDiagnostic' -or
        $diag.installable -or $diag.startupEnabled -or $diag.files.Count -ne 14) { throw 'Unexpected diagnostic package.' }
    Reject { Read-VeilPreflightPackageEvidence $root $cefEvidence $diagEvidence $cert.Thumbprint $commit }
    $diagStage = Join-Path $work 'diagnostic-stage-refused'
    Reject { Copy-VeilVerifiedPreflightPackage $root $cefEvidence $diagEvidence $diagStage $cert.Thumbprint $commit }
    if (Test-Path -LiteralPath $diagStage) { throw 'Ordinary staging created diagnostic output.' }
    $diagnosticStage = Join-Path $work 'diagnostic-stage'
    $diagnosticPlan = Copy-VeilVerifiedPreflightPackage $root $cefEvidence $diagEvidence $diagnosticStage $cert.Thumbprint $commit -Diagnostic
    if ($diagnosticPlan.kind -cne 'cef-diagnostic-stage-plan' -or $diagnosticPlan.installable -or
        $diagnosticPlan.startupEnabled -or $diagnosticPlan.runtimePins.startupEnabled -or
        $diagnosticPlan.baselinePayloadSha256 -cne (Get-FileHash -LiteralPath $baseline).Hash.ToLowerInvariant() -or
        $diagnosticPlan.baselineSignatureSha256 -cne (Get-FileHash -LiteralPath $detached).Hash.ToLowerInvariant()) {
        throw 'Unexpected diagnostic stage plan.'
    }
    [void](Get-VeilPreflightStagePlan $diagnosticStage $cert.Thumbprint $commit -Diagnostic)
    Reject { Get-VeilPreflightStagePlan $diagnosticStage $cert.Thumbprint $commit }
    Reject { Copy-VeilVerifiedPreflightPackage $root $cefEvidence $diagEvidence $diagnosticStage $cert.Thumbprint $commit -Diagnostic }
    $wrongStage = Join-Path $work 'wrong-diagnostic-mode'
    Reject { Copy-VeilVerifiedPreflightPackage $root $cefEvidence $packageEvidence $wrongStage $cert.Thumbprint $commit -Diagnostic }
    if (Test-Path -LiteralPath $wrongStage) { throw 'Wrong diagnostic proof created staging.' }
    $stagedBaseline = Join-Path $diagnosticStage 'payload/Broker/cef-system-baseline.json'
    [IO.File]::AppendAllText($stagedBaseline,'changed')
    Reject { Get-VeilPreflightStagePlan $diagnosticStage $cert.Thumbprint $commit -Diagnostic }
    [IO.File]::Copy($baseline,$stagedBaseline,$true)
    [void](Get-VeilPreflightStagePlan $diagnosticStage $cert.Thumbprint $commit -Diagnostic)
    [IO.File]::WriteAllBytes($detached,(New-Object byte[] 512))
    Reject { Read-VeilPreflightPackageEvidence $root $cefEvidence $diagEvidence $cert.Thumbprint $commit -Diagnostic }
    Remove-Item -LiteralPath $baseline,$detached
    $script:diagnosticMarker = $false
    [void](Verify)
    Reject { Read-VeilPreflightPackageEvidence $root $cefEvidence $packageEvidence ('0'*40) $commit }
    Reject { Read-VeilPreflightPackageEvidence $root $cefEvidence $packageEvidence $cert.Thumbprint ('b'*40) }
    Reject { Write-VeilPreflightPackageEvidence $root $cefEvidence $packageEvidence $commit $cert }
    $script:markerAccepted = $false
    Reject { Verify }
    $script:markerAccepted = $true
    foreach ($file in @('Desktop/Veil.Desktop.dll','Broker/Veil.VolumeBroker.dll','Cef/libcef.dll')) {
        $path = Join-Path $root $file
        [IO.File]::WriteAllText($path,'modified!')
        Reject { Verify }
        [IO.File]::WriteAllText($path,'synthetic')
        Remove-Item -LiteralPath $path
        Reject { Verify }
        [IO.File]::WriteAllText($path,'synthetic')
    }
    $extra = Join-Path $root 'Desktop/extra.dll'
    [IO.File]::WriteAllText($extra,'synthetic')
    Reject { Verify }
    Remove-Item -LiteralPath $extra
    $json = Join-Path $packageEvidence 'preflight-package.json'
    $original = [IO.File]::ReadAllBytes($json)
    [IO.File]::AppendAllText($json,' ')
    Reject { Verify }
    [IO.File]::WriteAllBytes($json,$original)
    [void](Verify)

    # Re-sign deliberately malformed documents with the same ephemeral key.
    # Refusal must come from the signed contract, not merely an invalid signature.
    $signaturePath = Join-Path $packageEvidence 'preflight-package.p7s'
    $originalSignature = [IO.File]::ReadAllBytes($signaturePath)
    function Write-SyntheticSignedManifest($Document) {
        Write-SyntheticSignedBytes ([Text.UTF8Encoding]::new($false).GetBytes(($Document | ConvertTo-Json -Depth 8)))
    }
    function Write-SyntheticSignedBytes([byte[]]$bytes) {
        $cms = [Security.Cryptography.Pkcs.SignedCms]::new([Security.Cryptography.Pkcs.ContentInfo]::new($bytes),$true)
        $signer = [Security.Cryptography.Pkcs.CmsSigner]::new($cert)
        $signer.DigestAlgorithm = [Security.Cryptography.Oid]::new('2.16.840.1.101.3.4.2.1')
        $cms.ComputeSignature($signer)
        [IO.File]::WriteAllBytes($json,$bytes)
        [IO.File]::WriteAllBytes($signaturePath,$cms.Encode())
    }
    try {
        Write-SyntheticSignedManifest ([Text.Encoding]::UTF8.GetString($original) | ConvertFrom-Json)
        [void](Verify)
        foreach ($mutate in @(
            { param($m) $m | Add-Member -NotePropertyName evidenceId -NotePropertyValue ('b'*64) },
            { param($m) $value=$m.kind; $m.PSObject.Properties.Remove('kind'); $m | Add-Member -NotePropertyName Kind -NotePropertyValue $value },
            { param($m) $m.sourceCommit = @($commit) },
            { param($m) $m.installable = $true },
            { param($m) $m.startupEnabled = $true },
            { param($m) $m.kind = 'cef-unsigned-candidate-identity' },
            { param($m) $m.files[0] | Add-Member -NotePropertyName origin -NotePropertyValue 'cef-distribution' },
            { param($m) $value=$m.files[0].path; $m.files[0].PSObject.Properties.Remove('path'); $m.files[0] | Add-Member -NotePropertyName Path -NotePropertyValue $value }
        )) {
            $mutated = [Text.Encoding]::UTF8.GetString($original) | ConvertFrom-Json
            & $mutate $mutated
            Write-SyntheticSignedManifest $mutated
            Reject { Verify }
            $invalidStage = Join-Path $work 'invalid-contract-stage'
            Reject { Copy-VeilVerifiedPreflightPackage $root $cefEvidence $packageEvidence $invalidStage $cert.Thumbprint $commit }
            if (Test-Path -LiteralPath $invalidStage) { throw 'Invalid signed contract created staging.' }
        }
        # Use raw signed bytes: JSON object serialization would erase duplicates.
        $raw = [Text.Encoding]::UTF8.GetString($original)
        $rawCases = @(
            @{ name='duplicate-startup'; text=($raw.Insert($raw.IndexOf('{') + 1,'"startupEnabled":true,')) },
            @{ name='case-variant-startup'; text=($raw.Insert($raw.IndexOf('{') + 1,'"StartupEnabled":true,')) },
            @{ name='escaped-duplicate-startup'; text=($raw.Insert($raw.IndexOf('{') + 1,'"\u0073tartupEnabled":true,')) },
            @{ name='duplicate-installable'; text=($raw.Insert($raw.IndexOf('{') + 1,'"installable":false,')) },
            @{ name='nested-duplicate-bytes'; text=($raw.Insert($raw.IndexOf('{',$raw.IndexOf('"files"')) + 1,'"bytes":1,')) },
            @{ name='escaped-key'; text=($raw.Replace('"startupEnabled"','"startup\u0045nabled"')) },
            @{ name='fractional-number'; text=(([regex]::Replace($raw,'("format"\s*:\s*)1','${1}1.0'))) },
            @{ name='leading-zero'; text=(([regex]::Replace($raw,'("format"\s*:\s*)1','${1}01'))) },
            @{ name='exponent-number'; text=(([regex]::Replace($raw,'("format"\s*:\s*)1','${1}1e0'))) },
            @{ name='comment'; text=(('/* comment */'+$raw)) },
            @{ name='trailing-comma'; text=($raw.Insert($raw.LastIndexOf('}'),',')) },
            @{ name='concatenated-object'; text=(($raw+'{}')) },
            @{ name='utf8-bom'; text=(([string][char]0xfeff+$raw)) },
            @{ name='array-root'; text=(('['+$raw+']')) }
        )
        $originalBytesId = [Convert]::ToBase64String($original)
        foreach ($case in $rawCases) {
            $badBytes = [Text.UTF8Encoding]::new($false,$true).GetBytes([string]$case.text)
            # PowerShell string comparison is culture-sensitive even with -ceq.
            # Compare exact bytes, including the otherwise ignorable BOM.
            if ([string]::Equals([Convert]::ToBase64String($badBytes),$originalBytesId,[StringComparison]::Ordinal)) {
                throw ('Raw JSON mutation did not change bytes: ' + $case.name)
            }
            Write-Host ('Testing raw signed JSON rejection: ' + $case.name)
            Write-SyntheticSignedBytes $badBytes
            Reject { Verify }
            $invalidStage = Join-Path $work 'invalid-raw-json-stage'
            Reject { Copy-VeilVerifiedPreflightPackage $root $cefEvidence $packageEvidence $invalidStage $cert.Thumbprint $commit }
            if (Test-Path -LiteralPath $invalidStage) { throw 'Invalid raw signed JSON created staging.' }
        }
    } finally {
        [IO.File]::WriteAllBytes($json,$original)
        [IO.File]::WriteAllBytes($signaturePath,$originalSignature)
    }
    [void](Verify)
    Write-Host 'PASS: validly re-signed malformed preflight evidence refused before staging'
    $stage = Join-Path $work 'stage'
    $bad = Join-Path $work 'bad-stage'
    Reject { Copy-VeilVerifiedPreflightPackage $root $cefEvidence $packageEvidence $bad ('0'*40) $commit }
    if (Test-Path -LiteralPath $bad) { throw 'Bad trust input created staging.' }
    Reject { Copy-VeilVerifiedPreflightPackage $root $cefEvidence $packageEvidence (Join-Path $root 'bad') $cert.Thumbprint $commit }

    # A different, valid signature over semantically identical JSON is not the
    # original proof. Inject the swap at the first staging directory creation.
    $swapJson = Join-Path $packageEvidence 'preflight-package.json'
    $swapSig = Join-Path $packageEvidence 'preflight-package.p7s'
    $savedJson = [IO.File]::ReadAllBytes($swapJson)
    $savedSig = [IO.File]::ReadAllBytes($swapSig)
    $alternateJson = [Text.UTF8Encoding]::new($false).GetBytes(([Text.Encoding]::UTF8.GetString($savedJson) + ' '))
    $alternateCms = [Security.Cryptography.Pkcs.SignedCms]::new([Security.Cryptography.Pkcs.ContentInfo]::new($alternateJson),$true)
    $alternateSigner = [Security.Cryptography.Pkcs.CmsSigner]::new($cert)
    $alternateSigner.DigestAlgorithm = [Security.Cryptography.Oid]::new('2.16.840.1.101.3.4.2.1')
    $alternateCms.ComputeSignature($alternateSigner)
    $alternateSig = $alternateCms.Encode()
    $swapStage = Join-Path $work 'proof-swap-stage'
    $script:proofSwapTarget = $swapStage
    $script:proofSwapAction = {
        [IO.File]::WriteAllBytes($swapJson,$alternateJson)
        [IO.File]::WriteAllBytes($swapSig,$alternateSig)
    }
    try {
        $rejectedSwap = $false
        try { [void](Copy-VeilVerifiedPreflightPackage $root $cefEvidence $packageEvidence $swapStage $cert.Thumbprint $commit) }
        catch {
            if ($_.Exception.Message -notmatch 'proof bytes changed|Signed proof changed') { throw }
            $rejectedSwap = $true
        }
        if (-not $rejectedSwap -or -not (Test-Path -LiteralPath $swapStage)) { throw 'Proof substitution not quarantined.' }
        # The replacement itself remains valid; the mismatch is its identity.
        [void](Verify)
    } finally {
        $script:proofSwapAction = $null
        $script:proofSwapTarget = $null
        [IO.File]::WriteAllBytes($swapJson,$savedJson)
        [IO.File]::WriteAllBytes($swapSig,$savedSig)
    }
    Write-Host 'PASS: same-signer proof substitution refused and partial stage preserved'
    $plan = Copy-VeilVerifiedPreflightPackage $root $cefEvidence $packageEvidence $stage $cert.Thumbprint $commit
    if ($plan.kind -cne 'cef-preflight-stage-plan' -or $plan.installable -or $plan.startupEnabled -or
        $plan.runtimePins.startupEnabled -or $plan.runtimePins.files.Count -ne 4 -or $plan.sourceCommit -cne $commit) {
        throw 'Unexpected stage plan.'
    }
    foreach ($pair in @(@{name='desktopSha256';path='Desktop/Veil.Desktop.exe'},@{name='brokerSha256';path='Broker/Veil.VolumeBroker.exe'},@{name='cefChildSha256';path='Cef/veil-cef-product.exe'})) {
        if ($plan.($pair.name) -ne (Get-FileHash -LiteralPath (Join-Path $root $pair.path)).Hash) { throw 'Staged image pin mismatch.' }
    }
    Reject { Copy-VeilVerifiedPreflightPackage $root $cefEvidence $packageEvidence $stage $cert.Thumbprint $commit }
    [void](Get-VeilPreflightStagePlan $stage $cert.Thumbprint $commit)
    $volumeGuid = [guid]'11111111-1111-1111-1111-111111111111'
    $primary = [guid]'22222222-2222-2222-2222-222222222222'
    $recovery = [guid]'33333333-3333-3333-3333-333333333333'
    $sid = 'S-1-5-21-100-200-300-1001'
    $bin = 'C:\Program Files\VEIL'
    $image = 'C:\Program Files\VEIL-test-volume\profile.vhdx'
    $profile = 'V:\VEIL\profile'
    Reject { New-VeilPreflightRegistrationDraft $diagnosticPlan $bin $image $profile $volumeGuid $primary $recovery $sid 'synthetic' }
    Reject { New-VeilPreflightRegistrationDraft $plan $bin $image $profile $volumeGuid $primary $recovery $sid 'synthetic' -Diagnostic }
    $diagDraft = New-VeilPreflightRegistrationDraft $diagnosticPlan $bin $image $profile $volumeGuid $primary $recovery $sid 'synthetic' -Diagnostic
    $diagDestination = Join-Path $work 'diagnostic-registration'
    Reject { Write-VeilPreflightRegistrationDraft $diagDestination $diagDraft $diagnosticPlan }
    if (Test-Path -LiteralPath $diagDestination) { throw 'Wrong mode created registration output.' }
    $diagJournal = Write-VeilPreflightRegistrationDraft $diagDestination $diagDraft $diagnosticPlan -Diagnostic
    if ($diagJournal.kind -cne 'cef-diagnostic-registration-journal' -or $diagJournal.state -cne 'prepared-only' -or
        $diagJournal.installable -or $diagJournal.startupEnabled -or
        $diagJournal.baselinePayloadSha256 -cne $diagnosticPlan.baselinePayloadSha256 -or
        $diagJournal.baselineSignatureSha256 -cne $diagnosticPlan.baselineSignatureSha256) {
        throw 'Unexpected diagnostic registration journal.'
    }
    [void](Read-VeilPreflightRegistrationDraft $diagDestination $diagnosticPlan $bin $image $profile $volumeGuid $primary $recovery $sid -Diagnostic)
    Reject { Read-VeilPreflightRegistrationDraft $diagDestination $diagnosticPlan $bin $image $profile $volumeGuid $primary $recovery $sid }
    Reject { Read-VeilPreflightRegistrationDraft $diagDestination $plan $bin $image $profile $volumeGuid $primary $recovery $sid }
    Reject { Write-VeilPreflightRegistrationDraft $diagDestination $diagDraft $diagnosticPlan -Diagnostic }
    $savedBaselineDigest = $diagnosticPlan.baselinePayloadSha256
    $diagnosticPlan.baselinePayloadSha256 = '0'*64
    Reject { Read-VeilPreflightRegistrationDraft $diagDestination $diagnosticPlan $bin $image $profile $volumeGuid $primary $recovery $sid -Diagnostic }
    $diagnosticPlan.baselinePayloadSha256 = 'bad'
    Reject { New-VeilPreflightRegistrationDraft $diagnosticPlan $bin $image $profile $volumeGuid $primary $recovery $sid 'synthetic' -Diagnostic }
    $diagnosticPlan.baselinePayloadSha256 = $savedBaselineDigest
    Reject { Read-VeilPreflightRegistrationDraft $diagDestination $diagnosticPlan $bin $image 'V:\Other\profile' $volumeGuid $primary $recovery $sid -Diagnostic }
    [void](Read-VeilPreflightRegistrationDraft $diagDestination $diagnosticPlan $bin $image $profile $volumeGuid $primary $recovery $sid -Diagnostic)
    Write-Host 'PASS: diagnostic registration mode, baseline binding and exact independent reconstruction'
    $draft = New-VeilPreflightRegistrationDraft $plan $bin $image $profile $volumeGuid $primary $recovery $sid 'synthetic'
    if ($draft['broker.json'].clientSha256 -cne $plan.desktopSha256 -or
        $draft['broker.json'].cefChildSha256 -cne $plan.cefChildSha256 -or
        $draft['broker.json'].clientImages.Count -ne 1 -or
        $draft['broker.json'].clientImages[0] -ne (Join-Path $bin 'Desktop\Veil.Desktop.exe') -or
        $draft['broker.json'].allowUnsignedClients -or $draft['broker.json'].development -or
        -not $draft['client.json'].requireWindowsService -or $draft['cef-runtime-pins.json'].startupEnabled) {
        throw 'Invalid registration draft.'
    }
    Reject { New-VeilPreflightRegistrationDraft $plan $bin $image $profile $volumeGuid $primary $primary $sid 'synthetic' }
    Reject { New-VeilPreflightRegistrationDraft $plan $bin $image $profile ([guid]::Empty) $primary $recovery $sid 'synthetic' }
    Reject { New-VeilPreflightRegistrationDraft $plan $bin $image $profile $volumeGuid $primary $recovery 'S-1-5-18' 'synthetic' }
    Reject { New-VeilPreflightRegistrationDraft $plan $bin $image 'V:\' $volumeGuid $primary $recovery $sid 'synthetic' }
    Reject { New-VeilPreflightRegistrationDraft $plan $bin $image $profile $volumeGuid $primary $recovery $sid 'bad/id' }
    $originalHash = $plan.cefChildSha256
    $plan.cefChildSha256 = '0'*64
    Reject { New-VeilPreflightRegistrationDraft $plan $bin $image $profile $volumeGuid $primary $recovery $sid 'synthetic' }
    $plan.cefChildSha256 = $originalHash
    $destination = Join-Path $work 'registration'
    $journal = Write-VeilPreflightRegistrationDraft $destination $draft $plan
    if ($journal.state -cne 'prepared-only' -or $journal.installable -or $journal.startupEnabled -or
        $journal.files.Count -ne 3 -or @(Get-ChildItem -LiteralPath $destination -Force).Count -ne 4) {
        throw 'Invalid preparation marker.'
    }
    foreach ($file in $journal.files) {
        if ((Get-FileHash -LiteralPath (Join-Path $destination $file.name)).Hash -ne $file.sha256) { throw 'Registration hash mismatch.' }
    }
    $journalPath = Join-Path $destination 'preparation.json'
    $journalHash = (Get-FileHash -LiteralPath $journalPath).Hash
    Reject { Write-VeilPreflightRegistrationDraft $destination $draft $plan }
    if ((Get-FileHash -LiteralPath $journalPath).Hash -ne $journalHash) { throw 'Existing preparation changed.' }
    function Inspect-Draft([string]$Directory) {
        Read-VeilPreflightRegistrationDraft $Directory $plan $bin $image $profile $volumeGuid $primary $recovery $sid
    }
    $verifiedJournal = Inspect-Draft $destination
    if ($verifiedJournal.state -cne 'prepared-only' -or $verifiedJournal.files.Count -ne 3) { throw 'Invalid read-only inspection.' }
    # A separately signed package from the same commit and signer, with
    # identical EXEs but a changed managed DLL, must not reuse preparation.
    $alternateRoot = Join-Path $work 'alternate-payload'
    $alternateProof = Join-Path $work 'alternate-package-proof'
    $alternateStage = Join-Path $work 'alternate-stage'
    Copy-Item -LiteralPath $root -Destination $alternateRoot -Recurse
    [void][IO.Directory]::CreateDirectory($alternateProof)
    [IO.File]::WriteAllText((Join-Path $alternateRoot 'Desktop/Veil.Desktop.dll'),'alternate synthetic DLL')
    Write-VeilPreflightPackageEvidence $alternateRoot $cefEvidence $alternateProof $commit $cert
    $alternatePlan = Copy-VeilVerifiedPreflightPackage $alternateRoot $cefEvidence $alternateProof $alternateStage $cert.Thumbprint $commit
    if ($alternatePlan.desktopSha256 -cne $plan.desktopSha256 -or
        $alternatePlan.brokerSha256 -cne $plan.brokerSha256 -or
        $alternatePlan.cefChildSha256 -cne $plan.cefChildSha256 -or
        $alternatePlan.proofHashes.'preflight-package.json' -ceq $plan.proofHashes.'preflight-package.json') {
        throw 'Alternate signed package fixture is not distinct.'
    }
    Reject { Read-VeilPreflightRegistrationDraft $destination $alternatePlan $bin $image $profile $volumeGuid $primary $recovery $sid }
    # Old format preparations must not acquire authority under the new reader.
    $savedJournal = [IO.File]::ReadAllBytes($journalPath)
    $oldJournal = [ordered]@{
        kind='cef-preflight-registration-journal';format=1;state='prepared-only'
        sourceCommit=$plan.sourceCommit;installable=$false;startupEnabled=$false
        desktopSha256=$plan.desktopSha256;brokerSha256=$plan.brokerSha256;cefChildSha256=$plan.cefChildSha256;files=$journal.files
    }
    [IO.File]::WriteAllBytes($journalPath,[Text.UTF8Encoding]::new($false).GetBytes(($oldJournal | ConvertTo-Json -Depth 10)))
    Reject { Inspect-Draft $destination }
    [IO.File]::WriteAllBytes($journalPath,$savedJournal)
    [void](Inspect-Draft $destination)
    Write-Host 'PASS: full signed package binding rejects alternate payload and legacy preparation'
    Reject { Read-VeilPreflightRegistrationDraft $destination $plan $bin $image 'V:\Other\profile' $volumeGuid $primary $recovery $sid }
    Reject { Read-VeilPreflightRegistrationDraft $destination $plan $bin $image $profile $volumeGuid $primary $recovery 'S-1-5-21-100-200-300-1002' }
    Reject { Read-VeilPreflightRegistrationDraft $destination $plan $bin $image $profile $volumeGuid $recovery $primary $sid }
    foreach ($name in @('broker.json','client.json','cef-runtime-pins.json','preparation.json')) {
        $path = Join-Path $destination $name
        $originalBytes = [IO.File]::ReadAllBytes($path)
        [IO.File]::AppendAllText($path,' ')
        Reject { Inspect-Draft $destination }
        [IO.File]::WriteAllBytes($path,$originalBytes)
        Remove-Item -LiteralPath $path
        Reject { Inspect-Draft $destination }
        [IO.File]::WriteAllBytes($path,$originalBytes)
    }
    $extra = Join-Path $destination 'extra.json'
    [IO.File]::WriteAllText($extra,'{}')
    Reject { Inspect-Draft $destination }
    Remove-Item -LiteralPath $extra
    # A fresh, internally consistent journal with altered security settings
    # must still fail because the independently supplied inputs disagree.
    $forged = Join-Path $work 'forged-registration'
    $wrongDraft = New-VeilPreflightRegistrationDraft $plan $bin $image 'V:\Other\profile' $volumeGuid $primary $recovery $sid 'synthetic'
    [void](Write-VeilPreflightRegistrationDraft $forged $wrongDraft $plan)
    Reject { Inspect-Draft $forged }
    $wrongDraft = New-VeilPreflightRegistrationDraft $plan $bin $image $profile $volumeGuid $primary $recovery $sid 'synthetic'
    $wrongDraft['broker.json'].allowUnsignedClients = $true
    $forgedBroker = Join-Path $work 'forged-broker'
    [void](Write-VeilPreflightRegistrationDraft $forgedBroker $wrongDraft $plan)
    Reject { Inspect-Draft $forgedBroker }
    [void](Inspect-Draft $destination)
    if ((Get-FileHash -LiteralPath $journalPath).Hash -ne $journalHash) { throw 'Inspection changed preparation.' }
    Write-Host 'PASS: exact registration reconstruction, independent inputs, forged journal and partial file refusal'
    # Separate diagnostic publication and interrupted-boundary recovery.
    $script:diagnosticMarker = $true
    $diagBin = Join-Path $work 'diagnostic-published-bin'
    $diagData = Join-Path $work 'diagnostic-published-data'
    $diagTransaction = Join-Path $work 'diagnostic-publication'
    $diagPrepared = Join-Path $work 'diagnostic-publish-prepared'
    $diagPublishDraft = New-VeilPreflightRegistrationDraft $diagnosticPlan $diagBin $image $profile $volumeGuid $primary $recovery $sid 'synthetic' -Diagnostic
    [void](Write-VeilPreflightRegistrationDraft $diagPrepared $diagPublishDraft $diagnosticPlan -Diagnostic)
    Reject { Publish-VeilPreflightFiles $diagnosticStage $diagPrepared $diagBin $diagData $diagTransaction $cert.Thumbprint $commit $image $profile $volumeGuid $primary $recovery $sid {} }
    if (Test-Path -LiteralPath $diagTransaction) { throw 'Wrong publication mode wrote journal.' }
    $diagFinal = Publish-VeilPreflightFiles $diagnosticStage $diagPrepared $diagBin $diagData $diagTransaction $cert.Thumbprint $commit $image $profile $volumeGuid $primary $recovery $sid {} -Diagnostic
    if ($diagFinal.kind -cne 'cef-diagnostic-publication' -or $diagFinal.state -cne 'files-published-only' -or
        $diagFinal.startupEnabled -or $diagFinal.serviceCreated) { throw 'Diagnostic publication boundary mismatch.' }
    function Inspect-DiagnosticPublication {
        Get-VeilPreflightPublicationState $diagnosticStage $diagPrepared $diagBin $diagData $diagTransaction $cert.Thumbprint $commit $image $profile $volumeGuid $primary $recovery $sid {} -Diagnostic
    }
    Reject { Get-VeilPreflightPublicationState $diagnosticStage $diagPrepared $diagBin $diagData $diagTransaction $cert.Thumbprint $commit $image $profile $volumeGuid $primary $recovery $sid {} }
    $diagObserved = Inspect-DiagnosticPublication
    if ($diagObserved.kind -cne 'cef-diagnostic-publication' -or $diagObserved.state -cne 'files-published-only') { throw 'Diagnostic inspection failed.' }
    # Simulate interruption before registration rename; preserve verified copies.
    Remove-Item -LiteralPath (Join-Path $diagTransaction '04-files-published.json')
    [IO.Directory]::Move($diagData,($diagData + '.cef-diagnostic-pending'))
    if ((Inspect-DiagnosticPublication).state -cne 'publish-registration') { throw 'Diagnostic interruption not recognized.' }
    $pendingBaseline = Join-Path $diagBin 'Broker/cef-system-baseline.sig'
    $baselineBytes = [IO.File]::ReadAllBytes($pendingBaseline)
    [IO.File]::AppendAllText($pendingBaseline,'changed')
    Reject { Resume-VeilPreflightPublication $diagnosticStage $diagPrepared $diagBin $diagData $diagTransaction $cert.Thumbprint $commit $image $profile $volumeGuid $primary $recovery $sid {} -Diagnostic }
    if (Test-Path -LiteralPath $diagData) { throw 'Tampered diagnostic publication resumed.' }
    [IO.File]::WriteAllBytes($pendingBaseline,$baselineBytes)
    $diagResumed = Resume-VeilPreflightPublication $diagnosticStage $diagPrepared $diagBin $diagData $diagTransaction $cert.Thumbprint $commit $image $profile $volumeGuid $primary $recovery $sid {} -Diagnostic
    if ($diagResumed.state -cne 'files-published-only' -or $diagResumed.kind -cne 'cef-diagnostic-publication') { throw 'Diagnostic recovery failed.' }
    # Fake SCM with real signed diagnostic publication and journal evidence.
    $diagCommand = '"{0}" --service' -f (Join-Path $diagBin 'Broker\Veil.VolumeBroker.exe')
    $script:diagService = $null
    $script:diagDacl = $null
    $script:diagCreates = 0
    $diagVerify = { Inspect-DiagnosticPublication }
    $diagRead = { $script:diagService }
    $diagCreate = {
        param($binary)
        $script:diagCreates++
        $script:diagService = [pscustomobject]@{Name='Veil.VolumeBroker';PathName=$binary;StartName='LocalSystem';
            StartMode='Disabled';State='Stopped';ProcessId=0;ServiceType='Own Process'}
    }
    $diagSetDacl = { param($sddl) $script:diagDacl = $sddl }
    $diagReadDacl = { $script:diagDacl }
    $diagServiceJournal = Join-Path $work 'diagnostic-service'
    Reject { Register-VeilDisabledPreflightService $diagServiceJournal $diagCommand $diagVerify $diagRead $diagCreate $diagSetDacl $diagReadDacl }
    if ((Test-Path -LiteralPath $diagServiceJournal) -or $script:diagCreates -ne 0) { throw 'Ordinary registration adopted diagnostic publication.' }
    $diagRegistered = Register-VeilDisabledPreflightService $diagServiceJournal $diagCommand $diagVerify $diagRead $diagCreate $diagSetDacl $diagReadDacl -Diagnostic
    if ($diagRegistered.kind -cne 'cef-diagnostic-service' -or $diagRegistered.state -cne 'registered-disabled' -or
        $diagRegistered.startupEnabled -or $script:diagCreates -ne 1) { throw 'Diagnostic service registration mismatch.' }
    $diagVerifyRegistration = {
        Read-VeilPreflightServiceRegistration $diagServiceJournal $diagCommand $diagVerify $diagRead $diagReadDacl -Diagnostic
    }
    if ((& $diagVerifyRegistration).kind -cne 'cef-diagnostic-service') { throw 'Diagnostic registration inspection mismatch.' }
    Reject { Read-VeilPreflightServiceRegistration $diagServiceJournal $diagCommand $diagVerify $diagRead $diagReadDacl }
    $diagProbeRoot = Join-Path $work 'diagnostic-service-probe-refused'
    Reject { Invoke-VeilPreflightServiceProbe $diagProbeRoot $diagCommand $diagVerifyRegistration $diagRead $diagReadDacl {} {} {} {} {} }
    if (Test-Path -LiteralPath $diagProbeRoot) { throw 'Ordinary probe adopted diagnostic registration.' }
    $script:diagService.StartMode = 'Auto'
    Reject { & $diagVerifyRegistration }
    $script:diagService.StartMode = 'Disabled'
    $script:diagDacl = 'D:(A;;RPWP;;;AU)'
    Reject { & $diagVerifyRegistration }
    $script:diagDacl = $script:VeilPreflightServiceDacl
    [void](& $diagVerifyRegistration)
    $diagManual = { $script:diagService.StartMode = 'Manual' }
    $diagStart = { $script:diagService.State = 'Running'; $script:diagService.ProcessId = 100 }
    $diagDisable = { $script:diagService.StartMode = 'Disabled' }
    $diagStop = { $script:diagService.State = 'Stopped'; $script:diagService.ProcessId = 0 }
    $diagExercise = { [pscustomobject]@{kind='standard-user-exit-observation';exitCode=[int]31;processId=[int]200;sessionId=[int]1;tokenVerified=$true} }
    $diagWrongExit = { [pscustomobject]@{kind='standard-user-exit-observation';exitCode=[int]29;processId=[int]200;sessionId=[int]1;tokenVerified=$true} }
    $diagPreparation = Join-Path $work 'diagnostic-profile-preparation'
    $diagPrepareExercise = { [pscustomobject]@{kind='standard-user-exit-observation';exitCode=[int]30;processId=[int]201;sessionId=[int]1;tokenVerified=$true} }
    $diagMissing = Join-Path $work 'diagnostic-missing-preparation'
    Reject { Invoke-VeilPreflightServiceProbe $diagMissing $diagCommand $diagVerifyRegistration $diagRead $diagReadDacl $diagManual $diagStart $diagDisable $diagStop {} $diagExercise -Diagnostic -PreparationRoot $diagPreparation }
    if (Test-Path -LiteralPath $diagMissing) { throw 'Missing preparation created diagnostic intent.' }
    $preparedProfile = Invoke-VeilPreflightServiceProbe $diagPreparation $diagCommand $diagVerifyRegistration $diagRead $diagReadDacl $diagManual $diagStart $diagDisable $diagStop {} $diagPrepareExercise -Diagnostic -PrepareProfile
    if ($preparedProfile.kind -cne 'cef-diagnostic-profile-preparation' -or $preparedProfile.startupEnabled) { throw 'Profile preparation kind mismatch.' }
    $profileReadback = Read-VeilCompletedProtectedSession $diagPreparation (& $diagVerifyRegistration) -Diagnostic -PrepareProfile
    if ($profileReadback.state -cne 'verified-diagnostic-profile-preparation-records') { throw 'Profile preparation readback mismatch.' }
    Reject { Read-VeilCompletedProtectedSession $diagPreparation (& $diagVerifyRegistration) -Diagnostic -PreparationRoot $diagPreparation }
    $diagFailed = Join-Path $work 'diagnostic-wrong-exit'
    Reject { Invoke-VeilPreflightServiceProbe $diagFailed $diagCommand $diagVerifyRegistration $diagRead $diagReadDacl $diagManual $diagStart $diagDisable $diagStop {} $diagWrongExit -Diagnostic -PreparationRoot $diagPreparation }
    Assert-VeilDisabledPreflightService (& $diagRead) $diagCommand
    if (Test-Path -LiteralPath (Join-Path $diagFailed '03-stopped-verified.json')) { throw 'Wrong diagnostic exit recorded success.' }
    $diagSession = Join-Path $work 'diagnostic-protected-session'
    $diagResult = Invoke-VeilPreflightServiceProbe $diagSession $diagCommand $diagVerifyRegistration $diagRead $diagReadDacl $diagManual $diagStart $diagDisable $diagStop {} $diagExercise -Diagnostic -PreparationRoot $diagPreparation
    if ($diagResult.kind -cne 'cef-diagnostic-session-probe' -or $diagResult.startupEnabled) { throw 'Diagnostic session kind mismatch.' }
    $diagReadback = Read-VeilCompletedProtectedSession $diagSession (& $diagVerifyRegistration) -Diagnostic -PreparationRoot $diagPreparation
    if ($diagReadback.state -cne 'verified-diagnostic-suspended-records') { throw 'Diagnostic session readback mismatch.' }
    Reject { Read-VeilCompletedProtectedSession $diagSession (& $diagVerifyRegistration) }
    $prepRecord = Join-Path $diagPreparation '03-stopped-verified.json'
    $prepBytes = [IO.File]::ReadAllBytes($prepRecord)
    [IO.File]::AppendAllText($prepRecord,' ')
    Reject { Read-VeilCompletedProtectedSession $diagSession (& $diagVerifyRegistration) -Diagnostic -PreparationRoot $diagPreparation }
    [IO.File]::WriteAllBytes($prepRecord,$prepBytes)
    [void](Read-VeilCompletedProtectedSession $diagSession (& $diagVerifyRegistration) -Diagnostic -PreparationRoot $diagPreparation)
    $diagObservation = Join-Path $diagSession '02a-protected-preflight.json'
    [IO.File]::AppendAllText($diagObservation,' ')
    Reject { Read-VeilCompletedProtectedSession $diagSession (& $diagVerifyRegistration) -Diagnostic -PreparationRoot $diagPreparation }
    $script:diagnosticMarker = $false
    Write-Host 'PASS: diagnostic service disabled registration, mode separation and SCM identity/DACL refusal'
    Write-Host 'PASS: diagnostic publication, mode separation, tamper refusal and verified recovery'
    # Real temporary-directory copies and same-parent renames; no OS service
    # or BitLocker. The registration binds to the temporary destination.
    $publishedBin = Join-Path $work 'published-bin'
    $publishedData = Join-Path $work 'published-data'
    $transaction = Join-Path $work 'publication'
    $publishPrepared = Join-Path $work 'publication-prepared'
    $publishDraft = New-VeilPreflightRegistrationDraft $plan $publishedBin $image $profile $volumeGuid $primary $recovery $sid 'synthetic'
    [void](Write-VeilPreflightRegistrationDraft $publishPrepared $publishDraft $plan)

    # A proof swap at the safe-state callback after copy verification must not
    # advance the journal or publish either destination.
    $swapBin = Join-Path $work 'proof-swap-published-bin'
    $swapData = Join-Path $work 'proof-swap-published-data'
    $swapTransaction = Join-Path $work 'proof-swap-publication'
    $swapPrepared = Join-Path $work 'proof-swap-prepared'
    $swapDraft = New-VeilPreflightRegistrationDraft $plan $swapBin $image $profile $volumeGuid $primary $recovery $sid 'synthetic'
    [void](Write-VeilPreflightRegistrationDraft $swapPrepared $swapDraft $plan)
    $script:publicationProofJson = Join-Path $stage 'package-evidence/preflight-package.json'
    $script:publicationProofSig = Join-Path $stage 'package-evidence/preflight-package.p7s'
    $publicationSavedJson = [IO.File]::ReadAllBytes($script:publicationProofJson)
    $publicationSavedSig = [IO.File]::ReadAllBytes($script:publicationProofSig)
    $script:publicationSafeCalls = 0
    $swapSafeState = {
        $script:publicationSafeCalls++
        if ($script:publicationSafeCalls -eq 2) {
            [IO.File]::WriteAllBytes($script:publicationProofJson,$alternateJson)
            [IO.File]::WriteAllBytes($script:publicationProofSig,$alternateSig)
        }
    }
    try {
        $rejectedPublicationSwap = $false
        try {
            [void](Publish-VeilPreflightFiles $stage $swapPrepared $swapBin $swapData $swapTransaction $cert.Thumbprint $commit $image $profile $volumeGuid $primary $recovery $sid $swapSafeState)
        } catch {
            if ($_.Exception.Message -notmatch 'publication evidence changed|proof bytes changed') { throw }
            $rejectedPublicationSwap = $true
        }
        if (-not $rejectedPublicationSwap -or $script:publicationSafeCalls -ne 2 -or
            (Test-Path -LiteralPath $swapBin) -or (Test-Path -LiteralPath $swapData) -or
            @(Get-ChildItem -LiteralPath $swapTransaction -Force).Count -ne 1 -or
            -not (Test-Path -LiteralPath (Join-Path $swapTransaction '01-intent.json'))) {
            throw 'Proof swap advanced publication.'
        }
    } finally {
        [IO.File]::WriteAllBytes($script:publicationProofJson,$publicationSavedJson)
        [IO.File]::WriteAllBytes($script:publicationProofSig,$publicationSavedSig)
    }
    Write-Host 'PASS: proof substitution at publication boundary refused before live paths'
    $final = Publish-VeilPreflightFiles $stage $publishPrepared $publishedBin $publishedData $transaction $cert.Thumbprint $commit $image $profile $volumeGuid $primary $recovery $sid {}
    if ($final.state -cne 'files-published-only' -or $final.serviceCreated -or $final.startupEnabled -or
        @(Get-ChildItem -LiteralPath $transaction -Force).Count -ne 4 -or
        (Test-Path -LiteralPath ($publishedBin + '.cef-preflight-pending')) -or
        (Test-Path -LiteralPath ($publishedData + '.cef-preflight-pending'))) { throw 'Publication boundary mismatch.' }
    [void](Read-VeilPreflightPackageEvidence $publishedBin (Join-Path $stage 'cef-evidence') (Join-Path $stage 'package-evidence') $cert.Thumbprint $commit)
    [void](Read-VeilPreflightRegistrationDraft $publishedData $plan $publishedBin $image $profile $volumeGuid $primary $recovery $sid)
    [void](Read-VeilPreflightRegistrationDraft $publishPrepared $plan $publishedBin $image $profile $volumeGuid $primary $recovery $sid)
    Reject { Publish-VeilPreflightFiles $stage $publishPrepared $publishedBin $publishedData $transaction $cert.Thumbprint $commit $image $profile $volumeGuid $primary $recovery $sid {} }
    # Compile the registry helper and exercise the pure plan and security
    # descriptor checks. Hosted CI never creates HKLM keys.
    . (Join-Path $dir 'cef-preflight-bootstrap.ps1')
    Add-Type -Path (Join-Path $dir 'CefPreflightBootstrapRegistry.cs')
    $bootstrapPlan = Get-VeilInstalledBootstrapPlan $publishedData $profile $volumeGuid
    if ($bootstrapPlan.ProductRoot -cne $profile -or $bootstrapPlan.VolumeId -cne 'synthetic' -or
        $bootstrapPlan.VolumeGuid -cne ('\\?\Volume{' + $volumeGuid.ToString() + '}\')) { throw 'Bootstrap plan mismatch.' }
    Reject { Get-VeilInstalledBootstrapPlan $publishedData 'V:\Other\profile' $volumeGuid }
    Reject { Get-VeilInstalledBootstrapPlan $publishedData $profile ([guid]::Empty) }
    function DescriptorBytes([string]$Sddl) {
        $sd = [Security.AccessControl.RawSecurityDescriptor]::new($Sddl)
        $buffer = [byte[]]::new($sd.BinaryLength)
        $sd.GetBinaryForm($buffer,0)
        return ,$buffer
    }
    [Veil.Preflight.BootstrapRegistry]::ValidateDescriptor((DescriptorBytes 'O:BAG:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;BU)'))
    foreach ($badDescriptor in @('O:BUG:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;BU)',
        'O:BAG:BAD:(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;BU)',
        'O:BAG:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KA;;;BU)')) {
        Reject { [Veil.Preflight.BootstrapRegistry]::ValidateDescriptor((DescriptorBytes $badDescriptor)) }
    }
    Write-Host 'PASS: bootstrap plan and registry descriptor checks (no HKLM mutation)'
    # SCM is a fake here; publication, journal bytes and descriptor parsing
    # are real. Never register a privileged service on a hosted runner.
    $command = '"{0}" --service' -f (Join-Path $publishedBin 'Broker\Veil.VolumeBroker.exe')
    $script:fakeService = $null
    $script:fakeDacl = $null
    $script:createCalls = 0
    $verifyPublished = {
        Get-VeilPreflightPublicationState $stage $publishPrepared $publishedBin $publishedData $transaction $cert.Thumbprint $commit $image $profile $volumeGuid $primary $recovery $sid {}
    }
    $readService = { $script:fakeService }
    $createService = {
        param($binary)
        $script:createCalls++
        $script:fakeService = [pscustomobject]@{
            Name='Veil.VolumeBroker';PathName=$binary;StartName='LocalSystem';StartMode='Disabled'
            State='Stopped';ProcessId=0;ServiceType='Own Process'
        }
    }
    $setDacl = { param($sddl) $script:fakeDacl = $sddl }
    $readDacl = { $script:fakeDacl }
    $serviceJournal = Join-Path $work 'service-journal'
    $serviceResult = Register-VeilDisabledPreflightService $serviceJournal $command $verifyPublished $readService $createService $setDacl $readDacl
    if ($serviceResult.state -cne 'registered-disabled' -or -not $serviceResult.serviceCreated -or $serviceResult.startupEnabled -or
        $script:createCalls -ne 1 -or @(Get-ChildItem -LiteralPath $serviceJournal -Force).Count -ne 2) { throw 'Service registration boundary mismatch.' }
    Assert-VeilDisabledPreflightService $script:fakeService $command
    Assert-VeilPreflightServiceDacl $script:fakeDacl
    Reject { Assert-VeilPreflightServiceDacl 'D:(A;;RPWP;;;AU)' }
    Reject { Register-VeilDisabledPreflightService $serviceJournal $command $verifyPublished $readService $createService $setDacl $readDacl }
    $badServiceJournal = Join-Path $work 'bad-service-journal'
    Reject { Register-VeilDisabledPreflightService $badServiceJournal $command $verifyPublished $readService $createService $setDacl $readDacl }
    if ((Test-Path -LiteralPath $badServiceJournal) -or $script:createCalls -ne 1) { throw 'Existing service was adopted.' }
    foreach ($pair in @(@{name='StartMode';value='Auto'},@{name='StartName';value='LocalService'},@{name='State';value='Running'},@{name='ProcessId';value=100},@{name='PathName';value='wrong'})) {
        $old = $script:fakeService.($pair.name)
        $script:fakeService.($pair.name) = $pair.value
        Reject { Assert-VeilDisabledPreflightService $script:fakeService $command }
        $script:fakeService.($pair.name) = $old
    }
    $verifyService = {
        Read-VeilPreflightServiceRegistration $serviceJournal $command $verifyPublished $readService $readDacl
    }
    $observed = & $verifyService
    if ($observed.state -cne 'registered-disabled' -or $observed.startupEnabled) { throw 'Registered service verification failed.' }
    $record = Join-Path $serviceJournal '02-service-registered.json'
    $saved = [IO.File]::ReadAllBytes($record)
    [IO.File]::AppendAllText($record,' ')
    Reject { & $verifyService }
    [IO.File]::WriteAllBytes($record,$saved)
    $script:fakeDacl = 'D:(A;;RPWP;;;AU)'
    Reject { & $verifyService }
    $script:fakeDacl = $script:VeilPreflightServiceDacl
    $manual = { $script:fakeService.StartMode = 'Manual' }
    $disabled = { $script:fakeService.StartMode = 'Disabled' }
    $startProbe = { $script:fakeService.State = 'Running'; $script:fakeService.ProcessId = 100 }
    $stopProbe = { $script:fakeService.State = 'Stopped'; $script:fakeService.ProcessId = 0 }
    $probeRoot = Join-Path $work 'service-probe'
    $probeResult = Invoke-VeilPreflightServiceProbe $probeRoot $command $verifyService $readService $readDacl $manual $startProbe $disabled $stopProbe {}
    if ($probeResult.state -cne 'running-then-stopped' -or $probeResult.startupEnabled -or
        @(Get-ChildItem -LiteralPath $probeRoot -Force).Count -ne 3) { throw 'Service probe did not complete.' }
    Assert-VeilDisabledPreflightService $script:fakeService $command
    Reject { Invoke-VeilPreflightServiceProbe $probeRoot $command $verifyService $readService $readDacl $manual $startProbe $disabled $stopProbe {} }
    $failedProbe = Join-Path $work 'failed-service-probe'
    $failStart = { & $startProbe; throw 'Synthetic start reply failure.' }
    Reject { Invoke-VeilPreflightServiceProbe $failedProbe $command $verifyService $readService $readDacl $manual $failStart $disabled $stopProbe {} }
    Assert-VeilDisabledPreflightService $script:fakeService $command
    if (-not (Test-Path -LiteralPath (Join-Path $failedProbe '01-probe-intent.json')) -or
        (Test-Path -LiteralPath (Join-Path $failedProbe '03-stopped-verified.json'))) { throw 'Failed probe incorrectly completed.' }
    # The service-only probe is a prerequisite, not evidence of the user
    # preflight. A separate synthetic exercise returns the actual exit-code type.
    Assert-VeilCompletedServiceProbe $probeRoot (& $verifyService)
    Reject { Assert-VeilCompletedServiceProbe $failedProbe (& $verifyService) }
    $probeFinalPath = Join-Path $probeRoot '03-stopped-verified.json'
    $probeFinalBytes = [IO.File]::ReadAllBytes($probeFinalPath)
    [IO.File]::AppendAllText($probeFinalPath,' ')
    Reject { Assert-VeilCompletedServiceProbe $probeRoot (& $verifyService) }
    [IO.File]::WriteAllBytes($probeFinalPath,$probeFinalBytes)
    # Real Win32 token inspection of the current runner only.
    Add-Type -Path (Join-Path $dir 'CefPreflightProcessObservation.cs')
    $self = [Diagnostics.Process]::GetCurrentProcess()
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $selfObservation = [Veil.Preflight.ProcessObservation]::Inspect($self)
        if ($selfObservation.ProcessId -ne $PID -or $selfObservation.UserSid -cne $identity.User.Value -or
            $selfObservation.SessionId -ne $self.SessionId -or
            $selfObservation.ImagePath -ne $self.MainModule.FileName -or $selfObservation.IntegritySid -notmatch '\AS-1-16-[0-9]+\z') {
            throw 'Win32 process observation mismatch.'
        }
        # Cross-check enabled administrator membership through the current
        # identity, whose normal token is distinct from the query-only handle.
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)
        if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -and -not $selfObservation.Administrator) {
            throw 'Administrator group missing from raw token observation.'
        }
        Reject { $selfObservation.RequireStandard($selfObservation.ImagePath,'S-1-0-0',$self.SessionId) }
        Reject { $selfObservation.RequireStandard('C:\wrong.exe',$identity.User.Value,$self.SessionId) }
        Reject { $selfObservation.RequireStandard($selfObservation.ImagePath,$identity.User.Value,-1) }
        if ($selfObservation.Administrator -or $selfObservation.Elevated -or $selfObservation.ElevationType -ne 1 -or
            $selfObservation.IntegritySid -ne 'S-1-16-8192' -or $selfObservation.SessionId -le 0) {
            Reject { $selfObservation.RequireStandard($selfObservation.ImagePath,$identity.User.Value,$self.SessionId) }
        } else {
            $selfObservation.RequireStandard($selfObservation.ImagePath,$identity.User.Value,$self.SessionId)
        }
    } finally { $self.Dispose(); $identity.Dispose() }
    function New-SyntheticUserObservation {
        [pscustomobject]@{kind='standard-user-exit-observation';exitCode=[int]29;processId=[int]200;sessionId=[int]1;tokenVerified=$true}
    }
    $sessionRoot = Join-Path $work 'protected-session'
    $exercise = {
        if ($script:fakeService.State -ne 'Running') { throw 'Exercise without broker.' }
        New-SyntheticUserObservation
    }
    $sessionResult = Invoke-VeilPreflightServiceProbe $sessionRoot $command $verifyService $readService $readDacl $manual $startProbe $disabled $stopProbe {} $exercise
    if ($sessionResult.state -cne 'running-then-stopped' -or $sessionResult.startupEnabled -or
        @(Get-ChildItem -LiteralPath $sessionRoot -Force).Count -ne 4) { throw 'Protected session not completed.' }
    $exerciseRecord = Get-Content -LiteralPath (Join-Path $sessionRoot '02a-protected-preflight.json') -Raw | ConvertFrom-Json
    if ($exerciseRecord.exitCode -ne 29 -or $exerciseRecord.startupEnabled -or -not $exerciseRecord.tokenVerified -or
        $exerciseRecord.processId -ne 200 -or $exerciseRecord.sessionId -ne 1) { throw 'Unexpected exercise result.' }
    # Read-only reconstruction must bind the exact observation to cleanup.
    $verifiedSession = Read-VeilCompletedProtectedSession $sessionRoot (& $verifyService)
    if ($verifiedSession.state -cne 'verified-protected-preflight-records' -or $verifiedSession.startupEnabled -or
        $verifiedSession.sessionSha256 -ne (Get-FileHash -LiteralPath (Join-Path $sessionRoot '03-stopped-verified.json')).Hash) {
        throw 'Protected session verification mismatch.'
    }
    Reject { Read-VeilCompletedProtectedSession $probeRoot (& $verifyService) }
    $differentRegistration = & $verifyService
    $differentRegistration.registrationSha256 = '0'*64
    Reject { Read-VeilCompletedProtectedSession $sessionRoot $differentRegistration }
    foreach ($name in @('01-probe-intent.json','02-running-observed.json','02a-protected-preflight.json','03-stopped-verified.json')) {
        $recordPath = Join-Path $sessionRoot $name
        $savedRecord = [IO.File]::ReadAllBytes($recordPath)
        [IO.File]::AppendAllText($recordPath,' ')
        Reject { Read-VeilCompletedProtectedSession $sessionRoot (& $verifyService) }
        [IO.File]::WriteAllBytes($recordPath,$savedRecord)
        Remove-Item -LiteralPath $recordPath
        Reject { Read-VeilCompletedProtectedSession $sessionRoot (& $verifyService) }
        [IO.File]::WriteAllBytes($recordPath,$savedRecord)
    }
    $observationPath = Join-Path $sessionRoot '02a-protected-preflight.json'
    $savedObservation = [IO.File]::ReadAllBytes($observationPath)
    $parsedObservation = Get-Content -LiteralPath $observationPath -Raw | ConvertFrom-Json
    $parsedObservation.processId = 201
    [IO.File]::WriteAllBytes($observationPath,[Text.UTF8Encoding]::new($false).GetBytes(($parsedObservation | ConvertTo-Json -Depth 10)))
    Reject { Read-VeilCompletedProtectedSession $sessionRoot (& $verifyService) }
    [IO.File]::WriteAllBytes($observationPath,$savedObservation)
    $unexpectedRecord = Join-Path $sessionRoot 'unexpected.json'
    [IO.File]::WriteAllText($unexpectedRecord,'{}')
    Reject { Read-VeilCompletedProtectedSession $sessionRoot (& $verifyService) }
    Remove-Item -LiteralPath $unexpectedRecord
    Assert-VeilPreflightPublicationEqual (Read-VeilCompletedProtectedSession $sessionRoot (& $verifyService)) $verifiedSession
    Write-Host 'PASS: protected session record reconstruction and observation digest binding'
    Reject { Assert-VeilCompletedServiceProbe $sessionRoot (& $verifyService) }
    Assert-VeilDisabledPreflightService $script:fakeService $command
    $index = 0
    foreach ($badExercise in @({ return [int]29 },{ return '29' },{ throw 'Synthetic user timeout.' },
        { $o = New-SyntheticUserObservation; $o.exitCode=1; $o },
        { $o = New-SyntheticUserObservation; $o.exitCode='29'; $o },
        { $o = New-SyntheticUserObservation; $o.tokenVerified=$false; $o },
        { $o = New-SyntheticUserObservation; $o.sessionId=0; $o },
        { $o = New-SyntheticUserObservation; $o.processId=0; $o },
        { $script:fakeService.ProcessId = 101; New-SyntheticUserObservation })) {
        $index++
        $badSession = Join-Path $work ('bad-protected-session-' + $index)
        Reject { Invoke-VeilPreflightServiceProbe $badSession $command $verifyService $readService $readDacl $manual $startProbe $disabled $stopProbe {} $badExercise }
        Assert-VeilDisabledPreflightService $script:fakeService $command
        if ((Test-Path -LiteralPath (Join-Path $badSession '02a-protected-preflight.json')) -or
            (Test-Path -LiteralPath (Join-Path $badSession '03-stopped-verified.json'))) {
            throw 'Failed protected session recorded success.'
        }
    }
    Write-Host 'PASS: protected session callback, exact exit code, broker continuity and cleanup'
    Write-Host 'PASS: service journal revalidation and synthetic start/stop/failure cleanup'
    $script:fakeService = $null
    $badPublication = { [pscustomobject]@{state='publish-registration';startupEnabled=$false;serviceCreated=$false} }
    Reject { Register-VeilDisabledPreflightService $badServiceJournal $command $badPublication $readService $createService $setDacl $readDacl }
    if ((Test-Path -LiteralPath $badServiceJournal) -or $script:createCalls -ne 1) { throw 'Incomplete publication created a service.' }
    $failedServiceJournal = Join-Path $work 'failed-service-journal'
    Reject { Register-VeilDisabledPreflightService $failedServiceJournal $command $verifyPublished $readService $createService { throw 'Synthetic SCM DACL failure.' } $readDacl }
    if ($script:createCalls -ne 2 -or $null -eq $script:fakeService -or
        -not (Test-Path -LiteralPath (Join-Path $failedServiceJournal '01-service-intent.json')) -or
        (Test-Path -LiteralPath (Join-Path $failedServiceJournal '02-service-registered.json'))) { throw 'Failed SCM registration evidence not preserved.' }
    Write-Host 'PASS: synthetic disabled service registration, identity/DACL refusal and failure preservation'
    # Inject refusal at the boundary after binaries are published but before
    # registration is moved. Both sources and partial transaction must survive.
    $interruptedBin = Join-Path $work 'interrupted-bin'
    $interruptedData = Join-Path $work 'interrupted-data'
    $interruptedTransaction = Join-Path $work 'interrupted-publication'
    $interruptedPrepared = Join-Path $work 'interrupted-prepared'
    $interruptedDraft = New-VeilPreflightRegistrationDraft $plan $interruptedBin $image $profile $volumeGuid $primary $recovery $sid 'synthetic'
    [void](Write-VeilPreflightRegistrationDraft $interruptedPrepared $interruptedDraft $plan)
    $script:publicationChecks = 0
    $interrupt = { $script:publicationChecks++; if ($script:publicationChecks -eq 3) { throw 'Synthetic publication interruption.' } }
    Reject { Publish-VeilPreflightFiles $stage $interruptedPrepared $interruptedBin $interruptedData $interruptedTransaction $cert.Thumbprint $commit $image $profile $volumeGuid $primary $recovery $sid $interrupt }
    if (-not (Test-Path -LiteralPath $interruptedBin) -or (Test-Path -LiteralPath $interruptedData) -or
        -not (Test-Path -LiteralPath ($interruptedData + '.cef-preflight-pending')) -or
        -not (Test-Path -LiteralPath (Join-Path $interruptedTransaction '03-binaries-published.json')) -or
        (Test-Path -LiteralPath (Join-Path $interruptedTransaction '04-files-published.json'))) {
        throw 'Interrupted publication state not preserved.'
    }
    Reject { Publish-VeilPreflightFiles $stage $interruptedPrepared $interruptedBin $interruptedData $interruptedTransaction $cert.Thumbprint $commit $image $profile $volumeGuid $primary $recovery $sid {} }
    function Inspect-Publication {
        Get-VeilPreflightPublicationState $stage $interruptedPrepared $interruptedBin $interruptedData $interruptedTransaction $cert.Thumbprint $commit $image $profile $volumeGuid $primary $recovery $sid {}
    }
    function Resume-Publication {
        Resume-VeilPreflightPublication $stage $interruptedPrepared $interruptedBin $interruptedData $interruptedTransaction $cert.Thumbprint $commit $image $profile $volumeGuid $primary $recovery $sid {}
    }
    function Require-PublicationState([string]$Expected) {
        if ((Inspect-Publication).state -cne $Expected) { throw "Expected publication state $Expected." }
    }
    Require-PublicationState 'publish-registration'
    $record3 = Join-Path $interruptedTransaction '03-binaries-published.json'
    $record4 = Join-Path $interruptedTransaction '04-files-published.json'
    $record2 = Join-Path $interruptedTransaction '02-copies-verified.json'
    $record3Bytes = [IO.File]::ReadAllBytes($record3)
    [IO.File]::AppendAllText($record3,' ')
    Reject { Inspect-Publication }
    Reject { Resume-Publication }
    [IO.File]::WriteAllBytes($record3,$record3Bytes)
    $pendingData = $interruptedData + '.cef-preflight-pending'
    $pendingBin = $interruptedBin + '.cef-preflight-pending'
    $pendingConfig = Join-Path $pendingData 'client.json'
    $pendingBytes = [IO.File]::ReadAllBytes($pendingConfig)
    [IO.File]::AppendAllText($pendingConfig,' ')
    Reject { Resume-Publication }
    if (Test-Path -LiteralPath $interruptedData) { throw 'Invalid registration was published.' }
    [IO.File]::WriteAllBytes($pendingConfig,$pendingBytes)
    [void][IO.Directory]::CreateDirectory($pendingBin)
    Reject { Inspect-Publication }
    Remove-Item -LiteralPath $pendingBin
    # Synthesize a crash immediately after the first rename but before
    # its journal record, then one before the rename. Test-only rewind.
    Remove-Item -LiteralPath $record3
    Require-PublicationState 'record-binaries'
    [IO.Directory]::Move($interruptedBin,$pendingBin)
    Require-PublicationState 'publish-binaries'
    $extraRecord = Join-Path $interruptedTransaction '04-files-published.json'
    [IO.File]::WriteAllText($extraRecord,'{}')
    Reject { Inspect-Publication }
    Remove-Item -LiteralPath $extraRecord
    $resumed = Resume-Publication
    if ($resumed.state -cne 'files-published-only' -or $resumed.startupEnabled -or $resumed.serviceCreated) {
        throw 'Recovery did not finish verified file publication.'
    }
    Require-PublicationState 'files-published-only'
    $completedHash = (Get-FileHash -LiteralPath $record4).Hash
    [void](Resume-Publication)
    if ((Get-FileHash -LiteralPath $record4).Hash -ne $completedHash) { throw 'Completed recovery was not idempotent.' }
    Remove-Item -LiteralPath $record4
    Require-PublicationState 'record-completion'
    [void](Resume-Publication)
    if ((Get-FileHash -LiteralPath $record4).Hash -ne $completedHash) { throw 'Completion record differs.' }
    # No verified-copy record is never a resumable state, even if both
    # temporary trees happen to be complete.
    Remove-Item -LiteralPath $record4,$record3,$record2
    [IO.Directory]::Move($interruptedData,$pendingData)
    [IO.Directory]::Move($interruptedBin,$pendingBin)
    Require-PublicationState 'incomplete-copies'
    Reject { Resume-Publication }
    if ((Test-Path -LiteralPath $interruptedBin) -or (Test-Path -LiteralPath $interruptedData) -or
        -not (Test-Path -LiteralPath $pendingBin) -or -not (Test-Path -LiteralPath $pendingData)) { throw 'Unverified copies were modified.' }
    Write-Host 'PASS: publication recovery at known boundaries, tamper refusal and incomplete-copy preservation'
    Write-Host 'PASS: verified publication copies, journal boundaries and interrupted publication preservation'
    # Inject a deterministic file creation conflict after creating a fresh
    # preparation directory. No complete marker may follow the failed write.
    $partial = Join-Path $work 'partial-registration'
    function New-VeilRestrictedDirectory([string]$Path) {
        [void][IO.Directory]::CreateDirectory($Path)
        [IO.File]::WriteAllText((Join-Path $Path 'client.json'),'preserve')
    }
    Reject { Write-VeilPreflightRegistrationDraft $partial $draft $plan }
    if ((Test-Path -LiteralPath (Join-Path $partial 'preparation.json')) -or
        [IO.File]::ReadAllText((Join-Path $partial 'client.json')) -cne 'preserve') { throw 'Partial registration not preserved.' }
    Reject { Inspect-Draft $partial }
    Write-Host 'PASS: preflight registration draft, hash marker and interrupted preparation refusal'
    $stageDll = Join-Path $stage 'payload/Desktop/Veil.Desktop.dll'
    [IO.File]::AppendAllText($stageDll,'changed')
    Reject { Get-VeilPreflightStagePlan $stage $cert.Thumbprint $commit }
    if ([IO.File]::ReadAllText($stageDll) -cne 'syntheticchanged') { throw 'Invalid staging was modified.' }
    [IO.File]::WriteAllText($stageDll,'synthetic')
    $stageProof = Join-Path $stage 'package-evidence/preflight-package.p7s'
    [IO.File]::AppendAllText($stageProof,'changed')
    # Mutate the signed JSON as well; CMS decoders may ignore trailing bytes.
    [IO.File]::AppendAllText((Join-Path $stage 'package-evidence/preflight-package.json'),' ')
    Reject { Get-VeilPreflightStagePlan $stage $cert.Thumbprint $commit }
    [IO.File]::AppendAllText((Join-Path $root 'Desktop/Veil.Desktop.dll'),'changed')
    Reject { Copy-VeilVerifiedPreflightPackage $root $cefEvidence $packageEvidence $bad $cert.Thumbprint $commit }
    if (Test-Path -LiteralPath $bad) { throw 'Changed source created staging.' }
    Write-Host 'PASS: verified preflight staging, exact image pins, refusal and preservation'
    Write-Host 'PASS: separate preflight package signed inventory synthetic checks'
}
finally {
    $cert.Dispose()
    $rsa.Dispose()
    Remove-Item -LiteralPath $work -Recurse -Force
}
