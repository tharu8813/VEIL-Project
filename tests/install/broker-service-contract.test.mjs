// Static policy checks, not a substitute for executing installation in an isolated Windows VM.
// No administrator privileges or service/volume mutations are performed by this test.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const source = await readFile('scripts/broker-service.ps1', 'utf8');
const client = await readFile('apps/desktop/BrokerClient.cs', 'utf8');
const service = await readFile('apps/broker/Veil.VolumeBroker/BrokerService.cs', 'utf8');
const backend = await readFile('apps/broker/Veil.VolumeBroker/Backends.cs', 'utf8');

test('production service starts automatically after a reboot', () => {
    assert.match(source, /New-Service\b[^\r\n]*-StartupType\s+Manual\b/);
    assert.match(source, /New-Service\b[^\r\n]*-StartupType\s+Manual\b[^]*?sc\.exe failure[^]*?\$controller\.Start\(\)[^]*?WaitForStatus\('Running'[^]*?Set-Service -Name \$serviceName -StartupType Automatic/);
});

test('broker recovery is bounded and exits on invalid registration', () => {
    assert.match(source, /sc\.exe\s+failure\s+\$serviceName\s+reset=\s+86400\s+actions=\s+restart\/30000\/restart\/60000\/restart\/300000/);
    assert.match(source, /sc\.exe\s+failureflag\s+\$serviceName\s+flag=\s+1/);
    assert.match(source, /Service recovery registration failed/);
    assert.match(source, /Service failure flag registration failed/);
    assert.match(service, /broker\.SecureVolumeAsync\(\)\.GetAwaiter\(\)\.GetResult\(\)/);
});

test('installed browser must require a registered Windows service', () => {
    assert.match(source, /requireWindowsService=\$true/);
    assert.match(client, /!config\.RequireWindowsService/);
    assert.match(client, /The volume broker pipe does not belong to the running Windows service/);
});

test('uninstall must preserve the user VHDX and refuse an attached image', () => {
    assert.match(source, /Assert-Detached\s+\$registered\.imagePath/);
    assert.match(source, /Remove-VeilTree\s+\$binRoot/);
    assert.doesNotMatch(source, /Remove-VeilTree\s+\$dataRoot/);
    assert.doesNotMatch(source, /Remove-Item[^\r\n]*\$ImagePath/i);
});

test('registration requires a verified recovery backup and persists the protector ID only', () => {
    assert.match(source, /\$recoveryId\s*=\s*Register-VeilRecoveryBackup[^]*?recoveryProtectorId=\$recoveryId\.ToString\('B'\)[^]*?New-Service/);
    assert.match(source, /Test-VeilRecoveryBackup\s+\$verifiedImage\s+\$registered\.volumeGuid\s+\$recoveryId/);
    assert.doesNotMatch(source, /NumericalPassword\s*=|RecoveryPassword\s*=/i);
    assert.match(backend, /\$numeric = \$v \| Invoke-CimMethod -MethodName GetKeyProtectors -Arguments @\{ KeyProtectorType = \[uint32\]3 \}/);
    assert.match(backend, /protector &= [^]*?SameProtector\(id, recovery\)/);
});

test('packaged install authenticates the complete installed tree before service creation', async () => {
    const maintenance = await readFile('scripts/package-maintenance.ps1', 'utf8');
    assert.match(source, /if \(\$PackageRoot\)[^]*?Read-VeilPackage \$PackageRoot \$SignerThumbprint[^]*?Copy-VeilPackageFiles \$PackageRoot \$binRoot[^]*?Read-VeilPackage \$binRoot \$SignerThumbprint[^]*?New-Service/);
    assert.match(maintenance, /broker-service\.ps1'\) -PackageRoot \$stage -BrokerSource/);
    assert.doesNotMatch(maintenance, /\[IO\.File\]::Copy\(\(Join-Path \$stage \$name\)/);
    assert.match(source, /function New-RestrictedDirectory[^]*?New-VeilRestrictedDirectory \$Path/);
});

test('failed service registration rechecks SCM before deleting owned files', async () => {
    const maintenance = await readFile('scripts/package-maintenance.ps1', 'utf8');
    assert.match(source, /\$observed = Get-CimInstance Win32_Service[^]*?if \(\$installed -or \$observed\)[^]*?Set-Service -Name \$serviceName -StartupType Disabled[^]*?throw \$installError[^]*?if \(\$binCreated\) \{ Remove-VeilTree/);
    assert.match(maintenance, /\$installError=\$_[^]*?if \(-not \(Test-Path -LiteralPath \$bin\) -and -not \(Test-Path -LiteralPath \$data\) -and\s*-not \(Get-CimInstance Win32_Service[^]*?Remove-RestrictedTree \$stage/);
});


test('explicit fresh library preparation preserves existing and interrupted evidence', async () => {
    const helper = await readFile('scripts/cef-library-preparation.ps1', 'utf8');
    const native = await readFile('scripts/CefLibraryPreparation.cs', 'utf8');
    const maintenance = await readFile('scripts/package-maintenance.ps1', 'utf8');
    assert.match(source, /\[Parameter\(ParameterSetName = 'Install'\)\]\[switch\]\$PrepareCefLibrary/);
    assert.match(source, /if \(\$PrepareCefLibrary\) \{[\s\S]*?\$libraryPreparationAttempted = \$true[\s\S]*?Initialize-VeilLibraryPreparation \$dataRoot \$volumeId \$volumePath \$ProfilePath[\s\S]*?New-Service/);
    assert.match(source, /if \(\$libraryPreparationAttempted -or \$dataCreated -or \(Test-Path -LiteralPath \$dataRoot\)\) \{ throw \$installError \}[\s\S]*?Assert-VeilNoRetainedLibraryRegistry[\s\S]*?if \(\$binCreated\) \{ Remove-VeilTree/);
    assert.match(source, /Remove-VeilTree \$binRoot \$env:ProgramFiles[\s\S]*?Encrypted volume, registration and all ProgramData evidence retained/);
    assert.match(maintenance, /-PrepareCefLibrary:\$PrepareCefLibrary/);
    assert.match(helper, /version=1;storeId=\$StoreId.ToString\('N'\);volumeId=\$VolumeId;volumeGuid=\$VolumeGuid;profilePath=\$ProfilePath/);
    assert.match(helper, /AnchorContainerExists\(\)[\s\S]*?CreatePrivateDirectory\(\$parent\)[\s\S]*?CreatePrivateDirectory\(\$root\)[\s\S]*?CreateAnchorContainer\(\)[\s\S]*?FileMode\]::CreateNew[\s\S]*?Flush\(\$true\)/);
    assert.match(native, /if \(error == 2\) return false;\s*if \(error != 0\) throw new Win32Exception/);
    assert.match(native, /RegCreateKeyEx\(software.Handle, Container,[\s\S]*?disposition != 1[\s\S]*?RegFlushKey\(key.Handle\)/);
    assert.match(native, /CreateDirectoryW\(path, ref attributes\)/);
    assert.doesNotMatch(helper + native, /CryptProtectData|root\.dpapi|EnrollNew\(|Remove-Item|RegDelete|SetValue\(|Start-Service/);
});


test('installer preserves durable enrollment claim evidence', async () => {
    const helper = await readFile('scripts/cef-library-preparation.ps1', 'utf8');
    assert.match(helper, /library-registration.json','library-roots','library-enrollment.approval','library-enrollment.claim/);
    assert.doesNotMatch(source, /Remove-VeilTree\s+\$dataRoot/);
    assert.doesNotMatch(helper, /File.Delete|Remove-Item/);
});


test('review-bound enrollment approval is explicit create-only and never starts the broker', async () => {
    const issuer = await readFile('scripts/approve-cef-library-enrollment.ps1', 'utf8');
    const review = await readFile('scripts/cef-library-review.ps1', 'utf8');
    const native = await readFile('scripts/CefLibraryPreparation.cs', 'utf8');
    assert.match(review, /VEILREV1[\s\S]*?StoreId.ToByteArray\(\)[\s\S]*?registrationDigest[\s\S]*?ImageDigest[\s\S]*?SignerInfos.Count -ne 1[\s\S]*?Certificate.Thumbprint -ne \$ReviewerThumbprint[\s\S]*?CheckSignature\(\$false\)[\s\S]*?VEILNEW1[\s\S]*?ComputeHash\(\$Review\)/);
    assert.match(issuer, /#requires -RunAsAdministrator[\s\S]*?SupportsShouldProcess/);
    assert.match(issuer, /State -ne 'Stopped'[\s\S]*?StartMode -ne 'Disabled'[\s\S]*?Get-DiskImage -ImagePath \$Image/);
    assert.match(issuer, /RequireEmptyAnchorContainer\(\)/);
    assert.match(issuer, /Assert-VeilApprovalIdle \$image\s*Assert-VeilUnusedPreparation \$root[\s\S]*?ComputeHash\(\$imageStream\)[\s\S]*?New-VeilLibraryApprovalBytes[\s\S]*?ShouldProcess[\s\S]*?Assert-VeilApprovalIdle \$image\s*Assert-VeilUnusedPreparation \$root[\s\S]*?FileMode\]::CreateNew[\s\S]*?Flush\(\$true\)/);
    assert.match(native, /RequireEmptyAnchorContainer\(\)[\s\S]*?RegOpenKeyEx\(software.Handle, Container, OpenLink, Read64,[\s\S]*?ValidateDescriptor[\s\S]*?key.SubKeyCount != 0 \|\| key.ValueCount != 0/);
    assert.doesNotMatch(issuer + review, /ComputeSignature|CheckSignature\(\$true\)|Start-Service|Mount-DiskImage|CryptProtectData|Remove-Item|FileMode\]::OpenOrCreate/);
    assert.doesNotMatch(source, /approve-cef-library-enrollment/);
});


test('fresh installer and approval refuse existing recovery journal evidence', async () => {
    const helper = await readFile('scripts/cef-library-preparation.ps1', 'utf8');
    const native = await readFile('scripts/CefLibraryPreparation.cs', 'utf8');
    const issuer = await readFile('scripts/approve-cef-library-enrollment.ps1', 'utf8');
    assert.match(helper, /AnchorContainerExists\(\) -or\s*\[Veil.Install.LibraryPreparation\]::JournalContainerExists\(\)/);
    assert.match(helper, /CreateAnchorContainer\(\)[\s\S]*?CreateJournalContainer\(\)[\s\S]*?RequireEmptyJournalContainer\(\)[\s\S]*?FileMode\]::CreateNew/);
    assert.match(native, /JournalContainer = "VEIL.CefLibraryRecoveryJournals"/);
    assert.match(native, /CreateJournalContainer\(\)[\s\S]*?RegCreateKeyEx\(software.Handle, JournalContainer,[\s\S]*?disposition != 1[\s\S]*?RegFlushKey\(key.Handle\)/);
    assert.match(native, /RequireEmptyJournalContainer\(\)[\s\S]*?RegOpenKeyEx\(software.Handle, JournalContainer, OpenLink, Read64,[\s\S]*?ValidateDescriptor[\s\S]*?key.SubKeyCount != 0 \|\| key.ValueCount != 0/);
    assert.match(issuer, /RequireEmptyAnchorContainer\(\)\s*\[Veil.Install.LibraryPreparation\]::RequireEmptyJournalContainer\(\)/);
});


test('recovery claim and trust preparation is create-only and reviewer pin is independently supplied', async () => {
    const helper = await readFile('scripts/cef-library-preparation.ps1', 'utf8');
    const native = await readFile('scripts/CefLibraryPreparation.cs', 'utf8');
    const enrollment = await readFile('scripts/enroll-cef-recovery-reviewer.ps1', 'utf8');
    const writer = await readFile('scripts/CefLibraryRecoveryReviewerEnrollment.cs', 'utf8');
    const issuer = await readFile('scripts/approve-cef-library-enrollment.ps1', 'utf8');
    assert.match(helper, /ClaimContainerExists\(\) -or[\s\S]*?TrustContainerExists\(\)/);
    assert.match(helper, /CreateClaimContainer\(\)[\s\S]*?CreateTrustContainer\(\)[\s\S]*?RequireEmptyClaimContainer\(\)[\s\S]*?RequireEmptyTrustContainer\(\)[\s\S]*?FileMode\]::CreateNew/);
    assert.match(native, /ClaimContainer = "VEIL.CefLibraryRecoveryClaims"/);
    assert.match(native, /TrustContainer = "VEIL.CefLibraryRecoveryTrust"/);
    assert.match(native, /CreateClaimContainer\(\)[\s\S]*?RegCreateKeyEx\(software.Handle, ClaimContainer,[\s\S]*?disposition != 1[\s\S]*?RegFlushKey\(key.Handle\)/);
    assert.match(writer, /EnrollRecoveryReviewer\(byte\[\] digest\)[\s\S]*?root.SubKeyCount != 0 \|\| root.ValueCount != 0[\s\S]*?RegCreateKeyEx\(root.Handle, "Reviewer"[\s\S]*?disposition != 1[\s\S]*?leaf.SetValue\("SpkiSha256"[\s\S]*?RegFlushKey\(leaf.Handle\)[\s\S]*?RegFlushKey\(root.Handle\)[\s\S]*?RegOpenKeyEx\(root.Handle, "Reviewer", OpenLink, Read64/);
    assert.match(enrollment, /IndependentlyVerifiedSpkiSha256[\s\S]*?ConfirmIndependentReviewer[\s\S]*?State -ne 'Stopped'[\s\S]*?StartMode -ne 'Disabled'[\s\S]*?RequireEmptyTrustContainer\(\)[\s\S]*?RequireEmptyClaimContainer\(\)[\s\S]*?ShouldProcess[\s\S]*?Assert-VeilReviewerEnrollmentIdle[\s\S]*?EnrollRecoveryReviewer\(\$digest\)/);
    assert.doesNotMatch(source + helper + native + issuer, /CefLibraryRecoveryReviewerEnrollment|RecoveryReviewerEnrollment\]|EnrollRecoveryReviewer\(/);
    assert.match(enrollment, /Add-Type -Path \(Join-Path \$PSScriptRoot 'CefLibraryRecoveryReviewerEnrollment.cs'\)/);
    assert.equal([...writer.matchAll(/\.SetValue\(/g)].length, 1);
    assert.doesNotMatch(writer, /RegDelete|DeleteSubKey|DeleteValue|CreateSubKey|Start-Service|CryptProtectData/);
    assert.match(issuer, /RequireEmptyClaimContainer\(\)/);
    assert.doesNotMatch(enrollment, /Start-Service|New-Service|Mount-DiskImage|Remove-Item|ECDsa.*Create/);
});


test('detached recovery package publication is explicit, pinned and create-only', async () => {
    const publisher = await readFile('scripts/publish-cef-recovery-approval.ps1', 'utf8');
    const verifier = await readFile('scripts/CefLibraryRecoveryPackageIssuer.cs', 'utf8');
    const preparation = await readFile('scripts/cef-library-preparation.ps1', 'utf8');
    assert.match(publisher, /#requires -RunAsAdministrator[\s\S]*?SupportsShouldProcess[\s\S]*?State -ne 'Stopped'[\s\S]*?StartMode -ne 'Disabled'/);
    assert.match(publisher, /AssembleInstalled\([\s\S]*?ShouldProcess[\s\S]*?Assert-VeilRecoveryPublicationIdle[\s\S]*?AssembleInstalled\([\s\S]*?FileMode\]::CreateNew[\s\S]*?Flush\(\$true\)[\s\S]*?ValidateDescriptor[\s\S]*?independent readback/);
    assert.match(verifier, /Open\(software, "VEIL.CefLibraryRecoveryTrust"\)[\s\S]*?Open\(root, "Reviewer"\)[\s\S]*?RegQueryValueExW\(leaf.Handle, "SpkiSha256"/);
    assert.match(verifier, /Same\(Hash\(spki\), independentPin\)[\s\S]*?VEIL-CEF-RECOVERY-REVIEW-SIGNATURE-v1[\s\S]*?VerifyData\(message, signature\)[\s\S]*?VEILRPK1/);
    assert.match(verifier, /byte\[\] pin = ReadPin\(\);[\s\S]*?AssembleVerified\([\s\S]*?Same\(pin, ReadPin\(\)\)/);
    assert.doesNotMatch(source + preparation, /publish-cef-recovery-approval|CefLibraryRecoveryPackageIssuer/);
    assert.doesNotMatch(publisher + verifier, /Start-Service|Mount-DiskImage|Remove-Item|SignData\(|RegDelete|SetValue\(/);
});


test('legacy uninstall and failed install preserve all recovery data, even unknown names', async () => {
    const common = await readFile('scripts/package-common.ps1','utf8');
    assert.match(source, /if \(\$ExpectedParent -ne \$env:ProgramFiles -or \$resolved -ne \$binRoot\)/);
    assert.doesNotMatch(source, /Remove-VeilTree\s+\$dataRoot/);
    assert.match(source, /existing VEIL installation or registration is present[\s\S]*?Assert-VeilNoRetainedLibraryRegistry[\s\S]*?\$ImagePath = Resolve-VeilImagePath/);
    assert.match(common, /function Assert-VeilNoRetainedLibraryRegistry[\s\S]*?AnchorContainerExists\(\) -or[\s\S]*?JournalContainerExists\(\) -or[\s\S]*?ClaimContainerExists\(\) -or[\s\S]*?TrustContainerExists\(\)/);
    assert.match(source, /if \(\$libraryPreparationAttempted -or \$dataCreated -or \(Test-Path -LiteralPath \$dataRoot\)\) \{ throw \$installError \}/);
});


test('enrollment review inspection is mutually exclusive with signed approval and never issues it', async () => {
    const issuer = await readFile('scripts/approve-cef-library-enrollment.ps1','utf8');
    const helper = await readFile('scripts/cef-library-review.ps1','utf8');
    assert.match(issuer,/DefaultParameterSetName='Approve'[\s\S]*?ParameterSetName='Approve'[\s\S]*?ParameterSetName='Inspect'\)\]\[switch\]\$InspectReviewInputs/);
    assert.match(issuer,/Global\\VEIL.PackageMaintenance[\s\S]*?WaitOne\(0\)[\s\S]*?AbandonedMutexException[\s\S]*?Assert-VeilApprovalIdle \$image[\s\S]*?ComputeHash\(\$imageStream\)[\s\S]*?Assert-VeilApprovalIdle \$image\s*Assert-VeilUnusedPreparation \$root\s*if \(\$PSCmdlet.ParameterSetName -eq 'Inspect'\) \{\s*Get-VeilLibraryReviewInputs \$registrationBytes \$store \$imageDigest\s*return\s*\}[\s\S]*?New-VeilLibraryApprovalBytes[\s\S]*?ShouldProcess[\s\S]*?FileMode\]::CreateNew/);
    assert.match(issuer,/ServiceType -ne 'Own Process'[\s\S]*?ProcessId -ne 0[\s\S]*?Get-Process -Name 'Veil.Desktop','Veil.VolumeBroker','veil-vault'/);
    assert.match(issuer,/finally \{\s*if \(\$held\) \{ \$mutex.ReleaseMutex\(\) \}\s*\$mutex.Dispose\(\)/);
    const inspection = helper.slice(helper.indexOf('function Get-VeilLibraryReviewInputs'));
    assert.match(inspection,/ComputeHash\(\$Registration\)[\s\S]*?historicalFreshnessVerified=\$false[\s\S]*?approvalIssued=\$false[\s\S]*?startupEnabled=\$false/);
    assert.doesNotMatch(inspection,/VEILNEW1|ComputeSignature|FileMode|WriteAllBytes|Start-Service/);
});


test('unsigned enrollment review writer cannot publish or sign an approval', async () => {
    const entry = await readFile('scripts/new-cef-library-enrollment-review.ps1','utf8');
    const helper = await readFile('scripts/cef-library-review.ps1','utf8');
    const builder = helper.slice(helper.indexOf('function New-VeilUnsignedLibraryReview'));
    assert.match(builder,/byte\[\]\]::new\(120\)[\s\S]*?VEILREV1[\s\S]*?StoreId.ToByteArray\(\)[\s\S]*?\$offset = 24[\s\S]*?RegistrationSha256,\$ImageSha256,\$HistoricalEvidenceSha256[\s\S]*?ToByte\(\$digest.Substring/);
    assert.match(entry,/IndependentlyVerifiedEvidenceSha256[\s\S]*?FileMode\]::Open,[\s\S]*?ComputeHash\(\$stream\)[\s\S]*?Independent evidence digest mismatch[\s\S]*?New-VeilUnsignedLibraryReview[\s\S]*?ShouldProcess[\s\S]*?FileMode\]::CreateNew[\s\S]*?Flush\(\$true\)[\s\S]*?Read-VeilLibraryReviewBytes/);
    assert.match(entry,/signed=\$false;historicalFreshnessVerified=\$false;approvalIssued=\$false;startupEnabled=\$false/);
    assert.doesNotMatch(entry+builder,/ComputeSignature|Set-AuthenticodeSignature|VEILNEW1|library-enrollment\.approval|Start-Service|Mount-DiskImage|Remove-Item|FileMode\]::OpenOrCreate/);
});


test('enrollment approval requires retained historical summary and independent digest before publication', async () => {
    const issuer = await readFile('scripts/approve-cef-library-enrollment.ps1','utf8');
    const helper = await readFile('scripts/cef-library-review.ps1','utf8');
    const binding = helper.slice(helper.indexOf('function Assert-VeilLibraryHistoricalEvidence'));
    assert.match(issuer,/ParameterSetName='Approve'\)\]\[string\]\$HistoricalEvidencePath/);
    assert.match(issuer,/ParameterSetName='Approve'\)\]\[ValidatePattern\([^\n]+\)\]\[string\]\$IndependentlyVerifiedEvidenceSha256/);
    assert.match(issuer,/Open-VeilReviewInput \(\(Get-Item -LiteralPath \$HistoricalEvidencePath[\s\S]*?Assert-VeilLibraryHistoricalEvidence \$reviewBytes \$history \$IndependentlyVerifiedEvidenceSha256[\s\S]*?New-VeilLibraryApprovalBytes[\s\S]*?ShouldProcess[\s\S]*?Review or signature changed before approval[\s\S]*?Assert-VeilLibraryHistoricalEvidence \$reviewBytes \$history \$IndependentlyVerifiedEvidenceSha256[\s\S]*?FileMode\]::CreateNew/);
    assert.match(binding,/Review.Length -ne 120[\s\S]*?VEILREV1[\s\S]*?Read-VeilLibraryReviewBytes \$Evidence 16777216[\s\S]*?ComputeHash\(\$bytes\)[\s\S]*?ToString\(\$Review,88,32\)[\s\S]*?\$digest -cne \$IndependentSha256 -or \$signedDigest -cne \$digest/);
    assert.doesNotMatch(binding,/ComputeSignature|FileMode\]::Create|Start-Service|Mount-DiskImage/);
});


test('enrollment approval publishes retained review first and refuses partial evidence', async () => {
    const issuer = await readFile('scripts/approve-cef-library-enrollment.ps1','utf8');
    assert.match(issuer, /library-enrollment.approval','library-enrollment.claim','library-enrollment.review/);
    assert.match(issuer, /Assert-VeilLibraryHistoricalEvidence \$reviewBytes \$history \$IndependentlyVerifiedEvidenceSha256[\s\S]*?\$retainedReview = \[IO.FileStream\]::new\(\$reviewTarget,\[IO.FileMode\]::CreateNew[\s\S]*?\$streams.Add\(\$retainedReview\)[\s\S]*?\$retainedReview.Write\(\$reviewBytes[\s\S]*?\$retainedReview.Flush\(\$true\)[\s\S]*?ValidateDescriptor[\s\S]*?Read-VeilLibraryReviewBytes \$retainedReview 120[\s\S]*?Assert-VeilApprovalIdle \$image[\s\S]*?\$stream = \[IO.FileStream\]::new\(\$target,\[IO.FileMode\]::CreateNew/);
});
