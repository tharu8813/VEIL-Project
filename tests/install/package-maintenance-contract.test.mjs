// SPDX-License-Identifier: MPL-2.0
// Deferred static contract checks; not execution or security evidence.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
const common = await readFile('scripts/package-common.ps1','utf8');
const maintenance = await readFile('scripts/package-maintenance.ps1','utf8');
test('staged inventory is authenticated and exact',()=>{
    assert.match(common,/CheckSignature\(\$false\)/);
    assert.match(common,/SignerInfos\[0\]\.Certificate\.Thumbprint/);
    assert.match(common,/Package hash or length mismatch/);
    assert.match(common,/Unexpected package file/);
    assert.match(maintenance,/Copy-StagedPackage/);
});
test('upgrade stops broker, preserves registration and commits before activation',()=>{
    assert.match(maintenance,/Disable-Broker[\s\S]*?Move\(\$bin,\$previous\)[\s\S]*?Set-BrokerHash[\s\S]*?Write-Durable \$committed[\s\S]*?Start-Broker/);
    assert.match(maintenance,/Automatic downgrade is forbidden/);
    assert.match(maintenance,/profileFormat -ne \$installed\.profileFormat/);
    assert.doesNotMatch(maintenance,/Stop-Process|Remove-RestrictedTree \$data\b/);
});
test('removal preserves registered data and volume',()=>{
    assert.match(maintenance,/Assert-ClosedAndDetached/);
    assert.match(maintenance,/Binaries removed; encrypted VHDX and registration retained/);
});
test('packages carry ADR-0010 versions, notices and SBOM',async()=>{
    const build = await readFile('scripts/build-package.ps1','utf8');
    assert.match(build,/Assert-VeilInternalVersion \$Version/);
    assert.match(build,/-p:FileVersion=\$fileVersion/);
    assert.match(build,/third-party\.mjs --notices[^\n]*THIRD-PARTY-NOTICES\.md[^\n]*--sbom[^\n]*sbom\.cdx\.json/);
    assert.match(maintenance,/Assert-VeilInternalVersion \$manifest\.version/);
    assert.doesNotMatch(build + maintenance,/Major -ne 0/);
});

test('browser candidate is explicitly registered from verified installed package, not forced default',()=>{
    assert.match(maintenance,/if \(\$RegisterBrowser\)[\s\S]*?Read-VeilPackage \$bin \$SignerThumbprint[\s\S]*?Installed client pin mismatch[\s\S]*?Register-VeilBrowser/);
    assert.match(maintenance,/--open-url "%1"/);
    assert.match(maintenance,/URLAssociations/);
    assert.doesNotMatch(maintenance,/UserChoice|SetUserFTA|SetDefaultBrowser/);
    assert.match(maintenance,/Remove-VeilBrowserRegistration\s+Remove-RestrictedTree \$bin/);
});

test('fresh install refuses existing registration before staging; invalid versions clean owned staging',()=>{
    const staging=maintenance.indexOf('$manifest=Copy-StagedPackage');
    const preflight=maintenance.indexOf("throw 'Existing installation/registration requires administrator recovery, not a fresh install.'");
    assert.ok(preflight>=0 && preflight<staging);
    assert.match(maintenance.slice(maintenance.lastIndexOf('if ($Install)',preflight),preflight),/Get-CimInstance Win32_Service/);
    assert.match(maintenance,/try\s*\{\s*\$manifest=Copy-StagedPackage\s*\[void\]\(Assert-VeilInternalVersion \$manifest.version\)\s*\}\s*catch\s*\{\s*if \(\$script:ownsStage -and \(Test-Path -LiteralPath \$stage\)\) \{ Remove-RestrictedTree \$stage \}\s*throw/);
    assert.ok(maintenance.indexOf("throw 'Unresolved maintenance state.")<preflight);
});


test('package staging uses shared byte copy and authenticates only after copying', () => {
    assert.match(common,/function Copy-VeilPackageFiles[\s\S]*?Get-VeilTreeFiles \$Source -WithRelativePath[\s\S]*?Assert-VeilRelativeFile \$relative[\s\S]*?\[IO\.File\]::Copy/);
    assert.match(maintenance,/New-VeilRestrictedDirectory \$stage\s+\$script:ownsStage=\$true\s+Copy-VeilPackageFiles \$source \$stage\s+return Read-VeilPackage \$stage \$SignerThumbprint/);
    assert.match(maintenance,/catch\s*\{\s*if \(\$script:ownsStage -and \(Test-Path -LiteralPath \$stage\)\) \{ Remove-RestrictedTree \$stage \}\s*throw/);
});
test('disk-full verdict requires actual Windows disk-full IO error', async () => {
    const { assertCopyFailure } = await import('../vm/package-staging-disk-full.mjs');
    assert.doesNotThrow(() => assertCopyFailure({ status: 'FAILED', ioCodes: [112] }));
    assert.doesNotThrow(() => assertCopyFailure({ status: 'FAILED', ioCodes: [39] }));
    for (const result of [{ status: 'COPIED', ioCodes: [] }, { status: 'FAILED', ioCodes: [5] },
        { status: 'FAILED', ioCodes: [] }, { status: 'FAILED', ioCodes: ['112'] }])
        assert.throws(() => assertCopyFailure(result));
});

test('a refused operation cannot remove preexisting staging in its finally block', () => {
    assert.match(maintenance, /\$script:ownsStage=\$false\s+try/);
    assert.match(maintenance, /New-VeilRestrictedDirectory \$stage\s+\$script:ownsStage=\$true/);
    assert.match(maintenance, /if \(\$held -and \$Update -and \$script:ownsStage -and -not \(Test-Path -LiteralPath \$journal\)/);
});
test('rollback authenticates the old package before restoring the registration', () => {
    assert.match(maintenance, /Read-VeilPackage \$bin \$SignerThumbprint\)[\s\S]*?Rollback binary and registration do not match\.[\s\S]*?Restore-VeilRegistration \$backup \$config/);
    assert.match(maintenance, /function Restore-VeilRegistration[\s\S]*?Get-FileHash -LiteralPath \$BackupPath[\s\S]*?Get-FileHash -LiteralPath \$ConfigPath[\s\S]*?return[\s\S]*?Write-Durable \$RestorePath[\s\S]*?\[IO\.File\]::Replace/);
});


test('package cleanup cannot target registration or unknown recovery evidence', () => {
    assert.match(maintenance, /if \(\$Root -notin @\(\$bin,\$stage,\$previous,\$failed,\$journal\)\)/);
    assert.match(maintenance, /if \(\$Root -eq \$journal\) \{ Assert-VeilUpdateJournalInventory \$Root \}[\s\S]*?Remove-Item -LiteralPath \$Root -Recurse -Force/);
    assert.match(common, /function Assert-VeilUpdateJournalInventory[\s\S]*?\$item.PSIsContainer[\s\S]*?ReparsePoint[\s\S]*?Unexpected update journal evidence/);
    assert.match(maintenance, /function Restore-PreActivation[\s\S]*?Assert-VeilUpdateJournalInventory \$journal[\s\S]*?Disable-Broker/);
    assert.match(maintenance, /if \(\$RecoverInterruptedUpdate\)[\s\S]*?Assert-VeilUpdateJournalInventory \$journal[\s\S]*?Assert-CommitMarker/);
    assert.match(maintenance, /Existing installation\/registration requires administrator recovery, not a fresh install\.[\s\S]*?Assert-VeilNoRetainedLibraryRegistry[\s\S]*?\$manifest=Copy-StagedPackage/);
});


test('VM preservation observer is offline, read-only and never grants activation', async () => {
    const guest = await readFile('tests/vm/guest-cef-recovery-preservation.ps1','utf8');
    const evidence = await readFile('tests/vm/cef-recovery-evidence.ps1','utf8');
    const registry = await readFile('tests/vm/CefRecoveryRegistrySnapshot.cs','utf8');
    const lifetime = await readFile('apps/broker/Veil.VolumeBroker/CefRecoveryMaintenanceLifetime.cs','utf8');
    assert.match(guest,/ConfirmDisposableOfflineVm[\s\S]*?!?\$guest\.virtualBox[\s\S]*?\$guest\.noDefaultRoute[\s\S]*?ExpectedGuest[\s\S]*?manifest\.commit -cne \$Commit/);
    assert.match(guest,/State -ne 'Stopped'[\s\S]*?StartMode -ne 'Disabled'[\s\S]*?Get-DiskImage -ImagePath \$image\)\.Attached/);
    assert.match(guest,/Get-DetachedImageDigest[\s\S]*?Get-VeilRecoveryFileRows \$data[\s\S]*?RecoveryRegistrySnapshot\]::Capture\(\)[\s\S]*?Assert-VeilRecoveryRowsEqual[\s\S]*?Write-VeilRecoverySnapshot \$output \$snapshot[\s\S]*?Assert-VeilRecoveryPreserved/);
    assert.match(registry,/RegistryHive.LocalMachine, RegistryView.Registry64/);
    assert.match(registry,/RegOpenKeyExW\(parent.Handle, name, OpenLink, Read64/);
    assert.match(registry,/error == 2 && absentAllowed/);
    assert.match(registry,/RegQueryValueExW[\s\S]*?size > 16384[\s\S]*?Digest\(bytes\)[\s\S]*?Array.Clear/);
    assert.match(evidence,/ReparsePoint[\s\S]*?FileMode\]::Open,[\s\S]*?FileAccess\]::Read[\s\S]*?ComputeHash\(\$stream\)/);
    assert.match(evidence,/Before\.boot -ceq \$After\.boot[\s\S]*?Assert-VeilRecoveryRowsEqual @\(\$Before\.files\)[\s\S]*?Assert-VeilRecoveryRowsEqual @\(\$Before\.registry\)/);
    assert.match(evidence,/FileMode\]::CreateNew[\s\S]*?Flush\(\$true\)/);
    assert.doesNotMatch(guest + evidence, /Start-Service|Mount-DiskImage|Remove-Item|Set-ItemProperty|CryptUnprotectData/);
    assert.doesNotMatch(registry,/RegCreateKey|RegSetValue|RegDelete|SetValue\(|DeleteSubKey/);
    assert.match(lifetime,/InstalledEnabled => false/);
});


test('VM-only recovery candidate is isolated from ordinary package and activation paths', async () => {
    const project = await readFile('apps/broker/Veil.VolumeBroker/Veil.VolumeBroker.csproj','utf8');
    const gate = await readFile('apps/broker/Veil.VolumeBroker/CefRecoveryVmGate.cs','utf8');
    const lifetime = await readFile('apps/broker/Veil.VolumeBroker/CefRecoveryMaintenanceLifetime.cs','utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs','utf8');
    const program = await readFile('apps/broker/Veil.VolumeBroker/Program.cs','utf8');
    const legacy = await readFile('scripts/broker-service.ps1','utf8');
    const preflight = await readFile('scripts/cef-preflight-package.ps1','utf8');
    const workflow = await readFile('.github/workflows/veil-checks.yml','utf8');
    assert.match(project, /Condition="'\$\(Configuration\)' == 'CefRecoveryVm'">[\s\S]*?VEIL_CEF_RECOVERY_VM[\s\S]*?VEIL CEF Recovery VM Validation Only/);
    assert.match(lifetime, /#if VEIL_CEF_RECOVERY_VM\s*internal static bool InstalledEnabled => CefRecoveryVmGate.Current\(\);\s*#else\s*internal static bool InstalledEnabled => false;/);
    assert.match(gate, /#if VEIL_CEF_RECOVERY_VM[\s\S]*?Volatile.Read\(ref retired\)[\s\S]*?Interlocked.Exchange\(ref retired, 1\)/);
    assert.match(gate, /SystemProductName[\s\S]*?"VirtualBox"[\s\S]*?RequireOffline\(\);[\s\S]*?Environment.ProcessPath[\s\S]*?Assembly.Location/);
    assert.match(gate, /AdminOnlyFile.RequireProtectedExecutable\(marker\)[\s\S]*?FileShare.Read[\s\S]*?Native.RequireCanonicalSingleLinkImage\(approval.SafeFileHandle, marker\)[\s\S]*?approval.Length != 88[\s\S]*?VEILVMR1[\s\S]*?new Guid\(expected.AsSpan\(8, 16\)\) != guest[\s\S]*?FixedTimeEquals\(expected.AsSpan\(24, 32\), SHA256.HashData\(executable\)\)[\s\S]*?FixedTimeEquals\(expected.AsSpan\(56, 32\), SHA256.HashData\(image\)\)[\s\S]*?RequireOffline\(\);/);
    assert.match(gate, /NetworkInterface.GetAllNetworkInterfaces\(\)[\s\S]*?NetworkInterfaceType.Loopback[\s\S]*?OperationalStatus.Down or OperationalStatus.NotPresent/);
    assert.match(broker, /bool Authorized\(\) => admission.Current\(operation, generation, owner\) &&\s*CefRecoveryMaintenanceLifetime.InstalledEnabled/);
    assert.match(program, /#if VEIL_CEF_RECOVERY_VM[\s\S]*?args is not \["--service"\][\s\S]*?CefRecoveryVmGate.RequireEnvironment\(\)[\s\S]*?return 2;[\s\S]*?#endif[\s\S]*?if \(args is \["--cef-recovery-export"/);
    assert.match(common, /function Assert-VeilNotRecoveryVmBroker[\s\S]*?VEIL CEF Recovery VM Validation Only[\s\S]*?throw/);
    assert.match(common, /function Write-VeilPackageManifest[\s\S]*?Assert-VeilNotRecoveryVmBroker \$Root/);
    assert.match(common, /function Read-VeilPackage[\s\S]*?Assert-VeilNotRecoveryVmBroker \$Root/);
    assert.match(legacy, /Assert-VeilNotRecoveryVmBroker \$binRoot[\s\S]*?Assert-Signed \$brokerImage/);
    assert.match(preflight, /VEIL CEF Recovery VM Validation Only[\s\S]*?throw 'Recovery VM-only broker refused/);
    assert.match(workflow, /-c CefRecoveryVm --no-restore[\s\S]*?Expected VM refusal exit 2[\s\S]*?Ordinary package accepted VM candidate/);
});


test('VM-only publication retains old broker and writes instance binding only after revalidation', async () => {
    const guest = await readFile('tests/vm/guest-cef-recovery-vm-publication.ps1','utf8');
    const helper = await readFile('tests/vm/cef-recovery-vm-publication.ps1','utf8');
    const legacy = await readFile('scripts/broker-service.ps1','utf8');
    assert.match(guest,/SupportsShouldProcess[\s\S]*?IndependentlyVerifiedManifestSha256[\s\S]*?ExpectedGuest[\s\S]*?ExpectedMachine/);
    assert.match(guest,/guest\.uuid -ne \$ExpectedGuest -or \$machine -ne \$ExpectedMachine[\s\S]*?NetworkInterfaceType -ne 'Loopback'[\s\S]*?State -ne 'Stopped'[\s\S]*?StartMode -ne 'Disabled'[\s\S]*?Get-DiskImage -ImagePath \$image\)\.Attached/);
    assert.match(guest,/Global\\VEIL.PackageMaintenance[\s\S]*?AbandonedMutexException[\s\S]*?Read-VeilPackage \$bin[\s\S]*?ShouldProcess[\s\S]*?New-VeilRestrictedDirectory \$stage[\s\S]*?Publish-VeilRecoveryVmCandidate/);
    assert.match(helper,/Independently supplied manifest digest mismatch[\s\S]*?SignerInfos.Count -ne 1[\s\S]*?CheckSignature\(\$false\)[\s\S]*?VM candidate file binding mismatch[\s\S]*?Assert-VeilSignedImage/);
    assert.match(helper,/VEILVMR1[\s\S]*?Machine.ToByteArray\(\)[\s\S]*?bytes.Length -ne 88/);
    assert.match(helper,/FileMode\]::CreateNew[\s\S]*?Flush\(\$true\)[\s\S]*?readback mismatch/);
    assert.match(helper,/01-intent.json[\s\S]*?Directory\]::Move\(\$Broker,\$Original\)[\s\S]*?Directory\]::Move\(\$Stage,\$Broker\)[\s\S]*?VerifyStage \$Broker[\s\S]*?02-candidate-verified.json[\s\S]*?WriteRecord \$Marker \$binding/);
    assert.doesNotMatch(guest+helper,/Start-Service|Set-Service|Mount-DiskImage|Remove-Item|File\]::Delete|RegDelete/);
    assert.match(common,/function Assert-VeilNoRecoveryVmPublication[\s\S]*?VEIL.recovery-vm-staging[\s\S]*?VEIL.recovery-vm-original-broker[\s\S]*?library-recovery-vm-publication[\s\S]*?cef-recovery-vm-validation.sha256/);
    assert.match(maintenance,/Assert-VeilNoRecoveryVmPublication[\s\S]*?if \(\$RecoverInterruptedUpdate\)/);
    assert.match(legacy,/Assert-VeilNoRecoveryVmPublication[\s\S]*?\$existing = Get-CimInstance/);
});


test('recovery VM build and signing are distinct and independently pinned', async () => {
    const build = await readFile('tests/vm/build-cef-recovery-vm-candidate.ps1','utf8');
    const sign = await readFile('tests/vm/guest-cef-recovery-vm-sign.ps1','utf8');
    const helper = await readFile('tests/vm/cef-recovery-vm-packaging.ps1','utf8');
    assert.match(build,/git -C \$repo rev-parse HEAD[\s\S]*?git -C \$repo status --porcelain[\s\S]*?dotnet restore \$project --locked-mode[\s\S]*?dotnet publish \$project -c CefRecoveryVm --no-restore --self-contained false/);
    assert.match(build,/Assert-Source[\s\S]*?VEIL CEF Recovery VM Validation Only[\s\S]*?Get-VeilRecoveryVmManifestBytes \$payload \$Commit -Unsigned[\s\S]*?FileMode\]::CreateNew[\s\S]*?Flush\(\$true\)/);
    assert.doesNotMatch(build,/Set-AuthenticodeSignature|New-SelfSignedCertificate|Start-Service|RunAsAdministrator/);
    assert.match(sign,/ConfirmDisposableOfflineVm[\s\S]*?guest\.uuid -ne \$ExpectedGuest -or \$machine -ne \$ExpectedMachine[\s\S]*?OperationalStatus -notin @\('Down','NotPresent'\)/);
    assert.match(sign,/CN=VEIL VM disposable test signing[\s\S]*?TotalDays -gt 4[\s\S]*?1\.3\.6\.1\.5\.5\.7\.3\.3[\s\S]*?@\('Root','TrustedPublisher'\)/);
    assert.match(sign,/Get-VeilRecoveryVmUnsigned \$source \$Commit \$IndependentlyVerifiedUnsignedSha256[\s\S]*?ShouldProcess[\s\S]*?New-VeilRecoveryVmSignedCandidate[\s\S]*?Set-AuthenticodeSignature[\s\S]*?New-VeilRecoveryVmCms[\s\S]*?Get-VeilRecoveryVmCandidate/);
    assert.doesNotMatch(sign+helper,/Import-Certificate|New-SelfSignedCertificate|Export-PfxCertificate|Start-Service|Set-Service|Mount-DiskImage|Remove-Item/);
    assert.match(helper,/ComputeHash\(\$actual\)[\s\S]*?Unsigned manifest digest mismatch[\s\S]*?Get-VeilRecoveryVmManifestBytes \$Root \$Commit -Unsigned -Restricted/);
    assert.match(helper,/Get-VeilRecoveryVmUnsigned \$Destination[\s\S]*?File\]::Move[\s\S]*?SignImage[\s\S]*?Non-image candidate file changed during signing[\s\S]*?WriteRecord \(Join-Path \$Destination 'candidate.json'\)[\s\S]*?VerifyCandidate/);
    assert.match(helper,/SignedCms\]::new\([\s\S]*?\$true\)[\s\S]*?ComputeSignature/);
});


test('recovery VM service trial observes identity without sending a maintenance operation', async () => {
    const client = await readFile('apps/broker/Veil.VolumeBroker/CefRecoveryMaintenanceClient.cs','utf8');
    const program = await readFile('apps/broker/Veil.VolumeBroker/Program.cs','utf8');
    const guest = await readFile('tests/vm/guest-cef-recovery-vm-service-trial.ps1','utf8');
    const helper = await readFile('tests/vm/cef-recovery-vm-service-trial.ps1','utf8');
    const probe = client.split('internal static int ProbeInstalledServer()')[1].split('#endif')[0];
    assert.match(probe,/Administrator[\s\S]*?Connect\(CefRecoveryMaintenanceTransport.PipeName\)[\s\S]*?CefRecoveryMaintenanceServerLease.Open\(pipe\)[\s\S]*?server.RequireCurrent\(\)/);
    assert.doesNotMatch(probe,/WriteAsync|ExchangeAsync|ExecuteInstalledAsync|ReadAsync/);
    assert.match(program,/#if VEIL_CEF_RECOVERY_VM[\s\S]*?CefRecoveryVmGate.RequireEnvironment\(\)[\s\S]*?ProbeInstalledServer\(\)[\s\S]*?#endif/);
    assert.match(guest,/guest\.uuid -ne \$ExpectedGuest -or \$machine -ne \$ExpectedMachine[\s\S]*?OperationalStatus -notin @\('Down','NotPresent'\)/);
    assert.match(guest,/Read-ExactService[\s\S]*?LocalSystem[\s\S]*?Get-DiskImage -ImagePath \$image\)\.Attached/);
    assert.match(guest,/Get-VeilRecoveryVmCandidate \$broker[\s\S]*?New-VeilRecoveryVmBinding[\s\S]*?Length -ne 88/);
    assert.match(guest,/Global\\VEIL.PackageMaintenance[\s\S]*?ShouldProcess[\s\S]*?Set-Service -Name \$serviceName -StartupType Manual[\s\S]*?Wait-State Running[\s\S]*?--cef-recovery-probe-server --confirm-maintenance[\s\S]*?Set-Service -Name \$serviceName -StartupType Disabled[\s\S]*?Wait-State Stopped/);
    assert.match(helper,/01-intent.json[\s\S]*?SetManual[\s\S]*?Start[\s\S]*?ObserveRunning[\s\S]*?Probe[\s\S]*?pidBefore -ne \$pidAfter[\s\S]*?requestSent=\$false[\s\S]*?finally[\s\S]*?try \{ & \$Disable \}[\s\S]*?finally \{ & \$Stop \}[\s\S]*?RequireIdle[\s\S]*?03-stopped-verified.json/);
    assert.doesNotMatch(guest+helper,/Mount-DiskImage|Dismount-DiskImage|Stop-Process|--cef-recovery-finalize|--cef-recovery-export/);
});


test('owner VM packaging binds complete runtime inventory and only plans a single client pin', async () => {
    const build = await readFile('tests/vm/build-cef-recovery-owner-vm-candidate.ps1','utf8');
    const sign = await readFile('tests/vm/guest-cef-recovery-owner-vm-sign.ps1','utf8');
    const helper = await readFile('tests/vm/cef-recovery-owner-vm-packaging.ps1','utf8');
    assert.match(build,/git -C \$repo rev-parse HEAD[\s\S]*?git -C \$repo status --porcelain[\s\S]*?dotnet restore \$project --locked-mode[\s\S]*?dotnet publish \$project -c CefRecoveryOwnerVm/);
    assert.match(build,/Get-VeilOwnerVmPayload \$build[\s\S]*?Copy-VeilOwnerVmPayload[\s\S]*?Get-VeilOwnerVmManifest \$payload \$Commit -Unsigned/);
    assert.match(helper,/Get-VeilTreeFiles \$Root -Restricted:\$Restricted -WithRelativePath[\s\S]*?Assert-VeilRelativeFile[\s\S]*?Unexpected owner runtime file/);
    assert.match(helper,/Array\]::Sort\(\$names,\[StringComparer\]::Ordinal\)[\s\S]*?VEIL-CEF-RECOVERY-OWNER-UNSIGNED-1/);
    assert.match(helper,/ComputeHash\(\$bytes\)[\s\S]*?Owner manifest digest mismatch[\s\S]*?Owner inventory mismatch/);
    assert.match(helper,/CheckSignature\(\$false\)[\s\S]*?Assert-VeilSignedImage[\s\S]*?VEIL CEF Recovery Owner VM Only/);
    assert.match(helper,/Copied owner inventory mismatch[\s\S]*?WriteRecord \$sidecar[\s\S]*?SignImage[\s\S]*?Non-image owner payload changed[\s\S]*?VerifyCandidate/);
    assert.match(sign,/ExpectedGuest[\s\S]*?ExpectedMachine[\s\S]*?CN=VEIL VM disposable test signing[\s\S]*?New-VeilOwnerVmSignedCandidate[\s\S]*?Set-AuthenticodeSignature[\s\S]*?Get-VeilOwnerVmCandidate/);
    const plan = helper.slice(helper.indexOf('function New-VeilOwnerVmClientPinPlan'));
    assert.match(plan,/clientImages\).Count -ne 1[\s\S]*?clientSha256 -ine \$OldPin[\s\S]*?candidateSha256=\$image\[0\].sha256/);
    assert.doesNotMatch(plan,/File\]::|Set-Content|clientSha256\s*=/);
    assert.doesNotMatch(sign+helper,/Start-Service|Set-Service|Mount-DiskImage|Import-Certificate|New-SelfSignedCertificate/);
});


test('VM owner publication preserves original desktop and exact registration and gates incomplete startup', async () => {
    const helper = await readFile('tests/vm/cef-recovery-owner-vm-publication.ps1','utf8');
    const guest = await readFile('tests/vm/guest-cef-recovery-owner-vm-publication.ps1','utf8');
    const gate = await readFile('apps/broker/Veil.VolumeBroker/CefRecoveryVmGate.cs','utf8');
    assert.doesNotMatch(helper,/\$matches\b/i);
    assert.match(helper,/Registration digest mismatch[\s\S]*?pinMatches.Count -ne 1[\s\S]*?text.Substring\(0,\$group.Index\)[\s\S]*?Replacement pin mismatch/);
    assert.match(helper,/broker.previous.json[\s\S]*?broker.next.json[\s\S]*?01-intent.json[\s\S]*?Directory\]::Move\(\$Desktop,\$Original\)[\s\S]*?Directory\]::Move\(\$Stage,\$Desktop\)[\s\S]*?installedPlan.candidateSha256[\s\S]*?Read-VeilOwnerVmRegistration \$Config \$OldDigest[\s\S]*?File\]::Replace\(\$pending,\$Config,[\s\S]*?Read-VeilOwnerVmRegistration \$Config \$nextDigest[\s\S]*?02-completed.json[\s\S]*?VEILVMO1[\s\S]*?03-binding.bin/);
    assert.match(guest,/ExpectedGuest[\s\S]*?ExpectedMachine[\s\S]*?State -ne 'Stopped'[\s\S]*?StartMode -ne 'Disabled'|ExpectedGuest[\s\S]*?ExpectedMachine[\s\S]*?State -ne 'Stopped'/);
    assert.match(guest,/Read-OriginalDesktopManifest[\s\S]*?CheckSignature\(\$false\)[\s\S]*?Original desktop inventory count mismatch[\s\S]*?Assert-VeilSignedImage/);
    assert.match(guest,/Global\\VEIL.PackageMaintenance[\s\S]*?AbandonedMutexException[\s\S]*?Assert-BrokerCandidate[\s\S]*?ShouldProcess[\s\S]*?Publish-VeilOwnerVmDesktop/);
    assert.doesNotMatch(guest+helper,/Start-Service|Set-Service|Mount-DiskImage|Remove-Item|RegDelete/);
    assert.match(gate,/RequireOwnerPublication\(\);[\s\S]*?if \(!staged && !retained && !recorded\) return;[\s\S]*?if \(staged \|\| !retained \|\| !recorded\)[\s\S]*?03-binding.bin[\s\S]*?record.Length != 72[\s\S]*?VEILVMO1[\s\S]*?SHA256.HashData\(registration\)[\s\S]*?SHA256.HashData\(apphost\)/);
    assert.match(common,/function Assert-VeilNoRecoveryVmPublication[\s\S]*?VEIL.recovery-vm-owner-staging[\s\S]*?VEIL.recovery-vm-original-desktop[\s\S]*?library-recovery-vm-owner-publication/);
});


test('VM owner lifecycle observation never dispatches recovery or fabricates authority', async () => {
    const guest = await readFile('tests/vm/guest-cef-recovery-owner-vm-trial.ps1','utf8');
    const helper = await readFile('tests/vm/cef-recovery-owner-vm-trial.ps1','utf8');
    assert.match(guest,/Get-VeilOwnerVmCandidate[\s\S]*?broker.previous.json[\s\S]*?New-VeilOwnerVmRegistrationBytes[\s\S]*?Read-VeilOwnerVmRegistration \$config \$digest[\s\S]*?VEILVMO1/);
    assert.match(guest,/registeredSid.Equals\(\$adminSid\)[\s\S]*?--cef-recovery-hold-owner --confirm-disposable-vm[\s\S]*?\$owner.Handle[\s\S]*?GetOwnerSid[\s\S]*?Elapsed.TotalSeconds -lt 600[\s\S]*?Get-DiskImage[\s\S]*?\$owner.ExitCode -ne 0[\s\S]*?Assert-Detached/);
    assert.match(guest,/Global\\VEIL.PackageMaintenance[\s\S]*?ShouldProcess[\s\S]*?Set-Service -Name \$serviceName -StartupType Manual[\s\S]*?Set-Service -Name \$serviceName -StartupType Disabled[\s\S]*?Wait-State Stopped/);
    assert.match(helper,/01-intent.json[\s\S]*?ObserveOwner \$brokerId[\s\S]*?Owner lifecycle observation incomplete[\s\S]*?independentAuthorityProof=\$false[\s\S]*?try \{ & \$Disable \}[\s\S]*?finally \{ & \$Stop \}[\s\S]*?RequireIdle[\s\S]*?03-stopped-verified.json/);
    assert.doesNotMatch(guest+helper,/Start-Process|Stop-Process|\.Kill\(|Mount-DiskImage|Dismount-DiskImage|--cef-recovery-finalize|--cef-recovery-export/);
});


test('VM broker owner evidence is observational, create-only and bound to retained process identity', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs','utf8');
    const evidence = await readFile('apps/broker/Veil.VolumeBroker/CefRecoveryVmOwnerEvidence.cs','utf8');
    const guest = await readFile('tests/vm/guest-cef-recovery-owner-vm-trial.ps1','utf8');
    const helper = await readFile('tests/vm/cef-recovery-owner-vm-trial.ps1','utf8');
    assert.match(broker,/case BrokerCommand.AuthenticatedOwner:[\s\S]*?SameLiveProcess\(liveHandle, pipeClient\)[\s\S]*?code = "NotAuthenticatedOwner";\s*#if VEIL_CEF_RECOVERY_VM\s*else if \(authenticatedGeneration is not null && backend is WindowsBitLockerBackend vmBackend\)\s*CefRecoveryVmOwnerEvidence.Observe\(client, vmBackend.ObserveTrialDiskNumber\);\s*#endif/);
    assert.match(evidence,/#if VEIL_CEF_RECOVERY_VM[\s\S]*?RequireEnvironment\(\)[\s\S]*?identity.IsSystem[\s\S]*?RequireProtectedExecutable\(intentPath\)[\s\S]*?RequireCanonicalSingleLinkImage\(intent.SafeFileHandle, intentPath\)/);
    assert.match(evidence,/SHA256.HashData\(bytes\)[\s\S]*?ownerCreatedFileTime = owner.CreatedFileTime[\s\S]*?FileMode.CreateNew[\s\S]*?Flush\(flushToDisk: true\)[\s\S]*?SequenceEqual\(observed\)/);
    assert.match(guest,/\$serviceProcess.Handle[\s\S]*?\$brokerCreated = [^\n]*ToFileTimeUtc\(\)[\s\S]*?\$ownerCreated = [^\n]*ToFileTimeUtc\(\)[\s\S]*?Assert-VeilRecoveryOwnerVmEvidence \$receipt \$intentDigest \$BrokerId \$brokerCreated \$owner.Id \$ownerCreated \$ownerSession/);
    assert.match(helper,/brokerEvidenceSha256[\s\S]*?brokerAuthorityCorrelated=\$true[\s\S]*?independentAuthorityProof=\$false/);
    assert.match(helper,/function Assert-VeilRecoveryOwnerVmEvidence[\s\S]*?intentSha256 -cne \$IntentSha256[\s\S]*?brokerCreatedFileTime -ne \$BrokerCreated[\s\S]*?ownerCreatedFileTime -ne \$OwnerCreated[\s\S]*?ownerSessionId -ne \$OwnerSession/);
    assert.doesNotMatch(evidence,/FileMode\.(Create\b|Truncate|Append)|NamedPipe|Unlock\(|Lock\(|Detach\(|owner.UserSid|owner.ImagePath/);
});


test('offline owner review checks exact evidence chain and never authorizes recovery', async () => {
    const guest = await readFile('tests/vm/guest-cef-recovery-owner-vm-trial.ps1','utf8');
    const review = await readFile('tests/vm/cef-recovery-owner-vm-review.ps1','utf8');
    const entry = await readFile('tests/vm/review-cef-recovery-owner-vm-trial.ps1','utf8');
    assert.match(guest,/brokerCreatedFileTime=\$brokerCreated;ownerCreatedFileTime=\$ownerCreated;ownerSessionId=\$ownerSession/);
    assert.match(guest,/\$name -eq '03-stopped-verified.json'[\s\S]*?ownerObservationSha256[\s\S]*?Write-VeilRecoveryVmRecord/);
    assert.match(entry,/IndependentlyVerifiedFinalSha256[\s\S]*?Test-VeilOwnerReviewBundle/);
    assert.match(review,/FileMode\]::Open,[\s\S]*?FileAccess\]::Read,[\s\S]*?Get-VeilOwnerReviewDigest \$bytes/);
    assert.match(review,/Unexpected owner review inventory[\s\S]*?Independent final digest mismatch[\s\S]*?Trial context mismatch[\s\S]*?ownerObservationSha256 -cne \$observed.sha256[\s\S]*?brokerEvidenceSha256 -cne \$receipt.sha256[\s\S]*?Assert-VeilRecoveryOwnerVmEvidence[\s\S]*?Review evidence changed during collection/);
    assert.match(review,/consistent=\$true;finalSha256=\$final.sha256;independentAuthorityProof=\$false;[\s\S]*?recoveryTest='NOT RUN';startupEnabled=\$false/);
    assert.doesNotMatch(review+entry,/Set-Service|Start-Service|Stop-Service|Start-Process|WriteAllBytes|FileMode\]::Create|Set-Content|Remove-Item|--cef-recovery-finalize|--cef-recovery-export/);
});


test('VM enrollment detached observation is read-only and not enrollment authority', async () => {
    const entry = await readFile('apps/broker/Veil.VolumeBroker/Program.cs','utf8');
    const preflight = await readFile('apps/broker/Veil.VolumeBroker/CefRecoveryVmEnrollmentPreflight.cs','utf8');
    const approval = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryEnrollmentApproval.cs','utf8');
    assert.match(entry,/#if VEIL_CEF_RECOVERY_VM[\s\S]*?args is not \["--cef-enrollment-check-detached", "--confirm-disposable-vm"\][\s\S]*?CefRecoveryVmGate.RequireEnvironment\(\)[\s\S]*?return CefRecoveryVmEnrollmentPreflight.Run\(\);\s*#endif/);
    assert.match(preflight,/#if VEIL_CEF_RECOVERY_VM[\s\S]*?CefRecoveryVmGate.RequireEnvironment\(\)[\s\S]*?identity.IsSystem[\s\S]*?WindowsBuiltInRole.Administrator[\s\S]*?Global\\VEIL.PackageMaintenance[\s\S]*?WaitOne\(0\)[\s\S]*?Open\(BrokerConfig.DefaultPath\)[\s\S]*?BrokerConfig.Load\(BrokerConfig.DefaultPath, development: false\)/);
    assert.match(preflight,/backend.Status\(\).Attached[\s\S]*?File.GetAttributes\(claimPath\)[\s\S]*?CefLibraryRegistrationLease.Parse[\s\S]*?RequireReview\(approved, reviewed, store, registered\)[\s\S]*?RequireDetached\(\);\s*using var image = Open\(config.ImagePath\)[\s\S]*?SHA256.HashData\(image\)[\s\S]*?RequireDetachedImage\(approved, reviewed, store, registered, digest\)[\s\S]*?RequireDetached\(\)/);
    assert.match(preflight,/new FileStream\(path, FileMode.Open, FileAccess.Read, FileShare.Read\)[\s\S]*?Native.RequireCanonicalSingleLinkImage/);
    assert.match(approval,/RequireDetachedImage\([\s\S]*?RequireReview\(approval, review, store, registration\)[\s\S]*?FixedTimeEquals\(review.Slice\(56, 32\), observedDigest\)/);
    assert.doesNotMatch(preflight,/FileMode.Create|File.Write|\.Attach\(|\.Unlock\(|\.Detach\(|ClaimInstalled\(|EnrollRegisteredLibraryAsync\(|EnrollLibraryExplicitly\(|BrokerService.Run\(/);
});


test('VM-only native image identity samples guard attach and unlock without enrollment authority', async () => {
    const native = await readFile('apps/broker/Veil.VolumeBroker/Native.cs','utf8');
    const backend = await readFile('apps/broker/Veil.VolumeBroker/Backends.cs','utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefLibraryEnrollmentApprovalTests.cs','utf8');
    assert.match(native,/#if VEIL_CEF_RECOVERY_VM \|\| VEIL_CEF_PROFILE_ACCESS_TEST[\s\S]*?RegisteredImageIdentity\(uint VolumeSerial, ulong FileIndex\)[\s\S]*?readAttributes = 0x80, shareReadWrite = 3[\s\S]*?RequireCanonicalSingleLinkImage\(handle, path\)[\s\S]*?GetFileInformationByHandle[\s\S]*?info.IndexHigh[\s\S]*?info.VolumeSerial/);
    assert.match(backend,/#if VEIL_CEF_RECOVERY_VM[\s\S]*?RequireAttachedImage\(\)[\s\S]*?RequireRegisteredImageIdentity\(config.ImagePath, expected\)[\s\S]*?catch \{ RetireAttachment\(\); throw; \}/);
    assert.match(backend,/#if VEIL_CEF_RECOVERY_VM\s*RetireAttachment\(\);[\s\S]*?using var pin = Native.OpenRegisteredImageIdentity\(config.ImagePath\)[\s\S]*?ObserveRegisteredImageIdentity\(pin, config.ImagePath\)[\s\S]*?Native.AttachRegisteredImage\(config.ImagePath, config.UserSid\)[\s\S]*?ObserveRegisteredImageIdentity\(pin, config.ImagePath\) != expected[\s\S]*?RequireRegisteredImageIdentity\(config.ImagePath, expected\)[\s\S]*?attachedImage = expected;\s*attachedDevice = device;\s*#else\s*Native.AttachRegisteredImage\(config.ImagePath, config.UserSid\);\s*#endif/);
    assert.match(backend,/public void Detach\(\)\s*\{\s*#if VEIL_CEF_RECOVERY_VM\s*RetireAttachment\(\);\s*#endif[\s\S]*?Dismount-DiskImage/);
    assert.match(backend,/public bool Unlock\(ReadOnlySpan<char> secret\)\s*\{\s*#if VEIL_CEF_RECOVERY_VM\s*_ = RequireAttachedImage\(\);[\s\S]*?string result = Run[\s\S]*?#if VEIL_CEF_RECOVERY_VM\s*_ = RequireAttachedImage\(\);\s*#endif\s*return result.Trim\(\) == "0";/);
    assert.doesNotMatch(backend,/EnrollRegisteredLibraryAsync|ClaimInstalled\(|EnrollLibraryExplicitly\(/);
    assert.match(fixture,/CheckRegisteredImageIdentity\(\)[\s\S]*?File.WriteAllText\(image, "changed synthetic bytes"\)[\s\S]*?File.Move\(replacement, image\)[\s\S]*?Reject\(\(\) => Native.RequireRegisteredImageIdentity\(image, expected\)\)/);
});


test('VM attach rechecks reviewed detached bytes under the native image identity pin', async () => {
    const backend = await readFile('apps/broker/Veil.VolumeBroker/Backends.cs','utf8');
    const preflight = await readFile('apps/broker/Veil.VolumeBroker/CefRecoveryVmEnrollmentPreflight.cs','utf8');
    const approval = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryEnrollmentApproval.cs','utf8');
    assert.match(backend,/using var pin = Native.OpenRegisteredImageIdentity\(config.ImagePath\)[\s\S]*?var expected = Native.ObserveRegisteredImageIdentity\(pin, config.ImagePath\);\s*CefRecoveryVmEnrollmentPreflight.CheckBeforeAttach\(config, this, expected\);\s*if \(Native.ObserveRegisteredImageIdentity\(pin, config.ImagePath\) != expected\)[\s\S]*?Native.AttachRegisteredImage\(config.ImagePath, config.UserSid\)/);
    assert.match(preflight,/if \(Exists\("library-enrollment.claim"\)\) return;[\s\S]*?if \(!approvalPresent && !reviewPresent\) return;\s*if \(!approvalPresent \|\| !reviewPresent\)[\s\S]*?Incomplete enrollment review publication[\s\S]*?JsonSerializer.Serialize\(installed\) != System.Text.Json.JsonSerializer.Serialize\(config\)[\s\S]*?ObserveDetached\(config, backend, configFile, configBytes, expected\)/);
    assert.match(preflight,/ObserveRegisteredImageIdentity\(image.SafeFileHandle, config.ImagePath\)[\s\S]*?observedIdentity != expected[\s\S]*?HashDetachedForAttach\(image, TimeSpan.FromSeconds\(10\)\)[\s\S]*?RequireDetachedImage\(approved, reviewed, store, registered, digest\)/);
    assert.match(approval,/HashDetachedForAttach\(Stream image, TimeSpan budget\)[\s\S]*?Stopwatch.GetElapsedTime\(started\) >= budget[\s\S]*?while \(total < length\)[\s\S]*?CheckBudget\(\);\s*int count = image.Read[\s\S]*?CheckBudget\(\);[\s\S]*?image.ReadByte\(\) != -1[\s\S]*?CheckBudget\(\);\s*return hash.GetHashAndReset\(\)/);
    assert.doesNotMatch(preflight,/ClaimInstalled\(|EnrollRegisteredLibraryAsync\(|EnrollLibraryExplicitly\(/);
});


test('VM attachment binds native physical device and WMI disk number without suppressing cleanup state', async () => {
    const native = await readFile('apps/broker/Veil.VolumeBroker/Native.cs','utf8');
    const backend = await readFile('apps/broker/Veil.VolumeBroker/Backends.cs','utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefLibraryEnrollmentApprovalTests.cs','utf8');
    assert.match(native,/const uint getInfo = 0x00080000;[\s\S]*?OpenVirtualDisk\(ref storage, path, attachReadWrite \| getInfo,[\s\S]*?AttachVirtualDisk\(disk, descriptor,[\s\S]*?GetVirtualDiskPhysicalPath\(disk, ref size, device\)[\s\S]*?ParsePhysicalDiskNumber\(observed\)/);
    assert.match(native,/RequirePhysicalDiskMatch\(string expected, string\? observed, uint\? diskNumber\)[\s\S]*?ParsePhysicalDiskNumber\(observed\) != expectedNumber \|\| diskNumber != expectedNumber/);
    assert.match(backend,/private void RetireAttachment\(\)\s*\{\s*attachedImage = null;\s*attachedDevice = null;/);
    assert.match(backend,/public BackendStatus Status\(\)\s*\{\s*#if VEIL_CEF_RECOVERY_VM\s*try \{ return ReadStatus\(\); \}\s*catch \{ RetireAttachment\(\); throw; \}/);
    assert.match(backend,/Native.RequirePhysicalDiskMatch\(attachedDevice!, device, diskNumber\);\s*if \(!string.Equals\(guid, config.VolumeGuid, StringComparison.OrdinalIgnoreCase\)\)/);
    assert.match(backend,/devicePath = \$image.DevicePath; diskNumber = \$diskNumber;[\s\S]*?Native.RequirePhysicalDiskMatch\(attachedDevice!, device, diskNumber\)[\s\S]*?RetireAttachment\(\);\s*deviceBound = false;[\s\S]*?autoUnlockDisabled && deviceBound, Number\("lock"\) == 0, protector,\s*deviceBound && root.TryGetProperty\("readyToUnlock"/);
    assert.match(backend,/string device = Native.AttachRegisteredImage\(config.ImagePath, config.UserSid\);[\s\S]*?attachedDevice = device;/);
    assert.match(backend,/string deviceGuard = \$\$"""[\s\S]*?\$images.Count -ne 1[\s\S]*?\$images\[0\].DevicePath -ine[\s\S]*?\$disks.Count -ne 1[\s\S]*?\$disks\[0\].Number -ne[\s\S]*?\$paths.Count -ne 1[\s\S]*?{{deviceGuard}}[\s\S]*?UnlockWithPassphrase/);
    assert.match(fixture,/CheckMountedDeviceBinding\(\)[\s\S]*?Native.RequirePhysicalDiskMatch\(expected, expected, null\)/);
});


test('VM owner trial correlates broker device sample with independent live storage observation', async () => {
    const backend = await readFile('apps/broker/Veil.VolumeBroker/Backends.cs','utf8');
    const evidence = await readFile('apps/broker/Veil.VolumeBroker/CefRecoveryVmOwnerEvidence.cs','utf8');
    const guest = await readFile('tests/vm/guest-cef-recovery-owner-vm-trial.ps1','utf8');
    const helper = await readFile('tests/vm/cef-recovery-owner-vm-trial.ps1','utf8');
    const review = await readFile('tests/vm/cef-recovery-owner-vm-review.ps1','utf8');
    assert.match(backend,/internal uint ObserveTrialDiskNumber\(\)[\s\S]*?_ = RequireAttachedImage\(\);[\s\S]*?return Native.ParsePhysicalDiskNumber\(attachedDevice\);/);
    assert.match(evidence,/kind = "VEIL-CEF-VM-OWNER-OBSERVATION-2"[\s\S]*?diskNumber = observeDiskNumber\(\),[\s\S]*?FileMode.CreateNew/);
    assert.match(guest,/\$images = @\(Get-DiskImage -ImagePath \$image\)[\s\S]*?\$disks = @\(\$images\[0\] \| Get-Disk\)[\s\S]*?Get-VeilOwnerTrialDiskNumber \$images\[0\] \$disks \$paths \$registered.volumeGuid[\s\S]*?Test-Path -LiteralPath \$receiptPath -PathType Leaf[\s\S]*?\$diskNumber = \$sample[\s\S]*?Assert-VeilRecoveryOwnerVmEvidence \$receipt \$intentDigest \$BrokerId \$brokerCreated \$owner.Id \$ownerCreated \$ownerSession \$diskNumber/);
    assert.match(helper,/\$observation.diskNumber -isnot \[int\][\s\S]*?diskNumber=\$observation.diskNumber[\s\S]*?VEIL-CEF-VM-OWNER-OBSERVATION-2[\s\S]*?\$Record.diskNumber -ne \$DiskNumber/);
    assert.match(review,/Assert-VeilRecoveryOwnerVmEvidence \$receipt.record \$intent.sha256 \$o.brokerPid \$o.brokerCreatedFileTime \$o.ownerPid \$o.ownerCreatedFileTime \$o.ownerSessionId \$o.diskNumber/);
});


test('VM candidate pair workflow packages exact unsigned source without activation', async () => {
    const workflow = await readFile('.github/workflows/cef-recovery-vm-candidates.yml','utf8');
    const build = await readFile('tests/vm/build-cef-recovery-vm-pair.ps1','utf8');
    assert.match(workflow,/permissions:\s*contents: read[\s\S]*?head.repo.full_name == github.repository[\s\S]*?ref: \$\{\{ github.event.pull_request.head.sha \|\| github.sha \}\}[\s\S]*?persist-credentials: false/);
    assert.match(workflow,/build-cef-recovery-vm-pair.ps1 -Commit \$env:CANDIDATE_COMMIT[\s\S]*?broker\/unsigned\/[\s\S]*?owner\/unsigned\/[\s\S]*?build-observation.json/);
    assert.match(build,/rev-parse HEAD[\s\S]*?head -cne \$Commit[\s\S]*?status --porcelain[\s\S]*?build-cef-recovery-vm-candidate.ps1[\s\S]*?build-cef-recovery-owner-vm-candidate.ps1/);
    assert.match(build,/Get-VeilRecoveryVmManifestBytes \$brokerPayload \$Commit -Unsigned[\s\S]*?Get-VeilOwnerVmManifest \$ownerPayload \$Commit -Unsigned[\s\S]*?brokerUnsignedManifestSha256[\s\S]*?ownerUnsignedManifestSha256[\s\S]*?signed = \$false[\s\S]*?independentReview = \$false[\s\S]*?installed = \$false[\s\S]*?recoveryTest = 'NOT RUN'[\s\S]*?startupEnabled = \$false[\s\S]*?FileMode\]::CreateNew/);
    assert.doesNotMatch(workflow+build,/pull_request_target|secrets\.|Set-AuthenticodeSignature|Start-Service|Mount-DiskImage|New-SelfSignedCertificate|--cef-recovery-hold-owner/);
});
