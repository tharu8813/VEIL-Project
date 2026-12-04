// SPDX-License-Identifier: MPL-2.0
// Static contract checks; Windows volume identity and filesystem race behavior
// require the existing isolated VM suite.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const gate = await readFile('apps/desktop/ProfileGate.cs', 'utf8');
const startup = await readFile('apps/desktop/Program.cs', 'utf8');

test('missing profile verifies nearest existing parent with the requested protection before creation', () => {
    const prepare = gate.slice(gate.indexOf('internal static ProfileLocation Prepare('),
        gate.indexOf('internal static ProfileLocation Verify('));
    assert.match(prepare, /while \(existing is not null && !existing\.Exists\) existing = existing\.Parent;/);
    assert.match(prepare, /if \(existing is null\)\s+throw new ProfileLocationException/);
    assert.match(prepare, /Verify\(existing\.FullName, broker, requireProtected\);\s+Directory\.CreateDirectory\(requested\);/);
    assert.match(prepare, /return Verify\(requested, broker, requireProtected\);/);
    assert.doesNotMatch(prepare, /UnmanagedDevelopmentVolume|Verify\([^;]*,\s*false\)/);
    assert.equal([...prepare.matchAll(/Directory\.CreateDirectory\(/g)].length, 1);
});

test('protected verification requires the registered encrypted unlocked volume', () => {
    assert.match(gate, /status is \{ FullyEncrypted: true, ProtectionOn: true, Unlocked: true, ProtectorPresent: true \}/);
    assert.match(gate, /string\.Equals\(status\.VolumeGuid, volume, StringComparison\.OrdinalIgnoreCase\)/);
    assert.match(gate, /if \(requireProtected && !verified\)\s+throw new ProfileLocationException/);
    assert.match(startup, /requireProtected = true;[\s\S]*?ProfileGate\.Prepare\(root, volume, requireProtected\);[\s\S]*?new FileStream\(Path\.Combine\(root, "profile\.lock"\)/);
});

test('ambiguous backend unlock retains a crash watcher; relock confirms volume state', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    assert.match(broker, /try \{ authenticated = backend\.Unlock\(request\.SecretSpan\); \}\s*catch\s*\{[\s\S]*?Watch\(client\.ProcessId, ownerHandle\);\s*throw;/);
    assert.match(broker, /var ownership = new object\(\);\s*unlockOwner = ownership;/);
    assert.match(broker, /if \(!ReferenceEquals\(unlockOwner, ownership\)\) return;/);
    const watch = broker.slice(broker.indexOf('private void Watch('));
    assert.match(watch, /Unexpected volume during crash relock/);
    assert.match(watch, /if \(result == LockResult\.Locked\)\s*\{\s*status = backend\.Status\(\);[\s\S]*?status\.Unlocked[\s\S]*?status\.VolumeGuid/);
});

test('profile descendants are checked before profile lock and engine setup', () => {
    const check = gate.slice(gate.indexOf('internal static void RejectRedirectedChildren('), gate.indexOf('private static string FinalPath('));
    assert.match(check, /parent\.Attributes\.HasFlag\(FileAttributes\.ReparsePoint\)/);
    assert.match(check, /foreach \(var entry in parent\.EnumerateFileSystemInfos\(\)\)[\s\S]*?entry\.Attributes\.HasFlag\(FileAttributes\.ReparsePoint\)[\s\S]*?throw new ProfileLocationException[\s\S]*?pending\.Push\(child\)/);
    assert.match(startup, /ProfileGate\.Prepare\(root, volume, requireProtected\);\s*ProfileGate\.RejectRedirectedChildren\(root\);\s*using var profileLock/);
    assert.match(startup, /ProfileGate\.Prepare\(expected, volume, requireProtected\);\s*ProfileGate\.RejectRedirectedChildren\(expected\);[\s\S]*?CoreWebView2Environment\.CreateAsync/);
});
test('scratch cleanup cannot bypass protected session disposal', () => {
    assert.match(startup, /try\s*\{\s*if \(scratch is not null\)\s*\{\s*try \{ ProfileScratch\.Clear\(scratch\); \}\s*catch \(Exception error\) when \(error is IOException or UnauthorizedAccessException\) \{ \}\s*\}\s*\}\s*finally\s*\{\s*try \{ protectedSession\?\.Dispose\(\); \}\s*finally\s*\{\s*try \{ notifications\?\.Dispose\(\); \}\s*finally \{ activation\?\.Dispose\(\); \}\s*\}/);
});

test('protected launch lease covers the entire session, including cleanup', async () => {
    const activation = await readFile('apps/desktop/BrowserActivation.cs', 'utf8');
    assert.match(activation, /Utf8\.GetBytes\(sid \+ ":" \+ process\.SessionId\)/);
    assert.match(activation, /string userKey = Convert\.ToHexString\(SHA256\.HashData\(Utf8\.GetBytes\(sid\)\)\);/);
    assert.match(activation, /new Mutex\(false, @"Global\\VEIL\.ProtectedLaunch\." \+ userKey\)/);
    assert.match(activation, /mutex\.WaitOne\(0\)/);
    const stop = activation.slice(activation.indexOf('internal void StopListening()'), activation.indexOf('public void Dispose()'));
    assert.match(stop, /stop\.Cancel\(\)/);
    assert.doesNotMatch(stop, /ReleaseMutex|mutex\.Dispose/);
    assert.match(startup, /activation = !smoke && File\.Exists\(BrokerClientConfig\.ProductPath\) \? new BrowserActivation\(\) : null;[\s\S]*?if \(activation is \{ Primary: false \}\)[\s\S]*?return 1;[\s\S]*?ProtectedProfileSession\.TryOpen/);
    assert.doesNotMatch(startup, /using var activation/);
    const cleanup = startup.slice(startup.indexOf('activation?.StopListening();'));
    assert.match(cleanup, /activation\?\.StopListening\(\);[\s\S]*?ProfileScratch\.Clear\(scratch\)[\s\S]*?protectedSession\?\.Dispose\(\)[\s\S]*?finally \{ activation\?\.Dispose\(\); \}/);
});

test('runtime protection attestation requires explicitly disabled automatic unlock', async () => {
    const backend = await readFile('apps/broker/Veil.VolumeBroker/Backends.cs', 'utf8');
    assert.match(backend, /\$autoUnlockDisabled = \$false\s*try \{[\s\S]*?Invoke-CimMethod -MethodName IsAutoUnlockEnabled[\s\S]*?\$automatic\.ReturnValue -eq 0[\s\S]*?\$automatic\.IsAutoUnlockEnabled -is \[bool\] -and -not \$automatic\.IsAutoUnlockEnabled[\s\S]*?catch \{ \$autoUnlockDisabled = \$false \}/);
    assert.match(backend, /autoUnlockDisabled = \$autoUnlockDisabled/);
    assert.match(backend, /root\.TryGetProperty\("autoUnlockDisabled", out var automatic\) &&\s*automatic\.ValueKind == JsonValueKind\.True/);
    assert.match(backend, /Number\("protection"\) == 1 && autoUnlockDisabled && deviceBound, Number\("lock"\) == 0/);
});


test('broker verifies the registered BitLocker numerical recovery password protector', async () => {
    const backend = await readFile('apps/broker/Veil.VolumeBroker/Backends.cs', 'utf8');
    assert.match(backend, /\$numeric = \$v \| Invoke-CimMethod -MethodName GetKeyProtectors -Arguments @\{ KeyProtectorType = \[uint32\]3 \}/);
    assert.match(backend, /numeric\.EnumerateArray\(\)\.Any\(id => SameProtector\(id, recovery\)\)/);
});

test('future CEF protected profile preflight is read-only and refuses unverified volume', async () => {
    const layout = await readFile('apps/desktop/Engine/CefProfileLayout.cs', 'utf8');
    const preflight = await readFile('apps/desktop/Engine/CefProtectedProfilePreflight.cs', 'utf8');
    const native = await readFile('apps/cef-smoke/wpf.cc', 'utf8');
    const session = await readFile('apps/desktop/BrowserSession.cs', 'utf8');
    assert.match(layout, /!Path\.IsPathFullyQualified\(productRoot\)/);
    assert.match(layout, /EngineRoot = Path\.Combine\(ProductRoot, "cef"\);/);
    for (const [property, dir] of [['Cache','cache'], ['Scratch','temp'], ['Logs','logs']])
        assert.match(layout, new RegExp(property + ' = Path\\.Combine\\(EngineRoot, "' + dir + '"\\);'));
    assert.match(preflight, /ProfileGate\.RejectElevated\(\);[\s\S]*?ProfileGate\.Verify\(layout\.ProductRoot, broker, requireProtected: true\)/);
    assert.match(preflight, /FileAttributes\.Directory[\s\S]*?FileAttributes\.ReparsePoint[\s\S]*?ProfileGate\.Verify\(path, broker, requireProtected: true\);\s*RequireSameVolume\(initial, location\);/);
    assert.match(preflight, /ProfileGate\.RejectRedirectedChildren\(layout\.EngineRoot\)/);
    assert.match(preflight, /RequireSameVolume\(initial, ProfileGate\.Verify\(layout\.ProductRoot, broker, requireProtected: true\)\);/);
    assert.match(preflight, /!expected\.Protected \|\| !actual\.Protected \|\|[\s\S]*?expected\.VolumeGuid, actual\.VolumeGuid/);
    assert.match(preflight, /try \{ return File\.GetAttributes\(path\); \}\s*catch \(FileNotFoundException\) \{ return null; \}\s*catch \(DirectoryNotFoundException\) \{ return null; \}/);
    assert.doesNotMatch(preflight, /Directory\.CreateDirectory|ProfileGate\.Prepare|requireProtected:\s*false|UnmanagedDevelopmentVolume|SetEnvironmentVariable|Process\.Start/);
    assert.match(native, /if \(!CefInitialize\([\s\S]*?const int result = RunManagedWindow\(\);/);
    assert.match(session, /EngineHost \{ get; \} = new WebView2BrowserEngine\(\);/);
    assert.doesNotMatch(startup, /CefProtectedProfilePreflight|CefDevelopmentEngine/);
});


test('CEF protected preparation verifies every fixed child before and after creation without fallback or launch', async () => {
    const layout = await readFile('apps/desktop/Engine/CefProfileLayout.cs', 'utf8');
    const prepare = await readFile('apps/desktop/Engine/CefProtectedProfilePreparation.cs', 'utf8');
    assert.match(layout, /PreparationSteps =>\s*\[\(ProductRoot, EngineRoot\), \(EngineRoot, Cache\), \(EngineRoot, Scratch\), \(EngineRoot, Logs\)\];/);
    assert.match(prepare, /ProfileGate\.RejectElevated\(\);\s*RequireAuthorization\(stillAuthorized\);[\s\S]*?var initial = ProfileGate\.Verify\(layout\.ProductRoot, broker, requireProtected: true\);/);
    assert.match(prepare, /CefProtectedProfilePreflight\.Inspect\(layout\.ProductRoot, broker\);\s*foreach \(var \(parent, child\) in layout\.PreparationSteps\)/);
    assert.match(prepare, /foreach \(var \(parent, child\) in layout\.PreparationSteps\)\s*\{\s*RequireAuthorization\(stillAuthorized\);\s*CefProtectedProfilePreflight\.RequireSameVolume\(initial,\s*ProfileGate\.Verify\(layout\.ProductRoot, broker, requireProtected: true\)\);\s*CefProtectedProfilePreflight\.RequireSameVolume\(initial,\s*ProfileGate\.Verify\(parent, broker, requireProtected: true\)\);[\s\S]*?var prepared = ProfileGate\.Prepare\(child, broker, requireProtected: true\);\s*CefProtectedProfilePreflight\.RequireSameVolume\(initial, prepared\);\s*ProfileGate\.RejectRedirectedChildren\(child\);\s*RequireAuthorization\(stillAuthorized\);/);
    assert.match(prepare, /CefProtectedProfilePreflight\.Inspect\(layout\.ProductRoot, broker\);\s*foreach \(string path in layout\.Directories\)\s*CefProtectedProfilePreflight\.RequireSameVolume\(initial,\s*ProfileGate\.Verify\(path, broker, requireProtected: true\)\);\s*RequireAuthorization\(stillAuthorized\);/);
    assert.match(prepare, /if \(!stillAuthorized\(\)\)\s*throw new ProfileLocationException/);
    assert.equal((prepare.match(/ProfileGate\.Prepare\(/g) ?? []).length, 1);
    assert.doesNotMatch(prepare, /requireProtected:\s*false|UnmanagedDevelopmentVolume|Directory\.CreateDirectory|Directory\.Delete|File\.Delete|SetEnvironmentVariable|Process\.Start|CefInitialize\(/);
    assert.doesNotMatch(startup, /CefProtectedProfilePreparation/);
});

test('CEF preparation lease is bound to a fresh authenticated registered volume and owns its exclusive lock', async () => {
    const session = await readFile('apps/desktop/ProtectedProfileSession.cs', 'utf8');
    const broker = await readFile('apps/desktop/BrokerClient.cs', 'utf8');
    assert.match(broker, /RegisteredProductProfilePath =>\s*!config\.Development && config\.RequireWindowsService/);
    assert.match(session, /if \(broker\.Unlock\(secret\)\)[\s\S]*?FullyEncrypted: true, ProtectionOn: true, Unlocked: true, ProtectorPresent: true[\s\S]*?authenticatedVolumeGuid = state\.VolumeGuid;/);
    assert.match(session, /Environment\.CurrentManagedThreadId != ownerThread \|\|\s*disposed \|\| notifications\.LockRequested \|\| authenticatedVolumeGuid is null/);
    assert.match(session, /ProfileGate\.Verify\(root, broker, requireProtected: true\);[\s\S]*?location\.VolumeGuid, authenticatedVolumeGuid, StringComparison\.OrdinalIgnoreCase/);
    assert.match(session, /session\.RequireCefPreparationAuthority\(root\);\s*ProfileGate\.RejectRedirectedChildren\(root\);\s*session\.RequireCefPreparationAuthority\(root\);\s*var handle = new FileStream\(Path\.Combine\(root, "profile\.lock"\), FileMode\.OpenOrCreate,\s*FileAccess\.ReadWrite, FileShare\.None\);\s*try\s*\{\s*session\.RequireCefPreparationAuthority\(root\);/);
    assert.match(session, /private CefPreparationLease\(/);
    assert.match(session, /released \|\|\s*handle\.SafeFileHandle\.IsClosed \|\| handle\.SafeFileHandle\.IsInvalid\)\s*return false;\s*session\.RequireCefPreparationAuthority\(ProductRoot\);/);
    assert.match(session, /released = true;\s*handle\.Dispose\(\);/);
    assert.match(session, /disposed = true;\s*authenticatedVolumeGuid = null;/);
    assert.doesNotMatch(startup, /AcquireCefPreparationLease|CefPreparationLease/);
});


test('integrated CEF child environment is prepared only through the live owning lease', async () => {
    const session = await readFile('apps/desktop/ProtectedProfileSession.cs', 'utf8');
    const plan = session.slice(session.indexOf('internal IReadOnlyDictionary<string, string?> PrepareChildEnvironment()'),
        session.indexOf('public void Dispose()', session.indexOf('internal IReadOnlyDictionary<string, string?> PrepareChildEnvironment()')));
    assert.match(plan, /PrepareChildEnvironment\(\)\s*\{\s*RequireCurrentPreparation\(\);\s*var layout = CefProtectedProfilePreparation\.Prepare\(ProductRoot,\s*session\.broker, StillAuthorized\);\s*RequireCurrentPreparation\(\);/);
    assert.match(plan, /foreach \(System\.Collections\.DictionaryEntry entry in Environment\.GetEnvironmentVariables\(\)\)[\s\S]*?var plan = CefChildEnvironmentPlan\.Build\(layout, inherited\);\s*RequireCurrentPreparation\(\);\s*return plan;/);
    assert.match(plan, /if \(!StillAuthorized\(\)\)\s*throw new ProfileLocationException/);
    assert.doesNotMatch(plan, /Process\.Start|SetEnvironmentVariable|CefInitialize|UnmanagedDevelopmentVolume|Directory\.Delete|File\.Delete/);
    assert.doesNotMatch(startup, /PrepareChildEnvironment|AcquireCefPreparationLease/);
});

test('broker authenticated-owner snapshot is live, read-only and granted only after verified unlock', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const native = await readFile('apps/broker/Veil.VolumeBroker/Native.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const client = await readFile('apps/desktop/BrokerClient.cs', 'utf8');
    const owner = broker.slice(broker.indexOf('case BrokerCommand.AuthenticatedOwner:'), broker.indexOf('case BrokerCommand.Attach'));
    assert.match(owner, /!Registered\(status\) \|\| !status\.Unlocked \|\| !status\.FullyEncrypted/);
    assert.match(owner, /!status\.ProtectionOn \|\| !status\.ProtectorPresent/);
    assert.match(owner, /unlockOwner is null \|\| authenticatedOwner != client/);
    assert.match(owner, /authenticatedOwnerHandle is not \{ \} liveHandle \|\| !Native\.SameLiveProcess\(liveHandle, pipeClient\)/);
    assert.doesNotMatch(owner, /backend\.(Attach|Unlock|Lock|Detach)\(/);
    assert.match(broker, /if \(!Registered\(status\) \|\| !status\.Unlocked \|\| !status\.FullyEncrypted \|\|[\s\S]*?authenticatedOwner = client;/);
    assert.match(broker, /private void Watch\(int pid, SafeProcessHandle handle\)\s*\{\s*ClearAuthenticatedOwner\(\);/);
    assert.match(broker, /if \(!ReferenceEquals\(unlockOwner, ownership\)\) return;\s*ClearAuthenticatedOwner\(\);/);
    assert.match(native, /WaitForSingleObject\(handle, 0\) == 0x102/);
    assert.match(protocol, /\(parsed == BrokerCommand\.Unlock\) != \(secret is not null\)/);
    assert.match(client, /QueryAuthenticatedOwner\(\) => QueryVolume\("AuthenticatedOwner"\)/);
});


test('CEF preparation rechecks the live broker owner around path validation and never falls back to Status alone', async () => {
    const session = await readFile('apps/desktop/ProtectedProfileSession.cs', 'utf8');
    const authority = session.slice(session.indexOf('private void RequireCefPreparationAuthority('),
        session.indexOf('// Owns the exclusive file handle.'));
    assert.match(authority, /RequireBrokerOwner\(\);\s*var location = ProfileGate\.Verify\(root, broker, requireProtected: true\);\s*if \(!string\.Equals\(location\.VolumeGuid, authenticatedVolumeGuid, StringComparison\.OrdinalIgnoreCase\)\)\s*throw new ProfileLocationException[\s\S]*?RequireBrokerOwner\(\);\s*if \(disposed \|\| notifications\.LockRequested\)/);
    assert.equal((authority.match(/RequireBrokerOwner\(\);/g) ?? []).length, 2);
    assert.match(authority, /var owner = broker\.QueryAuthenticatedOwner\(\);\s*if \(owner is not \{ FullyEncrypted: true, ProtectionOn: true, Unlocked: true, ProtectorPresent: true \} \|\|\s*!string\.Equals\(owner\.VolumeGuid, authenticatedVolumeGuid, StringComparison\.OrdinalIgnoreCase\)\)\s*throw new ProfileLocationException/);
    assert.doesNotMatch(authority, /catch\s*\(|QueryRegisteredVolume\(|requireProtected:\s*false/);
    assert.doesNotMatch(startup, /QueryAuthenticatedOwner|PrepareChildEnvironment/);
});


test('broker process generation binds the crash watcher without exposing general child commands', async () => {
    const native = await readFile('apps/broker/Veil.VolumeBroker/Native.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(native, /GetProcessTimes\(process, out long created, out _, out _, out _\)[\s\S]*?new ClientIdentity\([\s\S]*?, created\)/);
    assert.match(native, /OpenForWait\(ClientIdentity client, SafeProcessHandle observed\)[\s\S]*?SameLiveProcess\(observed, process\) && ObserveProcess\(process\) == client/);
    assert.match(broker, /var ownerHandle = Native\.OpenForWait\(client, pipeClient\);\s*if \(ownerHandle\.IsInvalid\)/);
    assert.doesNotMatch(protocol, /CefChildAdmission|GrantChild/);
});


test('future CEF executable checks use a retained file handle and do not extend broker permissions', async () => {
    const pin = await readFile('apps/broker/Veil.VolumeBroker/CefPinnedImage.cs', 'utf8');
    const native = await readFile('apps/broker/Veil.VolumeBroker/Native.cs', 'utf8');
    const admin = await readFile('apps/shared/AdminOnlyFile.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    assert.match(pin, /!Native\.MatchesLiveProcessImage\(process, child\)/);
    assert.match(pin, /AdminOnlyFile\.RequireProtectedExecutable\(registeredPath\);\s*var image = new FileStream\(registeredPath, FileMode\.Open, FileAccess\.Read, FileShare\.Read\)/);
    assert.match(pin, /Native\.RequireCanonicalSingleLinkImage\(image\.SafeFileHandle, registeredPath\);\s*if \(!digest\.Matches\(image\) \|\| !Native\.IsSigned\(registeredPath\)\)/);
    assert.match(pin, /if \(!Native\.MatchesLiveProcessImage\(process, child\)\)[\s\S]*?return image;\s*\}\s*catch\s*\{\s*image\.Dispose\(\);\s*throw;/);
    assert.match(native, /GetProcessId\(process\) != \(uint\)expected\.ProcessId[\s\S]*?created != expected\.CreatedFileTime/);
    assert.match(native, /GetFinalPathNameByHandleW\(file, resolved,[\s\S]*?info\.Links != 1/);
    assert.match(admin, /Require\(file\.GetAccessControl\(\), "executable"\);\s*Require\(file\.Directory!\.GetAccessControl\(\), "executable directory"\);/);
    // The disconnected broker-internal diagnostic registration now performs
    // the same pin check. Ordinary IPC and admission paths must not gain it.
    const start = broker.indexOf('private CefDiagnosticActivationOutcome TryRegisterDiagnosticSession(');
    const end = broker.indexOf('private void ClearAuthenticatedOwner()', start);
    assert.ok(start >= 0 && end > start);
    const registration = broker.slice(start, end);
    assert.match(registration, /config\.Development \|\| config\.CefChildImage is not \{ \} image \|\|\s*config\.CefChildSha256 is not \{ \} digest/);
    assert.match(registration, /using var verified = CefPinnedImage\.OpenVerified\(root, rootHandle, image, new CefImageDigest\(digest\)\);\s*registration\.RequireCurrent\(\);/);
    assert.doesNotMatch(broker.slice(0, start) + broker.slice(end), /CefPinnedImage|CefImageDigest/);
    assert.equal((broker.match(/TryRegisterDiagnosticSession\s*\(/g) ?? []).length, 1);
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.doesNotMatch(protocol, /TryRegisterDiagnosticSession|CefDiagnosticSession|CefPinnedImage|CefImageDigest/);
});


test('CEF launch nomination retains a duplicated live handle without treating parent PID as authorization', async () => {
    const native = await readFile('apps/broker/Veil.VolumeBroker/Native.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const binding = native.slice(native.indexOf('internal static (SafeProcessHandle Handle, ClientIdentity Identity) DuplicateNominatedChild'),
        native.indexOf('// Match the process generation'));
    assert.match(binding, /ObserveProcess\(originalOwner\) != owner/);
    assert.match(binding, /ObserveProcess\(source\) != owner \|\|\s*!SameLiveProcess\(originalOwner, source\) \|\|\s*!DuplicateHandle\(source, nominatedHandle,/);
    assert.match(binding, /QueryLimitedInformation \| Synchronize, false, 0/);
    assert.match(binding, /!HasReportedParent\(identity\.ProcessId, owner\.ProcessId\)/);
    assert.match(binding, /ObserveProcess\(originalOwner\) != owner \|\| ObserveProcess\(child\) != identity/);
    assert.match(binding, /return \(child, identity\);\s*\}\s*catch\s*\{\s*child\.Dispose\(\);/);
    assert.doesNotMatch(broker, /DuplicateNominatedChild/); // Only the scoped preflight helper calls it.
    assert.doesNotMatch(protocol, /NominatedChild|GrantChild|RedeemChild/);
});


test('CEF preflight command is owner-only, separately pinned and never grants child pipe rights', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const config = await readFile('apps/broker/Veil.VolumeBroker/BrokerConfig.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const preflight = await readFile('apps/broker/Veil.VolumeBroker/CefChildPreflight.cs', 'utf8');
    const command = broker.slice(broker.indexOf('case BrokerCommand.CheckCefChild:'), broker.indexOf('case BrokerCommand.StageCefChild:'));
    assert.match(command, /authenticatedOwner != client[\s\S]*?code = "NotAuthenticatedOwner";[\s\S]*?config\.Development[\s\S]*?code = "CefUnavailable";[\s\S]*?CefChildPreflight\.Check/);
    assert.match(command, /status = backend\.Status\(\);[\s\S]*?!Native\.IsRunning\(preflightOwner\)/);
    assert.doesNotMatch(command, /backend\.(Attach|Unlock|Lock|Detach)\(|CefChildAdmission|GrantChild|RedeemChild/);
    const rejectStart = broker.indexOf('private string? Reject(');
    const redeemStart = broker.indexOf('private byte[] RedeemCefChild(');
    assert.ok(rejectStart >= 0 && redeemStart > rejectStart, 'ordinary client rejection boundary missing');
    const reject = broker.slice(rejectStart, redeemStart);
    assert.match(reject, /config\.ClientImages\.Any\(/);
    assert.match(reject, /Native\.IsSigned\(client\.ImagePath\)/);
    assert.match(reject, /Native\.MatchesSha256\(client\.ImagePath, config\.ClientSha256!/);
    assert.doesNotMatch(reject, /CefChildImage|CefChildSha256|CheckCefChild/);
    assert.match(config, /if \(CefChildImage is not null \|\| CefChildSha256 is not null\)[\s\S]*?if \(development \|\|/);
    assert.match(protocol, /\(parsed is BrokerCommand\.CheckCefChild or BrokerCommand\.StageCefChild or BrokerCommand\.ConfirmCefPreflight\) != childHandle\.HasValue/);
    assert.match(preflight, /using var child = binding\.Handle;\s*using var image = CefPinnedImage\.OpenVerified/);
    assert.match(preflight, /Native\.ObserveProcess\(ownerHandle\) != owner \|\|\s*Native\.ObserveProcess\(child\) != binding\.Identity/);
});


test('CEF staged child is bounded to one pending slot and retired on lock and timeout', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const preflight = await readFile('apps/broker/Veil.VolumeBroker/CefChildPreflight.cs', 'utf8');
    const pending = await readFile('apps/broker/Veil.VolumeBroker/CefPendingChild.cs', 'utf8');
    const stage = broker.slice(broker.indexOf('case BrokerCommand.StageCefChild:'), broker.indexOf('case BrokerCommand.Attach'));
    assert.match(stage, /authenticatedOwner != client[\s\S]*?config\.Development[\s\S]*?if \(pendingCefChild is not null \|\| completedPreflight is not null\)[\s\S]*?CefChildPreflight\.Stage/);
    assert.match(stage, /pendingCefChild = candidate;\s*_ = MonitorPendingCefChildAsync\(candidate, generation\);/);
    assert.match(stage, /if \(!ReferenceEquals\(pendingCefChild, candidate\)\)\s*\{\s*try \{ StopPendingChild\(candidate\); \}\s*finally \{ candidate\.Dispose\(\); \}/);
    assert.match(broker, /request\.Command is BrokerCommand\.Lock or BrokerCommand\.Detach\)\s*ClearAuthenticatedOwner\(\)/);
    assert.match(broker, /private void ClearAuthenticatedOwner\(\)\s*\{[\s\S]*?authenticatedOwner = null;\s*authenticatedOwnerHandle = null;\s*CefOwnerRevocationCleanup.Run\(diagnosticSession\.Retire, RevokePendingCefChild,\s*RetryDiagnosticSession,/);
    const clearOwner = broker.slice(broker.indexOf('private void ClearAuthenticatedOwner()'), broker.indexOf('private void RevokePendingCefChild()'));
    assert.doesNotMatch(clearOwner, /unlockOwner\s*=/);
    const secure = broker.slice(broker.indexOf('internal async Task SecureVolumeAsync()'), broker.indexOf('private async Task ServeAsync'));
    assert.match(secure, /ClearAuthenticatedOwner\(\);[\s\S]*?var status = backend\.Status\(\)/);
    assert.match(broker, /if \(ReferenceEquals\(pendingCefChild, expected\)\) RevokePendingCefChild\(\)/);
    assert.match(preflight, /var pending = new CefPendingChild\(new CefChildAdmission[\s\S]*?return pending;/);
    assert.match(pending, /admission\.Revoke\(\);\s*try \{ runtime\?\.Dispose\(\); \}\s*finally\s*\{\s*try \{ image\?\.Dispose\(\); \}\s*finally\s*\{\s*try \{ job\?\.Dispose\(\); \}\s*finally \{ process\?\.Dispose\(\); \}/);
    assert.doesNotMatch(stage, /TryRedeem\(/);
});


test('CEF redemption has a dedicated route and never reaches ordinary broker commands', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const pending = await readFile('apps/broker/Veil.VolumeBroker/CefPendingChild.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const preflight = await readFile('apps/broker/Veil.VolumeBroker/CefChildPreflight.cs', 'utf8');
    const redeem = broker.slice(broker.indexOf('private byte[] RedeemCefChild('), broker.indexOf('private async Task<byte[]> Execute'));
    assert.match(broker, /bool redemptionCandidate = reason == "image" && !config\.Development/);
    assert.match(broker, /if \(redemptionCandidate\)\s*response = request\.Command == BrokerCommand\.RedeemCefChild\s*\? RedeemCefChild\(request, client, pipeClient\) : Protocol\.Error\("ClientRejected"\);\s*else if \(request\.Command == BrokerCommand\.RedeemCefChild\)\s*response = Protocol\.Error\("ClientRejected"\);\s*else\s*response = await Execute/);
    assert.match(redeem, /!pending\.MatchesChild\(client\)[\s\S]*?pendingCefChild = null;\s*using \(pending\)/);
    assert.match(redeem, /!CandidateAuthorityCurrent\(generation\) \|\|\s*!CefChildPreflight\.VerifyRedemption[\s\S]*?!CandidateAuthorityCurrent\(generation\)[\s\S]*?!pending\.TryRedeem/);
    const refresh = broker.slice(broker.indexOf('private bool RefreshAuthenticatedOwner('), broker.indexOf('private bool CandidateAuthorityCurrent('));
    const current = broker.slice(broker.indexOf('private bool CandidateAuthorityCurrent('), broker.indexOf('private async Task MonitorCompletedPreflightAsync('));
    assert.match(refresh, /state\.Attached && state\.Unlocked && state\.FullyEncrypted &&\s*state\.ProtectionOn && state\.ProtectorPresent &&\s*string\.Equals\(state\.VolumeGuid, config\.VolumeGuid, StringComparison\.OrdinalIgnoreCase\)/);
    assert.match(refresh, /Native\.IsRunning\(owner\) &&\s*Native\.ObserveProcess\(owner\) == expected/);
    assert.match(refresh, /authority\.Observe\(authenticatedOwner, unlockOwner, verified, protectedVolume\)[\s\S]*?ClearAuthenticatedOwner\(\);\s*return false;/);
    assert.match(current, /!ReferenceEquals\(unlockOwner, generation\) \|\| authenticatedGeneration is null[\s\S]*?RefreshAuthenticatedOwner\(backend\.Status\(\)\)/);
    assert.match(current, /catch \(Exception error\)[\s\S]*?ClearAuthenticatedOwner\(\);\s*throw;/);
    assert.doesNotMatch(redeem, /backend\.(Attach|Unlock|Lock|Detach)\(|Protocol\.Ok\(/);
    assert.match(preflight, /using var rechecked = CefPinnedImage\.OpenVerified\(child, process,/);
    assert.match(pending, /!disposed && admission\.TryRedeem/);
    assert.match(protocol, /new \{ ok = true, cefChildVerified = true \}/);
    assert.doesNotMatch(startup, /RedeemCefChild|cefChildVerified/);
});


test('native CEF receipt helper does not authorize smoke startup', async () => {
    const header = await readFile('apps/cef-smoke/broker_verification.h', 'utf8');
    const impl = await readFile('apps/cef-smoke/broker_verification.cc', 'utf8');
    const smoke = await readFile('apps/cef-smoke/smoke.cc', 'utf8');
    const wpf = await readFile('apps/cef-smoke/wpf.cc', 'utf8');
    assert.match(header, /return reply == kVerifiedReply/);
    assert.match(impl, /GetNamedPipeServerProcessId[\s\S]*?ServicePid\(\) == expected/);
    assert.match(impl, /CancelIoEx\(pipe, &operation\)/);
    assert.match(impl, /return is_reply\(reply\) && SameServer/);
    assert.doesNotMatch(impl, /GetEnvironmentVariable|CefInitialize/);
    assert.doesNotMatch(smoke + wpf, /RequestChildVerification|broker_verification\.h/);
});


test('native development hosts refuse product configuration before any CEF execution', async () => {
    const paths = await readFile('apps/cef-smoke/protected_paths.h', 'utf8');
    for (const file of ['smoke.cc', 'wpf.cc']) {
        const host = await readFile('apps/cef-smoke/' + file, 'utf8');
        assert.match(host, /int RunWinMain\([\s\S]*?if \(veil_cef::HasProductEnvironment\(\)\) return 28;\s*if \(!sandbox_info\) return 10;\s*CefMainArgs args\(instance\);\s*const int subprocess = CefExecuteProcess/);
        assert.doesNotMatch(host, /RequestChildVerification/);
    }
    assert.match(paths, /for \(const auto& path : \{supplied\.root, supplied\.cache, supplied\.scratch, supplied\.log\}\)\s*if \(!DriveAbsolute\(path\)\)/);
    assert.match(paths, /a\.find\(L'\\0'\) != std::wstring::npos \|\| b\.find\(L'\\0'\) != std::wstring::npos/);
});


test('native bootstrap preflight verifies environment and paths before a single receipt and rechecks afterward', async () => {
    const header = await readFile('apps/cef-smoke/protected_bootstrap.h', 'utf8');
    const impl = await readFile('apps/cef-smoke/protected_bootstrap.cc', 'utf8');
    assert.match(header, /!read_environment\(before\) \|\| !CheckEnvironment\(before\)[\s\S]*?!VerifyPaths\(registration\.product_root, registration\.volume_guid, before\.paths\)[\s\S]*?!receipt\(registration\.volume_id\)[\s\S]*?!read_environment\(after\) \|\| !CheckEnvironment\(after\)[\s\S]*?!VerifyPaths\(registration\.product_root, registration\.volume_guid, after\.paths\)/);
    assert.equal((header.match(/receipt\(registration\.volume_id\)/g) ?? []).length, 1);
    assert.match(impl, /CheckBootstrap\(registration, RequestChildVerification, ReadBootstrapEnvironment\)/);
    assert.match(impl, /!Absent\(L"CHROME_LOG_FILE"\)/);
    for (const file of ['smoke.cc', 'wpf.cc']) {
        const host = await readFile('apps/cef-smoke/' + file, 'utf8');
        assert.doesNotMatch(host, /VerifyRegisteredBootstrap|CheckBootstrap|protected_bootstrap\.h/);
    }
});


test('native product registration is fixed machine-only read-only and not connected to startup', async () => {
    const registration = await readFile('apps/cef-smoke/bootstrap_registration.cc', 'utf8');
    assert.match(registration, /REG_OPTION_OPEN_LINK,\s*KEY_READ \| KEY_WOW64_64KEY/);
    assert.match(registration, /software\.Open\(HKEY_LOCAL_MACHINE, L"SOFTWARE"\)[\s\S]*?veil\.Open\(software\.get\(\), L"VEIL"\)[\s\S]*?leaf\.Open\(veil\.get\(\), L"CefBootstrap"\)/);
    assert.match(registration, /!TrustedSid\(owner\)[\s\S]*?SE_DACL_PROTECTED[\s\S]*?!present \|\| !acl/);
    assert.match(registration, /ace->Mask & ~static_cast<ACCESS_MASK>\(KEY_READ\)/);
    assert.match(registration, /CompareFileTime\(&before, &after\) != 0/);
    assert.doesNotMatch(registration, /HKEY_CURRENT_USER|RegCreateKey|RegSetValue|GetEnvironmentVariable/);
    for (const file of ['smoke.cc', 'wpf.cc']) {
        const host = await readFile('apps/cef-smoke/' + file, 'utf8');
        assert.doesNotMatch(host, /LoadRegisteredBootstrap|bootstrap_registration\.h/);
    }
});


test('product-named CEF candidate is isolated and does not initialize CEF', async () => {
    const cmake = await readFile('apps/cef-smoke/CMakeLists.txt', 'utf8');
    const product = await readFile('apps/cef-smoke/product_candidate.cc', 'utf8');
    const packageBuild = await readFile('scripts/build-package.ps1', 'utf8');
    const packagePolicy = await readFile('scripts/package-common.ps1', 'utf8');
    assert.match(cmake, /add_library\(veil-cef-product SHARED EXCLUDE_FROM_ALL product_candidate\.cc\s+protected_bootstrap\.cc bootstrap_registration\.cc broker_verification\.cc product_module_policy\.cc\s+protected_initialization_settings\.cc\)/);
    assert.match(cmake, /RUNTIME_OUTPUT_DIRECTORY "\$\{CMAKE_BINARY_DIR\}\/product-candidate"/);
    assert.match(product, /RunProductPreflight\(allowed,\s*veil_cef::LoadRegisteredBootstrap, veil_cef::VerifyRegisteredBootstrap\)/);
    assert.match(product, /sandbox_info != nullptr[\s\S]*?command_line\[0\] == L'\\0'[\s\S]*?IsProcessInJob/);
    const preflight = await readFile('apps/cef-smoke/product_preflight.h', 'utf8');
    assert.match(preflight, /!invocation_allowed[\s\S]*?!load\(before\)[\s\S]*?verify\(before\) != BootstrapCheck::kPreflightVerified[\s\S]*?!load\(after\)[\s\S]*?before\.volume_id != after\.volume_id[\s\S]*?return ProductPreflightExit::kVerifiedButDisabled/);
    assert.equal((preflight.match(/verify\(before\)/g) ?? []).length, 1);
    assert.doesNotMatch(preflight, /CefInitialize\s*\(|CefExecuteProcess\s*\(/);
    assert.doesNotMatch(product, /CefInitialize\s*\(|CefExecuteProcess\s*\(|RequestChildVerification\s*\(/);
    assert.doesNotMatch(packageBuild, /veil-cef-product|BuildProductCandidate/);
    assert.match(packagePolicy, /\(Desktop\|Broker\)\//);
});


test('CEF containment primitive starts suspended and assigns a kill-on-close job before resume', async () => {
    const launch = await readFile('apps/desktop/Engine/CefContainedProcess.cs', 'utf8');
    const startup = await readFile('apps/desktop/Program.cs', 'utf8');
    assert.match(launch, /limits\.Basic\.LimitFlags = 0x00002000/);
    assert.match(launch, /const uint flags = 0x00000004 \| 0x00000400 \| 0x00080000/);
    assert.match(launch, /using var attributes = new JobAttributeList\(job, additionalJobs\)[\s\S]*?CreateProcessW\(image, command, IntPtr\.Zero, IntPtr\.Zero, false, flags[\s\S]*?IsProcessInJob\(process, job/);
    assert.match(launch, /UpdateProcThreadAttribute\(list, 0, new UIntPtr\(0x0002000D\)/);
    assert.doesNotMatch(launch, /AssignProcessToJobObject/);
    assert.match(launch, /!verified\(\) \|\| !IsProcessInJob\(process, job, out bool contained\) \|\| !contained \|\|\s*!HasImageLoadMitigations\(process\) \|\| ResumeThread\(thread\) != 1/);
    assert.doesNotMatch(startup, /CefContainedProcess/);
});


test('desktop stages a contained suspended child only under the existing owner lease', async () => {
    const session = await readFile('apps/desktop/ProtectedProfileSession.cs', 'utf8');
    const client = await readFile('apps/desktop/BrokerClient.cs', 'utf8');
    const startup = await readFile('apps/desktop/Program.cs', 'utf8');
    const stage = session.slice(session.indexOf('internal void StageSuspendedChild'), session.indexOf('private void RequireCurrentPreparation'));
    assert.match(stage, /RequireCurrentPreparation\(\);[\s\S]*?long nominated = child\.NominatedHandle;[\s\S]*?session\.broker\.StageCefChild\(nominated, session\.authenticatedVolumeGuid!\);[\s\S]*?RequireCurrentPreparation\(\);[\s\S]*?child\.NominatedHandle != nominated/);
    assert.match(stage, /catch\s*\{[\s\S]*?child\.Dispose\(\);[\s\S]*?throw;/);
    assert.doesNotMatch(stage, /ResumeAfterVerification|CreateSuspended/);
    assert.match(client, /CefStageWire\.WriteRequest\(writer, config\.VolumeId, handle, command\)/);
    assert.match(client, /if \(command is "StageCefChild" or "ConfirmCefPreflight"\) VerifyServer\(pipe\);/);
    assert.doesNotMatch(startup, /StageSuspendedChild|StageCefChild/);
});


test('broker retains pipe-observed process objects and compares actual handles before CEF staging and redemption', async () => {
    const native = await readFile('apps/broker/Veil.VolumeBroker/Native.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    assert.match(native, /CompareObjectHandles\(first, second\)/);
    assert.match(broker, /using var pipeClient = binding.Handle/);
    assert.match(broker, /if \(!Native.MatchesPipeClient\(pipe, pipeClient, client\)\)/);
    assert.match(broker, /!Native.SameLiveProcess\(stagingOwner, pipeClient\)/);
    assert.match(broker, /!Native.SameLiveProcess\(nominated, pipeClient\)/);
    assert.match(broker, /!Native.SameLiveProcess\(childHandle, pipeClient\)/);
    assert.match(broker, /if \(request.Command is BrokerCommand.Lock or BrokerCommand.Detach\)\s*ClearAuthenticatedOwner\(\);[\s\S]*?var status = backend.Status\(\)/);
});


test('disabled CEF coordinator binds profile and runtime leases before suspended preflight only', async () => {
    const coordinator = await readFile('apps/desktop/Engine/CefDisabledLaunchCoordinator.cs', 'utf8');
    const runner = await readFile('apps/desktop/Engine/CefDisabledPreflight.cs', 'utf8');
    const startup = await readFile('apps/desktop/Program.cs', 'utf8');
    assert.match(coordinator, /using var profile = session.AcquireCefPreparationLease\(\);[\s\S]*?using var runtime = profile.PrepareRegisteredRuntime\(\);[\s\S]*?using var child = CefContainedProcess.CreateSuspended\(runtime.ImagePath, minimal\);[\s\S]*?CefDisabledPreflight.Run\(child, \(\) => profile.StageSuspendedChild\(child\), Current,\s*\(\) => profile.ConfirmCompletedPreflight\(child\)\)/);
    assert.match(runner, /stage\(\);\s*elapsed.Start\(\);\s*child.ResumeAfterVerification\(Current\);[\s\S]*?child.ReadExitCode\(\);[\s\S]*?code != VerifiedButDisabled/);
    assert.match(runner, /finally\s*\{[\s\S]*?child.TerminateAndDrain\(5000\)/);
    assert.doesNotMatch(startup, /CefDisabledLaunchCoordinator|CefDisabledPreflight/);
});


test('disabled preflight requires broker confirmation of the same exited child', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const runner = await readFile('apps/desktop/Engine/CefDisabledPreflight.cs', 'utf8');
    const native = await readFile('apps/broker/Veil.VolumeBroker/Native.cs', 'utf8');
    assert.match(broker, /completedPreflight = receipt;[\s\S]*?return Protocol.CefChildVerified/);
    assert.match(broker, /case BrokerCommand.ConfirmCefPreflight:[\s\S]*?completedPreflight = null;[\s\S]*?MatchesExitedNomination/);
    assert.match(native, /CompareObjectHandles\(child, retained\)[\s\S]*?GetExitCodeProcess\(child, out uint code\) && code == expectedExit/);
    assert.match(runner, /!child.WaitForNaturalJobExit\(250\) \|\| !Current\(\)[\s\S]*?confirm\(\);/);
});


test('disabled candidate requires creation-time image mitigations and restricts post-bootstrap module paths', async () => {
    const launch = await readFile('apps/desktop/Engine/CefContainedProcess.cs', 'utf8');
    const native = await readFile('apps/cef-smoke/product_module_policy.cc', 'utf8');
    const product = await readFile('apps/cef-smoke/product_candidate.cc', 'utf8');
    assert.match(launch, /const long imagePolicy = \(1L << 52\) \| \(1L << 56\) \| \(1L << 60\)/);
    assert.match(launch, /UpdateProcThreadAttribute\(list, 0, new UIntPtr\(0x00020007\)/);
    assert.match(launch, /GetProcessMitigationPolicy\(handle, 10, out uint flags, new UIntPtr\(4u\)\)/);
    assert.match(native, /SetDefaultDllDirectories\(LOAD_LIBRARY_SEARCH_APPLICATION_DIR \|\s*LOAD_LIBRARY_SEARCH_SYSTEM32\)/);
    assert.match(native, /CreateToolhelp32Snapshot\(TH32CS_SNAPMODULE \| TH32CS_SNAPMODULE32/);
    assert.match(product, /RestrictAndObserveLoadedModules\(\)[\s\S]*?RunProductPreflight/);
});


test('native disabled candidate checks image mapping type and backing filenames before and after receipt', async () => {
    const native = await readFile('apps/cef-smoke/product_module_policy.cc', 'utf8');
    const product = await readFile('apps/cef-smoke/product_candidate.cc', 'utf8');
    assert.match(native, /VirtualQuery\(module, &region, sizeof\(region\)\)[\s\S]*?region.Type != MEM_IMAGE/);
    assert.match(native, /GetMappedFileNameW\(GetCurrentProcess\(\), module, mapped, 32768\)/);
    assert.match(native, /GetFinalPathNameByHandleW\(file.get\(\), device, 32768,\s*FILE_NAME_NORMALIZED \| VOLUME_NAME_NT\)/);
    assert.match(native, /!Same\(std::wstring\(mapped, mapped_length\), std::wstring\(device, device_length\)\)/);
    assert.match(native, /ObserveImageBacking\(entry.hModule, module_path, local\)/);
    assert.match(product, /RunProductPreflight\(allowed,[\s\S]*?result == veil_cef::ProductPreflightExit::kVerifiedButDisabled &&\s*!veil_cef::RestrictAndObserveLoadedModules\(\)/);
});


test('broker independently checks the live CEF module snapshot against retained registered runtime files', async () => {
    const preflight = await readFile('apps/broker/Veil.VolumeBroker/CefChildPreflight.cs', 'utf8');
    const native = await readFile('apps/broker/Veil.VolumeBroker/Native.cs', 'utf8');
    const lease = await readFile('apps/desktop/Engine/CefRuntimeFileLease.cs', 'utf8');
    assert.match(preflight, /pending.RuntimeResource is not Veil.Desktop.CefRuntimeRegistrationLease runtime[\s\S]*?Native.SnapshotModulePaths\(process, child\)[\s\S]*?runtime.RequireObservedApplicationModules\(applicationModules\)[\s\S]*?Native.SnapshotModulePaths\(process, child\)[\s\S]*?before.SequenceEqual\(after/);
    assert.match(native, /SnapshotModulePaths[\s\S]*?ObserveProcess\(process\) != expected[\s\S]*?CreateToolhelp32Snapshot\(0x00000008 \| 0x00000010/);
    assert.match(lease, /RequireObservedApplicationModule[\s\S]*?RequireCanonicalSingleLink\(observed.SafeFileHandle, modulePath\)[\s\S]*?original.VolumeSerial != current.VolumeSerial[\s\S]*?original.IndexHigh != current.IndexHigh \|\| original.IndexLow != current.IndexLow/);
});


test('broker hashes runtime before the admission and reuses retained files in redemption', async () => {
    const preflight = await readFile('apps/broker/Veil.VolumeBroker/CefChildPreflight.cs', 'utf8');
    const lease = await readFile('apps/desktop/Engine/CefRuntimeFileLease.cs', 'utf8');
    const verify = preflight.slice(preflight.indexOf('internal static bool VerifyRedemption'), preflight.indexOf('internal static CefPendingChild Stage'));
    const stage = preflight.slice(preflight.indexOf('internal static CefPendingChild Stage'));
    assert.doesNotMatch(verify, /CefRuntimeRegistrationLease.OpenInstalled/);
    assert.match(stage, /OpenInstalled\(serializedBrokerAccess: true\)[\s\S]*?new CefChildAdmission[\s\S]*?termination, image, runtime/);
    assert.match(lease, /!serializedBrokerAccess && Environment.CurrentManagedThreadId != ownerThread/);
    assert.match(lease, /foreach \(string modulePath in modulePaths\) CheckObservedApplicationModule/);
});


test('disabled preflight polls live authority and never confirms forced termination', async () => {
    const runner = await readFile('apps/desktop/Engine/CefDisabledPreflight.cs', 'utf8');
    const process = await readFile('apps/desktop/Engine/CefContainedProcess.cs', 'utf8');
    assert.match(runner, /while \(!child.WaitForExit\(0\)\)[\s\S]*?if \(!Current\(\)\)[\s\S]*?!child.ImageLoadMitigationsActive[\s\S]*?child.WaitForExit\(Math.Min\(250, remaining\)\)/);
    assert.match(process, /ForcedTerminationExit = 35/);
    assert.match(process, /TerminateJobObject\(job, ForcedTerminationExit\)/);
    // Stop at the separate rejected-creation recovery method. A natural
    // exit proof must not invoke any of the forced-cleanup helpers.
    const start = process.indexOf('internal bool WaitForNaturalJobExit');
    const end = process.indexOf('private bool TryDrainRejectedCreation', start);
    assert.ok(start >= 0 && end > start);
    const natural = process.slice(start, end);
    assert.match(natural, /while \(ActiveProcesses\(\) != 0\)[\s\S]*?return WaitForExit\(remaining\);/);
    assert.doesNotMatch(natural, /\b(?:TerminateJobObject|TerminateProcess|TryDrainRejectedCreation|TerminateAndDrain|Dispose)\s*\(/);
    assert.match(runner, /!child.WaitForNaturalJobExit\(250\) \|\| !Current\(\)[\s\S]*?confirm\(\);/);
});


test('broker monitors the exact staged or redeemed disabled candidate and revokes on lost authority', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const native = await readFile('apps/broker/Veil.VolumeBroker/Native.cs', 'utf8');
    const preflight = await readFile('apps/broker/Veil.VolumeBroker/CefChildPreflight.cs', 'utf8');
    assert.match(preflight, /CefRuntimeRegistrationLease.OpenInstalled[\s\S]*?OpenCefTerminationHandle\(binding.Identity, binding.Handle\)[\s\S]*?new CefPendingChild/);
    assert.match(native, /OpenCefTerminationHandle[\s\S]*?!SameLiveProcess\(observed, handle\)[\s\S]*?ObserveProcess\(handle\) != child/);
    assert.match(native, /TerminateProcess\(child, 35\)[\s\S]*?WaitForSingleObject\(child, 2000\) == 0/);
    assert.match(broker, /MonitorPendingCefChildAsync\(CefPendingChild expected, object generation\)[\s\S]*?await serial.WaitAsync\(\)[\s\S]*?!ReferenceEquals\(pendingCefChild, expected\)[\s\S]*?CandidateAuthorityCurrent\(generation\)[\s\S]*?RevokePendingCefChild\(\)/);
    assert.match(broker, /MonitorCompletedPreflightAsync\(CompletedPreflight expected\)[\s\S]*?!ReferenceEquals\(completedPreflight, expected\)[\s\S]*?CandidateAuthorityCurrent\(expected.Generation\)[\s\S]*?RevokeCompletedPreflight\(\)/);
});


test('unconfirmed CEF exit retains the same process handle and blocks new admissions', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const pending = await readFile('apps/broker/Veil.VolumeBroker/CefPendingChild.cs', 'utf8');
    assert.match(pending, /DetachRevokedProcess\(\)[\s\S]*?admission.Revoke\(\);[\s\S]*?process = null;/);
    assert.match(broker, /StopPendingChild\(CefPendingChild pending\)[\s\S]*?pending.DetachRevokedProcess\(\)/);
    assert.match(broker, /StopOrRetain\(CandidateStop candidate\)[\s\S]*?if \(ReleaseCandidate\(candidate\)\) return;\s*RetainForRetry\(candidate\);[\s\S]*?unresolvedCefStops.Add\(candidate\)/);
    assert.match(broker, /private void RetryUnresolvedCefStops\(\)[\s\S]*?if \(!ReleaseCandidate\(candidate\)\) continue;\s*unresolvedCefStops.RemoveAt\(i\)/);
    assert.match(broker, /request.Command is BrokerCommand.Detach or BrokerCommand.Unlock or BrokerCommand.StageCefChild\)\s*return Protocol.Error\("CefExitUnconfirmed"\)/);
    assert.match(broker, /var resources = new CandidateStop\(receipt.Child, receipt.Job, receipt.Image, receipt.Runtime\);\s*if \(confirmed\)[\s\S]*?!ReleaseCandidate\(resources, exitAlreadyConfirmed: true\)[\s\S]*?RetainForRetry\(resources\);\s*code = "CefExitUnconfirmed";[\s\S]*?else StopOrRetain\(resources\)/);
});


test('future broker-owned disabled job is created internally and never accepts client job handles', async () => {
    const job = await readFile('apps/broker/Veil.VolumeBroker/CefBrokerOwnedJob.cs', 'utf8');
    const native = await readFile('apps/broker/Veil.VolumeBroker/Native.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    assert.match(job, /CreateDisabledCandidate\(\) => Create\(1\);/);
    assert.match(job, /#else\s*if \(activeLimit != 1\) throw new ArgumentOutOfRangeException\(nameof\(activeLimit\)\);\s*#endif/);
    assert.match(job, /CreateJobObjectW\(IntPtr.Zero, null\)[\s\S]*?limits.Basic.Flags = 0x00000008 \| 0x00002000;[\s\S]*?limits.Basic.ActiveLimit = activeLimit/);
    assert.match(job, /assignmentIssued = true;[\s\S]*?Native.DuplicateCefJobAssignment\(job, owner, observedOwner\)/);
    assert.match(native, /DuplicateJobHandle\(new IntPtr\(-1\), job, destination, out IntPtr remote, 0x0001 \| 0x0004, false, 0\)/);
    assert.match(job, /!IsProcessInJob\(ownerHandle, job, out bool ownerInside\) \|\| ownerInside[\s\S]*?!IsProcessInJob\(childHandle, job, out bool childInside\) \|\| !childInside[\s\S]*?state.TotalProcesses != 1 \|\| state.ActiveProcesses != 1/);
    assert.match(job, /TerminateJobObject\(job, 35\)[\s\S]*?while \(!HasNoActiveProcesses\(\)\)/);
    assert.doesNotMatch(broker, /IssueAssignmentHandle|DuplicateCefJobAssignment/);
});


test('broker can bind a desktop-contained child without exporting job assignment rights', async () => {
    const job = await readFile('apps/broker/Veil.VolumeBroker/CefBrokerOwnedJob.cs', 'utf8');
    const native = await readFile('apps/broker/Veil.VolumeBroker/Native.cs', 'utf8');
    const integration = await readFile('tests/security/CefContainmentCheck/Program.cs', 'utf8');
    const direct = job.slice(job.indexOf('internal void AssignVerifiedCandidate'), job.indexOf('internal void BindSingleCandidate'));
    assert.match(direct, /Accounting\(\).TotalProcesses != 0[\s\S]*?Native.OpenCefAssignmentHandle\(child, childHandle\)[\s\S]*?AssignProcessToJobObject\(job, assignment\)[\s\S]*?BindSingleCandidate/);
    assert.doesNotMatch(direct, /IssueAssignmentHandle|DuplicateCefJobAssignment/);
    assert.match(native, /OpenCefAssignmentHandle[\s\S]*?0x0100 \| 0x0001[\s\S]*?!SameLiveProcess\(observed, handle\)/);
    assert.match(integration, /CefContainedProcess.CreateSuspended\(image, environment\)[\s\S]*?brokerJob.AssignVerifiedCandidate[\s\S]*?candidate.ResumeAfterVerification[\s\S]*?if \(closeBrokerFirst\) brokerJob.Dispose\(\);\s*else candidate.Dispose\(\);[\s\S]*?observer.WaitForExit/);
});


test('production disabled candidate retains broker job through admission, receipt and failed stop', async () => {
    const preflight = await readFile('apps/broker/Veil.VolumeBroker/CefChildPreflight.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    assert.match(preflight, /job = CefBrokerOwnedJob.CreateDisabledCandidate\(\);\s*job.AssignVerifiedCandidate\(owner, ownerHandle, binding.Identity, termination\);[\s\S]*?termination, image, runtime, job/);
    assert.match(broker, /pending.JobResource is not CefBrokerOwnedJob job[\s\S]*?pending.DetachJob\(\)[\s\S]*?new CompletedPreflight\(generation, retained, job,/);
    assert.match(broker, /Native.MatchesExitedNomination[\s\S]*?!receipt.Job.HasNoActiveProcesses\(\)/);
    assert.match(broker, /candidate.Job.TerminateAndDrain\(2000\)[\s\S]*?Native.TerminateCefChildAndWait\(candidate.Child\)[\s\S]*?return drained && exited/);
});


test('nested CEF runtime experiment remains isolated from production admission', async () => {
    const fixture = await readFile('tests/cef/CefNestedSmoke/Program.cs', 'utf8');
    const runner = await readFile('scripts/test-cef-wpf.ps1', 'utf8');
    const job = await readFile('apps/broker/Veil.VolumeBroker/CefBrokerOwnedJob.cs', 'utf8');
    const workflow = await readFile('.github/workflows/veil-checks.yml', 'utf8');
    assert.match(fixture, /CefContainedProcess.CreateSuspended\(image, environment\)[\s\S]*?second.AssignRoot\(root\)[\s\S]*?child.ResumeAfterVerification/);
    assert.match(fixture, /s.Restricted && s.IntegrityRid <= 0x1000/);
    assert.match(fixture, /exit != 0 \|\| !outerEmpty \|\| !innerEmpty \|\| !rendererRestrictedLow/);
    assert.match(runner, /Invoke-Stage 'nestedWin32'[\s\S]*?Invoke-Bounded 'nested-win32'/);
    assert.match(workflow, /dotnet build tests\/cef\/CefNestedSmoke\/CefNestedSmoke.csproj -c Release/);
    const brokerProject = await readFile('apps/broker/Veil.VolumeBroker/Veil.VolumeBroker.csproj', 'utf8');
    const testProject = await readFile('tests/security/CefContainmentCheck/CefContainmentCheck.csproj', 'utf8');
    const integration = await readFile('tests/security/CefContainmentCheck/Program.cs', 'utf8');
    assert.match(job, /CreateDisabledCandidate\(\) => Create\(1\);/);
    assert.match(job, /#if VEIL_CEF_CONTAINMENT_TEST[\s\S]*?CreateMultiprocessFixture\(\) => Create\(2\);[\s\S]*?#endif/);
    assert.match(job, /ContainsVerifiedCandidate[\s\S]*?if \(activeLimit != 1 \|\| !bound/);
    assert.match(job, /ContainsFixturePair[\s\S]*?FixturePairRefusal[\s\S]*?Native.ObserveProcess\(descendantHandle\) != descendant[\s\S]*?IsProcessInJob\(descendantHandle, job,[\s\S]*?state.ActiveProcesses == 2 && state.TotalProcesses == 2/);
    assert.match(integration, /ContainsFixturePair\(binding.Identity, retained, identity, owner.SafeHandle\)/);
    assert.doesNotMatch(brokerProject, /VEIL_CEF_CONTAINMENT_TEST/);
    assert.match(testProject, /<DefineConstants>[^<]*VEIL_CEF_CONTAINMENT_TEST<\/DefineConstants>/);
    assert.doesNotMatch(startup, /CefNestedSmoke|FixtureJob/);
});


test('native CI publishes only a test runtime bundle and local runner verifies evidence', async () => {
    const packaging = await readFile('scripts/package-cef-nested-smoke.ps1', 'utf8');
    const runner = await readFile('scripts/run-cef-nested-bundle.ps1', 'utf8');
    const workflow = await readFile('.github/workflows/cef-native-build.yml', 'utf8');
    assert.match(packaging, /@\('veil-cef-smoke.exe', 'veil-cef-smoke.dll'\)/);
    assert.match(packaging, /scope = 'unsigned-nested-cef-smoke-only'/);
    assert.match(packaging, /runtimeStatus = 'NOT RUN'/);
    assert.match(workflow, /uses: actions\/upload-artifact@v4/);
    assert.match(runner, /Assert-Inventory[\s\S]*?Start-Process -FilePath \$program[\s\S]*?Assert-Inventory/);
    assert.match(runner, /productReleaseGates = 'NOT RUN'/);
});


test('failed initial broker job assignment transfers only verified handles into stop recovery', async () => {
    const preflight = await readFile('apps/broker/Veil.VolumeBroker/CefChildPreflight.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const stage = preflight.slice(preflight.indexOf('internal static CefPendingChild Stage'));
    assert.match(stage, /CefPinnedImage.OpenVerified[\s\S]*?runtime.RequireCurrent\(\)[\s\S]*?termination = Native.OpenCefTerminationHandle[\s\S]*?job.AssignVerifiedCandidate/);
    assert.match(stage, /catch\s*\{\s*try\s*\{\s*if \(termination is not null\)[\s\S]*?termination = null;\s*job = null;\s*image = null;\s*runtime = null;\s*stopRejected\(rejected, rejectedJob, rejectedImage, rejectedRuntime\)/);
    assert.match(broker, /CefChildPreflight.Stage[\s\S]*?\(child, job, image, runtime\) => StopOrRetain\(new CandidateStop\(child, job, image, runtime\)\)/);
    // Revocation may leave three independent blockers. All must be
    // checked again after the owner/volume refresh and before dispatch.
    const execute = broker.slice(broker.indexOf('private async Task<byte[]> Execute('),
        broker.indexOf('private static string? LockCode('));
    const afterRevocation = execute.slice(execute.indexOf('RevokeCompletedPreflight();'),
        execute.indexOf('switch (request.Command)'));
    assert.match(afterRevocation, /RevokeCompletedPreflight\(\);[\s\S]*?if \(unresolvedCefStops\.Count != 0 &&\s*request\.Command is BrokerCommand\.Detach or BrokerCommand\.Unlock or BrokerCommand\.StageCefChild\)\s*return Protocol\.Error\("CefExitUnconfirmed"\);\s*if \(diagnosticSession\.Occupied &&\s*request\.Command is BrokerCommand\.Lock or BrokerCommand\.Detach or BrokerCommand\.Unlock or BrokerCommand\.StageCefChild\)\s*return Protocol\.Error\("CefExitUnconfirmed"\);\s*if \(diagnosticRelock\.Pending && request\.Command != BrokerCommand\.Status\)\s*return Protocol\.Error\("LockRefused"\);\s*$/);
    assert.match(broker, /bool drained = Attempt\([\s\S]*?bool exited = Attempt\([\s\S]*?bool empty = Attempt\([\s\S]*?return drained && exited && empty/);
});


test('broker retains executable and runtime pins until confirmed candidate exit', async () => {
    const pending = await readFile('apps/broker/Veil.VolumeBroker/CefPendingChild.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const preflight = await readFile('apps/broker/Veil.VolumeBroker/CefChildPreflight.cs', 'utf8');
    assert.match(pending, /DetachFilePins\(\)[\s\S]*?admission.Revoke\(\);[\s\S]*?image = null;\s*runtime = null;/);
    assert.match(preflight, /stopRejected\(rejected, rejectedJob, rejectedImage, rejectedRuntime\)/);
    assert.match(broker, /var pins = pending.DetachFilePins\(\);\s*var receipt = new CompletedPreflight\(generation, retained, job, pins.Image, pins.Runtime,/);
    assert.match(broker, /StopPendingChild\(CefPendingChild pending\)[\s\S]*?pending.DetachFilePins\(\)[\s\S]*?StopOrRetain\(new CandidateStop\(child, job as CefBrokerOwnedJob, pins.Image, pins.Runtime\)\)/);
    const policy = await readFile('apps/broker/Veil.VolumeBroker/CefSessionObservationPolicy.cs', 'utf8');
    const nested = await readFile('apps/broker/Veil.VolumeBroker/CefProcessModuleObserver.cs', 'utf8');
    assert.match(broker, /CefRetainedLifetime Lifetime \{ get; \} = new\(Runtime, Image, Job, Child\)/);
    assert.match(broker, /candidate\.Lifetime\.TryRelease\(\(\) => exitAlreadyConfirmed \|\| TryStopVerifiedChild\(candidate\)\)/);
    assert.match(policy, /if \(!exitConfirmed\)\s*\{\s*if \(!verifyExit\(\)\) return false;\s*exitConfirmed = true;\s*\}[\s\S]*?retained\[next\]\?\.Dispose\(\);\s*retained\[next\+\+\] = null;/);
    assert.match(nested, /lifetime = new CefRetainedLifetime\(registration, preparedRoot, peerJob, brokerJob, rootHandle\)/);
    assert.match(nested, /guard\.Revoke\(\);\s*if \(borrowedCreation is not null\)\s*return guard\.RevokeAndCheckDrain\(\(\) => borrowedCreation\.RevokeAndRelease\(milliseconds\)\);\s*return lifetime!\.TryRelease\(\(\) => guard\.RevokeAndCheckDrain\(\(\) => drain\(milliseconds\)\)\);/);
    const creation = await readFile('apps/broker/Veil.VolumeBroker/CefPreparedCreationLifetime.cs', 'utf8');
    assert.match(creation, /lifetime = new CefRetainedLifetime\(prerequisites, inner, outer\)/);
    assert.match(creation, /return lifetime\.TryRelease\(\(\) => TryDrainAll\(milliseconds,\s*custody\.TryDrainAndRelease, outer\.TerminateAndDrain, inner\.TerminateAndDrain,\s*\(\) => outer\.HasNoActiveProcesses\(\) && inner\.HasNoActiveProcesses\(\)\)\);/);
});

test('isolated CEF preflight entry is compile-time exclusive and never falls back to browsing', async () => {
    const project = await readFile('apps/desktop/Veil.Desktop.csproj', 'utf8');
    const program = await readFile('apps/desktop/Program.cs', 'utf8');
    const entry = await readFile('apps/desktop/Engine/CefProtectedPreflightEntry.cs', 'utf8');
    assert.match(project, /<PropertyGroup Condition="'\$\(Configuration\)' == 'CefPreflight'">[\s\S]*?VEIL_CEF_PREFLIGHT_ONLY/);
    assert.match(program, /#if VEIL_CEF_PREFLIGHT_ONLY[\s\S]*?return CefProtectedPreflightEntry\.Run\(args\);\s*#else/);
    assert.match(entry, /#if VEIL_CEF_PREFLIGHT_ONLY/);
    assert.match(entry, /bool prepareOnly = args is \["--cef-prepare-profile"\];\s*bool brokerProbe = args is \["--cef-broker-suspended-probe"\];\s*if \(\(!prepareOnly && !brokerProbe && args is not \["--cef-protected-preflight"\]\) \|\| !ExternalAddress\.Installed\)/);
    assert.match(entry, /ProfileGate\.RejectElevated\(\);[\s\S]*?new BrowserActivation\(\);[\s\S]*?!activation\.Primary/);
    assert.match(entry, /BrokerClientConfig\.Load\(BrokerClientConfig\.ProductPath, development: false\)/);
    assert.match(entry, /ProtectedProfileSession\.TryOpen[\s\S]*?ClearPassword\(password\);[\s\S]*?CefDisabledLaunchCoordinator\.RunPreflight/);
    assert.match(entry, /result = CefDisabledLaunchCoordinator\.RunPreflight\(session\);\s*\}\s*if \(result != expected \|\| notifications\.LockRequested\) return 1;\s*if \(!brokerProbe\) session\.CompleteCefPreflightCleanup\(\);[\s\S]*?session\?\.Dispose\(\);[\s\S]*?return !notifications\.LockRequested && result == expected\s*\? \(int\)expected : 1;/);
    assert.doesNotMatch(entry, /new BrowserWindow|CreateEngine\(|UnmanagedDevelopmentVolume|activation\.Forward|activation\.Start|GetEnvironmentVariable/);
});

test('isolated preflight observes session notifications independently of synchronous owner checks', async () => {
    const entry = await readFile('apps/desktop/Engine/CefProtectedPreflightEntry.cs', 'utf8');
    const pump = await readFile('apps/desktop/Engine/CefPreflightNotificationPump.cs', 'utf8');
    const notifications = await readFile('apps/desktop/ProtectedSessionNotifications.cs', 'utf8');
    assert.match(entry, /using var pump = new CefPreflightNotificationPump\(application\.Dispatcher,[\s\S]*?var notifications = pump\.Notifications;[\s\S]*?if \(notifications\.LockRequested\) return 1;[\s\S]*?ProtectedProfileSession\.TryOpen/);
    assert.match(pump, /#if VEIL_CEF_PREFLIGHT_ONLY/);
    assert.match(pump, /new Thread\([\s\S]*?new ProtectedSessionNotifications\([\s\S]*?owner\.BeginInvoke[\s\S]*?Dispatcher\.Run\(\)/);
    assert.match(pump, /thread\.SetApartmentState\(ApartmentState\.STA\);[\s\S]*?thread\.Start\(\)/);
    assert.match(pump, /finally[\s\S]*?notifications\?\.MarkUnavailable\(\);[\s\S]*?notifications\?\.Dispose\(\)/);
    assert.match(pump, /BeginInvokeShutdown[\s\S]*?thread\.Join/);
    assert.match(notifications, /Volatile\.Read\(ref lockRequested\) != 0/);
    assert.match(notifications, /Interlocked\.Exchange\(ref lockRequested, 1\) == 0[\s\S]*?Dispatcher\.BeginInvoke/);
    assert.doesNotMatch(pump, /Dispatcher\.Invoke\(|PushFrame|Thread\.Abort/);
});

test('preflight success requires explicit exact-volume cleanup before best-effort disposal', async () => {
    const session = await readFile('apps/desktop/ProtectedProfileSession.cs', 'utf8');
    const close = await readFile('apps/desktop/Engine/CefPreflightCleanup.cs', 'utf8');
    assert.match(session, /#if VEIL_CEF_PREFLIGHT_ONLY\s*[\s\S]*?internal void CompleteCefPreflightCleanup\(\)[\s\S]*?CefPreflightCleanup\.RequireClosed\(guid, attachedHere, broker\.QueryRegisteredVolume,\s*broker\.Lock, broker\.Detach\);[\s\S]*?disposed = true;/);
    assert.match(close, /RequireSame\(query\(\), expectedGuid\);\s*lockVolume\(\);\s*var locked = RequireSame\(query\(\), expectedGuid\);/);
    assert.match(close, /locked\.Unlocked \|\| !locked\.ReadyToUnlock/);
    assert.match(close, /if \(attachedHere\)[\s\S]*?detach\(\);[\s\S]*?query\(\) is not null/);
});


test('authenticated owner is monitored even without an active CEF candidate', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const unlock = broker.slice(broker.indexOf('case BrokerCommand.Unlock:'), broker.indexOf('case BrokerCommand.Lock when'));
    assert.match(unlock, /var authority = new CefAuthenticatedGeneration\(client, unlockOwner!\);\s*authenticatedGeneration = authority;\s*if \(!RefreshAuthenticatedOwner\(status\)\)[\s\S]*?else\s*\{\s*object libraryGeneration = unlockOwner!;\s*libraryCommitCoordinator = new CefLibraryCommitCoordinator\(serial,\s*\(\) => ReferenceEquals\(authenticatedGeneration, authority\) &&\s*CandidateAuthorityCurrent\(libraryGeneration\)\);\s*libraryEnrollmentCoordinator = new CefLibraryEnrollmentCoordinator\([\s\S]*?CandidateAuthorityCurrent\(libraryGeneration\)\);\s*_ = MonitorAuthenticatedGenerationAsync\(authority\);/);
    const monitor = broker.slice(broker.indexOf('private async Task MonitorAuthenticatedGenerationAsync('), broker.indexOf('private async Task MonitorCompletedPreflightAsync('));
    assert.match(monitor, /await Task\.Delay\(TimeSpan\.FromSeconds\(1\)\);\s*await serial\.WaitAsync\(\);[\s\S]*?if \(!ReferenceEquals\(authenticatedGeneration, expected\)\) return;\s*migrationProposal\.Expire\(\);\s*if \(!RefreshAuthenticatedOwner\(backend\.Status\(\)\)\) return;/);
    assert.match(monitor, /catch \(Exception error\)[\s\S]*?if \(ReferenceEquals\(authenticatedGeneration, expected\)\)\s*ClearAuthenticatedOwner\(\);[\s\S]*?return;[\s\S]*?finally \{ serial\.Release\(\); \}/);
    assert.doesNotMatch(monitor, /pendingCefChild|completedPreflight|backend\.(Lock|Unlock|Detach|Attach)\(/);
});


test('nested diagnostic lifetime requires an independently trusted initial root-only job pair', async () => {
    const job = await readFile('apps/broker/Veil.VolumeBroker/CefBrokerOwnedJob.cs', 'utf8');
    const nested = await readFile('apps/broker/Veil.VolumeBroker/CefProcessModuleObserver.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const initial = job.slice(job.indexOf('internal void RequireInitialNestedBinding('), job.indexOf('// P2-03 observation primitive'));
    assert.match(initial, /CompareJobObjects\(job, desktopJob\)/);
    assert.match(initial, /IsProcessInJob\(ownerHandle, job, out bool inBroker\) \|\| inBroker[\s\S]*?IsProcessInJob\(ownerHandle, desktopJob, out bool inDesktop\) \|\| inDesktop/);
    assert.match(initial, /brokerState\.ActiveProcesses != 1 \|\| brokerState\.TotalProcesses != 1 \|\|[\s\S]*?brokerState\.TotalTerminatedProcesses != 0[\s\S]*?desktopState\.ActiveProcesses != 1 \|\| desktopState\.TotalProcesses != 1 \|\|[\s\S]*?desktopState\.TotalTerminatedProcesses != 0/);
    assert.match(initial, /RequireContainmentLimits\(job, activeLimit\);\s*RequireContainmentLimits\(desktopJob, null\)/);
    assert.match(initial, /RequireInitialState\(\);\s*_ = ObserveNestedRetainedMembers\(desktopJob, \[\(root, rootHandle\)\]\);\s*RequireInitialState\(\)/);
    assert.match(initial, /const uint killOnClose = 0x00002000, breakaway = 0x00000800 \| 0x00001000;/);
    assert.match(initial, /\(flags & killOnClose\) == 0 \|\| \(flags & breakaway\) != 0/);
    assert.match(nested, /registration\.RequireCurrent\(\);\s*brokerJob\.RequireOrBindPreparedPrivatePair\(peerJob, owner, ownerHandle, root, rootHandle\);\s*registration\.RequireCurrent\(\);[\s\S]*?lifetime = new CefRetainedLifetime/);
    assert.doesNotMatch(broker, /IssueAssignmentHandle|DuplicateCefJobAssignment/);
});


test('private diagnostic pair binds the original broker-created Jobs and retained root once', async () => {
    const job = await readFile('apps/broker/Veil.VolumeBroker/CefBrokerOwnedJob.cs', 'utf8');
    const nested = await readFile('apps/broker/Veil.VolumeBroker/CefProcessModuleObserver.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    assert.match(job, /assignmentExported = true;[\s\S]*?return Native\.DuplicateCefJobAssignment/);
    assert.match(job, /assignmentExported \|\| peer\.assignmentExported \|\| activeLimit != peer\.activeLimit/);
    assert.match(job, /if \(privatePeer is not null \|\| peer\.privatePeer is not null\)[\s\S]*?RequireInitialNestedBinding\(peerHandle, owner, ownerHandle, root, rootHandle\);[\s\S]*?privatePeer = peer;\s*peer\.privatePeer = this;\s*privateRoot = peer\.privateRoot = rootHandle;/);
    assert.match(job, /!ReferenceEquals\(privatePeer, peer\) \|\| !ReferenceEquals\(peer\.privatePeer, this\) \|\|[\s\S]*?!ReferenceEquals\(privateRoot, rootHandle\) \|\| !ReferenceEquals\(peer\.privateRoot, rootHandle\)/);
    assert.match(job, /TerminateAndVerifyNestedDrain\(RequireBoundPrivatePeer\(peer, rootHandle\), rootHandle, milliseconds\)/);
    assert.match(nested, /brokerJob\.ObservePrivateNestedDiagnostics\(peerJob, root, rootHandle,/);
    assert.match(nested, /brokerJob\.TerminateAndVerifyPrivateDrain\(peerJob, rootHandle, milliseconds\)/);
    assert.doesNotMatch(nested, /SafeFileHandle desktopJob|ObserveCollectedNestedDiagnostics\(/);
    assert.doesNotMatch(broker, /RequirePrivateNestedBinding/);
});


test('broker retains diagnostic slot through revocation and refuses unsafe operations until release', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const policy = await readFile('apps/broker/Veil.VolumeBroker/CefSessionObservationPolicy.cs', 'utf8');
    const startup = await readFile('apps/desktop/Program.cs', 'utf8');
    const registerStart = broker.indexOf('private CefDiagnosticActivationOutcome TryRegisterDiagnosticSession(');
    const registerEnd = broker.indexOf('private void ClearAuthenticatedOwner()');
    assert.ok(registerStart >= 0 && registerEnd > registerStart);
    const register = broker.slice(registerStart, registerEnd);
    assert.match(register, /diagnosticSession\.Occupied \|\| pendingCefChild is not null \|\|[\s\S]*?completedPreflight is not null \|\| unresolvedCefStops\.Count != 0 \|\|[\s\S]*?!CandidateAuthorityCurrent\(expectedGeneration\)/);
    assert.match(register, /CefPinnedImage\.OpenVerified[\s\S]*?registration\.RequireCurrent\(\);[\s\S]*?!CandidateAuthorityCurrent\(expectedGeneration\)[\s\S]*?new CefBoundDiagnosticSession[\s\S]*?diagnosticSession\.RegisterAndActivate\(expectedGeneration, session,/);
    assert.equal((broker.match(/TryRegisterDiagnosticSession\(/g) ?? []).length, 1, 'registration must remain disconnected from requests');
    assert.doesNotMatch(startup, /CefBoundDiagnosticSession|TryRegisterDiagnosticSession/);
    assert.match(broker, /CefOwnerRevocationCleanup.Run\(diagnosticSession\.Retire, RevokePendingCefChild,\s*RetryDiagnosticSession,[\s\S]*?EnsureCefStopRetry\(\)/);
    assert.equal((broker.match(/diagnosticSession\.Occupied &&\s*request\.Command is BrokerCommand\.Lock or BrokerCommand\.Detach or BrokerCommand\.Unlock or BrokerCommand\.StageCefChild/g) ?? []).length, 2);
    assert.match(broker, /RetryUnresolvedCefStops\(\);\s*if \(diagnosticSession\.Occupied\)\s*throw new InvalidOperationException\("CEF diagnostic lifetime remains unconfirmed; service cleanup refused\."\)/);
    assert.match(broker, /RetryUnresolvedCefStops\(\);\s*if \(diagnosticSession\.Occupied\)\s*throw new InvalidOperationException\("CEF diagnostic lifetime remains unconfirmed; crash relock deferred\."\)/);
    assert.match(broker, /bool pending = unresolvedCefStops\.Count != 0 \|\| diagnosticSession\.CleanupPending \|\| diagnosticRelock\.Pending \|\|\s*CefMigrationReviewerLaunchScope\.SessionOccupied;\s*continueRetry = CefStopRetryPolicy\.ShouldContinue\(attempt, 30, pending, failure\);/);
    assert.match(policy, /return attempt < maximumAttempts - 1 && \(pending \|\| failure is not null\);/);
    assert.match(policy, /if \(Occupied \|\| releasing \|\| activating\) return false;[\s\S]*?session = candidate;/);
    assert.match(policy, /retired = true;\s*session\.Revoke\(\);/);
    assert.match(policy, /if \(!session\.RevokeAndRelease\(milliseconds\)\) return false;\s*session = null;/);
});


test('registered diagnostic session requires installed signed baseline and retires on observation failure', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const nested = await readFile('apps/broker/Veil.VolumeBroker/CefProcessModuleObserver.cs', 'utf8');
    const verifier = await readFile('apps/broker/Veil.VolumeBroker/CefSystemModuleVerifier.cs', 'utf8');
    const register = broker.slice(broker.indexOf('private CefDiagnosticActivationOutcome TryRegisterDiagnosticSession('),
        broker.indexOf('private void ClearAuthenticatedOwner()'));
    assert.match(register, /ReadOnlySpan<byte> baselinePayload, ReadOnlySpan<byte> baselineSignature/);
    assert.match(register, /CefSignedSystemModuleBaseline\.VerifyInstalledTrust\(baselinePayload, baselineSignature\);\s*systemVerifier\.RequireBoundTrust\(\);[\s\S]*?new CefBoundDiagnosticSession[\s\S]*?\}, systemVerifier, preparedRoot\);[\s\S]*?diagnosticSession\.RegisterAndActivate/);
    assert.doesNotMatch(nested, /CefSystemModuleVerifier\?|systemVerifier\s+is null/);
    assert.match(nested, /systemVerifier\.RequireModules\);\s*systemVerifier\.RequireBoundTrust\(\);\s*if \(result\.UnverifiedSystemModules != 0\)/);
    assert.match(nested, /readContext = \(\) =>\s*\{\s*systemVerifier\.RequireBoundTrust\(\);/);
    assert.match(verifier, /if \(requireHostCurrent is null\)\s*throw new UnauthorizedAccessException[\s\S]*?requireHostCurrent\(\);/);
    const monitor = broker.slice(broker.indexOf('private async Task MonitorAuthenticatedGenerationAsync('),
        broker.indexOf('private async Task MonitorCompletedPreflightAsync('));
    assert.match(monitor, /diagnosticSession\.ObserveCurrent\(unlockOwner, candidate =>[\s\S]*?candidate is not CefBoundDiagnosticSession session[\s\S]*?_ = session\.Observe\(\);[\s\S]*?catch \(Exception error\)[\s\S]*?ClearAuthenticatedOwner\(\);/);
    assert.equal((broker.match(/TryRegisterDiagnosticSession\(/g) ?? []).length, 1);
});


test('diagnostic retirement latches relock until drain and exact non-forced lock verification', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const policy = await readFile('apps/broker/Veil.VolumeBroker/CefSessionObservationPolicy.cs', 'utf8');
    const clear = broker.slice(broker.indexOf('private void ClearAuthenticatedOwner()'), broker.indexOf('private void RevokePendingCefChild()'));
    assert.match(clear, /if \(diagnosticSession\.Occupied\)\s*diagnosticRelock\.Request\(unlockOwner\);[\s\S]*?CefOwnerRevocationCleanup.Run\(diagnosticSession\.Retire,/);
    assert.match(clear, /unresolvedCefStops\.Count != 0 \|\| diagnosticSession\.CleanupPending \|\| diagnosticRelock\.Pending \|\|\s*CefMigrationReviewerLaunchScope\.SessionOccupied\)\s*EnsureCefStopRetry/);
    const relock = broker.slice(broker.indexOf('private bool TryCompleteDiagnosticRelock()'), broker.indexOf('private async Task RetryCefStopsAsync()'));
    assert.match(relock, /authenticatedGeneration is null && !diagnosticSession\.Occupied &&\s*unresolvedCefStops\.Count == 0 && pendingCefChild is null && completedPreflight is null/);
    assert.match(relock, /if \(!Registered\(status\)\) return false;\s*if \(status\.Unlocked && backend\.Lock\(\) != LockResult\.Locked\) return false;\s*status = backend\.Status\(\);\s*return Registered\(status\) && !status\.Unlocked && status\.ReadyToUnlock/);
    assert.match(broker, /CefStopRetryPolicy.TryAttempt\(RetryUnresolvedCefStops,\s*\(\) => TryCompleteDiagnosticRelock\(\)\);[\s\S]*?diagnosticRelock\.Pending \|\|\s*CefMigrationReviewerLaunchScope\.SessionOccupied;[\s\S]*?CefStopRetryPolicy.ShouldContinue\(attempt, 30, pending, failure\)/);
    assert.match(broker, /diagnosticRelock\.Pending && request\.Command != BrokerCommand\.Status\)\s*return Protocol\.Error\("LockRefused"\);/);
    assert.match(policy, /!ReferenceEquals\(generation, currentGeneration\) \|\| !cleanupConfirmed\)\s*return false;\s*if \(!lockAndVerify\(\)\) return false;\s*Pending = false/);
});


test('atomic private Job pair is fixture-only and both handles are retained at creation', async () => {
    const launch = await readFile('apps/desktop/Engine/CefContainedProcess.cs', 'utf8');
    const job = await readFile('apps/broker/Veil.VolumeBroker/CefBrokerOwnedJob.cs', 'utf8');
    const fixture = await readFile('tests/security/CefContainmentCheck/Program.cs', 'utf8');
    assert.match(launch, /CreateSuspendedCore\(image, environment, null\);[\s\S]*?#if VEIL_CEF_CONTAINMENT_TEST[\s\S]*?CreateSuspendedWithFixtureJobs[\s\S]*?CreateSuspendedCore\(image, environment, \[outer, inner\]\);[\s\S]*?#endif/);
    assert.match(launch, /jobs = additionalJobs is null \? \[job\] : \[job, \.\. additionalJobs\];[\s\S]*?item\.DangerousAddRef[\s\S]*?Marshal\.WriteIntPtr\(value, i \* IntPtr\.Size, jobs\[i\]\.DangerousGetHandle\(\)\)/);
    assert.match(launch, /foreach \(var extra in additionalJobs\)\s*if \(!IsProcessInJob\(process, extra, out bool nested\) \|\| !nested\)/);
    assert.match(job, /#if VEIL_CEF_CONTAINMENT_TEST[\s\S]*?CreateAtomicPairFixture[\s\S]*?assignmentIssued = peer\.assignmentIssued = true;\s*return Veil\.Desktop\.CefContainedProcess\.CreateSuspendedWithFixtureJobs\(image, environment, job, peer\.job\);[\s\S]*?#endif/);
    assert.match(fixture, /mode == 6[\s\S]*?CreateAtomicPairFixture\(privatePeer!, image, environment\)[\s\S]*?brokerJob\.BindSingleCandidate[\s\S]*?privatePeer!\.BindSingleCandidate[\s\S]*?RequirePrivateNestedBinding[\s\S]*?candidate\.ResumeAfterVerification/);
});


test('internal diagnostic root and owner require separate standard-user tokens and same logon', async () => {
    const observer = await readFile('apps/broker/Veil.VolumeBroker/CefProcessTokenObserver.cs', 'utf8');
    const nested = await readFile('apps/broker/Veil.VolumeBroker/CefProcessModuleObserver.cs', 'utf8');
    assert.match(observer, /ReadVariable\(token, 2\); \/\/ TokenGroups/);
    assert.match(observer, /ReadVariable\(token, 3\); \/\/ TokenPrivileges/);
    assert.match(observer, /snapshot\.AdministratorGroupPresent \|\|\s*!snapshot\.OnlyStandardPrivileges/);
    assert.match(observer, /owner\.AuthenticationId != root\.AuthenticationId/);
    assert.match(nested, /ObserveLaunchToken\(ownerHandle, owner\);[\s\S]*?ObserveLaunchToken\(rootHandle, root\);[\s\S]*?CefLaunchTokenPolicy\.RequirePair\(ownerToken, rootToken\);[\s\S]*?RequireOrBindPreparedPrivatePair/);
    assert.match(nested, /CefLaunchTokenPolicy\.RequireSame\(ownerToken, CefProcessTokenObserver\.ObserveLaunchToken\(ownerHandle, owner\)\);[\s\S]*?CefLaunchTokenPolicy\.RequireSame\(rootToken, CefProcessTokenObserver\.ObserveLaunchToken\(rootHandle, root\)\);/);
});


test('launch token lease duplicates only verified retained standard-user primary token', async () => {
    const observer = await readFile('apps/broker/Veil.VolumeBroker/CefProcessTokenObserver.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const lease = observer.slice(observer.indexOf('internal sealed class LaunchTokenLease'),
        observer.indexOf('private static SafeAccessTokenHandle OpenQueryToken'));
    assert.match(lease, /ObserveLaunchToken\(owner, expected\);\s*CefLaunchTokenPolicy\.RequireStandard\(observed\);\s*using var source = OpenQueryToken\(owner, 0x0008 \| 0x0002\)/);
    assert.match(lease, /DuplicateTokenEx\(source, 0x000B, IntPtr.Zero, 2, 1, out var copy\)[\s\S]*?RequireDuplicate\(observed, snapshot\)[\s\S]*?RequireSame\(observed, ObserveLaunchToken\(owner, expected\)\)[\s\S]*?return new LaunchTokenLease/);
    assert.match(lease, /catch \{ copy\.Dispose\(\); throw; \}/);
    assert.match(lease, /ObjectDisposedException\.ThrowIf\(disposed, this\);[\s\S]*?RequireSame\(sourceSnapshot, ObserveLaunchToken[\s\S]*?RequireSame\(duplicateSnapshot,/);
    assert.doesNotMatch(lease, /CreateProcessAsUser|AdjustTokenPrivileges|SetTokenInformation|WindowsIdentity\.GetCurrent|GetLinkedToken/);
    // Five original serialized entries, the completion workflow and the
    // read-only result listener each retain one approved acquisition. The
    // review orchestration has two acquisitions; its interactive bridge has none.
    const start = broker.indexOf('private async Task<CefLibraryEnrollmentResult> EnrollRegisteredLibraryAsync(');
    const pipeline = broker.indexOf('private async Task<CefMigrationApprovalPublicationResult> ReviewAndPublishRegisteredMigrationAsync(', start);
    const runner = broker.indexOf('private async Task<CefMigrationReviewSignature?> RunRegisteredMigrationReviewAsync(', pipeline);
    const coordinator = broker.indexOf('private async Task<CefLibraryRecoveryFinalizationResult> CoordinateRegisteredMigrationCompletionAsync(', runner);
    const completionWorkflow = broker.indexOf('private async Task<CefLibraryRecoveryFinalizationResult> CompleteRegisteredMigrationAndReportAsync(', coordinator);
    const resultListener = broker.indexOf('private async Task AcceptRegisteredMigrationResultOnceAsync(', completionWorkflow);
    const baseline = broker.indexOf('private async Task<bool> ReadRegisteredMigrationBaselineAsync(', resultListener);
    const middle = broker.indexOf('private async Task<CefLibraryCommitResult> CommitRegisteredLibraryAsync(', baseline);
    const recovery = broker.indexOf('private async Task<CefLibraryRecoveryFinalizationResult> FinalizeRegisteredLibraryRecoveryAsync(', middle);
    const review = broker.indexOf('private async Task<CefLibraryRecoveryReviewExport?> ExportRegisteredLibraryRecoveryReviewAsync(', recovery);
    const end = broker.indexOf('private static string? LockCode', review);
    assert.ok(start >= 0 && pipeline > start && runner > pipeline && coordinator > runner && completionWorkflow > coordinator && resultListener > completionWorkflow && baseline > resultListener &&
        middle > baseline && recovery > middle && review > recovery && end > review);
    const permitted = 'using var token = CefProcessTokenObserver.LaunchTokenLease.Acquire(ownerHandle, owner);';
    for (const entry of [broker.slice(start, pipeline), broker.slice(coordinator, completionWorkflow), broker.slice(completionWorkflow, resultListener), broker.slice(resultListener, baseline), broker.slice(baseline, middle), broker.slice(middle, recovery), broker.slice(recovery, review), broker.slice(review, end)]) {
        assert.equal(entry.split(permitted).length, 2);
        assert.doesNotMatch(entry.replace(permitted, ''), /LaunchTokenLease|DuplicateTokenEx/);
    }
    const route = broker.slice(pipeline, runner);
    const interactive = route.indexOf('Task<CefMigrationReviewSignature?> Review(');
    assert.ok(interactive > 0);
    const exportPhase = route.slice(0, interactive);
    const publicationPhase = route.slice(interactive);
    const exportToken = 'using var token = CefProcessTokenObserver.LaunchTokenLease.Acquire(ownerHandle, capturedOwner);';
    const publishToken = 'using var token = CefProcessTokenObserver.LaunchTokenLease.Acquire(ownerHandle, owner!);';
    assert.equal(exportPhase.split(exportToken).length, 2);
    assert.equal(publicationPhase.split(publishToken).length, 2);
    assert.doesNotMatch(exportPhase.replace(exportToken, '') + publicationPhase.replace(publishToken, ''), /LaunchTokenLease|DuplicateTokenEx/);
    assert.match(exportPhase, /bool Export\(byte\[\] owned, Action<byte\[\]> retainPackage\)[\s\S]*?if \(!Current\(\) \|\| !request.MatchesPayload\(owned\) \|\|[\s\S]*?authenticatedOwner is not \{ \} capturedOwner[\s\S]*?authenticatedOwnerHandle is not \{ \} ownerHandle[\s\S]*?using var token = CefProcessTokenObserver.LaunchTokenLease.Acquire\(ownerHandle, capturedOwner\);[\s\S]*?profile.ExportMigrationReview\([\s\S]*?retainPackage\(package\)/);
    assert.match(publicationPhase, /CefMigrationApprovalPublicationResult Publish\([\s\S]*?if \(!Current\(\) \|\| !AdministratorAuthorized\(\) \|\| !Current\(\) \|\|[\s\S]*?authenticatedOwnerHandle is not \{ \} ownerHandle\)[\s\S]*?using var token = CefProcessTokenObserver.LaunchTokenLease.Acquire\(ownerHandle, owner!\);[\s\S]*?publicationStarted\(\);\s*return profile.PublishReviewedMigration\(/);
    assert.match(route, /migrationReview.RunAsync\(serial, claim!\.Candidate, Export, Current, Review, Publish, cancellation\)/);
    const resultRoute = broker.slice(resultListener, baseline);
    assert.match(resultRoute, /WaitForConnectionAsync\(connect.Token\)[\s\S]*?await serial.WaitAsync\(stop\)[\s\S]*?ReferenceEquals\(authenticatedGeneration, authority\)[\s\S]*?if \(!Current\(\) \|\| authenticatedOwnerHandle is not \{ \} ownerHandle\) return;\s*using var token = CefProcessTokenObserver.LaunchTokenLease.Acquire\(ownerHandle, owner\);[\s\S]*?token.RequireCurrent\(\);[\s\S]*?if \(!TokenCurrent\(\)\) return;[\s\S]*?ServeInstalledExecutionReportAsync\(pipe, owner, completionGeneration, token,[\s\S]*?finally \{ serial.Release\(\); \}/);
    const completionRoute = broker.slice(completionWorkflow, resultListener);
    assert.match(completionRoute, /await serial.WaitAsync\(stop\)[\s\S]*?authenticatedOwnerHandle is not \{ \} ownerHandle[\s\S]*?if \(!Current\(\) \|\| !administratorCurrent\(\) \|\| !Current\(\)\) return CefLibraryRecoveryFinalizationResult.Refused;\s*using var token = CefProcessTokenObserver.LaunchTokenLease.Acquire\(ownerHandle, owner\);[\s\S]*?token.RequireCurrent\(\);[\s\S]*?CompleteInstalledExecution[\s\S]*?ServeInstalledExecutionReportAsync[\s\S]*?ClearAuthenticatedOwner\(\);[\s\S]*?finally \{ serial.Release\(\); \}/);
    assert.doesNotMatch(broker.slice(0, start) + broker.slice(runner, coordinator) + broker.slice(end), /LaunchTokenLease|DuplicateTokenEx/);
    assert.equal((broker.match(/LaunchTokenLease\.Acquire\(/g) ?? []).length, 10);
    assert.doesNotMatch(broker, /DuplicateTokenEx/);
    assert.equal([...broker.matchAll(/\bEnrollRegisteredLibraryAsync\(/g)].length, 1);
    assert.equal([...broker.matchAll(/\bCommitRegisteredLibraryAsync\(/g)].length, 2);
    assert.equal([...broker.matchAll(/\bCommitRegisteredMigrationAsync\(/g)].length, 2);
    assert.equal([...broker.matchAll(/\bAcceptRegisteredMigrationOnceAsync\(/g)].length, 1);
});


test('user-token atomic creation remains containment fixture only with no fallback on failure', async () => {
    const launch = await readFile('apps/desktop/Engine/CefContainedProcess.cs', 'utf8');
    const token = await readFile('apps/broker/Veil.VolumeBroker/CefProcessTokenObserver.cs', 'utf8');
    const job = await readFile('apps/broker/Veil.VolumeBroker/CefBrokerOwnedJob.cs', 'utf8');
    const fixture = await readFile('tests/security/CefContainmentCheck/Program.cs', 'utf8');
    assert.match(launch, /#if VEIL_CEF_CONTAINMENT_TEST \|\| VEIL_CEF_BROKER\s*if \(userToken is not null\)[\s\S]*?CreateProcessAsUserW\(userToken, image, command, IntPtr.Zero, IntPtr.Zero, false, flags,[\s\S]*?throw Failure\("CreateProcessAsUser"\);\s*\}\s*else\s*#endif\s*if \(!CreateProcessW/);
    assert.match(token, /#if VEIL_CEF_CONTAINMENT_TEST[\s\S]*?RequireCurrent\(\);\s*var child = Veil\.Desktop\.CefContainedProcess\.CreateSuspendedWithUserFixtureJobs[\s\S]*?RequireFixtureRoot\(borrowed, Native\.ObserveProcess\(borrowed\)\);[\s\S]*?catch \{ child\.Dispose\(\); throw; \}/);
    assert.match(job, /lease\.RequireCurrent\(\);\s*assignmentIssued = peer\.assignmentIssued = true;\s*return lease\.CreateUserFixture/);
    assert.match(fixture, /VEIL_TEST_STANDARD_USER_CREATION[\s\S]*?CreateAtomicUserPairFixture[\s\S]*?RequirePrivateNestedBinding[\s\S]*?ResumeAfterVerification[\s\S]*?lease\.RequireFixtureRoot[\s\S]*?TerminateAndVerifyPrivateDrain/);
});


test('prepared diagnostic lifetime is retained before activation and retired on ambiguous resume', async () => {
    const policy = await readFile('apps/broker/Veil.VolumeBroker/CefSessionObservationPolicy.cs', 'utf8');
    const fixture = await readFile('tests/security/CefContainmentCheck/Program.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    assert.match(policy, /if \(!TryRegister\(expectedGeneration, candidate\)\)\s*return CefDiagnosticActivationOutcome\.Refused;\s*activating = true;[\s\S]*?activate\(\);[\s\S]*?if \(retired\)[\s\S]*?committed = true/);
    assert.match(policy, /failure = error;\s*return CefDiagnosticActivationOutcome\.Retired;[\s\S]*?try \{ if \(!committed\) Retire\(\); \}\s*finally \{ activating = false; \}/);
    assert.match(policy, /!retired && !activating && !observing && ReferenceEquals\(generation, expectedGeneration\)/);
    assert.match(policy, /if \(!retired \|\| releasing \|\| activating \|\| observing\) return false/);
    assert.match(fixture, /slot\.RegisterAndActivate\(generation, session,[\s\S]*?candidate\.ResumeRetainedRoot\(retained\)[\s\S]*?Synthetic lost resume confirmation[\s\S]*?slot\.TryReleaseRetired\(5000\)/);
    assert.equal((broker.match(/diagnosticSession\.RegisterAndActivate\(/g) ?? []).length, 2);
});


test('private broker activation transfers ownership before resume and latches relock on failure', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const nested = await readFile('apps/broker/Veil.VolumeBroker/CefProcessModuleObserver.cs', 'utf8');
    const job = await readFile('apps/broker/Veil.VolumeBroker/CefBrokerOwnedJob.cs', 'utf8');
    const reg = broker.slice(broker.indexOf('private CefDiagnosticActivationOutcome TryRegisterDiagnosticSession('),
        broker.indexOf('private void ClearAuthenticatedOwner()'));
    assert.match(reg, /ownershipTransferred = false;[\s\S]*?return CefDiagnosticActivationOutcome\.Refused;[\s\S]*?diagnosticSession\.RegisterAndActivate\(expectedGeneration, session, \(\) =>\s*\{\s*accepted = true;\s*session\.ActivatePreparedRoot\(\);/);
    assert.match(reg, /finally\s*\{\s*ownershipTransferred = accepted;\s*if \(accepted && !activated\)[\s\S]*?diagnosticRelock\.Request\(expectedGeneration\);\s*try \{ ClearAuthenticatedOwner\(\); \}\s*finally \{ EnsureCefStopRetry\(\); \}/);
    assert.match(nested, /activationAttempted = true;\s*_ = guard\.Observe\(readContext, \(\) =>\s*\{\s*requirePreparedRoot\(\);\s*preparedRoot\.ResumeRetainedRoot\(retainedRoot\);[\s\S]*?activated = true;/);
    assert.match(nested, /if \(!activated\)\s*throw new UnauthorizedAccessException[\s\S]*?return guard\.Observe\(readContext, observe\)/);
    assert.match(job, /RequirePreparedPrivateRoot[\s\S]*?RequireBoundPrivatePeer\(peer, rootHandle\)[\s\S]*?privateRootIdentity != root[\s\S]*?RequireInitialNestedBinding\(peerHandle, owner, ownerHandle, root, rootHandle\)/);
    assert.equal((broker.match(/TryRegisterDiagnosticSession\(/g) ?? []).length, 1);
});


test('internal prepared launch retains exact creation handles through three-job exit proof', async () => {
    const launch = await readFile('apps/desktop/Engine/CefContainedProcess.cs', 'utf8');
    const nested = await readFile('apps/broker/Veil.VolumeBroker/CefProcessModuleObserver.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    assert.match(launch, /!CompareRootHandles\(process, expectedRoot\)[\s\S]*?GetProcessIdOfThread\(thread\) != pid/);
    const resume = launch.slice(launch.indexOf('internal void ResumeRetainedRoot('), launch.indexOf('internal bool WaitForExit('));
    assert.match(resume, /RequireRetainedPreparedRoot\(expectedRoot\);\s*retainedResumeAttempted = true;[\s\S]*?ResumeThread\(thread\) != 1/);
    assert.doesNotMatch(resume, /Dispose\(|TerminateProcess|Func<|Action/);
    assert.match(nested, /preparedRoot\.RequireRetainedPreparedRoot\(rootHandle\);[\s\S]*?retainedRoot = rootHandle;/);
    assert.match(nested, /TerminateAndVerifyPrivateDrain\(peerJob, rootHandle, milliseconds\)\) return false;[\s\S]*?preparedRoot\.WaitForNaturalJobExit\(remaining\);[\s\S]*?new CefRetainedLifetime\(registration, preparedRoot, peerJob, brokerJob, rootHandle\)/);
    assert.doesNotMatch(broker, /Action resumePreparedRoot|CefContainedProcess\.CreateSuspended/);
});


test('broker pre-creation preparation independently pins executable, runtime, trust and owner', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const prep = await readFile('apps/broker/Veil.VolumeBroker/CefBrokerLaunchPreparation.cs', 'utf8');
    const pin = await readFile('apps/broker/Veil.VolumeBroker/CefPinnedImage.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(prep, /if \(!authorityCurrent\(\)\)[\s\S]*?OpenInstalled\(serializedBrokerAccess: true\)[\s\S]*?OpenVerifiedBeforeCreation\(registeredPath, digest\)[\s\S]*?VerifyInstalledTrust\(baselinePayload, baselineSignature\)[\s\S]*?verifier\.RequireBoundTrust\(\);[\s\S]*?if \(!authorityCurrent\(\)\)[\s\S]*?LaunchTokenLease\.Acquire\(ownerHandle, owner\)[\s\S]*?prepared\.RequireCurrent\(\);/);
    assert.match(prep, /catch\s*\{[\s\S]*?token\?\.Dispose\(\);[\s\S]*?image\?\.Dispose\(\);[\s\S]*?registration\?\.Dispose\(\);/);
    assert.match(prep, /internal void RequireCurrent\(\)[\s\S]*?if \(!authorityCurrent\(\)\)[\s\S]*?registration\.RequireCurrent\(\);[\s\S]*?RequireRetainedBeforeCreation\(image, path, digest\);[\s\S]*?verifier\.RequireBoundTrust\(\);[\s\S]*?token\.RequireCurrent\(\);[\s\S]*?if \(!authorityCurrent\(\)\)/);
    assert.match(pin, /RequireRegisteredPath\(registeredPath\);\s*AdminOnlyFile\.RequireProtectedExecutable\(registeredPath\);[\s\S]*?FileShare\.Read\);[\s\S]*?RequireRetainedBeforeCreation\(image, registeredPath, digest\)/);
    assert.match(pin, /var image = OpenVerifiedBeforeCreation\(registeredPath, digest\);[\s\S]*?!Native\.MatchesLiveProcessImage\(process, child\)/);
    const entry = broker.slice(broker.indexOf('private CefBrokerLaunchPreparation PrepareDiagnosticLaunch('), broker.indexOf('private CefDiagnosticActivationOutcome TryRegisterDiagnosticSession('));
    assert.match(entry, /!diagnosticRelock\.Pending && !config\.Development &&[\s\S]*?pendingCefChild is null && completedPreflight is null && unresolvedCefStops\.Count == 0 &&[\s\S]*?CandidateAuthorityCurrent\(expectedGeneration\);[\s\S]*?if \(diagnosticSession\.Occupied \|\| !AuthorityCurrent\(\)/);
    assert.match(entry, /config\.CefChildImage is not \{ \} image[\s\S]*?config\.CefChildSha256 is not \{ \} digest[\s\S]*?CefBrokerLaunchPreparation\.Open\(image, digest, owner, ownerHandle,\s*AuthorityCurrent, baselinePayload, baselineSignature,\s*config.VolumeId, config.VolumeGuid, config.PipeName, backend.Status\)/);
    assert.equal((broker.match(/PrepareDiagnosticLaunch\(/g) ?? []).length, 2);
    assert.doesNotMatch(protocol, /PrepareDiagnosticLaunch|CefBrokerLaunchPreparation/);
    assert.doesNotMatch(prep, /CreateProcessAsUser|CreateSuspended|ResumeThread|ResumeRetainedRoot/);
});


test('retained creation captures original handles before verification and never drops them on refusal', async () => {
    const launch = await readFile('apps/desktop/Engine/CefContainedProcess.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const project = await readFile('apps/broker/Veil.VolumeBroker/Veil.VolumeBroker.csproj', 'utf8');
    const fixture = await readFile('tests/security/CefContainmentCheck/Program.cs', 'utf8');
    assert.match(project, /<DefineConstants>\$\(DefineConstants\);VEIL_CEF_BROKER<\/DefineConstants>/);
    assert.match(launch, /#if VEIL_CEF_BROKER[\s\S]*?CreateRetainedUserRoot[\s\S]*?token\.IsInvalid \|\| token\.IsClosed[\s\S]*?CreateSuspendedCore\(image, environment, \[outer, inner\], token, custody\);[\s\S]*?#endif/);
    assert.match(launch, /process = new SafeProcessHandle\(IntPtr.Zero, ownsHandle: true\);\s*thread = new SafeFileHandle\(IntPtr.Zero, ownsHandle: true\);\s*var prepared = new CefContainedProcess\(job, process, thread, custody is null \? null : additionalJobs\);[\s\S]*?CreateProcessW\(image, command,[\s\S]*?Marshal\.InitHandle\(process, info.Process\);\s*Marshal\.InitHandle\(thread, info.Thread\);\s*captured = prepared;\s*custody\?\.Capture\(captured\);[\s\S]*?IsProcessInJob\(process, job[\s\S]*?captured\.creationVerified = true;/);
    assert.match(launch, /custody\.Reject\(\);[\s\S]*?if \(captured is not null\) throw;[\s\S]*?TerminateProcess\(process, ForcedTerminationExit\)/);
    assert.match(launch, /if \(rejected \|\| transferred \|\| validating \|\| retained is not \{ creationVerified: true \} child\)/);
    assert.match(launch, /if \(transferred \|\| validating\) return false;[\s\S]*?rejected = true;[\s\S]*?if \(!child\.TryDrainRejectedCreation\(milliseconds\)\) return false;\s*child\.Dispose\(\);\s*retained = null;/);
    assert.match(launch, /if \(ActiveProcesses\(\) != 0\) _ = TerminateJobObject\(job, ForcedTerminationExit\);[\s\S]*?foreach \(var peer in retainedPeerJobs\)[\s\S]*?if \(peer.IsClosed \|\| peer.IsInvalid\) return false;[\s\S]*?if \(ActiveProcesses\(peer\) != 0\) _ = TerminateJobObject\(peer, ForcedTerminationExit\);[\s\S]*?if \(!WaitForExit\(0\)\) _ = TerminateProcess\(process, ForcedTerminationExit\);[\s\S]*?return WaitForRetainedCreationExit\(remaining\);/);
    const proof = launch.slice(launch.indexOf('internal bool WaitForRetainedCreationExit'), launch.indexOf('internal void TerminateAndDrain'));
    assert.match(proof, /if \(retainedPeerJobs.Length != 2\) return false;[\s\S]*?if \(retainedPeerJobs.Any\(peer => peer.IsClosed \|\| peer.IsInvalid\)\) return false;[\s\S]*?if \(ActiveProcesses\(\) == 0 && retainedPeerJobs.All\(peer => ActiveProcesses\(peer\) == 0\) &&\s*WaitForExit\(0\)\)\s*return true;[\s\S]*?if \(remaining == 0\) return false;/);
    assert.doesNotMatch(proof, /\b(?:TerminateJobObject|TerminateProcess|Dispose)\s*\(/);
    assert.match(fixture, /CreateAtomicRetainedPairFixture[\s\S]*?custody\.HasRetainedProcess[\s\S]*?custody\.TryDrainAndRelease\(5000\)[\s\S]*?outer\.HasNoActiveProcesses\(\) && inner\.HasNoActiveProcesses\(\)/);
    assert.doesNotMatch(broker, /CreateRetainedUserRoot|CreateRetainedFixture/);
});


test('prepared broker candidate creation is single-root, token-bound and remains disconnected from activation', async () => {
    const prep = await readFile('apps/broker/Veil.VolumeBroker/CefBrokerLaunchPreparation.cs', 'utf8');
    const observer = await readFile('apps/broker/Veil.VolumeBroker/CefProcessTokenObserver.cs', 'utf8');
    const job = await readFile('apps/broker/Veil.VolumeBroker/CefBrokerOwnedJob.cs', 'utf8');
    const launch = await readFile('apps/desktop/Engine/CefContainedProcess.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const fixture = await readFile('tests/security/CefContainmentCheck/Program.cs', 'utf8');
    assert.match(prep, /creationAttempted = true;\s*RequireCurrent\(\);\s*var environment = profile.GetEnvironmentSnapshot\(token\);[\s\S]*?RequireCurrent\(\);\s*outer\.CreateRetainedDiagnosticPair\(inner, token, path, environment, custody\);\s*custody\.VerifyRetainedRoot\(root =>[\s\S]*?token\.RequireCreatedRoot\(root, path\);[\s\S]*?CefPinnedImage\.OpenVerified\(identity, root, path, digest\);\s*RequireCurrent\(\);/);
    assert.doesNotMatch(prep, /GetEnvironmentVariables|TakeVerified|ResumeRetainedRoot|ResumeThread/);
    assert.match(job, /#if VEIL_CEF_BROKER[\s\S]*?CreateRetainedDiagnosticPair[\s\S]*?activeLimit != 1 \|\| peer.activeLimit != 1[\s\S]*?assignmentExported \|\| peer.assignmentExported[\s\S]*?RequireContainmentLimits\(job, activeLimit\);[\s\S]*?lease\.RequireCurrent\(\);\s*assignmentIssued = peer.assignmentIssued = true;\s*lease\.CreateRetainedDiagnosticRoot/);
    assert.match(observer, /#if VEIL_CEF_BROKER[\s\S]*?CreateRetainedDiagnosticRoot[\s\S]*?RequireCurrent\(\);\s*Veil\.Desktop\.CefContainedProcess\.CreateRetainedUserRoot\(image, environment, outer, inner,\s*duplicate, custody\);[\s\S]*?RequireCreatedRoot[\s\S]*?ObserveLaunchToken\(root, identity\);\s*CefLaunchTokenPolicy\.RequirePair\(sourceSnapshot, observed\);[\s\S]*?RequireCurrent\(\);/);
    assert.match(launch, /validating = true;\s*try\s*\{\s*child\.RequireRetainedPreparedRoot\(child.process\);\s*verify\(child.process\);\s*child\.RequireRetainedPreparedRoot\(child.process\);\s*\}\s*catch\s*\{\s*rejected = true;\s*throw;\s*\}\s*finally \{ validating = false; \}/);
    assert.match(fixture, /custody\.VerifyRetainedRoot\(root =>[\s\S]*?Reject\(\(\) => custody\.TakeVerified\(\)\);[\s\S]*?!custody\.TryDrainAndRelease\(0\)[\s\S]*?Synthetic post-create token refusal[\s\S]*?custody\.HasRetainedProcess[\s\S]*?custody\.TryDrainAndRelease\(5000\)/);
    assert.equal((broker.match(/preparation\.CreateDiagnosticCandidate/g) ?? []).length, 1);
    assert.doesNotMatch(broker, /CreateRetainedDiagnosticPair/);
});


test('disconnected creation probe owns the slot before native creation and always retires before relock', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const life = await readFile('apps/broker/Veil.VolumeBroker/CefPreparedCreationLifetime.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const probe = broker.slice(broker.indexOf('private void RunDiagnosticCreationProbe('), broker.indexOf('private CefDiagnosticActivationOutcome TryRegisterDiagnosticSession('));
    assert.match(broker, /CefDiagnosticSessionSlot<ICefDiagnosticLifetime> diagnosticSession/);
    assert.match(probe, /preparation = PrepareDiagnosticLaunch[\s\S]*?outer = CefBrokerOwnedJob\.CreateDisabledCandidate\(\);\s*inner = CefBrokerOwnedJob\.CreateDisabledCandidate\(\);[\s\S]*?new CefPreparedCreationLifetime[\s\S]*?diagnosticSession\.RegisterAndActivate\(expectedGeneration, probe, \(\) =>\s*\{\s*accepted = true;[^\n]*\s*probe\.Create\(\);/);
    assert.match(probe, /finally\s*\{[\s\S]*?try\s*\{\s*if \(!accepted\)[\s\S]*?try \{ inner\?\.Dispose\(\); \}[\s\S]*?try \{ outer\?\.Dispose\(\); \}\s*finally \{ preparation\?\.Dispose\(\); \}[\s\S]*?finally\s*\{[\s\S]*?if \(diagnosticRelock\.RequestIfCurrent\(expectedGeneration, unlockOwner\)\)\s*\{\s*try \{ ClearAuthenticatedOwner\(\); \}\s*finally \{ EnsureCefStopRetry\(\); \}/);
    assert.match(life, /return lifetime\.TryRelease\(\(\) => TryDrainAll\(milliseconds,\s*custody\.TryDrainAndRelease, outer\.TerminateAndDrain, inner\.TerminateAndDrain,\s*\(\) => outer\.HasNoActiveProcesses\(\) && inner\.HasNoActiveProcesses\(\)\)\);/);
    assert.match(life, /lifetime = new CefRetainedLifetime\(prerequisites, inner, outer\)/);
    assert.doesNotMatch(life, /ResumeRetainedRoot|ResumeAfterVerification|TakeVerified/);
    assert.doesNotMatch(probe, /ResumeRetainedRoot|TryRegisterDiagnosticSession\(/);
    assert.equal((broker.match(/RunDiagnosticCreationProbe\(/g) ?? []).length, 2);
    assert.doesNotMatch(protocol, /RunDiagnosticCreationProbe|CefPreparedCreationLifetime/);
});


test('native creation adopts handles into preallocated owners before allocating or freeing environment', async () => {
    const launch = await readFile('apps/desktop/Engine/CefContainedProcess.cs', 'utf8');
    const fixture = await readFile('tests/security/CefContainmentCheck/Program.cs', 'utf8');
    const core = launch.slice(launch.indexOf('private static CefContainedProcess CreateSuspendedCore('),
        launch.indexOf('internal static string BuildEnvironmentBlock('));
    const allocated = core.indexOf('var prepared = new CefContainedProcess(');
    const create = core.indexOf('if (!CreateProcessW(');
    const adopt = core.indexOf('Marshal.InitHandle(process, info.Process);');
    const publish = core.indexOf('custody?.Capture(captured);');
    const free = core.indexOf('Marshal.FreeHGlobal(env);');
    assert.ok(allocated >= 0 && create > allocated && adopt > create && publish > adopt && free > publish);
    assert.doesNotMatch(core.slice(adopt, publish), /\bnew\s+|Dispose\(|FreeHGlobal\(/);
    assert.match(core, /custody\?\.Capture\(captured\);\s*#if VEIL_CEF_CONTAINMENT_TEST\s*if \(injectAllocationFailure\)\s*throw new OutOfMemoryException/);
    assert.match(fixture, /injectFailure: false, injectAllocationFailure: true\);[\s\S]*?catch \(OutOfMemoryException error\)[\s\S]*?custody\.HasRetainedProcess[\s\S]*?Reject\(\(\) => custody\.TakeVerified\(\)\);[\s\S]*?custody\.TryDrainAndRelease\(5000\)/);
});


test('prepared creation binds private Jobs to original custody handle before session construction', async () => {
    const prep = await readFile('apps/broker/Veil.VolumeBroker/CefBrokerLaunchPreparation.cs', 'utf8');
    const job = await readFile('apps/broker/Veil.VolumeBroker/CefBrokerOwnedJob.cs', 'utf8');
    const session = await readFile('apps/broker/Veil.VolumeBroker/CefProcessModuleObserver.cs', 'utf8');
    const fixture = await readFile('tests/security/CefContainmentCheck/Program.cs', 'utf8');
    assert.match(prep, /custody\.VerifyRetainedRoot\(root =>[\s\S]*?token\.RequireCreatedRoot\(root, path\);[\s\S]*?RequireCurrent\(\);[\s\S]*?outer\.BindPreparedPrivatePair\(inner, owner, ownerHandle, identity, root\);[\s\S]*?_ = profile.GetEnvironmentSnapshot\(token\);\s*RequireCurrent\(\);\s*outer\.RequirePreparedPrivateRoot\(inner, owner, ownerHandle, identity, root\);/);
    assert.match(job, /internal void BindPreparedPrivatePair[\s\S]*?assignmentExported \|\| peer.assignmentExported \|\| bound \|\| peer.bound[\s\S]*?privatePeer is not null \|\| peer.privatePeer is not null[\s\S]*?RequireContainmentLimits\(job, activeLimit\);\s*RequireContainmentLimits\(peer.job, peer.activeLimit\);\s*BindSingleCandidate\(owner, ownerHandle, root, rootHandle\);\s*peer\.BindSingleCandidate\(owner, ownerHandle, root, rootHandle\);\s*RequirePrivateNestedBinding\(peer, owner, ownerHandle, root, rootHandle\);\s*RequirePreparedPrivateRoot\(peer, owner, ownerHandle, root, rootHandle\);/);
    assert.match(job, /internal void RequireOrBindPreparedPrivatePair[\s\S]*?if \(privatePeer is not null \|\| peer.privatePeer is not null\)\s*RequirePreparedPrivateRoot\(peer, owner, ownerHandle, root, rootHandle\);\s*else\s*RequirePrivateNestedBinding\(peer, owner, ownerHandle, root, rootHandle\);/);
    assert.match(job, /!ReferenceEquals\(privateRoot, rootHandle\) \|\| !ReferenceEquals\(peer.privateRoot, rootHandle\)/);
    assert.match(session, /brokerJob\.RequireOrBindPreparedPrivatePair\(peerJob, owner, ownerHandle, root, rootHandle\);/);
    assert.match(fixture, /outer\.BindPreparedPrivatePair\(inner, ownerIdentity,[\s\S]*?outer\.RequireOrBindPreparedPrivatePair\(inner, ownerIdentity, owner.SafeHandle, identity, root\);[\s\S]*?aliasRefused[\s\S]*?custody\.TryDrainAndRelease\(5000\)/);
    assert.doesNotMatch(prep, /TakeVerified|ResumeRetainedRoot/);
});


test('prepared successor replaces occupied slot without transferring raw resource disposal ownership', async () => {
    const slot = await readFile('apps/broker/Veil.VolumeBroker/CefSessionObservationPolicy.cs', 'utf8');
    const prep = await readFile('apps/broker/Veil.VolumeBroker/CefBrokerLaunchPreparation.cs', 'utf8');
    const life = await readFile('apps/broker/Veil.VolumeBroker/CefPreparedCreationLifetime.cs', 'utf8');
    const session = await readFile('apps/broker/Veil.VolumeBroker/CefProcessModuleObserver.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const fixture = await readFile('tests/security/CefContainmentCheck/Program.cs', 'utf8');
    assert.match(slot, /internal bool ReplacePrepared[\s\S]*?!ReferenceEquals\(generation, expectedGeneration\) \|\| !ReferenceEquals\(session, expected\)[\s\S]*?activating = true;[\s\S]*?var successor = build\(\);[\s\S]*?successor is null \|\| ReferenceEquals\(successor, expected\) \|\| retired[\s\S]*?session = successor;\s*committed = true;[\s\S]*?finally\s*\{\s*try \{ if \(!committed\) Retire\(\); \}\s*finally \{ activating = false; \}/);
    assert.match(life, /if \(!created \|\| retired \|\| creating \|\| handoffAttempted\)[\s\S]*?handoffAttempted = true;\s*creating = true;[\s\S]*?custody\.BuildRetainedSession[\s\S]*?if \(retired\)[\s\S]*?return successor;[\s\S]*?catch\s*\{\s*retired = true;/);
    assert.match(prep, /creation\.PrepareSuccessor[\s\S]*?outer\.RequirePreparedPrivateRoot[\s\S]*?new CefBoundDiagnosticSession[\s\S]*?borrowedCreation: creation\);\s*session\.RequirePreparedForHandoff\(\);/);
    assert.match(session, /if \(borrowedCreation is null\)\s*lifetime = new CefRetainedLifetime/);
    assert.match(session, /if \(borrowedCreation is not null\)\s*return guard\.RevokeAndCheckDrain\(\(\) => borrowedCreation\.RevokeAndRelease\(milliseconds\)\);/);
    assert.match(session, /if \(borrowedCreation is not null\)\s*throw new UnauthorizedAccessException\("CEF prepared successor activation is disabled\."\);/);
    assert.match(broker, /diagnosticSession\.ReplacePrepared\(expectedGeneration, probe,\s*\(\) => preparation\.PrepareBoundSession\(expectedGeneration, probe\), out var handoffFailure\)/);
    assert.match(fixture, /slot\.ReplacePrepared\(generation, probe,[\s\S]*?Synthetic successor construction refusal[\s\S]*?BorrowingFixtureSuccessor\(probe\)[\s\S]*?slot\.TryReleaseRetired\(5000\)/);
});


test('broker protected environment plan is explicit and disconnected from native creation', async () => {
    const plan = await readFile('apps/desktop/Engine/CefChildEnvironmentPlan.cs', 'utf8');
    const preparation = await readFile('apps/broker/Veil.VolumeBroker/CefBrokerLaunchPreparation.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const project = await readFile('apps/broker/Veil.VolumeBroker/Veil.VolumeBroker.csproj', 'utf8');
    const start = plan.indexOf('internal static IReadOnlyDictionary<string, string?> BuildBrokerProtected(');
    const end = plan.indexOf('internal static IReadOnlyDictionary<string, string?> Build(', start);
    assert.ok(start >= 0 && end > start);
    const explicit = plan.slice(start, end);
    assert.match(explicit, /RequireCanonicalLocalDirectory\(registeredProductRoot\);\s*RequireCanonicalLocalDirectory\(windowsDirectory\);[\s\S]*?Overlaps\(registeredProductRoot, windowsDirectory\)/);
    assert.match(explicit, /\["SystemRoot"\] = windowsDirectory,\s*\["WINDIR"\] = windowsDirectory,\s*\["TEMP"\] = layout.Scratch,\s*\["TMP"\] = layout.Scratch,\s*\[RootKey\] = layout.EngineRoot,\s*\[CacheKey\] = layout.Cache,\s*\[LogKey\] = layout.LogFile,/);
    assert.doesNotMatch(explicit, /GetEnvironmentVariable|SetEnvironmentVariable|Directory\.CreateDirectory|Process\.Start/);
    assert.match(project, /CefProfileLayout\.cs[\s\S]*?CefChildEnvironmentPlan\.cs/);
    assert.doesNotMatch(preparation + broker, /BuildBrokerProtected\(/);
});


test('disconnected broker directory pin verifies handle-derived volume and live protected state', async () => {
    const pin = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedDirectoryLease.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const prep = await readFile('apps/broker/Veil.VolumeBroker/CefBrokerLaunchPreparation.cs', 'utf8');
    assert.match(pin, /!status.Attached \|\| !status.Unlocked \|\|[\s\S]*?!status.FullyEncrypted \|\| !status.ProtectionOn \|\| !status.ProtectorPresent/);
    assert.match(pin, /RequireRegisteredProtection\(registeredVolume, readStatus\(\)\);\s*var handle = OpenDirectory\(registeredPath\);[\s\S]*?RequireDirectory\(handle, registeredPath, registeredVolume\);\s*RequireRegisteredProtection\(registeredVolume, readStatus\(\)\);/);
    assert.match(pin, /CreateFileW\(path, 0x80, FileShare.ReadWrite, IntPtr.Zero,\s*FileMode.Open, 0x02000000 \| 0x00200000/);
    assert.match(pin, /FileAttributes.ReparsePoint[\s\S]*?FinalPath\(handle, 0\)[\s\S]*?FinalPath\(handle, 1\)[\s\S]*?string.Equals\(guid, volume \+ relative, StringComparison.OrdinalIgnoreCase\)/);
    assert.match(pin, /RequireRegisteredProtection\(volume, readStatus\(\)\);\s*RequireDirectory\(handle, path, volume\);\s*using var current = OpenDirectory\(path\);[\s\S]*?original.IndexHigh != observed.IndexHigh \|\| original.IndexLow != observed.IndexLow[\s\S]*?RequireRegisteredProtection\(volume, readStatus\(\)\);/);
    assert.doesNotMatch(pin, /Directory\.CreateDirectory|File\.Delete|Process\.Start/);
    assert.doesNotMatch(broker + prep, /CefProtectedDirectoryLease/);
});


test('protected profile lease pins ancestors and all fixed directories before exposing environment', async () => {
    const profile = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedProfileLease.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const prep = await readFile('apps/broker/Veil.VolumeBroker/CefBrokerLaunchPreparation.cs', 'utf8');
    assert.match(profile, /RequireAuthority\(registeredVolume, readStatus, authorityCurrent\);\s*var environment = CefChildEnvironmentPlan.BuildBrokerProtected[\s\S]*?ancestors.Push\(path\);[\s\S]*?foreach \(string path in ancestors\)[\s\S]*?pins.Add\(CefProtectedDirectoryLease.Open\(path, registeredVolume, readStatus\)\);[\s\S]*?foreach \(string path in layout.Directories\)[\s\S]*?pins.Add\(CefProtectedDirectoryLease.Open\(path, registeredVolume, readStatus\)\);[\s\S]*?lease.RequireCurrent\(\);\s*return lease;/);
    assert.match(profile, /catch\s*\{\s*\/\/[^\n]*\s*\/\/[^\n]*\s*try \{ log\?\.Dispose\(\); \}\s*finally\s*\{\s*try\s*\{\s*for \(int i = pins.Count - 1; i >= 0; --i\) pins\[i\].Dispose\(\);\s*\}\s*finally \{ exclusive\?\.Dispose\(\); \}\s*\}\s*throw;/);
    assert.match(profile, /if \(!authorityCurrent\(\)\)[\s\S]*?CefProtectedDirectoryLease.RequireRegisteredProtection\(volume, readStatus\(\)\);[\s\S]*?if \(!authorityCurrent\(\)\)/);
    assert.match(profile, /if \(retired\)[\s\S]*?RequireAuthority\(volume, readStatus, authorityCurrent\);\s*foreach \(var directory in directories\) directory.RequireCurrent\(readStatus\);\s*provisionedLibrary\?\.RequireCurrent\(readStatus\);\s*profileLock\?\.RequireCurrent\(readStatus\);\s*RequireLog\(\);\s*InspectExistingTree\(\);\s*RequireLog\(\);\s*profileLock\?\.RequireCurrent\(readStatus\);\s*RequireAuthority\(volume, readStatus, authorityCurrent\);[\s\S]*?catch\s*\{\s*retired = true;\s*throw;/);
    assert.match(profile, /try \{ _ = File.GetAttributes\(path\); return true; \}\s*catch \(FileNotFoundException\) \{ return false; \}/);
    assert.match(profile, /if \(log is not null\)\s*log.RequireCurrent\(readStatus\);\s*else if \(LogExists\(layout.LogFile\)\)\s*throw new UnauthorizedAccessException/);
    assert.match(profile, /VerifiedEnvironment\(\)\s*\{\s*RequireCurrent\(\);\s*return environment;/);
    assert.doesNotMatch(profile, /Directory\.CreateDirectory|File\.Write|Process\.Start|ResumeRetainedRoot/);
    assert.doesNotMatch(broker + prep, /CefProtectedProfileLease|VerifiedEnvironment\(/);
});


test('existing CEF log is pinned and descendant snapshot rejects redirected or multiply-linked files', async () => {
    const pin = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedDirectoryLease.cs', 'utf8');
    const profile = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedProfileLease.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    assert.match(pin, /internal static RegularFilePin OpenRegularFile[\s\S]*?var handle = OpenDirectory\(path\);[\s\S]*?RequireRegularFile\(handle, path, volume\);/);
    assert.match(pin, /private static void RequireRegularFile[\s\S]*?FileAttributes.Directory \| \(uint\)FileAttributes.ReparsePoint[\s\S]*?info.Links != 1[\s\S]*?FinalPath\(handle, 0\)[\s\S]*?FinalPath\(handle, 1\)/);
    assert.match(pin, /internal sealed class RegularFilePin[\s\S]*?RequireRegularFile\(handle, path, volume\);[\s\S]*?RequireRegularFile\(current, path, volume\);[\s\S]*?original.IndexHigh != observed.IndexHigh \|\| original.IndexLow != observed.IndexLow/);
    assert.match(profile, /if \(LogExists\(layout.LogFile\)\)\s*log = CefProtectedDirectoryLease.OpenRegularFile/);
    assert.match(profile, /AttributesToSkip = 0,\s*IgnoreInaccessible = false,\s*RecurseSubdirectories = false/);
    assert.match(profile, /if \(depth > 64\)[\s\S]*?using var directory = CefProtectedDirectoryLease.Open[\s\S]*?if \(\+\+visited > 100000\)[\s\S]*?FileAttributes.ReparsePoint[\s\S]*?Inspect\(entry, depth \+ 1\);[\s\S]*?using var file = CefProtectedDirectoryLease.OpenRegularFile/);
    assert.match(fixture, /CreateHardLinkW\(alias, payload, IntPtr.Zero\)[\s\S]*?Reject\(\(\) => profile.RequireCurrent\(\)\);[\s\S]*?CreateHardLinkW\(alias, profileLayout.LogFile, IntPtr.Zero\)/);
    assert.doesNotMatch(profile, /File\.Write|Directory\.CreateDirectory|Process\.Start/);
});


test('broker profile authority reads fixed installed client registration and pins it through verification', async () => {
    const registered = await readFile('apps/broker/Veil.VolumeBroker/CefRegisteredProfileLease.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(registered, /Environment.SpecialFolder.ProgramFiles[\s\S]*?"VEIL", "Broker", "Veil.VolumeBroker.exe"[\s\S]*?Environment.ProcessPath, expectedBroker/);
    assert.match(registered, /Environment.SpecialFolder.CommonApplicationData[\s\S]*?"VEIL", "client.json"[\s\S]*?AdminOnlyFile.RequireProtectedExecutable\(path\);\s*var registration = new FileStream\(path, FileMode.Open, FileAccess.Read, FileShare.Read\)/);
    assert.match(registered, /byte\[\] original = ReadPinned\(registration, path\);\s*string root = Parse\(original, volumeId, pipeName, expectedBroker, windows\);[\s\S]*?profile = CefProtectedProfileLease.OpenExclusive\(root, volumeGuid, windows, readStatus, authorityCurrent\)/);
    assert.match(registered, /!remaining.Remove\(property.Name\)[\s\S]*?TextEquals\(root.GetProperty\("volumeId"\), volumeId, StringComparison.Ordinal\)[\s\S]*?TextEquals\(root.GetProperty\("pipeName"\), pipeName, StringComparison.Ordinal\)[\s\S]*?TextEquals\(root.GetProperty\("brokerImage"\), expectedBroker, StringComparison.OrdinalIgnoreCase\)[\s\S]*?JsonValueKind.True[\s\S]*?JsonValueKind.False/);
    assert.match(registered, /AdminOnlyFile.RequireProtectedExecutable\(path\);\s*Native.RequireCanonicalSingleLinkImage\(file.SafeFileHandle, path\);[\s\S]*?file.ReadExactly\(bytes\);[\s\S]*?AdminOnlyFile.RequireProtectedExecutable\(path\);\s*Native.RequireCanonicalSingleLinkImage\(file.SafeFileHandle, path\);/);
    assert.match(registered, /ReadPinned\(registration, registrationPath\).AsSpan\(\).SequenceEqual\(original\)[\s\S]*?profile.RequireCurrent\(\);[\s\S]*?ReadPinned\(registration, registrationPath\).AsSpan\(\).SequenceEqual\(original\)[\s\S]*?retired = true;/);
    const preparation = await readFile('apps/broker/Veil.VolumeBroker/CefBrokerLaunchPreparation.cs', 'utf8');
    assert.match(broker, /CandidateAuthorityCurrent\(expectedGeneration\)[\s\S]*?CefBrokerLaunchPreparation.Open\(image, digest, owner, ownerHandle,\s*AuthorityCurrent, baselinePayload, baselineSignature,\s*config.VolumeId, config.VolumeGuid, config.PipeName, backend.Status\)/);
    assert.match(preparation, /profile = CefRegisteredProfileLease.OpenInstalled\(volumeId, volumeGuid, pipeName,\s*readStatus, authorityCurrent\)/);
    assert.doesNotMatch(broker, /PrepareRegisteredProfile\(/);
    assert.doesNotMatch(protocol, /PrepareRegisteredProfile|CefRegisteredProfileLease/);
    assert.doesNotMatch(registered, /GetEnvironmentVariable|Process\.Start|CreateSuspended|ResumeRetainedRoot/);
});


test('installed broker acquires existing exclusive profile lock without takeover or mutation', async () => {
    const pin = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedDirectoryLease.cs', 'utf8');
    const profile = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedProfileLease.cs', 'utf8');
    const registration = await readFile('apps/broker/Veil.VolumeBroker/CefRegisteredProfileLease.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    assert.match(pin, /OpenExclusiveProfileLock\(string productRoot,[\s\S]*?Path.Combine\(productRoot, "profile.lock"\);[\s\S]*?CreateFileW\(path, 0xC0000000, FileShare.None, IntPtr.Zero,\s*FileMode.Open, 0x00200000, IntPtr.Zero\);[\s\S]*?RequireRegularFile\(handle, path, volume\);[\s\S]*?return new ExclusiveProfileLock/);
    const owner = pin.slice(pin.indexOf('internal sealed class ExclusiveProfileLock'), pin.indexOf('private static string FinalPath'));
    assert.match(owner, /handle.IsClosed \|\| handle.IsInvalid[\s\S]*?RequireRegisteredProtection\(volume, readStatus\(\)\);\s*RequireRegularFile\(handle, path, volume\);\s*RequireRegisteredProtection\(volume, readStatus\(\)\);/);
    assert.doesNotMatch(owner, /CreateFileW|OpenDirectory|OpenRegularFile/);
    assert.match(profile, /AcquireExclusiveLock\(\)\s*\{\s*RequireCurrent\(\);[\s\S]*?profileLock = CefProtectedDirectoryLease.OpenExclusiveProfileLock\(\s*layout.ProductRoot, volume, readStatus\);\s*RequireCurrent\(\);[\s\S]*?retired = true;/);
    assert.match(profile, /retired = disposed = true;[\s\S]*?try \{ log\?\.Dispose\(\); \}\s*finally\s*\{\s*try\s*\{\s*try \{ provisionedLibrary\?\.Dispose\(\); \}\s*finally \{ for \(int i = directories.Count - 1; i >= 0; --i\) directories\[i\].Dispose\(\); \}\s*\}\s*finally \{ profileLock\?\.Dispose\(\); \}/);
    assert.match(registration, /profile = CefProtectedProfileLease.OpenExclusive\(root, volumeGuid, windows, readStatus, authorityCurrent\);\s*var lease = new CefRegisteredProfileLease/);
    assert.match(fixture, /missingLock.AcquireExclusiveLock\(\)[\s\S]*?desktopLock = new FileStream\(profileLockPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None\)[\s\S]*?owned.AcquireExclusiveLock\(\);[\s\S]*?CreateHardLinkW\(lockAlias, profileLockPath, IntPtr.Zero\)/);
});


test('registered environment requires the broker exclusive lock and separate process contention retires preparation', async () => {
    const profile = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedProfileLease.cs', 'utf8');
    const registration = await readFile('apps/broker/Veil.VolumeBroker/CefRegisteredProfileLease.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    assert.match(profile, /VerifiedExclusiveEnvironment\(\)\s*\{\s*ObjectDisposedException.ThrowIf\(disposed, this\);\s*if \(profileLock is null\)\s*throw new UnauthorizedAccessException[\s\S]*?return VerifiedEnvironment\(\);/);
    assert.match(registration, /GetEnvironmentSnapshot\(\s*CefProcessTokenObserver.LaunchTokenLease token\)\s*\{[\s\S]*?RequireCurrent\(\);\s*try\s*\{\s*token.RequireProfileAccess\(profile\);\s*var environment = profile.VerifiedExclusiveEnvironment\(\);\s*RequireCurrent\(\);\s*token.RequireCurrent\(\);/);
    assert.match(fixture, /string lockAlias = Path.Combine\(profileFixture, "profile-lock-alias"\);\s*Check\(CreateHardLinkW\(lockAlias, profileLockPath, IntPtr.Zero\)/);
    assert.match(fixture, /args is \["--profile-lock-fixture", var lockPath\][\s\S]*?new FileStream\(lockPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None\)/);
    assert.match(fixture, /ArgumentList = \{ "--profile-lock-fixture", profileLockPath \}[\s\S]*?Reject\(\(\) => refused.AcquireExclusiveLock\(\)\);[\s\S]*?lockOwner.WaitForExit\(10000\)[\s\S]*?Reject\(\(\) => refused.AcquireExclusiveLock\(\)\);[\s\S]*?fresh.AcquireExclusiveLock\(\);[\s\S]*?fresh.VerifiedExclusiveEnvironment\(\)/);
});


test('registered CEF environment requires actual user-token filesystem access without service fallback', async () => {
    const observer = await readFile('apps/broker/Veil.VolumeBroker/CefProcessTokenObserver.cs', 'utf8');
    const pin = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedDirectoryLease.cs', 'utf8');
    const profile = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedProfileLease.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    assert.match(observer, /RequireProfileAccess\(CefProtectedProfileLease profile\)[\s\S]*?RequireCurrent\(\);\s*if \(!DuplicateTokenEx\(duplicate, 0x000C, IntPtr.Zero, 2, 2, out var access\)\)[\s\S]*?ReadTokenSnapshot\(access, sourceSnapshot.Token.Identity, true, impersonation: true\);[\s\S]*?CefLaunchTokenPolicy.RequireDuplicate\(duplicateSnapshot, snapshot\);\s*RequireCurrent\(\);\s*profile.RequireUserAccess\(access\);[\s\S]*?CefLaunchTokenPolicy.RequireSame\(snapshot,[\s\S]*?RequireCurrent\(\);/);
    assert.match(observer, /before.TokenType != \(impersonation \? 2 : 1\)[\s\S]*?before.ImpersonationLevel != 2/);
    assert.match(pin, /OpenAccess\(path, writable \? 0xA7u : 0xA0u\);\s*RequireDirectory\(observed, path, volume\);\s*RequireSameIdentity\(handle, observed\);/);
    assert.match(pin, /CreateFileW\(path, rights, FileShare.ReadWrite, IntPtr.Zero,\s*FileMode.Open, 0x02000000 \| 0x00200000/);
    assert.match(pin, /OpenAccess\(path, 0x87\);\s*RequireRegularFile\(observed, path, volume\);\s*RequireSameIdentity\(handle, observed\);/);
    // Scope this check to the outer profile method, not the library inspection's
    // similarly named method. Both impersonation scopes have independent contracts.
    const methodStart = profile.indexOf('\n    internal void RequireUserAccess(SafeAccessTokenHandle access)');
    assert.ok(methodStart >= 0, 'outer profile access method missing');
    const profileMethod = profile.slice(methodStart, profile.indexOf('\n    public void Dispose()', methodStart));
    const impersonationStart = profileMethod.indexOf('WindowsIdentity.RunImpersonated(access,');
    assert.ok(impersonationStart >= 0, 'outer profile impersonation missing');
    const scope = profileMethod.slice(impersonationStart, profileMethod.indexOf('});', impersonationStart) + 3);
    assert.match(scope, /directories\[i\].RequireUserAccess\(i >= writableStart\);[\s\S]*?log\?\.RequireUserAccess\(\);/);
    assert.doesNotMatch(scope, /readStatus|authorityCurrent|RequireCurrent\(|File\.Write|CreateDirectory/);
    assert.match(profile, /RequireUserAccess\(SafeAccessTokenHandle access\)[\s\S]*?RequireCurrent\(\);[\s\S]*?profileLock is null[\s\S]*?WindowsIdentity.RunImpersonated[\s\S]*?RequireCurrent\(\);[\s\S]*?catch\s*\{\s*retired = true;/);
    assert.match(fixture, /var scratchDeny = DenyRule\(originalAcl, FileSystemRights.CreateFiles\);\s*deniedAcl.AddAccessRule\(scratchDeny\);[\s\S]*?scratch.SetAccessControl\(deniedAcl\);\s*Reject\(\(\) => deniedProfile.RequireUserAccess\(fixtureUser.AccessToken\)\);[\s\S]*?liveAcl.RemoveAccessRuleSpecific\(scratchDeny\);\s*scratch.SetAccessControl\(liveAcl\)/);
});


test('suspended broker creation owns the registered profile and uses only its token-verified environment', async () => {
    const prep = await readFile('apps/broker/Veil.VolumeBroker/CefBrokerLaunchPreparation.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const lifetime = await readFile('apps/broker/Veil.VolumeBroker/CefPreparedCreationLifetime.cs', 'utf8');
    const session = await readFile('apps/broker/Veil.VolumeBroker/CefProcessModuleObserver.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    assert.match(prep, /private readonly CefRegisteredProfileLease profile;/);
    assert.match(prep, /token = CefProcessTokenObserver.LaunchTokenLease.Acquire\(ownerHandle, owner\);[\s\S]*?profile = CefRegisteredProfileLease.OpenInstalled\(volumeId, volumeGuid, pipeName,\s*readStatus, authorityCurrent\);[\s\S]*?registration, image, token, verifier, owner, ownerHandle, profile\);\s*prepared.RequireCurrent\(\);/);
    assert.match(prep, /catch\s*\{[\s\S]*?try \{ profile\?\.Dispose\(\); \}[\s\S]*?try \{ token\?\.Dispose\(\); \}[\s\S]*?registration\?\.Dispose\(\)/);
    assert.match(prep, /token.RequireCurrent\(\);\s*profile.RequireCurrent\(\);\s*token.RequireCurrent\(\);\s*if \(!authorityCurrent\(\)\)/);
    assert.match(prep, /creationAttempted = true;\s*RequireCurrent\(\);\s*var environment = profile.GetEnvironmentSnapshot\(token\);[\s\S]*?RequireCurrent\(\);\s*outer.CreateRetainedDiagnosticPair\(inner, token, path, environment, custody\);/);
    assert.equal((prep.match(/profile.GetEnvironmentSnapshot\(token\)/g) ?? []).length, 4);
    assert.match(prep, /outer.RequirePreparedPrivateRoot\(inner, owner, ownerHandle, identity, root\);\s*RequireCurrent\(\);\s*\}\);/);
    assert.match(prep, /session.RequirePreparedForHandoff\(\);[\s\S]*?_ = profile.GetEnvironmentSnapshot\(token\);\s*RequireCurrent\(\);\s*outer.RequirePreparedPrivateRoot\(inner, owner, ownerHandle, identity, root\);\s*RequireCurrent\(\);\s*return session;/);
    assert.doesNotMatch(prep, /GetEnvironmentVariables|new Dictionary<string, string\?>|ResumeThread|ResumeRetainedRoot|TakeVerified/);
    assert.match(prep, /public void Dispose\(\)[\s\S]*?try \{ profile.Dispose\(\); \}[\s\S]*?try \{ token.Dispose\(\); \}[\s\S]*?registration.Dispose\(\)/);
    assert.match(broker, /new CefPreparedCreationLifetime\(outer, inner, preparation,\s*preparation.CreateDiagnosticCandidate\);[\s\S]*?diagnosticSession.RegisterAndActivate/);
    assert.match(lifetime, /lifetime = new CefRetainedLifetime\(prerequisites, inner, outer\)/);
    assert.match(lifetime, /return lifetime\.TryRelease\(\(\) => TryDrainAll\(milliseconds,\s*custody\.TryDrainAndRelease, outer\.TerminateAndDrain, inner\.TerminateAndDrain,\s*\(\) => outer\.HasNoActiveProcesses\(\) && inner\.HasNoActiveProcesses\(\)\)\);/);
    assert.match(session, /if \(borrowedCreation is not null\)\s*throw new UnauthorizedAccessException\("CEF prepared successor activation is disabled\."\);/);
    assert.equal((broker.match(/RunDiagnosticCreationProbe\(/g) ?? []).length, 2);
    assert.match(fixture, /var retained = new CefRetainedLifetime\(retainedProfile\);\s*Check\(!retained.TryRelease\(\(\) => false\)[\s\S]*?Reject\(\(\) => competing.AcquireExclusiveLock\(\)\);[\s\S]*?retained.TryRelease\(\(\) => true\)[\s\S]*?next.AcquireExclusiveLock\(\);/);
});


test('prepared drain independently attempts every private stop before releasing protected prerequisites', async () => {
    const life = await readFile('apps/broker/Veil.VolumeBroker/CefPreparedCreationLifetime.cs', 'utf8');
    const fixture = await readFile('tests/security/CefContainmentCheck/Program.cs', 'utf8');
    assert.match(life, /try \{ return drain\(Remaining\(\)\); \}[\s\S]*?failure \?\?= error;\s*return false;/);
    assert.match(life, /bool custodyDrained = Attempt\(drainCustody\);\s*bool outerDrained = Attempt\(drainOuter\);\s*bool innerDrained = Attempt\(drainInner\);\s*if \(failure is not null\)[\s\S]*?return custodyDrained && outerDrained && innerDrained && verifyEmpty\(\);/);
    assert.match(fixture, /foreach \(int failedStage in new\[\] \{ 0, 1, 2, 3 \}\)[\s\S]*?retained.TryRelease\(Drain\);[\s\S]*?!released && pin.CanRead[\s\S]*?retried = true;\s*Check\(retained.TryRelease\(Drain\) && !pin.CanRead/);
});


test('broker retry worker preserves relock obligations and resets its flag under serial', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const policy = await readFile('apps/broker/Veil.VolumeBroker/CefSessionObservationPolicy.cs', 'utf8');
    const fixture = await readFile('tests/security/CefContainmentCheck/Program.cs', 'utf8');
    const worker = broker.slice(broker.indexOf('private async Task RetryCefStopsAsync()'), broker.indexOf('private bool RefreshAuthenticatedOwner('));
    assert.match(worker, /await serial.WaitAsync\(\);\s*bool continueRetry = false;\s*try[\s\S]*?CefStopRetryPolicy.TryAttempt\(RetryUnresolvedCefStops,[\s\S]*?AttemptUnconfirmed[\s\S]*?CefStopRetryPolicy.ShouldContinue\(attempt, 30, pending, failure\)/);
    assert.match(worker, /finally\s*\{[\s\S]*?if \(!continueRetry\) cefStopRetryRunning = false;\s*serial.Release\(\);/);
    assert.match(policy, /internal static Exception\? TryAttempt\(Action cleanup, Action relock\)[\s\S]*?try\s*\{\s*cleanup\(\);\s*relock\(\);\s*return null;\s*\}\s*catch \(Exception error\) when \(error is not OutOfMemoryException\)\s*\{\s*return error;/);
    assert.match(policy, /return attempt < maximumAttempts - 1 && \(pending \|\| failure is not null\);/);
    assert.match(fixture, /foreach \(int failedPhase in new\[\] \{ 0, 1 \}\)[\s\S]*?ReferenceEquals\(failure, injected\) && obligation.Pending[\s\S]*?CefStopRetryPolicy.ShouldContinue\(29, 30, obligation.Pending, failure\)[\s\S]*?retried = true;[\s\S]*?!obligation.Pending/);
});


test('owner revocation attempts all independent cleanup phases and preserves the first recoverable failure', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const policy = await readFile('apps/broker/Veil.VolumeBroker/CefSessionObservationPolicy.cs', 'utf8');
    const fixture = await readFile('tests/security/CefContainmentCheck/Program.cs', 'utf8');
    const clear = broker.slice(broker.indexOf('private void ClearAuthenticatedOwner()'), broker.indexOf('private void RevokePendingCefChild()'));
    assert.match(clear, /diagnosticRelock\.Request\(unlockOwner\);[\s\S]*?authenticatedGeneration = null;\s*authenticatedOwner = null;\s*authenticatedOwnerHandle = null;\s*CefOwnerRevocationCleanup.Run\(diagnosticSession\.Retire, RevokePendingCefChild,\s*RetryDiagnosticSession,/);
    assert.match(clear, /if \(unresolvedCefStops\.Count != 0 \|\| diagnosticSession\.CleanupPending \|\| diagnosticRelock\.Pending \|\|\s*CefMigrationReviewerLaunchScope\.SessionOccupied\)\s*EnsureCefStopRetry\(\);/);
    assert.match(policy, /internal static class CefOwnerRevocationCleanup[\s\S]*?catch \(Exception error\) when \(error is not OutOfMemoryException\)[\s\S]*?failure \?\?= error;[\s\S]*?Attempt\(retire\);\s*Attempt\(revokePending\);\s*Attempt\(retry\);\s*Attempt\(schedule\);\s*if \(failure is not null\)\s*System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture\(failure\).Throw\(\);/);
    assert.match(fixture, /foreach \(int failedPhase in new\[\] \{ 0, 1, 2, 3, 4 \}\)[\s\S]*?phases.SequenceEqual\(new\[\] \{ 0, 1, 2, 3 \}\)[\s\S]*?slot.CleanupPending && slot.Current\(generation\) is null[\s\S]*?candidate.AllowRelease = true;[\s\S]*?slot.TryReleaseRetired\(0\) && obligation.TryComplete/);
});


test('installed broker takes existing exclusive profile lock before inspecting CEF descendants', async () => {
    const profile = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedProfileLease.cs', 'utf8');
    const registration = await readFile('apps/broker/Veil.VolumeBroker/CefRegisteredProfileLease.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    assert.match(profile, /internal static CefProtectedProfileLease OpenExclusive[\s\S]*?OpenCore\(registeredProductRoot, registeredVolume, windowsDirectory, readStatus, authorityCurrent, true\)/);
    assert.match(profile, /foreach \(string path in ancestors\)[\s\S]*?if \(acquireExclusive\)[\s\S]*?exclusive = CefProtectedDirectoryLease.OpenExclusiveProfileLock\(\s*layout.ProductRoot, registeredVolume, readStatus\);[\s\S]*?foreach \(string path in layout.Directories\)[\s\S]*?if \(LogExists\(layout.LogFile\)\)[\s\S]*?lease.profileLock = exclusive;\s*lease.RequireCurrent\(\);\s*return lease;/);
    assert.match(profile, /catch\s*\{[\s\S]*?try \{ log\?\.Dispose\(\); \}[\s\S]*?finally \{ exclusive\?\.Dispose\(\); \}[\s\S]*?throw;/);
    assert.match(registration, /profile = CefProtectedProfileLease.OpenExclusive\(root, volumeGuid, windows, readStatus, authorityCurrent\);/);
    assert.doesNotMatch(registration, /profile.AcquireExclusiveLock\(\)/);
    assert.match(fixture, /Directory.Delete\(profileLayout.Cache\);\s*using \(var busy = new FileStream[\s\S]*?error.NativeErrorCode == 32[\s\S]*?Check\(incompleteRefused && !Directory.Exists\(profileLayout.Cache\)[\s\S]*?using \(var recovered = new FileStream[\s\S]*?Directory.CreateDirectory\(profileLayout.Cache\);[\s\S]*?first.VerifiedExclusiveEnvironment\(\).Count == 7/);
});


test('isolated profile provisioning is terminal and cannot count as candidate verification', async () => {
    const entry = await readFile('apps/desktop/Engine/CefProtectedPreflightEntry.cs', 'utf8');
    const session = await readFile('apps/desktop/ProtectedProfileSession.cs', 'utf8');
    const program = await readFile('apps/desktop/Program.cs', 'utf8');
    const provision = session.slice(session.indexOf('internal void PrepareLayoutOnly()'), session.indexOf('internal IReadOnlyDictionary<string, string?> PrepareChildEnvironment()'));
    assert.match(session, /#if VEIL_CEF_PREFLIGHT_ONLY\s*\/\/[^\n]*\s*\/\/[^\n]*\s*internal void PrepareLayoutOnly\(\)\s*\{\s*RequireCurrentPreparation\(\);\s*_ = CefProtectedProfilePreparation\.Prepare\(ProductRoot, session\.broker, StillAuthorized\);\s*RequireCurrentPreparation\(\);\s*\}\s*#endif/);
    assert.doesNotMatch(provision, /PrepareRegisteredRuntime|StageSuspendedChild|GetEnvironmentVariables|CreateSuspended|Resume/);
    assert.match(entry, /internal const uint ProfilePreparedOnly = 30;[\s\S]*?uint expected = brokerProbe \? SuspendedProbeVerified :\s*prepareOnly \? ProfilePreparedOnly : CefDisabledPreflight\.VerifiedButDisabled;/);
    assert.match(entry, /if \(prepareOnly\)\s*\{[\s\S]*?using \(var profile = session\.AcquireCefPreparationLease\(\)\)\s*profile\.PrepareLayoutOnly\(\);\s*result = ProfilePreparedOnly;\s*\}\s*else\s*\{\s*result = CefDisabledLaunchCoordinator\.RunPreflight\(session\);\s*\}/);
    assert.match(entry, /if \(result != expected \|\| notifications\.LockRequested\) return 1;\s*if \(!brokerProbe\) session\.CompleteCefPreflightCleanup\(\);[\s\S]*?return !notifications\.LockRequested && result == expected\s*\? \(int\)expected : 1;/);
    assert.doesNotMatch(program, /--cef-prepare-profile|PrepareLayoutOnly|ProfilePreparedOnly/);
});


test('broker verifies fresh user profile access before accepting a creation slot', async () => {
    const prep = await readFile('apps/broker/Veil.VolumeBroker/CefBrokerLaunchPreparation.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    const open = prep.slice(prep.indexOf('internal static CefBrokerLaunchPreparation Open('), prep.indexOf('internal void RequireCurrent()'));
    assert.match(open, /token = CefProcessTokenObserver.LaunchTokenLease.Acquire\(ownerHandle, owner\);[\s\S]*?profile = CefRegisteredProfileLease.OpenInstalled[\s\S]*?prepared.RequireCurrent\(\);[\s\S]*?_ = profile.GetEnvironmentSnapshot\(token\);\s*prepared.RequireCurrent\(\);\s*return prepared;/);
    assert.match(open, /catch\s*\{[\s\S]*?try \{ profile\?\.Dispose\(\); \}[\s\S]*?try \{ token\?\.Dispose\(\); \}[\s\S]*?try \{ image\?\.Dispose\(\); \}[\s\S]*?finally \{ registration\?\.Dispose\(\); \}/);
    assert.match(broker, /preparation = PrepareDiagnosticLaunch\(expectedGeneration, baselinePayload, baselineSignature\);\s*outer = CefBrokerOwnedJob.CreateDisabledCandidate\(\);\s*inner = CefBrokerOwnedJob.CreateDisabledCandidate\(\);[\s\S]*?diagnosticSession.RegisterAndActivate/);
    assert.match(fixture, /using \(var retiredProfile = CefProtectedProfileLease.OpenExclusive[\s\S]*?authority = false;\s*Reject\(\(\) => retiredProfile.VerifiedExclusiveEnvironment\(\)\);\s*authority = true;\s*Reject\(\(\) => retiredProfile.VerifiedExclusiveEnvironment\(\)\);[\s\S]*?using var refused = CefProtectedProfileLease.OpenExclusive[\s\S]*?using \(var freshProfile = CefProtectedProfileLease.OpenExclusive[\s\S]*?freshProfile.VerifiedExclusiveEnvironment\(\).Count == 7/);
});


test('terminal broker probe latches relock after pre-creation refusal without touching stale owners', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const policy = await readFile('apps/broker/Veil.VolumeBroker/CefSessionObservationPolicy.cs', 'utf8');
    const fixture = await readFile('tests/security/CefContainmentCheck/Program.cs', 'utf8');
    const probe = broker.slice(broker.indexOf('private void RunDiagnosticCreationProbe('), broker.indexOf('private CefDiagnosticActivationOutcome TryRegisterDiagnosticSession('));
    assert.match(probe, /if \(config.Development \|\| diagnosticRelock\.Pending \|\| diagnosticSession\.Occupied \|\|[\s\S]*?authenticatedGeneration is null \|\|\s*!ReferenceEquals\(unlockOwner, expectedGeneration\)\)\s*throw new UnauthorizedAccessException[\s\S]*?preparation = PrepareDiagnosticLaunch/);
    assert.match(probe, /if \(!accepted\)[\s\S]*?finally \{ preparation\?\.Dispose\(\); \}[\s\S]*?finally\s*\{[\s\S]*?if \(diagnosticRelock\.RequestIfCurrent\(expectedGeneration, unlockOwner\)\)\s*\{\s*try \{ ClearAuthenticatedOwner\(\); \}\s*finally \{ EnsureCefStopRetry\(\); \}/);
    assert.match(policy, /internal bool RequestIfCurrent\(object expectedGeneration, object\? currentGeneration\)\s*\{[\s\S]*?if \(!ReferenceEquals\(expectedGeneration, currentGeneration\)\) return false;\s*Request\(expectedGeneration\);\s*return ReferenceEquals\(generation, expectedGeneration\);/);
    assert.match(fixture, /!terminalRelock\.RequestIfCurrent\(staleGeneration, currentGeneration\)[\s\S]*?terminalRelock\.RequestIfCurrent\(currentGeneration, currentGeneration\)[\s\S]*?!terminalRelock\.RequestIfCurrent\(staleGeneration, staleGeneration\)[\s\S]*?lockAttempts == 0[\s\S]*?terminalRelock.Pending && lockAttempts == 1[\s\S]*?!terminalRelock.Pending && lockAttempts == 2/);
});


test('terminal diagnostic obtains only fixed installed baseline input before independent trust verification', async () => {
    const signed = await readFile('apps/broker/Veil.VolumeBroker/CefSignedSystemModuleBaseline.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const prep = await readFile('apps/broker/Veil.VolumeBroker/CefBrokerLaunchPreparation.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefSignedSystemModuleBaselineTests.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(signed, /ReadInstalledDiagnosticInputs\(\)\s*\{[\s\S]*?SpecialFolder.ProgramFiles[\s\S]*?"VEIL", "Broker"[\s\S]*?Environment.ProcessPath[\s\S]*?"Veil.VolumeBroker.exe"[\s\S]*?"cef-system-baseline.json"[\s\S]*?"cef-system-baseline.sig"[\s\S]*?using var payload = OpenPinnedInput\(payloadPath\);\s*using var signature = OpenPinnedInput\(signaturePath\);[\s\S]*?ReadBoundedInput\(payload, 1, MaxPayloadBytes\)[\s\S]*?ReadBoundedInput\(signature, 384, 512\)[\s\S]*?detached.Length is not \(384 or 512\)[\s\S]*?RequireInputPin\(payload, payloadPath\);\s*RequireInputPin\(signature, signaturePath\);/);
    assert.match(signed, /OpenPinnedInput\(string path\)\s*\{\s*AdminOnlyFile.RequireProtectedExecutable\(path\);\s*var file = new FileStream\(path, FileMode.Open, FileAccess.Read, FileShare.Read\);[\s\S]*?RequireInputPin\(file, path\);[\s\S]*?catch \{ file.Dispose\(\); throw; \}/);
    assert.match(signed, /RequireInputPin\(FileStream file, string path\)\s*\{\s*AdminOnlyFile.RequireProtectedExecutable\(path\);\s*Native.RequireCanonicalSingleLinkImage\(file.SafeFileHandle, path\);/);
    assert.match(signed, /long length = input.Length;\s*if \(length < minimum \|\| length > maximum\)[\s\S]*?input.Position = 0;\s*byte\[\] bytes = new byte\[checked\(\(int\)length\)\];\s*input.ReadExactly\(bytes\);\s*if \(input.Length != length \|\| input.ReadByte\(\) != -1\)/);
    assert.match(broker, /private void RunDiagnosticCreationProbe\(object expectedGeneration\)[\s\S]*?try\s*\{\s*var \(baselinePayload, baselineSignature\) = CefSignedSystemModuleBaseline.ReadInstalledDiagnosticInputs\(\);\s*preparation = PrepareDiagnosticLaunch\(expectedGeneration, baselinePayload, baselineSignature\);/);
    assert.match(prep, /VerifyInstalledTrust\(baselinePayload, baselineSignature\);\s*verifier.RequireBoundTrust\(\);/);
    assert.match(fixture, /ReadBoundedInput\(input, 1, 1024 \* 1024\)[\s\S]*?Verify\(snapshot, signature, publicKey, host, 7\)[\s\S]*?new\[\] \{ 0, 1024 \* 1024 \+ 1 \}[\s\S]*?new\[\] \{ 383, 513 \}/);
    assert.doesNotMatch(protocol, /ReadInstalledDiagnosticInputs|RunDiagnosticCreationProbe|baselinePayload|baselineSignature/);
});


test('suspended broker diagnostic IPC exists only in separate build and requires verified relock', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const project = await readFile('apps/broker/Veil.VolumeBroker/Veil.VolumeBroker.csproj', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    const testProject = await readFile('tests/security/CefProcessBindingCheck/CefProcessBindingCheck.csproj', 'utf8');
    for (const source of [project, testProject])
        assert.match(source, /<PropertyGroup Condition="'\$\(Configuration\)' == 'CefDiagnostic'">\s*<DefineConstants>\$\(DefineConstants\);VEIL_CEF_DIAGNOSTIC_IPC<\/DefineConstants>/);
    assert.match(protocol, /#if VEIL_CEF_DIAGNOSTIC_IPC\s*ProbeCefSuspended, CheckCefRuntimeAuthority,\s*#endif/);
    assert.match(broker, /#if VEIL_CEF_DIAGNOSTIC_IPC\s*case BrokerCommand.ProbeCefSuspended:[\s\S]*?config.Development \|\| config.Backend != "bitlocker"[\s\S]*?authenticatedOwner != client[\s\S]*?Native.SameLiveProcess\(probeOwner, pipeClient\)[\s\S]*?diagnosticSession.Occupied \|\| diagnosticRelock.Pending[\s\S]*?RunDiagnosticCreationProbe\(probeGeneration\);\s*if \(!diagnosticRelock.Pending \|\| !TryCompleteDiagnosticRelock\(\)\)[\s\S]*?status = backend.Status\(\);\s*if \(!Registered\(status\) \|\| status.Unlocked \|\| !status.ReadyToUnlock\)[\s\S]*?return Protocol.CefSuspendedProbeVerified\(status\);[\s\S]*?#endif/);
    assert.match(protocol, /#if VEIL_CEF_DIAGNOSTIC_IPC(?:(?!#endif)[\s\S])*?internal static byte\[\] CefSuspendedProbeVerified[\s\S]*?status.Unlocked \|\| !status.ReadyToUnlock[\s\S]*?cefSuspendedProbeVerified = true, volumeGuid = status.VolumeGuid[\s\S]*?#endif/);
    assert.match(fixture, /#if VEIL_CEF_DIAGNOSTIC_IPC[\s\S]*?probe.Command == BrokerCommand.ProbeCefSuspended[\s\S]*?#else\s*RejectProbe\(probeRequest\);\s*#endif/);
});


test('desktop suspended probe is one-shot, broker-owned, and requires exact terminal receipt and cleanup', async () => {
    const entry = await readFile('apps/desktop/Engine/CefProtectedPreflightEntry.cs', 'utf8');
    const session = await readFile('apps/desktop/ProtectedProfileSession.cs', 'utf8');
    const client = await readFile('apps/desktop/BrokerClient.cs', 'utf8');
    const wire = await readFile('apps/desktop/Engine/CefStageWire.cs', 'utf8');
    const probe = session.slice(session.indexOf('internal void RunBrokerSuspendedProbe()'), session.indexOf('internal void CompleteCefPreflightCleanup()'));
    assert.match(entry, /if \(brokerProbe\)\s*\{\s*session.RunBrokerSuspendedProbe\(\);\s*result = SuspendedProbeVerified;\s*\}\s*else if \(prepareOnly\)/);
    assert.match(probe, /RequireBrokerOwner\(\);[\s\S]*?broker.ProbeCefSuspended\(guid\);[\s\S]*?var locked = broker.QueryRegisteredVolume\(\);[\s\S]*?Unlocked: false, ReadyToUnlock: true[\s\S]*?string.Equals\(locked.VolumeGuid, guid, StringComparison.OrdinalIgnoreCase\)[\s\S]*?if \(attachedHere\)[\s\S]*?broker.Detach\(\);[\s\S]*?broker.QueryRegisteredVolume\(\) is not null[\s\S]*?disposed = true;/);
    assert.doesNotMatch(probe, /AcquireCefPreparationLease|CreateSuspended|broker.Lock\(|broker.Unlock\(/);
    assert.equal((probe.match(/broker.ProbeCefSuspended\(/g) ?? []).length, 1);
    assert.match(client, /#if VEIL_CEF_PREFLIGHT_ONLY[\s\S]*?internal void ProbeCefSuspended[\s\S]*?SendCommand\("ProbeCefSuspended"\);[\s\S]*?IsSuspendedProbeReply[\s\S]*?#endif/);
    assert.match(client, /#if VEIL_CEF_PREFLIGHT_ONLY\s*if \(command == "ProbeCefSuspended"\) VerifyServer\(pipe\);\s*#endif/);
    assert.match(wire, /IsSuspendedProbeReply[\s\S]*?ExactObject\(root, "ok", "cefSuspendedProbeVerified", "volumeGuid"\)[\s\S]*?JsonValueKind.True[\s\S]*?JsonValueKind.True[\s\S]*?string.Equals\(guid.GetString\(\), expectedGuid, StringComparison.OrdinalIgnoreCase\)/);
});


test('diagnostic trust enrollment is create-only and binds independent release anchors before writes', async () => {
    const entry = await readFile('apps/broker/Veil.VolumeBroker/Program.cs', 'utf8');
    const registry = await readFile('apps/broker/Veil.VolumeBroker/CefSystemBaselineTrustState.cs', 'utf8');
    const update = await readFile('apps/broker/Veil.VolumeBroker/CefSystemBaselineTrustUpdate.cs', 'utf8');
    assert.match(entry, /#if VEIL_CEF_DIAGNOSTIC_IPC[\s\S]*?--cef-enroll-diagnostic-trust[\s\S]*?--disposable-vm[\s\S]*?WindowsBuiltInRole.Administrator[\s\S]*?ReadInstalledDiagnosticInputs\(\)[\s\S]*?InstallDiagnosticTrust\(payload, signature,[\s\S]*?DecodeDigest\(payloadSha256\)[\s\S]*?#endif/);
    assert.match(update, /PrepareDiagnosticEnrollment[\s\S]*?FixedTimeEquals\(SHA256.HashData\(payload\), independentPayloadSha256\)[\s\S]*?PrepareEnrollment\(payload, signature, publicKey, independentKeySha256,[\s\S]*?prepared.next.MinimumSequence != independentSequence[\s\S]*?authority.RequireIndependent\(prepared.next\);\s*return new\(null, prepared.next, host, authority\);/);
    assert.match(registry, /InstallDiagnosticTrust[\s\S]*?RequireMaintenanceAuthority\(\);[\s\S]*?PrepareDiagnosticEnrollment[\s\S]*?CefSystemBaselineWriterLock.Acquire\(\)[\s\S]*?RequireExpectedAndCopyRecord\(null,[\s\S]*?InstallApprovalAuthority\(approvalKey, approvalAnchor\);\s*authority.RequireSame\(ReadApprovalAuthorityStable\(\)\);\s*Publish\(update\);[\s\S]*?VerifyInstalledTrust\(payload, signature\).RequireBoundTrust\(\);/);
});


test('protected lifecycle adapter remains disconnected from product startup', async () => {
    const cmake = await readFile('apps/cef-smoke/CMakeLists.txt', 'utf8');
    const product = await readFile('apps/cef-smoke/product_candidate.cc', 'utf8');
    const adapter = await readFile('apps/cef-smoke/protected_cef_lifecycle.cc', 'utf8');
    const lifecycle = await readFile('apps/cef-smoke/protected_lifecycle.h', 'utf8');
    assert.match(cmake, /target_sources\(veil-cef-product PRIVATE protected_cef_lifecycle\.cc protected_fixed_fixture\.cc\)/);
    assert.doesNotMatch(product, /RunProtectedCefLifecycle|CefInitialize\s*\(|CefExecuteProcess\s*\(|CefShutdown\s*\(/);
    assert.match(adapter, /CefExecuteProcess\(args, nullptr, sandbox_info\)[\s\S]*?PrepareProtectedInitializationSettings\(registration\)[\s\S]*?CefInitialize\(args, \*settings, nullptr, sandbox_info\)[\s\S]*?RunProtectedFixedFixture\(kProtectedSyntheticPage, current\)[\s\S]*?CefShutdown\(\)/);
    assert.match(lifecycle, /if \(!outcome\.browsers_closed\) return \{Status::kCleanupUnconfirmed\};[\s\S]*?try \{ shutdown\(\); \}/);
});


test('protected execution authority is sticky and broker monitoring retains the exact slot', async () => {
    const lifecycle = await readFile('apps/cef-smoke/protected_lifecycle.h', 'utf8');
    const slot = await readFile('apps/broker/Veil.VolumeBroker/CefSessionObservationPolicy.cs', 'utf8');
    assert.match(lifecycle, /bool retired = false;[\s\S]*?if \(retired\) return false;[\s\S]*?require_current\(\)[\s\S]*?retired = true;[\s\S]*?fixture\(current\)/);
    assert.match(slot, /ObserveCurrent\(object\? expectedGeneration, Action<T> observe\)[\s\S]*?!ReferenceEquals\(generation, expectedGeneration\)[\s\S]*?observing = true;[\s\S]*?observe\(candidate\);[\s\S]*?Retire\(\);[\s\S]*?finally \{ observing = false; \}/);
    assert.match(slot, /if \(!retired \|\| releasing \|\| activating \|\| observing\) return false;/);
});


test('runtime authority wire remains separate from redemption and unreachable for suspended creation', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const session = await readFile('apps/broker/Veil.VolumeBroker/CefProcessModuleObserver.cs', 'utf8');
    const wire = await readFile('apps/cef-smoke/broker_verification.h', 'utf8');
    const product = await readFile('apps/cef-smoke/product_candidate.cc', 'utf8');
    assert.match(broker, /#if VEIL_CEF_DIAGNOSTIC_IPC\s*else if \(request.Command == BrokerCommand.CheckCefRuntimeAuthority\)[\s\S]*?redemptionCandidate[\s\S]*?CheckCefRuntimeAuthority\(request, client, pipeClient\)[\s\S]*?#endif/);
    assert.match(session, /MatchesRuntimeMember[\s\S]*?borrowedCreation is null \|\| !activated[\s\S]*?matchesMember\(client, pipeClient\)/);
    assert.match(session, /if \(borrowedCreation is not null\)\s*throw new UnauthorizedAccessException\("CEF prepared successor activation is disabled."\);/);
    assert.match(wire, /CheckCefRuntimeAuthority/);
    assert.doesNotMatch(product, /RequestRuntimeAuthority|RunProtectedCefLifecycle/);
});


test('runtime authority samples retain one original broker object and never reopen after refusal', async () => {
    const impl = await readFile('apps/cef-smoke/broker_verification.cc', 'utf8');
    const wire = await readFile('apps/cef-smoke/broker_verification.h', 'utf8');
    const check = impl.slice(impl.indexOf('bool RuntimeAuthoritySession::Check()'));
    assert.match(impl, /struct RuntimeAuthoritySession::State[\s\S]*?process\(OpenProcess\(PROCESS_QUERY_LIMITED_INFORMATION \| SYNCHRONIZE, FALSE, pid\)\)/);
    assert.match(impl, /WaitForSingleObject\(process, 0\) != WAIT_TIMEOUT \|\| ServicePid\(\) != pid/);
    assert.match(check, /state\.latch\.Check[\s\S]*?state\.process\.get\(\), state\.pid/);
    assert.doesNotMatch(check, /OpenProcess|make_unique|ServicePid\(/);
    assert.match(wire, /if \(retired_ \|\| checking_\) \{ retired_ = true; return false; \}/);
});


test('runtime member authority compares the pipe object inside retained nested observation', async () => {
    const jobs = await readFile('apps/broker/Veil.VolumeBroker/CefBrokerOwnedJob.cs', 'utf8');
    const session = await readFile('apps/broker/Veil.VolumeBroker/CefProcessModuleObserver.cs', 'utf8');
    const roles = await readFile('apps/broker/Veil.VolumeBroker/CefRoleTokenPolicy.cs', 'utf8');
    assert.match(jobs, /ContainsPrivateRuntimeMember[\s\S]*?RequireBoundPrivatePeer\(peer, rootHandle\)[\s\S]*?ObserveLiveMember\(member\) == identity[\s\S]*?IsProcessInJob\(member, job,[\s\S]*?IsProcessInJob\(member, peerHandle,/);
    assert.match(session, /void RequireMemberRole\(ClientIdentity identity, CefRetainedProcessDiagnostic diagnostic\) =>\s*CefRuntimeRolePolicy.RequireProvisionalRole\(identity == root,\s*diagnostic.Role, diagnostic.TokenDecision\);/);
    assert.match(session, /observe = \(\) => CefNestedProcessDiagnostics.Observe\(brokerJob, peerJob, root, rootHandle,\s*registration, systemVerifier, \(identity, _, diagnostic\) =>\s*RequireMemberRole\(identity, diagnostic\)\);/);
    assert.match(session, /observeMember = \(client, pipeClient\) =>[\s\S]*?CefNestedProcessDiagnostics.Observe[\s\S]*?RequireMemberRole\(identity, diagnostic\);[\s\S]*?Native.SameLiveProcess\(handle, pipeClient\)[\s\S]*?matches != 1/);
    assert.match(roles, /void RequireProvisionalRole[\s\S]*?if \(!MatchesProvisionalRole\(isRoot, role, decision\)\)\s*throw new UnauthorizedAccessException/);
    assert.match(session, /RequireRuntimeAuthority[\s\S]*?guard.Observe\(readContext,[\s\S]*?observeMember\(client, pipeClient\)/);
    assert.match(roles, /decision == CefRoleTokenDecision.MatchesProvisionalBaseline &&\s*\(isRoot \? role == CefObservedRole.Browser : role == CefObservedRole.Renderer\)/);
});


test('fixed protected fixture requires exact load and closure evidence without product activation', async () => {
    const fixture = await readFile('apps/cef-smoke/protected_fixed_fixture.cc', 'utf8');
    const policy = await readFile('apps/cef-smoke/protected_fixture_observation.h', 'utf8');
    const entry = await readFile('apps/cef-smoke/product_candidate.cc', 'utf8');
    assert.match(fixture, /CreateBrowserSync\(window, client, kProtectedSyntheticPage/);
    assert.match(fixture, /OnBeforeClose[\s\S]*?observation\.Closed\(browser->GetIdentifier\(\)\)/);
    assert.match(fixture, /if \(!result\.browsers_closed\) return \{false, false\};[\s\S]*?DestroyWindow\(parent\)/);
    assert.match(policy, /confirmed && ready_at_close_ && !failed_, confirmed/);
    assert.doesNotMatch(entry, /RunProtectedFixedFixture|RunProtectedCefLifecycle/);
});


test('nested diagnostics bind kernel token snapshots across module observation', async () => {
    const observer = await readFile('apps/broker/Veil.VolumeBroker/CefProcessTokenObserver.cs', 'utf8');
    const nested = await readFile('apps/broker/Veil.VolumeBroker/CefProcessModuleObserver.cs', 'utf8');
    assert.match(observer, /ObserveRuntimeToken\(SafeProcessHandle process, ClientIdentity expected\)[\s\S]*?ReadSnapshot\(process, expected, inspectLaunchPrivileges: false\);\s*return new\(snapshot.Token, snapshot.AuthenticationId, snapshot.TokenId, snapshot.ModifiedId\);/);
    assert.match(nested, /var rootToken = CefProcessTokenObserver.ObserveRuntimeToken\(rootHandle, root\);[\s\S]*?var token = CefProcessTokenObserver.ObserveRuntimeToken\(handle, identity\);\s*CefRuntimeTokenSnapshot.RequireLogon\(rootToken, token\);[\s\S]*?CefProcessModuleObserver.Observe\(handle, identity,[\s\S]*?CefRuntimeTokenSnapshot.RequireSame\(token,\s*CefProcessTokenObserver.ObserveRuntimeToken\(handle, identity\)\);[\s\S]*?CefRuntimeTokenSnapshot.RequireSame\(rootToken,\s*CefProcessTokenObserver.ObserveRuntimeToken\(rootHandle, root\)\);/);
});


test('CEF role diagnostics retain closed utility claim categories without admission expansion', async () => {
    const role = await readFile('apps/broker/Veil.VolumeBroker/CefCommandRoleObserver.cs', 'utf8');
    const nested = await readFile('apps/broker/Veil.VolumeBroker/CefProcessModuleObserver.cs', 'utf8');
    assert.match(role, /record struct CefRoleDetails\(CefObservedRole Role,\s*CefUtilityService UtilityService, CefSandboxClaim SandboxClaim\)/);
    assert.match(role, /if \(service == CefUtilityService.Network\)\s*return claim == CefSandboxClaim.Network\s*\? new\(CefObservedRole.Network, service, claim\) : default;/);
    assert.match(role, /return new\(expected, details\);/);
    assert.match(nested, /if \(role != CefCommandRoleObserver.Observe\(handle, identity, root\)\)[\s\S]*?modules, role.Details, mitigations\);/);
});


test('CEF mitigation observations use read-only exact process binding and repeat checks', async () => {
    const mitigation = await readFile('apps/broker/Veil.VolumeBroker/CefProcessMitigationObserver.cs', 'utf8');
    const nested = await readFile('apps/broker/Veil.VolumeBroker/CefProcessModuleObserver.cs', 'utf8');
    assert.match(mitigation, /const uint queryAccess = 0x0400 \| 0x1000 \| 0x00100000;/);
    assert.match(mitigation, /Native.SameLiveProcess\(retained, query\)/);
    assert.match(mitigation, /if \(!GetProcessMitigationPolicy\(query, policy, out uint flags, \(UIntPtr\)sizeof\(uint\)\)\)\s*throw new Win32Exception\(\);/);
    assert.match(mitigation, /var before = CefMitigationSnapshot.Read\(Read\);\s*RequireIdentity\(\);\s*CefMitigationSnapshot.RequireSame\(before, CefMitigationSnapshot.Read\(Read\)\);\s*RequireIdentity\(\);/);
    assert.match(nested, /var mitigations = CefProcessMitigationObserver.Observe\(handle, identity\);\s*var modules = CefProcessModuleObserver.Observe[\s\S]*?CefMitigationSnapshot.RequireSame\(mitigations,\s*CefProcessMitigationObserver.Observe\(handle, identity\)\);/);
});


test('nested Win32 smoke records mitigation evidence without treating missing data as zero', async () => {
    const source = await readFile('tests/cef/CefNestedSmoke/Program.cs', 'utf8');
    assert.match(source, /MitigationSample\(string Status, MitigationFlags\? Flags, int\? Win32Error\)/);
    assert.match(source, /using var query = OpenProcess\(0x0400 \| 0x1000 \| 0x00100000, false, pid\);[\s\S]*?CompareObjectHandles\(original, query\)[\s\S]*?Contains\(original\) && Contains\(query\)[\s\S]*?outerJob.ContainsFixtureMember\(original\) && outerJob.ContainsFixtureMember\(query\)/);
    assert.match(source, /MitigationFlags Snapshot\(\) => new\(Read\(1\), Read\(2\), Read\(4\), Read\(7\), Read\(10\), Read\(13\)\);/);
    assert.match(source, /return first == second\s*\? new\("observed", first, null\)\s*: new\("policy-changed", null, null\);/);
    assert.match(source, /return new\("query-unavailable", null, error.NativeErrorCode\);/);
    assert.match(source, /scope = "last-live-sample-per-process"/);
});


test('broker lock and prospective library publication use the same serialized operation boundary', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const gate = await readFile('apps/broker/Veil.VolumeBroker/CefBrokerOperationGate.cs', 'utf8');
    assert.match(broker, /private readonly CefBrokerOperationGate serial = new\(\);/);
    assert.match(broker, /internal async Task RevokeWindowsSessionAsync\(uint sessionId\)\s*\{\s*await serial.WaitAsync\(\);[\s\S]*?ClearAuthenticatedOwner\(\);[\s\S]*?finally \{ serial.Release\(\); \}/);
    assert.match(broker, /internal async Task SecureVolumeAsync\(\)\s*\{\s*await serial.WaitAsync\(\);[\s\S]*?ClearAuthenticatedOwner\(\);[\s\S]*?finally \{ serial.Release\(\); \}/);
    assert.match(gate, /private readonly SemaphoreSlim serial = new\(1, 1\);/);
    assert.match(gate, /await WaitAsync\(cancellation\).ConfigureAwait\(false\);[\s\S]*?catch \(OperationCanceledException\) when \(cancellation.IsCancellationRequested\) \{ return false; \}[\s\S]*?if \(cancellation.IsCancellationRequested \|\| !current\(\) \|\| cancellation.IsCancellationRequested\)\s*return false;\s*return publish\(\);[\s\S]*?finally \{ Release\(\); \}/);
    assert.doesNotMatch(broker, /\bTryPublishAsync\s*\(/);
    assert.doesNotMatch(gate, /\b(?:File|Directory|Path|Native|Protocol)\./);
});



test('CEF library inspection uses fixed existing file pins under exclusive profile ownership without granting replacement', async () => {
    const layout = await readFile('apps/desktop/Engine/CefProfileLayout.cs', 'utf8');
    const profile = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedProfileLease.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const pin = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedDirectoryLease.cs', 'utf8');
    assert.match(layout, /LibraryFile = Path.Combine\(EngineRoot, "library-state.json"\);\s*LibraryStageFile = Path.Combine\(EngineRoot, "library-state.stage"\);/);
    assert.match(profile, /internal LibraryFileInspection InspectLibraryFiles\(\)\s*\{\s*RequireCurrent\(\);\s*if \(profileLock is null\)[\s\S]*?committed = CefProtectedDirectoryLease.OpenRegularFile\(layout.LibraryFile, volume, readStatus\);\s*staged = CefProtectedDirectoryLease.OpenRegularFile\(layout.LibraryStageFile, volume, readStatus\);\s*var inspection = new LibraryFileInspection\(this, committed, staged\);\s*inspection.RequireCurrent\(\);\s*return inspection;/);
    assert.match(profile, /owner.RequireCurrent\(\);\s*if \(owner.profileLock is null\)[\s\S]*?committed.RequireCurrent\(owner.readStatus\);\s*staged.RequireCurrent\(owner.readStatus\);\s*owner.RequireCurrent\(\);[\s\S]*?owner.retired = true;/);
    assert.match(pin, /FileShare.ReadWrite, IntPtr.Zero,\s*FileMode.Open, 0x02000000 \| 0x00200000/);
    assert.match(pin, /info.Links != 1/);
    assert.doesNotMatch(profile, /\bFile\.(?:Move|Replace|WriteAllText|Delete)\(/);
    assert.doesNotMatch(broker, /\bInspectLibraryFiles\s*\(/);
});



test('test-only native library first publication uses retained source identity and never replaces existing state', async () => {
    const pin = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedDirectoryLease.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const project = await readFile('apps/broker/Veil.VolumeBroker/Veil.VolumeBroker.csproj', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    assert.match(pin, /#if VEIL_CEF_PROFILE_ACCESS_TEST[\s\S]*?TryPublishNewLibraryFixture[\s\S]*?NtSetInformationFile[\s\S]*?#endif/);
    assert.match(pin, /OpenAccess\(engineRoot, 0xA1\);[\s\S]*?RequireSameIdentity\(directory.handle, directoryAccess\);[\s\S]*?CreateFileW\(stagedPath, 0x00110081, FileShare.Read, IntPtr.Zero,\s*FileMode.Open, 0x00200000, IntPtr.Zero\);/);
    assert.match(pin, /RequireRegisteredProtection\(volume, readStatus\(\)\);\s*if \(!current\(\)\) return false;\s*RequireRegularFile\(source, stagedPath, volume\);/);
    assert.match(pin, /byte\[\] name = Encoding.Unicode.GetBytes\("library-state.json"\);\s*byte\[\] buffer = new byte\[24 \+ name.Length\];[\s\S]*?WriteInt32LittleEndian\(buffer.AsSpan\(16, 4\), name.Length\);\s*name.CopyTo\(buffer, 20\);\s*int status = NtSetInformationFile\(source, out _, buffer, \(uint\)buffer.Length, 10\);\s*if \(status == 0\) return true;/);
    assert.match(fixture, /Native rename overwrote existing destination[\s\S]*?Revocation did not stop native rename[\s\S]*?Linked staging file was published[\s\S]*?Busy staging file was published[\s\S]*?Native handle first publication failed/);
    assert.doesNotMatch(broker, /\bTryPublishNewLibraryFixture\b/);
    assert.doesNotMatch(project, /VEIL_CEF_PROFILE_ACCESS_TEST/);
    assert.doesNotMatch(pin, /\bFile\.(?:Move|Replace)\(/);
});



test('prospective library access uses retained user token and actual fixed file and directory rights without service fallback', async () => {
    const pin = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedDirectoryLease.cs', 'utf8');
    const profile = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedProfileLease.cs', 'utf8');
    const observer = await readFile('apps/broker/Veil.VolumeBroker/CefProcessTokenObserver.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    assert.match(pin, /RequireLibraryDirectoryAccess\(\)[\s\S]*?OpenAccess\(path, 0xE3\);[\s\S]*?RequireDirectory\(observed, path, volume\);\s*RequireSameIdentity\(handle, observed\);/);
    assert.match(pin, /RequireLibraryDataAccess\(bool staged\)\s*\{\s*using var observed = OpenAccess\(path, staged \? 0x87u : 0x81u\);\s*RequireRegularFile\(observed, path, volume\);\s*RequireSameIdentity\(handle, observed\);/);
    assert.match(profile, /WindowsIdentity.RunImpersonated\(access, \(\) =>\s*\{[\s\S]*?owner.directories\[\^4\].RequireLibraryDirectoryAccess\(\);\s*committed.RequireLibraryDataAccess\(staged: false\);\s*staged.RequireLibraryDataAccess\(staged: true\);\s*\}\);\s*RequireCurrent\(\);[\s\S]*?owner.retired = true;/);
    assert.match(observer, /RequireLibraryAccess\(CefProtectedProfileLease.LibraryFileInspection inspection\)[\s\S]*?RequireCurrent\(\);\s*if \(!DuplicateTokenEx\(duplicate, 0x000C, IntPtr.Zero, 2, 2, out var access\)\)[\s\S]*?CefLaunchTokenPolicy.RequireDuplicate\(duplicateSnapshot, snapshot\);\s*RequireCurrent\(\);\s*inspection.RequireUserAccess\(access\);\s*CefLaunchTokenPolicy.RequireSame\(snapshot,[\s\S]*?RequireCurrent\(\);/);
    assert.match(fixture, /FileSystemRights.ReadData[\s\S]*?FileSystemRights.WriteData[\s\S]*?FileSystemRights.AppendData[\s\S]*?Reject\(\(\) => deniedInspection.RequireUserAccess\(fixtureUser.AccessToken\)\);[\s\S]*?FileSystemRights.CreateFiles, FileSystemRights.DeleteSubdirectoriesAndFiles/);
    const inspectionStart = profile.indexOf('internal sealed class LibraryFileInspection');
    const inspectionEnd = profile.indexOf('// Read-only snapshot, not a permit.', inspectionStart);
    assert.ok(inspectionStart >= 0 && inspectionEnd > inspectionStart, 'library inspection scope missing');
    const inspection = profile.slice(inspectionStart, inspectionEnd);
    const accessStart = inspection.indexOf('WindowsIdentity.RunImpersonated(access,');
    assert.ok(accessStart >= 0, 'library impersonation missing');
    const libraryScope = inspection.slice(accessStart, inspection.indexOf('});', accessStart) + 3);
    assert.match(libraryScope, /owner.directories\[\^4\].RequireLibraryDirectoryAccess\(\);\s*committed.RequireLibraryDataAccess\(staged: false\);\s*staged.RequireLibraryDataAccess\(staged: true\);/);
    assert.doesNotMatch(libraryScope, /readStatus|authorityCurrent|RequireCurrent\(|File\.Write|CreateDirectory/);
    assert.doesNotMatch(broker, /\bRequireLibraryAccess\s*\(/);
});



test('Windows ACL denial fixtures remove only their explicit deny rule and verify fresh authority', async () => {
    const fixture = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    assert.match(fixture, /GetAccessRules\(true, true, typeof\(SecurityIdentifier\)\)[\s\S]*?rule.IsInherited[\s\S]*?original.AreAccessRulesProtected == actual.AreAccessRulesProtected &&\s*AccessRules\(original\).SequenceEqual\(AccessRules\(actual\)\)/);
    assert.match(fixture, /GetAccessRules\(true, false, typeof\(SecurityIdentifier\)\)[\s\S]*?rule.IdentityReference.Equals\(sid\) && rule.AccessControlType == AccessControlType.Deny/);
    assert.match(fixture, /var fileDeny = DenyRule\(originalFileAcl, deniedRight\);\s*deniedFileAcl.AddAccessRule\(fileDeny\);[\s\S]*?finally\s*\{[\s\S]*?var liveAcl = info.GetAccessControl\(AccessControlSections.Access\);\s*liveAcl.RemoveAccessRuleSpecific\(fileDeny\);\s*info.SetAccessControl\(liveAcl\);\s*RequireRestored\(originalFileAcl, info.GetAccessControl\(AccessControlSections.Access\)\)/);
    assert.match(fixture, /var directoryDeny = DenyRule\(originalDirectoryAcl, deniedRight\);\s*deniedDirectoryAcl.AddAccessRule\(directoryDeny\);[\s\S]*?finally\s*\{\s*var liveAcl = directory.GetAccessControl\(AccessControlSections.Access\);\s*liveAcl.RemoveAccessRuleSpecific\(directoryDeny\);\s*directory.SetAccessControl\(liveAcl\);\s*RequireRestored\(originalDirectoryAcl, directory.GetAccessControl\(AccessControlSections.Access\)\)/);
    assert.match(fixture, /using \(var restoredProfile = CefProtectedProfileLease.OpenExclusive[\s\S]*?using \(var restoredInspection = restoredProfile.InspectLibraryFiles\(\)\)\s*restoredInspection.RequireUserAccess\(fixtureUser.AccessToken\);\s*Check\(File.ReadAllText\(libraryPath\)/);
    assert.match(fixture, /liveAcl.RemoveAccessRuleSpecific\(scratchDeny\);\s*scratch.SetAccessControl\(liveAcl\);\s*RequireRestored\(originalAcl, scratch.GetAccessControl\(AccessControlSections.Access\)\);[\s\S]*?Reject\(\(\) => deniedProfile.VerifiedExclusiveEnvironment\(\)\);[\s\S]*?using \(var restoredScratch = CefProtectedProfileLease.OpenExclusive[\s\S]*?restoredScratch.RequireUserAccess\(fixtureUser.AccessToken\)/);
});



test('legacy replacement experiment distinguishes retained target refusal from isolated unpinned success', async () => {
    const pin = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedDirectoryLease.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    const start = pin.indexOf('internal static bool ProbeLibraryReplacementFixture');
    const guardStart = pin.lastIndexOf('#if VEIL_CEF_PROFILE_ACCESS_TEST', start);
    const end = pin.indexOf('#endif', start);
    // Interop declarations are shared; the unsafe legacy overwrite probe
    // itself must remain entirely excluded from the product build.
    assert.ok(start >= 0 && guardStart >= 0 && guardStart > pin.lastIndexOf('#endif', start) && end > start);
    assert.equal(pin.slice(guardStart, end).match(/\bProbeLibraryReplacementFixture\(/g)?.length, 1);
    assert.doesNotMatch(pin.slice(0, guardStart) + pin.slice(end), /\bProbeLibraryReplacementFixture\b/);
    assert.match(pin.slice(start, end), /\n    \}\s*$/);
    const probe = pin.slice(start, end);
    assert.match(probe, /using var target = OpenAccess\(destinationPath, 0x81\);\s*RequireRegularFile\(target, destinationPath, volume\);/);
    assert.match(probe, /if \(!current\(\)\) return false;\s*RequireRegularFile\(source, stagedPath, volume\);\s*RequireRegularFile\(target, destinationPath, volume\);/);
    assert.match(probe, /if \(!retainDestination\) target.Dispose\(\);[\s\S]*?buffer\[0\] = 1;[\s\S]*?NtSetInformationFile\(source, out _, buffer, \(uint\)buffer.Length, 10\);/);
    assert.match(probe, /if \(status == 0\) return true;[\s\S]*?if \(error is 5 or 32 or 33\) return false;/);
    assert.match(fixture, /!ProbeReplacement\(true\) && OriginalPair\(\)[\s\S]*?Revoked replacement modified data[\s\S]*?Linked destination was overwritten[\s\S]*?Busy destination was overwritten[\s\S]*?ProbeReplacement\(false\) && !File.Exists\(libraryStage\)/);
    assert.doesNotMatch(broker, /\bProbeLibraryReplacementFixture\b/);
    assert.doesNotMatch(probe, /\bFile\.(?:Move|Replace|Delete)\(/);
});



test('immutable generation policy rejects ambiguous names and native fixture never overwrites a generation', async () => {
    const catalog = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryGenerationCatalog.cs', 'utf8');
    const pin = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedDirectoryLease.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    const start = pin.indexOf('internal static bool ProbeLibraryGenerationFixture');
    const end = pin.indexOf('// Disposable fixture only: compare legacy replacement', start);
    assert.ok(pin.lastIndexOf('#if VEIL_CEF_PROFILE_ACCESS_TEST', start) > pin.lastIndexOf('#endif', start) && end > start && end < pin.indexOf('#endif', start));
    const probe = pin.slice(start, end);
    assert.match(catalog, /MaximumGenerations = 1024;[\s\S]*?ToString\("D19", CultureInfo.InvariantCulture\)/);
    assert.match(catalog, /!string.Equals\(name, Name\(generation, staged\), StringComparison.Ordinal\)/);
    assert.match(catalog, /for \(int i = 1; i <= last; i\+\+\)\s*if \(!committed.Contains\(i\)\)[\s\S]*?last < minimumCommitted \|\| \(last == 0 && !allowEmpty\)/);
    assert.match(catalog, /pending is not null && \(last == MaximumGenerations \|\| pending != last \+ 1\)[\s\S]*?pending is null && last < MaximumGenerations \? last \+ 1 : null/);
    assert.match(probe, /CefLibraryGenerationCatalog.Inspect\([\s\S]*?snapshot.Pending is not int generation[\s\S]*?RequireRegularFile\(source, stagedPath, volume\);[\s\S]*?if \(!current\(\)\) return false;\s*RequireRegularFile\(source, stagedPath, volume\);/);
    assert.match(probe, /byte\[\] buffer = new byte\[24 \+ name.Length\];[\s\S]*?NtSetInformationFile\(source, out _, buffer, \(uint\)buffer.Length, 10\);[\s\S]*?0xC0000035u\) return false/);
    assert.doesNotMatch(probe, /buffer\[0\]\s*=|\bFile\.(?:Move|Replace|Delete)\(/);
    assert.doesNotMatch(catalog, /\b(?:File|Directory|Path|Native|Protocol)\./);
    assert.doesNotMatch(broker, /CefLibraryGenerationCatalog|ProbeLibraryGenerationFixture/);
    assert.match(fixture, /Pinned previous generation blocked append[\s\S]*?Revoked generation was published[\s\S]*?Generation collision overwrote an existing file/);
});



test('immutable library content authentication binds store, generation, previous tag and independent anchor without replay', async () => {
    const chain = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryGenerationChain.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/Program.cs', 'utf8');
    assert.match(chain, /MaximumPayloadBytes = 4 \* 1024 \* 1024;[\s\S]*?MaximumChainBytes = 64L \* 1024 \* 1024;[\s\S]*?VEIL-CEF-LIBRARY-GENERATION-v1/);
    assert.match(chain, /storeId.TryWriteBytes[\s\S]*?WriteInt32LittleEndian\(transcript.AsSpan\(offset, 4\), generation\);[\s\S]*?previousTag.CopyTo[\s\S]*?WriteInt32LittleEndian\(transcript.AsSpan\(offset, 4\), payload.Length\);[\s\S]*?payload.CopyTo[\s\S]*?HMACSHA256.HashData\(key, transcript\)/);
    assert.match(chain, /anchor.Generation < 0 \|\| anchor.Generation > last[\s\S]*?anchor.Generation == 0 && !CryptographicOperations.FixedTimeEquals\(previous, expectedAnchor\)/);
    assert.match(chain, /total > MaximumChainBytes[\s\S]*?FixedTimeEquals\(prior, previous\)[\s\S]*?FixedTimeEquals\(tag, Authenticate\(storeId, key, generation, prior, payload\)\)[\s\S]*?generation == anchor.Generation[\s\S]*?FixedTimeEquals\(tag, expectedAnchor\)/);
    assert.match(chain, /return new\(last, anchor.Generation, catalog.RecoveryRequired \|\| last != anchor.Generation\);/);
    assert.match(chain, /finally \{ CryptographicOperations.ZeroMemory\(transcript\); \}[\s\S]*?finally \{ CryptographicOperations.ZeroMemory\(payload\); \}/);
    assert.match(fixture, /unanchored suffix requires recovery[\s\S]*?pending stage cannot be replayed[\s\S]*?Payload = "altered"u8.ToArray\(\)[\s\S]*?PreviousTag = zero[\s\S]*?Tag = zero[\s\S]*?var fork = /);
    assert.doesNotMatch(chain, /\b(?:File|Directory|Path|Native|Protocol)\./);
    // Only the private broker commit entry may read the shared size limit.
    // Keep all chain/anchor operations out of Broker.cs.
    const sizeGuard = 'payload.Length is <= 0 or > CefLibraryGenerationChain.MaximumPayloadBytes';
    const commitStart = broker.indexOf('private async Task<CefLibraryCommitResult> CommitRegisteredLibraryAsync(');
    const commitEnd = broker.indexOf('private static string? LockCode', commitStart);
    assert.ok(commitStart >= 0 && commitEnd > commitStart);
    assert.ok(broker.slice(commitStart, commitEnd).includes(sizeGuard));
    assert.equal(broker.split(sizeGuard).length, 2);
    assert.doesNotMatch(broker.replace(sizeGuard, ''), /CefLibraryGenerationChain|CefLibraryGenerationAnchor/);
});



test('versioned library envelope enforces bounded strict JSON and authentication before returning data', async () => {
    const codec = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryGenerationEnvelope.cs', 'utf8');
    const chain = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryGenerationChain.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/Program.cs', 'utf8');
    assert.match(codec, /MaximumEncodedBytes =[\s\S]*?MaximumPayloadBytes[\s\S]*?writer.WriteNumber\("version", 1\);[\s\S]*?writer.WriteString\("store", storeId.ToString\("D"\)\);[\s\S]*?writer.WriteNumber\("generation", record.Generation\);[\s\S]*?writer.WriteBase64String\("previous", record.PreviousTag\);[\s\S]*?writer.WriteBase64String\("payload", record.Payload\);[\s\S]*?writer.WriteBase64String\("tag", record.Tag\);/);
    assert.match(codec, /encoded.Length > 0 && encoded.Length <= MaximumEncodedBytes[\s\S]*?new Utf8JsonReader\(encoded, new JsonReaderOptions \{ MaxDepth = 2 \}\)/);
    assert.match(codec, /!reader.ValueIsEscaped && reader.ValueSpan.SequenceEqual\(name\)/);
    assert.match(codec, /reader.ValueSpan.Length <= Base64.GetMaxEncodedToUtf8Length\(maximum\)[\s\S]*?decoded.Length >= minimum && decoded.Length <= maximum[\s\S]*?reader.ValueSpan.SequenceEqual\(canonical\)/);
    assert.match(codec, /reader.TokenType == JsonTokenType.EndObject && !reader.Read\(\)\);[\s\S]*?CefLibraryGenerationChain.RequireAuthenticated\(storeId, key, expectedGeneration, expectedPrevious, record\);\s*accepted = true;\s*return record;/);
    assert.match(chain, /RequireAuthenticated[\s\S]*?FixedTimeEquals\(record.PreviousTag, expectedPrevious\)[\s\S]*?FixedTimeEquals\(record.Tag,[\s\S]*?Authenticate\(storeId, key, record.Generation, record.PreviousTag, record.Payload\)/);
    assert.match(codec, /if \(!accepted && payload is not null\) CryptographicOperations.ZeroMemory\(payload\)/);
    assert.match(fixture, /authenticated envelope roundtrip[\s\S]*?deterministic envelope[\s\S]*?for \(int length = 0; length < first.Length; length\+\+\)[\s\S]*?DecodeBad\(first\[\.\.length\]\)/);
    assert.doesNotMatch(codec, /\b(?:File|Directory|Path|Native|Protocol)\./);
    assert.doesNotMatch(broker, /CefLibraryGenerationEnvelope/);
});



test('library key lease derives a dedicated key and refuses revoked or reentrant typed operations', async () => {
    const lease = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryKeyLease.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/Program.cs', 'utf8');
    assert.match(lease, /rootKey.Length != CefLibraryGenerationChain.TagSize[\s\S]*?if \(!authorityCurrent\(\)\)[\s\S]*?storeId.TryWriteBytes\(salt\)[\s\S]*?HKDF.DeriveKey\(HashAlgorithmName.SHA256, rootKey, lease.key, salt,\s*"VEIL-CEF-LIBRARY-HMAC-v1"u8\)/);
    assert.match(lease, /private readonly byte\[\] key = new byte\[CefLibraryGenerationChain.TagSize\];/);
    assert.match(lease, /if \(authorityCurrent\(\) && !IsRevoked\) return;[\s\S]*?catch\s*\{\s*RetireLocked\(\);\s*throw;\s*\}\s*RetireLocked\(\);/);
    assert.match(lease, /if \(busy \|\| IsRevoked\)[\s\S]*?busy = true;/);
    assert.match(lease, /lock \(sync\)[\s\S]*?Begin\(\);[\s\S]*?RequireCurrent\(\);\s*encoded = CefLibraryGenerationEnvelope.Encode\(storeId, key, generation, previous, payload\);\s*RequireCurrent\(\);\s*accepted = true;\s*return encoded;[\s\S]*?if \(!accepted && encoded is not null\) CryptographicOperations.ZeroMemory\(encoded\);/);
    assert.match(lease, /RequireCurrent\(\);\s*record = CefLibraryGenerationEnvelope.Decode\(storeId, key, generation, previous, encoded\);\s*RequireCurrent\(\);\s*accepted = true;\s*return record;[\s\S]*?if \(!accepted && record is not null\) CryptographicOperations.ZeroMemory\(record.Payload\);/);
    assert.match(lease, /Interlocked.Exchange\(ref revoked, 1\);\s*CryptographicOperations.ZeroMemory\(key\);/);
    assert.match(lease, /internal void Revoke\(\)\s*\{\s*Interlocked.Exchange\(ref revoked, 1\);\s*lock \(sync\) RetireLocked\(\);\s*\}/);
    assert.doesNotMatch(lease, /return key\b|Func<[^>]*byte\[\]|\b(?:File|Directory|Path|Native|Protocol)\./);
    assert.match(fixture, /library used root key directly[\s\S]*?authority loss did not latch[\s\S]*?post-encode loss did not revoke[\s\S]*?post-decode loss did not revoke[\s\S]*?authority exception did not retire key[\s\S]*?outer operation failed after refused reentry/);
    assert.doesNotMatch(broker, /CefLibraryKeyLease/);
});



test('Windows DPAPI root experiment is account-scoped, bounded and fixture-only with no plaintext fallback', async () => {
    const root = await readFile('tests/security/CefProcessBindingCheck/CefLibraryRootProtectionFixture.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    const project = await readFile('apps/broker/Veil.VolumeBroker/Veil.VolumeBroker.csproj', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    assert.match(root, /private const int UiForbidden = 1;/);
    assert.match(root, /WindowsIdentity.GetCurrent\(true\);[\s\S]*?before is not null \|\| !current\(\)[\s\S]*?WindowsIdentity.GetCurrent\(true\);[\s\S]*?after is not null/);
    assert.match(root, /storeId.TryWriteBytes[\s\S]*?"VEIL-CEF-ROOT-DPAPI-v1"u8.CopyTo/);
    assert.match(root, /RandomNumberGenerator.GetBytes\(CefLibraryGenerationChain.TagSize\)[\s\S]*?Transform\(root, entropy, protect: true\);[\s\S]*?finally \{ CryptographicOperations.ZeroMemory\(root\); \}/);
    assert.match(root, /protectedRoot.Length == 0 \|\| protectedRoot.Length > MaximumBlobBytes[\s\S]*?Transform\(protectedRoot.ToArray\(\), entropy, protect: false\);[\s\S]*?CefLibraryKeyLease.Open\(storeId, root,[\s\S]*?finally \{ CryptographicOperations.ZeroMemory\(root\); \}/);
    assert.match(root, /CryptProtectData\(ref data, null, ref optional, IntPtr.Zero, IntPtr.Zero, UiForbidden, out output\)[\s\S]*?CryptUnprotectData\(ref data, IntPtr.Zero, ref optional, IntPtr.Zero, IntPtr.Zero, UiForbidden, out output\)/);
    assert.match(root, /if \(!ok\)[\s\S]*?output.Size > MaximumBlobBytes[\s\S]*?!protect && output.Size != CefLibraryGenerationChain.TagSize/);
    assert.match(root, /Marshal.WriteByte\(output.Data, i, 0\);[\s\S]*?LocalFree\(output.Data\);[\s\S]*?pinnedEntropy.Free\(\);[\s\S]*?pinnedInput.Free\(\);/);
    assert.match(fixture, /FileMode.CreateNew, FileAccess.Write, FileShare.None[\s\S]*?writer.Flush\(flushToDisk: true\);[\s\S]*?Persisted fixture root did not reopen[\s\S]*?Failed fixture root open modified the persisted blob/);
    assert.doesNotMatch(project + broker, /CefLibraryRootProtectionFixture/);
    assert.doesNotMatch(root, /\b(?:File|Directory|Path|Protocol)\./);
});



test('root file fixture retains handles and checks exact owner and DACL before use without installed caller', async () => {
    const root = await readFile('tests/security/CefProcessBindingCheck/CefLibraryRootFileFixture.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const project = await readFile('apps/broker/Veil.VolumeBroker/Veil.VolumeBroker.csproj', 'utf8');
    assert.match(root, /SystemSid = "S-1-5-18", AdminSid = "S-1-5-32-544"/);
    assert.match(root, /DiscretionaryAclProtected[\s\S]*?DiscretionaryAclPresent[\s\S]*?dacl.Count != allowed.Count[\s\S]*?common.IsCallback[\s\S]*?common.AceFlags != AceFlags.None[\s\S]*?!allowed.Remove/);
    assert.match(root, /CreateFileW\(root, 0x20080, FileShare.ReadWrite, IntPtr.Zero,\s*FileMode.Open, 0x02000000 \| 0x00200000/);
    assert.match(root, /CreateFileW\(path, 0x80000000, FileShare.Read, IntPtr.Zero,\s*FileMode.Open, 0x00200000[\s\S]*?Native.RequireCanonicalSingleLinkImage\(handle, path\);\s*RequireDescriptor\(ReadDescriptor\(handle\), fixtureSid\)/);
    assert.match(root, /RequireDirectory\(directory, directoryPath\);\s*RequireDescriptor\(ReadDescriptor\(directory\), fixtureSid\);\s*Native.RequireCanonicalSingleLinkImage\(file.SafeFileHandle, filePath\);\s*RequireDescriptor\(ReadDescriptor\(file.SafeFileHandle\), fixtureSid\);[\s\S]*?catch \{ retired = true; throw; \}/);
    assert.match(root, /length > CefLibraryRootProtectionFixture.MaximumBlobBytes[\s\S]*?file.ReadExactly\(blob\);[\s\S]*?file.ReadByte\(\) != -1[\s\S]*?RequireCurrent\(\);\s*return CefLibraryRootProtectionFixture.Open\(store, blob, \(\) =>\s*\{\s*RequireCurrent\(\);/);
    assert.match(root, /GetSecurityInfo\(handle, 1, 5,[\s\S]*?GetSecurityDescriptorLength\(descriptor\)[\s\S]*?size is 0 or > 65536[\s\S]*?LocalFree\(descriptor\)/);
    assert.match(fixture, /Cannot create fixture root hard link[\s\S]*?Pinned DPAPI root roundtrip failed[\s\S]*?Root ACL change did not revoke derived key[\s\S]*?Restored root did not reopen[\s\S]*?Root pin fixture altered stored blob/);
    assert.doesNotMatch(root, /FileMode.Create|FileMode.Truncate|File\.Write|File\.Move|File\.Delete/);
    assert.doesNotMatch(broker + project, /CefLibraryRootFileFixture/);
});



test('independent library anchor model binds root digest and only proposes authenticated immediate successors', async () => {
    const state = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryAnchorState.cs', 'utf8');
    const lease = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryKeyLease.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/Program.cs', 'utf8');
    assert.match(state, /Size = 92;[\s\S]*?record.Length != Size \|\| !record\[\.\.8\].SequenceEqual\("VEILANC1"u8\)/);
    assert.match(state, /SHA256.HashData\(protectedRoot, record.AsSpan\(24, 32\)\);[\s\S]*?store != StoreId[\s\S]*?FixedTimeEquals\(bytes.AsSpan\(24, 32\), SHA256.HashData\(protectedRoot\)\)/);
    assert.match(state, /generation != Generation \+ 1[\s\S]*?FixedTimeEquals\(previous, bytes.AsSpan\(60, 32\)\)/);
    assert.match(state, /candidate.Generation == Generation \+ 1 &&\s*CryptographicOperations.FixedTimeEquals\(bytes.AsSpan\(0, 56\), candidate.bytes.AsSpan\(0, 56\)\)/);
    assert.match(state, /if \(!expected.IsImmediateSuccessor\(candidate\)\)[\s\S]*?if \(candidate.Matches\(observed\)\) return CefLibraryAnchorOutcome.CandidateObserved;\s*if \(expected.Matches\(observed\)\) return CefLibraryAnchorOutcome.Unchanged;\s*return CefLibraryAnchorOutcome.RecoveryRequired;/);
    assert.match(lease, /ProposeAnchor\([\s\S]*?RequireCurrent\(\);[\s\S]*?expected.StoreId != storeId[\s\S]*?Decode\(storeId, key, prior.Generation \+ 1, prior.Tag, encoded\);\s*var candidate = expected.Next\(record.Generation, record.PreviousTag, record.Tag\);\s*RequireCurrent\(\);\s*return candidate;/);
    assert.match(fixture, /anchor retained mutable caller bytes[\s\S]*?authenticated anchor successor[\s\S]*?ambiguous anchor readback requires recovery[\s\S]*?wrongRootNext/);
    assert.doesNotMatch(state, /\b(?:File|Directory|Path|Registry|Native|Protocol)\./);
    assert.doesNotMatch(broker, /CefLibraryAnchorState|CefLibraryAnchorTransition|ProposeAnchor/);
});



test('registry anchor fixture uses create-only enrollment, bounded readback and terminal interruption refusal', async () => {
    const registry = await readFile('tests/security/CefProcessBindingCheck/CefLibraryAnchorRegistryFixture.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const project = await readFile('apps/broker/Veil.VolumeBroker/Veil.VolumeBroker.csproj', 'utf8');
    assert.match(registry, /Registry.CurrentUser.OpenSubKey\("Software", writable: true\)[\s\S]*?Prefix \+ Guid.NewGuid\(\).ToString\("N"\)[\s\S]*?RegCreateKeyExW[\s\S]*?disposition != 1[\s\S]*?leaf.SetValue\(Value, genesis.CopyRecord\(\), RegistryValueKind.Binary\);\s*Flush\(leaf\)/);
    assert.match(registry, /RegOpenKeyExW\(parent.Handle, name, 8, 0x20019/);
    assert.match(registry, /key.SubKeyCount != 0 \|\| key.ValueCount != 1[\s\S]*?new byte\[CefLibraryAnchorState.Size\][\s\S]*?RegQueryValueExW[\s\S]*?type != 3 \|\| size != bytes.Length/);
    assert.match(registry, /var retained = Read\(leaf\);\s*using var fresh = OpenFresh\(\);\s*if \(!retained.Matches\(Read\(fresh\)\)\)/);
    assert.match(registry, /if \(!expected.IsImmediateSuccessor\(candidate\) \|\| !current\(\)\)[\s\S]*?if \(!expected.Matches\(ReadStable\(\)\)\)[\s\S]*?if \(!current\(\)\) return Result.Refused;\s*\/\/ Once write is attempted/);
    assert.match(registry, /leaf.SetValue\(Value, candidate.CopyRecord\(\), RegistryValueKind.Binary\);\s*if \(fault == Fault.BeforeFlush\)[\s\S]*?Flush\(leaf\);\s*if \(fault == Fault.AfterFlush\)[\s\S]*?CefLibraryAnchorTransition.Observe\(expected, candidate, ReadStable\(\)\)[\s\S]*?return Result.FlushedAndObserved/);
    assert.match(registry, /if \(retired \|\| busy\) return Result.RecoveryRequired;[\s\S]*?catch \(Exception error\)[\s\S]*?retired = true;\s*return Result.RecoveryRequired;/);
    assert.match(fixture, /Registry anchor flush\/readback failed[\s\S]*?Stale expected anchor overwrote latest[\s\S]*?Interrupted registry update reported success[\s\S]*?Uncertain registry update silently retried/);
    assert.doesNotMatch(registry, /Registry.LocalMachine|RegistryHive.LocalMachine/);
    assert.doesNotMatch(broker + project, /CefLibraryAnchorRegistryFixture/);
});



test('registry anchor writer fixture serializes cooperative processes and refuses abandonment', async () => {
    const mutex = await readFile('tests/security/CefProcessBindingCheck/CefLibraryAnchorWriterFixture.cs', 'utf8');
    const registry = await readFile('tests/security/CefProcessBindingCheck/CefLibraryAnchorRegistryFixture.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    assert.match(mutex, /Local\\VEIL.CefLibraryAnchor.Fixture.[\s\S]*?id.ToString\("N"\)/);
    assert.match(mutex, /CreateMutexExW\(ref security, Name\(id\), 0, Rights\);[\s\S]*?handle.IsInvalid \|\| error == 183/);
    assert.match(mutex, /GetKernelObjectSecurity\(handle, 5,[\s\S]*?expected.GetSddlForm\(sections\) != observed.GetSddlForm\(sections\)/);
    assert.match(mutex, /RequireSecurity\(\);\s*uint status = WaitForSingleObject\(handle, waitMilliseconds\);\s*if \(status == 258\) return null;[\s\S]*?if \(status == 0x80\)\s*throw new IOException[\s\S]*?RequireSecurity\(\);\s*return new Ownership\(handle\);/);
    assert.match(mutex, /catch\s*\{\s*_ = ReleaseMutex\(handle\);\s*throw;/);
    assert.match(registry, /writer = CefLibraryAnchorWriterFixture.Create[\s\S]*?using var ownership = writer.TryEnter\(waitMilliseconds\);\s*if \(ownership is null\) return Result.Refused;\s*if \(!expected.Matches\(ReadStable\(\)\)\)[\s\S]*?leaf.SetValue\(Value, candidate.CopyRecord\(\), RegistryValueKind.Binary\);[\s\S]*?Flush\(leaf\)/);
    assert.match(fixture, /--anchor-writer-fixture[\s\S]*?CefLibraryAnchorWriterFixture.Open\(id\);[\s\S]*?Cross-process writer contention changed anchor[\s\S]*?if \(abandon\) writerChild.Kill\(\);[\s\S]*?Abandoned writer allowed anchor update[\s\S]*?Abandoned writer silently retried[\s\S]*?Released writer blocked normal update/);
    assert.doesNotMatch(broker, /CefLibraryAnchorWriterFixture/);
});



test('machine library anchor reader is fixed read-only HKLM64 and validates container leaf and root binding', async () => {
    const reader = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryAnchorRegistryReader.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const project = await readFile('apps/broker/Veil.VolumeBroker/Veil.VolumeBroker.csproj', 'utf8');
    assert.match(reader, /Root = "VEIL.CefLibraryAnchors";[\s\S]*?Read64 = 0x20119, OpenLink = 8/);
    assert.match(reader, /DiscretionaryAclProtected[\s\S]*?DiscretionaryAclPresent[\s\S]*?dacl.Count != allowed.Count[\s\S]*?common.IsCallback[\s\S]*?common.AccessMask != FullAccess/);
    assert.match(reader, /RegistryKey.OpenBaseKey\(RegistryHive.LocalMachine, RegistryView.Registry64\);\s*return ReadStableCore\(machine, Root, store, protectedRoot, null\)/);
    assert.match(reader, /first.RequireRoot\(store, protectedRoot\);[\s\S]*?second.RequireRoot\(store, protectedRoot\);\s*if \(!first.Matches\(second\)\)/);
    assert.match(reader, /using var root = Open\(software, rootName\);\s*RequireProtected\(root, fixtureSid\);[\s\S]*?using var leaf = Open\(root, store.ToString\("N"\)\);\s*RequireProtected\(leaf, fixtureSid\);[\s\S]*?new byte\[CefLibraryAnchorState.Size\][\s\S]*?type != 3 \|\| size != bytes.Length[\s\S]*?RequireProtected\(leaf, fixtureSid\);\s*RequireProtected\(root, fixtureSid\);/);
    assert.match(reader, /RegOpenKeyExW\(parent.Handle, name, OpenLink, Read64,/);
    assert.match(reader, /#if VEIL_CEF_PROFILE_ACCESS_TEST[\s\S]*?RegistryHive.CurrentUser[\s\S]*?#endif/);
    assert.doesNotMatch(reader, /\b(?:SetValue|CreateSubKey|DeleteSubKeyTree|RegCreateKeyExW|RegSetValueExW)\b/);
    assert.match(fixture, /Protected anchor fixture did not read[\s\S]*?wrong-root[\s\S]*?leaf.SetValue\("Unexpected"[\s\S]*?root.SetValue\("Unexpected"[\s\S]*?Restored anchor fixture did not read/);
    assert.doesNotMatch(broker + project, /CefLibraryAnchorRegistryReader|VEIL_CEF_PROFILE_ACCESS_TEST/);
});



test('ACL registry trial creates with explicit protected descriptor and preserves original cleanup errors', async () => {
    const helper = await readFile('tests/security/CefProcessBindingCheck/CefLibraryAnchorAclFixture.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    assert.match(helper, /Full64 = 0x000f013f;[\s\S]*?RegCreateKeyExW\(parent.Handle, name, 0, IntPtr.Zero, 0, Full64,[\s\S]*?disposition != 1/);
    assert.match(helper, /RegSetKeySecurity\(key.Handle, 0x80000004, bytes\)/);
    assert.match(helper, /RegDeleteKeyExW\(parent.Handle, name, 0x100, 0\)/);
    assert.match(fixture, /root = CefLibraryAnchorAclFixture.CreateNew\(software, name, fixtureSddl\);\s*leaf = CefLibraryAnchorAclFixture.CreateNew\(root, store.ToString\("N"\), fixtureSddl\)/);
    assert.match(fixture, /CefLibraryAnchorAclFixture.SetDacl\(leaf, fixtureSddl \+ "\(A;;KR;;;BU\)"\);[\s\S]*?CefLibraryAnchorAclFixture.SetDacl\(leaf, fixtureSddl\);[\s\S]*?CefLibraryAnchorAclFixture.SetDacl\(root, fixtureSddl \+ "\(A;;KR;;;BU\)"\)/);
    assert.match(fixture, /trialFailure = error;[\s\S]*?if \(leaf is not null\)[\s\S]*?DeleteKnownLeaf\(root!, store.ToString\("N"\)\);[\s\S]*?if \(root is not null\)[\s\S]*?DeleteKnownLeaf\(software, name\);[\s\S]*?AggregateException\("ACL trial and cleanup both failed.", trialFailure, cleanupError\)/);
    assert.doesNotMatch(helper, /RegistryHive.LocalMachine|DeleteSubKeyTree/);
});



test('protected existing anchor writer authenticates successor and flushes under distinct machine mutex', async () => {
    const writer = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryAnchorRegistryWriter.cs', 'utf8');
    const mutex = await readFile('apps/broker/Veil.VolumeBroker/CefSystemBaselineWriterLock.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    assert.match(mutex, /AcquireLibraryAnchor\(\) =>\s*AcquireNamed\(@"Global\\VEIL.CefLibraryAnchor.Writer.v1"\)/);
    assert.match(writer, /WindowsIdentity.GetCurrent\(true\)[\s\S]*?impersonated is not null[\s\S]*?identity.IsSystem[\s\S]*?WindowsBuiltInRole.Administrator/);
    assert.match(writer, /RequireWriterIdentity\(\);[\s\S]*?using var writer = CefSystemBaselineWriterLock.AcquireLibraryAnchor\(\);\s*using var machine = RegistryKey.OpenBaseKey\(RegistryHive.LocalMachine, RegistryView.Registry64\);[\s\S]*?AdvanceCore\(machine, Root,/);
    assert.match(writer, /expected.RequireRoot\(expected.StoreId, protectedRoot\);[\s\S]*?expected.Matches\(ReadStableCore[\s\S]*?key.ProposeAnchor\(expected, publishedEnvelope\)/);
    assert.match(writer, /RegOpenKeyExW\(root.Handle, expected.StoreId.ToString\("N"\), OpenLink, Read64 \| 2,[\s\S]*?RequireProtected\(leaf, fixtureSid\);[\s\S]*?key.IsRevoked/);
    assert.match(writer, /RegQueryValueExW\(leaf.Handle, Value, IntPtr.Zero, out uint type, retained, ref size\);[\s\S]*?expected.Matches\(CefLibraryAnchorState.Parse\(retained\)\)[\s\S]*?leaf.SetValue\(Value, candidate.CopyRecord\(\), RegistryValueKind.Binary\);[\s\S]*?RegFlushKey\(leaf.Handle\);[\s\S]*?CefLibraryAnchorTransition.Observe\(expected, candidate, observed\)/);
    assert.match(writer, /#if VEIL_CEF_PROFILE_ACCESS_TEST[\s\S]*?RegistryHive.CurrentUser[\s\S]*?#endif/);
    assert.doesNotMatch(writer, /\b(?:CreateSubKey|DeleteSubKeyTree|RegCreateKeyExW|DeleteValue)\b/);
    assert.match(fixture, /Denied protected writer changed anchor[\s\S]*?Unauthenticated successor changed anchor[\s\S]*?Unprotected container allowed write[\s\S]*?Protected writer failed flush and readback[\s\S]*?Interrupted protected writer reported success/);
    assert.doesNotMatch(broker, /AdvanceExisting\(|CefLibraryAnchorRegistryReader/);
});



test('protected anchor enrollment is explicit create-only with independent root digest and no automatic repair', async () => {
    const enrollment = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryAnchorRegistryEnrollment.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    assert.match(enrollment, /EnrollmentDescriptor = "O:BAG:BAD:P\(A;;KA;;;SY\)\(A;;KA;;;BA\)"/);
    assert.match(enrollment, /RequireWriterIdentity\(\);[\s\S]*?AcquireLibraryAnchor\(\);[\s\S]*?RegistryHive.LocalMachine, RegistryView.Registry64/);
    assert.match(enrollment, /expectedDigest.Length != 32[\s\S]*?FixedTimeEquals\(expectedDigest, SHA256.HashData\(protectedRoot\)\)[\s\S]*?!freshAuthority\(\)/);
    assert.match(enrollment, /RegOpenKeyExW\(software.Handle, rootName, OpenLink, Read64 \| 4,[\s\S]*?RequireProtected\(root, fixtureSid\);[\s\S]*?RegOpenKeyExW\(root.Handle, name, OpenLink, Read64,[\s\S]*?if \(error == 0\) return WriteResult.RecoveryRequired;\s*if \(error != 2\)/);
    assert.match(enrollment, /CreateEnrollmentLeaf\(root, name, descriptor\);[\s\S]*?if \(interruptAfterCreate\)[\s\S]*?if \(!freshAuthority\(\)\) return WriteResult.RecoveryRequired;[\s\S]*?genesis.RequireRoot\(store, protectedRoot\);\s*leaf.SetValue\(Value, genesis.CopyRecord\(\), RegistryValueKind.Binary\);\s*if \(interruptAfterWrite\)[\s\S]*?error = RegFlushKey\(leaf.Handle\);[\s\S]*?if \(interruptAfterFlush\)/);
    assert.match(enrollment, /RegCreateKeyExW\(parent.Handle, name, 0, IntPtr.Zero, 0, Read64 \| 2,[\s\S]*?error != 0 \|\| disposition != 1/);
    assert.match(enrollment, /#if VEIL_CEF_PROFILE_ACCESS_TEST[\s\S]*?RegistryHive.CurrentUser[\s\S]*?#endif/);
    assert.doesNotMatch(enrollment, /\b(?:DeleteValue|DeleteSubKeyTree|RegDeleteKeyExW|CreateSubKey)\b/);
    assert.match(fixture, /Wrong enrollment digest created key[\s\S]*?Revoked enrollment created key[\s\S]*?Explicit enrollment failed[\s\S]*?Existing anchor enrollment overwritten[\s\S]*?Partial enrollment automatically repaired/);
    assert.match(fixture, /Post-create revocation was not treated as uncertain[\s\S]*?Post-create revocation lost partial evidence[\s\S]*?Post-create revocation allowed re-enrollment[\s\S]*?Interrupted value publication reported success[\s\S]*?Interrupted value publication lost observed genesis[\s\S]*?Interrupted value publication allowed overwrite/);
    assert.doesNotMatch(broker, /EnrollNew\(|CefLibraryAnchorRegistryReader/);
});



test('explicit enrollment fixture uses isolated names rather than top-level process locals', async () => {
    const fixture = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    const section = fixture.split('// Explicit new enrollment in a separate disposable container only.')[1]
        .split('// Same strict parser')[0];
    assert.match(section, /using var enrollmentIdentity = WindowsIdentity.GetCurrent\(\);/);
    assert.match(section, /foreach \(var enrollmentStoreId in new\[\] \{ store, partial, denied, revokedAfterCreate, interruptedWrite, interruptedFlush \}\)/);
    assert.match(section, /using var enrollmentLeaf = root.OpenSubKey\(enrollmentStoreId.ToString\("N"\)\);/);
    assert.doesNotMatch(section, /\b(?:identity|id|child)\b/);
});



test('abandoned writer child cannot exit through stdin and native wait is bounded after termination', async () => {
    const mutex = await readFile('tests/security/CefProcessBindingCheck/CefLibraryAnchorWriterFixture.cs', 'utf8');
    const registry = await readFile('tests/security/CefProcessBindingCheck/CefLibraryAnchorRegistryFixture.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    assert.match(mutex, /TryEnter\(uint waitMilliseconds = 0\)[\s\S]*?waitMilliseconds > 5000[\s\S]*?WaitForSingleObject\(handle, waitMilliseconds\)/);
    assert.match(registry, /Fault fault = Fault.None, uint waitMilliseconds = 0[\s\S]*?writer.TryEnter\(waitMilliseconds\)/);
    assert.match(fixture, /Console.Out.Flush\(\);\s*if \(writerMode == "abandon"\)[\s\S]*?Thread.Sleep\(Timeout.Infinite\);[\s\S]*?return Console.ReadLine\(\) == "exit"/);
    assert.match(fixture, /abandon \? "abandon" : "release"[\s\S]*?writerChild.Kill\(\);[\s\S]*?WaitForExitAsync\(\).WaitAsync\(TimeSpan.FromSeconds\(10\)\);[\s\S]*?writerChild.ExitCode != 0[\s\S]*?abandonedResult = shared.Advance\(genesis, first, \(\) => true, waitMilliseconds: 5000\);[\s\S]*?Check\(genesis.Matches\(shared.ReadStable\(\)\),[\s\S]*?Check\(abandonedResult == CefLibraryAnchorRegistryFixture.Result.RecoveryRequired/);
});



test('library recovery observation authenticates under typed custody without replay', async () => {
    const lease = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryKeyLease.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/Program.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const inspection = lease.split('internal CefLibraryRecoveryObservation InspectRecovery(')[1].split('// Latch first')[0];
    assert.match(inspection, /Begin\(\);[\s\S]*?RequireCurrent\(\);[\s\S]*?anchor.RequireRoot\(storeId, protectedRoot\);[\s\S]*?CefLibraryGenerationCatalog.Inspect\(names, anchor.Generation,/);
    assert.match(inspection, /encoded = readOwnedEnvelope\(generation\);\s*RequireCurrent\(\);[\s\S]*?CefLibraryGenerationEnvelope.Decode\(storeId, key, generation, previous, encoded\)/);
    assert.match(inspection, /MaximumChainBytes[\s\S]*?FixedTimeEquals\(trusted.Tag, record.Tag\)[\s\S]*?ZeroMemory\(record.Payload\)[\s\S]*?ZeroMemory\(encoded\)/);
    assert.match(inspection, /anchor.RequireRoot\(storeId, protectedRoot\);\s*RequireCurrent\(\);\s*return new\(catalog.Committed, trusted.Generation, catalog.Pending, total\)/);
    assert.doesNotMatch(inspection, /\b(?:SetValue|WriteAllBytes|AdvanceExisting|EnrollNew|ProposeAnchor)\b/);
    assert.match(fixture, /pending stage must require recovery without reading partial bytes[\s\S]*?unanchored authenticated suffix must not become committed[\s\S]*?recovery authority loss failed to retire key or clear buffer/);
    assert.doesNotMatch(broker, /InspectRecovery\(/);
});


test('cross-store transaction preserves ambiguous state and requires exact published readback before advancing', async () => {
    const transaction = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryCommitTransaction.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefLibraryCommitTests.cs', 'utf8');
    const program = await readFile('tests/security/NetworkPolicyCheck/Program.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    assert.match(transaction, /Interlocked.Exchange\(ref attempted, 1\)[\s\S]*?key.InspectRecovery\([\s\S]*?observation.RecoveryRequired[\s\S]*?observation.AuthenticatedBytes \+ payload.Length/);
    assert.match(transaction, /mutationAttempted = true;\s*storage.StageNew\(generation, encoded\);[\s\S]*?staged.Pending != generation[\s\S]*?storage.PublishNew\(generation\);[\s\S]*?FixedTimeEquals\(encoded, published\)[\s\S]*?candidate.Matches\(key.ProposeAnchor\(expected, published\)\)[\s\S]*?storage.AdvanceAnchor\(expected, published\)[\s\S]*?candidate.Matches\(storage.ReadAnchor\(\)\)/);
    assert.match(transaction, /committed = true;\s*return CefLibraryCommitResult.Committed;[\s\S]*?ZeroMemory\(encoded\)[\s\S]*?ZeroMemory\(published\)[\s\S]*?if \(recovery \|\| \(mutationAttempted && !committed\)\) key.Revoke\(\)/);
    assert.doesNotMatch(transaction, /\b(?:Delete|Move|Replace|WriteAllBytes|EnrollNew)\(/);
    assert.match(fixture, /partial stage evidence lost[\s\S]*?published evidence lost[\s\S]*?unsafe anchor call[\s\S]*?one-shot transaction permitted retry/);
    assert.match(program, /CefLibraryCommitTests.Run\(\);/);
    assert.doesNotMatch(broker, /CefLibraryCommitTransaction|ICefLibraryCommitStorage/);
});


test('Windows commit fixture uses disposable real files and HKCU anchor without product integration', async () => {
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefLibraryCommitWindowsFixture.cs', 'utf8');
    const program = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    assert.match(fixture, /LibraryStage.Create\(directory, volume,[\s\S]*?stage.Publish\(\)/);
    assert.match(fixture, /AdvanceFixture\(fixture, sid, expected, blob,[\s\S]*?interruptAfterWrite: fault == "anchor-write"/);
    assert.match(fixture, /RegistryHive.CurrentUser, RegistryView.Registry64[\s\S]*?Directory.CreateTempSubdirectory\("veil-cef-commit-"\)[\s\S]*?EnrollFixture\(/);
    assert.match(fixture, /Windows commit did not preserve interruption evidence[\s\S]*?using var reopened = CefLibraryKeyLease.Open[\s\S]*?Unexpected reopened Windows recovery state[\s\S]*?Second Windows generation append failed/);
    assert.match(fixture, /Directory.Delete\(directory, recursive: false\)/);
    assert.doesNotMatch(fixture, /RegistryHive.LocalMachine|AdvanceExisting\(|EnrollNew\(/);
    assert.match(program, /if \(args is \["--diagnostic-wire-only"\]\) return 0;[\s\S]*?string fixtureVolume = volumeBuffer.ToString\(\);\s*var fixtureStatus = new BackendStatus\(true, fixtureVolume, true, true, true, true\);\s*CefLibraryCommitWindowsFixture.Run\(fixtureVolume, fixtureStatus\);/);
    assert.equal(program.split('CefLibraryCommitWindowsFixture.Run(').length - 1, 1);
    assert.doesNotMatch(broker, /CefLibraryCommitWindowsFixture|ICefLibraryCommitStorage/);
});


test('retained recovery snapshot pins real committed file identities and refuses changed namespace', async () => {
    const pin = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedDirectoryLease.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefLibraryCommitWindowsFixture.cs', 'utf8');
    const program = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const snapshot = pin.split('internal sealed class LibraryRecoverySnapshot')[1].split('internal sealed class LibraryStage')[0];
    assert.match(snapshot, /Take\(CefLibraryGenerationCatalog.MaximumGenerations \+ 2\)[\s\S]*?CefLibraryGenerationCatalog.Inspect\(names, anchor.Generation,[\s\S]*?CreateFileW\(filePath, 0x80000000, FileShare.Read, IntPtr.Zero,\s*FileMode.Open, 0x00200000[\s\S]*?RequireRegularFile\(fileHandle, filePath, volume\)/);
    assert.match(snapshot, /RequireSameIdentity\(file.SafeFileHandle, observed\);[\s\S]*?names.SequenceEqual\(ObserveNames\(directory.path\), StringComparer.Ordinal\)/);
    assert.match(snapshot, /file.ReadExactly\(bytes\);[\s\S]*?RequireFileCurrent\(generation, file\);\s*RequireDirectoryCurrent\(\);[\s\S]*?ZeroMemory\(bytes\)/);
    assert.match(snapshot, /RequireAllCurrent\(\);\s*var result = key.InspectRecovery\(anchor, protectedRoot, names, ReadOwned\);\s*RequireAllCurrent\(\);[\s\S]*?retired = true;\s*key.Revoke\(\)/);
    assert.match(fixture, /Retained generation permitted competing write[\s\S]*?Retained generation permitted delete[\s\S]*?busyStage[\s\S]*?Changed namespace accepted[\s\S]*?Retired snapshot revived[\s\S]*?Revoked snapshot accepted/);
    assert.match(program, /CreateHardLinkW\(linkedGeneration, GenerationPath\(1\), IntPtr.Zero\)[\s\S]*?Reject\(\(\) => CefProtectedDirectoryLease.LibraryRecoverySnapshot.Open/);
    assert.doesNotMatch(snapshot, /FileMode.Create|FileMode.Truncate|File\.Move|File\.Delete|File\.Write/);
    assert.doesNotMatch(broker, /LibraryRecoverySnapshot/);
});


test('retained stage fixture writes, flushes, renames and reads the original source handle only', async () => {
    const pin = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedDirectoryLease.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefLibraryCommitWindowsFixture.cs', 'utf8');
    const program = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const start = pin.indexOf('internal sealed class LibraryStage');
    const end = pin.indexOf('// Synthetic Windows handle experiment only.', start);
    assert.ok(start >= 0 && end > start);
    assert.ok(pin.lastIndexOf('#if VEIL_CEF_PROFILE_ACCESS_TEST', start) <= pin.lastIndexOf('#endif', start));
    const stage = pin.slice(start, end);
    assert.match(stage, /directoryAccess = UnderUser\(userAccess, \(\) => OpenAccess\(root, 0xA3\)\);[\s\S]*?RequireSameIdentity\(directory.handle, directoryAccess\);[\s\S]*?source = UnderUser\(userAccess, \(\) => CreateRelativeStage\(directoryAccess, name\)\);[\s\S]*?stage.RequireCurrent\(\);\s*RandomAccess.Write\(source, encoded, 0\);\s*RandomAccess.FlushToDisk\(source\);\s*stage.RequireCurrent\(\)/);
    assert.match(stage, /RootDirectory = root.DangerousGetHandle\(\),[\s\S]*?Attributes = 0x1040[\s\S]*?NtCreateFile\(out var file, 0xC0110000, ref attributes,\s*out var io, IntPtr.Zero, 0x80, 0, 2, 0x00200060, IntPtr.Zero, 0\);[\s\S]*?io.Information.ToUInt64\(\) != 2/);
    assert.match(stage, /directoryAccess.DangerousAddRef\(ref retained\);[\s\S]*?WriteInt64LittleEndian\(buffer.AsSpan\(8, 8\),\s*directoryAccess.DangerousGetHandle\(\).ToInt64\(\)\);[\s\S]*?NtSetInformationFile\(source,[\s\S]*?directoryAccess.DangerousRelease\(\)/);
    assert.doesNotMatch(stage, /CreateFileW\(|FileMode.CreateNew|File\.Move|File\.Replace/);
    assert.match(program, /Relative create overwrote closed existing stage[\s\S]*?Relative create replaced directory[\s\S]*?Denied relative creation left a stage/);
    assert.match(stage, /attempted = true;[\s\S]*?RequireCurrent\(\);[\s\S]*?NtSetInformationFile\(source, out _, buffer, \(uint\)buffer.Length, 10\)[\s\S]*?published = true;\s*RequireCurrent\(\);\s*RandomAccess.FlushToDisk\(source\)/);
    assert.match(stage, /RandomAccess.GetLength\(source\)[\s\S]*?RandomAccess.Read\(source, bytes.AsSpan\(offset\), offset\)[\s\S]*?RequireCurrent\(\);\s*return bytes/);
    assert.doesNotMatch(stage, /buffer\[0\]\s*=|File\.Move|File\.Delete|FileMode.OpenOrCreate|FileMode.Truncate/);
    assert.match(fixture, /stage.ReadPublished\(generation\)[\s\S]*?Retained stage permitted competing write[\s\S]*?Retained publication permitted delete before anchor write[\s\S]*?storage.Dispose\(\);/);
    assert.match(program, /Retained stage collision modified evidence[\s\S]*?Revoked stage publication modified evidence/);
    assert.doesNotMatch(broker, /LibraryStage/);
});


test('retained append prefix pins old generations through new publication and anchor update', async () => {
    const pin = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedDirectoryLease.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefLibraryCommitWindowsFixture.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    assert.match(pin, /ObserveAppend\(int baseGeneration, int phase\)[\s\S]*?baseGeneration != committed.Count[\s\S]*?names.Length != committed.Count[\s\S]*?Name\(baseGeneration \+ 1, staged: phase == 1\)[\s\S]*?expected.SequenceEqual\(observed, StringComparer.Ordinal\)[\s\S]*?RequireFileCurrent\(generation, file\)[\s\S]*?ReadAppendPrefix/);
    assert.match(fixture, /prefix = CefProtectedDirectoryLease.LibraryRecoverySnapshot.Open[\s\S]*?ObserveAppend\(baseGeneration, phase\)[\s\S]*?Retained prefix permitted competing write[\s\S]*?Retained prefix permitted delete/);
    assert.match(fixture, /generation <= baseGeneration\) return prefix.ReadAppendPrefix\(generation\);[\s\S]*?phase = 1;\s*_ = ObservePrefix\(\);\s*VerifyPrefixSharing\(\);[\s\S]*?stage.Publish\(\);\s*phase = 2;\s*_ = ObservePrefix\(\);\s*VerifyPrefixSharing\(\);/);
    assert.match(fixture, /public bool AdvanceAnchor[\s\S]*?_ = ObservePrefix\(\);\s*VerifyPrefixSharing\(\);[\s\S]*?key, published, \(\) => \{ _ = ObservePrefix\(\); return Current && \(profileAccess\?\.RequireCurrent\(\) \?\? true\); \}/);
    assert.match(fixture, /nextStorage.RetainPrefix\(observed\);[\s\S]*?Second Windows generation append failed[\s\S]*?nextStorage.Dispose\(\);[\s\S]*?Unexpected append namespace did not require recovery[\s\S]*?changed.AnchorCalls == 0[\s\S]*?Namespace failure advanced anchor or lost append evidence/);
    assert.doesNotMatch(broker, /ObserveAppend|ReadAppendPrefix|RetainPrefix/);
});


test('fixed generation recovery is bound to exclusive profile and retained user token without product activation', async () => {
    const layout = await readFile('apps/desktop/Engine/CefProfileLayout.cs', 'utf8');
    const pin = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedDirectoryLease.cs', 'utf8');
    const profile = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedProfileLease.cs', 'utf8');
    const token = await readFile('apps/broker/Veil.VolumeBroker/CefProcessTokenObserver.cs', 'utf8');
    const registered = await readFile('apps/broker/Veil.VolumeBroker/CefRegisteredProfileLease.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    assert.match(layout, /LibraryGenerationRoot = Path.Combine\(EngineRoot, "library-generations"\)/);
    assert.match(profile, /InspectLibraryRecovery\(CefLibraryAnchorState anchor\)[\s\S]*?if \(profileLock is null\)[\s\S]*?LibraryRecoverySnapshot.Open\(\s*layout.LibraryGenerationRoot, volume, readStatus, authorityCurrent, anchor\)/);
    const probe = pin.slice(pin.indexOf('internal void RequireUserReadAccess()'), pin.indexOf('internal void RequireSnapshotCurrent()'));
    assert.match(probe, /OpenAccess\(directory.path, 0xA1\)[\s\S]*?RequireSameIdentity\(directory.handle, access\)[\s\S]*?OpenAccess\(filePath, 0x81\)[\s\S]*?RequireSameIdentity\(file.SafeFileHandle, observed\)/);
    assert.doesNotMatch(probe, /readStatus|current\(\)|FileMode.Create|RandomAccess.Write/);
    assert.match(profile, /owner.RequireUserAccess\(access\);\s*WindowsIdentity.RunImpersonated\(access, \(\) => snapshot.RequireUserReadAccess\(\)\);\s*RequireCurrent\(\);\s*accessVerified = true/);
    assert.match(profile, /if \(!accessVerified\)[\s\S]*?accessVerified = false;\s*var result = snapshot.Inspect\(key, anchor, protectedRoot\);[\s\S]*?owner.retired = true;\s*key.Revoke\(\)/);
    assert.match(token, /RequireLibraryRecoveryAccess\(CefProtectedProfileLease.LibraryRecoveryInspection inspection\)[\s\S]*?DuplicateTokenEx\(duplicate, 0x000C, IntPtr.Zero, 2, 2,[\s\S]*?CefLaunchTokenPolicy.RequireDuplicate[\s\S]*?inspection.RequireUserAccess\(access\);[\s\S]*?CefLaunchTokenPolicy.RequireSame/);
    assert.match(registered, /ObserveLibraryRecovery\([\s\S]*?profile.InspectLibraryRecovery\(anchor\);[\s\S]*?token.RequireLibraryRecoveryAccess\(inspection\);[\s\S]*?token.RequireCurrent\(\);\s*var result = inspection.Inspect\(key, protectedRoot\);\s*RequireCurrent\(\);\s*token.RequireCurrent\(\)/);
    assert.match(fixture, /Missing recovery namespace was created[\s\S]*?Profile-bound authenticated recovery failed[\s\S]*?Unverified repeated observation did not retire key[\s\S]*?FileSystemRights.ListDirectory : FileSystemRights.ReadData[\s\S]*?Restored generation access failed[\s\S]*?Recovery access probes changed data/);
    assert.doesNotMatch(broker, /ObserveLibraryRecovery|InspectLibraryRecovery|RequireLibraryRecoveryAccess/);
});


test('profile append fixture checks actual user access and retains exclusive profile custody without product activation', async () => {
    const pin = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedDirectoryLease.cs', 'utf8');
    const profile = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedProfileLease.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefLibraryCommitWindowsFixture.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    assert.match(pin, /RequireUserAppendAccess\(\)[\s\S]*?RequireUserReadAccess\(\);\s*try \{ directory.RequireLibraryDirectoryAccess\(\); \}/);
    assert.match(pin, /source = UnderUser\(userAccess, \(\) => CreateRelativeStage\(directoryAccess, name\)\)/);
    assert.match(pin, /status = UnderUser\(userAccess, \(\) => NtSetInformationFile\(source,/);
    assert.match(pin, /WindowsIdentity.RunImpersonated\(access, operation\)/);
    assert.match(profile, /AuthorizeLibraryAppend\([\s\S]*?RequireUserAccess\(access\);[\s\S]*?layout.LibraryGenerationRoot, volume, readStatus, authorityCurrent, anchor/);
    assert.match(profile, /owner.retired \|\| owner.profileLock is null \|\| access.IsClosed \|\| access.IsInvalid[\s\S]*?owner.profileLock.RequireCurrent\(owner.readStatus\)/);
    assert.match(profile, /RequireOwner\(\);\s*WindowsIdentity.RunImpersonated\(access, \(\) => snapshot.RequireUserAppendAccess\(\)\);\s*RequireOwner\(\);/);
    assert.match(profile, /LibraryStage.Create\(Root, owner.volume,\s*owner.readStatus, \(\) => transactionCurrent\(\) && RequireCurrent\(\), generation, encoded, access\)/);
    assert.match(fixture, /Append fixture root mismatch[\s\S]*?profileAccess.CreateStage\(generation, encoded, \(\) => Current\)/);
    assert.match(fixture, /FileSystemRights.CreateFiles, AccessControlType.Deny[\s\S]*?Profile append accepted denied create access[\s\S]*?Denied profile append lifetime revived[\s\S]*?Denied profile append changed storage or anchor[\s\S]*?storage.CurrentForCommit[\s\S]*?User-authorized profile append failed[\s\S]*?Profile append did not authenticate on independent reopen/);
    assert.doesNotMatch(broker, /AuthorizeLibraryAppend|LibraryAppendAccess/);
});


test('library commit coordinator uses shared gate and quarantines uncertain receipts', async () => {
    const transaction = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryCommitTransaction.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefLibraryCommitTests.cs', 'utf8');
    const program = await readFile('tests/security/NetworkPolicyCheck/Program.cs', 'utf8');
    const windows = await readFile('tests/security/CefProcessBindingCheck/CefLibraryCommitWindowsFixture.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const coordinator = transaction.slice(transaction.indexOf('internal sealed class CefLibraryCommitCoordinator'));
    assert.match(coordinator, /CefLibraryCommitCoordinator\(CefBrokerOperationGate gate, Func<bool>\? ownerCurrent = null\)[\s\S]*?await gate.WaitAsync\(cancellation\).ConfigureAwait\(false\);[\s\S]*?catch \(OperationCanceledException\) when \(cancellation.IsCancellationRequested\)[\s\S]*?return CefLibraryCommitResult.Refused/);
    assert.match(coordinator, /if \(recoveryRequired\)\s*\{\s*key.Revoke\(\);\s*return CefLibraryCommitResult.RecoveryRequired;\s*\}[\s\S]*?if \(!Current\(\)\) return CefLibraryCommitResult.Refused;[\s\S]*?var result = commit\(Current\);[\s\S]*?if \(result is CefLibraryCommitResult.RecoveryRequired or CefLibraryCommitResult.CommittedRecoveryRequired\)[\s\S]*?recoveryRequired = true;\s*key.Revoke\(\);[\s\S]*?return result;[\s\S]*?finally\s*\{\s*try \{ if \(retired\) key.Revoke\(\); \}\s*finally \{ gate.Release\(\); \}/);
    assert.doesNotMatch(coordinator, /TryPublishAsync|recoveryRequired\s*=\s*false|new CefBrokerOperationGate/);
    assert.match(fixture, /Commit bypassed broker gate[\s\S]*?Canceled waiter entered commit[\s\S]*?Queued commit ignored revoked authority[\s\S]*?Concurrent commit entered active storage[\s\S]*?Serialized appends failed[\s\S]*?Cancellation after exact commit changed receipt[\s\S]*?Cancellation after stage did not preserve evidence[\s\S]*?Quarantined coordinator admitted fresh key/);
    assert.match(program, /await CefLibraryCommitTests.RunSerializedAsync\(\);/);
    assert.match(windows, /coordinator.CommitAsync\(key, \(\) => true, current =>\s*\{\s*using var profile = CefProtectedProfileLease.OpenExclusive[\s\S]*?using var access = profile.AuthorizeLibraryAppend[\s\S]*?using var storage = new Storage[\s\S]*?storage, \(\) => current\(\) && storage.CurrentForCommit\(\)\)/);
    assert.doesNotMatch(broker, /libraryCommitCoordinator\??\.CommitAsync\(/);
});


test('broker owner retirement also permanently retires dormant library coordinator', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const transaction = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryCommitTransaction.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefLibraryCommitTests.cs', 'utf8');
    assert.match(broker, /private CefLibraryCommitCoordinator\? libraryCommitCoordinator;/);
    assert.match(broker, /if \(!RefreshAuthenticatedOwner\(status\)\)[\s\S]*?else\s*\{\s*object libraryGeneration = unlockOwner!;\s*libraryCommitCoordinator = new CefLibraryCommitCoordinator\(serial,\s*\(\) => ReferenceEquals\(authenticatedGeneration, authority\) &&\s*CandidateAuthorityCurrent\(libraryGeneration\)\)/);
    assert.match(broker, /authenticatedGeneration\?\.Revoke\(\);\s*libraryCommitCoordinator\?\.Revoke\(\);\s*libraryCommitCoordinator = null;\s*authenticatedGeneration = null;[\s\S]*?CefOwnerRevocationCleanup.Run/);
    assert.match(transaction, /internal void Revoke\(\) => retired = true;[\s\S]*?if \(retired\) return false;[\s\S]*?ownerCurrent\?\.Invoke\(\) \?\? true\) && !retired[\s\S]*?catch \{ Revoke\(\); throw; \}/);
    assert.match(transaction, /bool Current\(\) => OwnerCurrent\(\) &&[\s\S]*?current\(\) && !retired[\s\S]*?finally\s*\{\s*try \{ if \(retired\) key.Revoke\(\); \}/);
    assert.match(fixture, /Retired owner admitted queued commit[\s\S]*?Retired owner lifetime revived[\s\S]*?Owner loss during stage failed to preserve evidence[\s\S]*?Owner recovery quarantine was bypassed[\s\S]*?Reentrant owner revocation accepted/);
    assert.doesNotMatch(broker, /libraryCommitCoordinator\??\.CommitAsync\(|ICefLibraryCommitStorage|LibraryStage/);
});


test('existing protected root reader binds service account, pinned file and independent anchor before key derivation', async () => {
    const root = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryProtectedRootLease.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    assert.match(root, /impersonated is not null \|\| !identity.IsSystem \|\|[\s\S]*?Environment.ProcessPath, expected/);
    assert.match(root, /OpenInstalled\(Guid store, Func<bool> current\)[\s\S]*?RequireServiceIdentity\(\);[\s\S]*?"VEIL", "library-roots", store.ToString\("N"\)[\s\S]*?CefLibraryAnchorRegistryReader.ReadStable\(store, bytes\), strictParent: true/);
    assert.match(root, /#if VEIL_CEF_PROFILE_ACCESS_TEST\s*internal static CefLibraryProtectedRootLease OpenFixture[\s\S]*?#endif/);
    assert.match(root, /ancestors.Push\(path\);[\s\S]*?foreach \(string path in ancestors\)[\s\S]*?FileShare.ReadWrite, IntPtr.Zero,\s*FileMode.Open, 0x02000000 \| 0x00200000[\s\S]*?RequireDirectory\(handle, path\);[\s\S]*?RequireDescriptor\(ReadDescriptor\(handle\), fixtureSid\)/);
    assert.match(root, /"root.dpapi"\);[\s\S]*?0x80000000, FileShare.Read, IntPtr.Zero,\s*FileMode.Open, 0x00200000[\s\S]*?Native.RequireCanonicalSingleLinkImage\(source, filePath\)/);
    assert.match(root, /var before = lease.ReadBoundAnchor\(\);\s*byte\[\] plaintext = Unprotect\(store, lease.blob\);[\s\S]*?!before.Matches\(lease.ReadBoundAnchor\(\)\)[\s\S]*?CefLibraryKeyLease.Open\(store, plaintext,[\s\S]*?ZeroMemory\(plaintext\)/);
    assert.match(root, /var anchor = readAnchor\(blob\);\s*anchor.RequireRoot\(store, blob\);\s*RequireCurrent\(\);/);
    assert.match(root, /CryptUnprotectData\(ref data, IntPtr.Zero, ref context, IntPtr.Zero, IntPtr.Zero, 1, out output\)[\s\S]*?output.Size != CefLibraryGenerationChain.TagSize[\s\S]*?Marshal.WriteByte\(output.Data, i, 0\);[\s\S]*?LocalFree\(output.Data\)/);
    assert.match(root, /disposed = retired = true;\s*try \{ key\?\.Dispose\(\); \}[\s\S]*?ZeroMemory\(blob\)/);
    assert.doesNotMatch(root, /CryptProtectData|FileMode.Create|FileMode.OpenOrCreate|RandomNumberGenerator|RegistryHive.CurrentUser|File\.Write|Directory\.CreateDirectory/);
    assert.match(fixture, /CefLibraryProtectedRootLease.OpenInstalled\(store, \(\) => true\)[\s\S]*?wrongAnchor[\s\S]*?Root lease did not bind initial anchor[\s\S]*?Bound root failed to observe authenticated anchor advance[\s\S]*?Bound root authority loss failed to revoke key[\s\S]*?Bound root disposal failed to revoke owned key/);
    assert.doesNotMatch(broker, /CefLibraryProtectedRootLease/);
});


test('explicit library enrollment never regenerates existing roots or repairs partial evidence', async () => {
    const transaction = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryEnrollmentTransaction.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefLibraryEnrollmentWindowsFixture.cs', 'utf8');
    const program = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    assert.match(transaction, /Interlocked.Exchange\(ref attempted, 1\)[\s\S]*?if \(!freshAuthority\(\)\) return CefLibraryEnrollmentResult.Refused;[\s\S]*?if \(!storage.Observe\(\).Empty\) return CefLibraryEnrollmentResult.RecoveryRequired;\s*protectedRoot = storage.CreateProtectedRoot\(store\);/);
    assert.match(transaction, /mutationAttempted = true;\s*storage.CreateRootNew\(protectedRoot\);[\s\S]*?storage.Observe\(\).RootOnly[\s\S]*?observedRoot = storage.ReadOwnedRoot\(\);[\s\S]*?FixedTimeEquals\(protectedRoot, observedRoot\)[\s\S]*?SHA256.HashData\(observedRoot\)/);
    assert.match(transaction, /if \(!presence.Root \|\| presence.Generations\) return false;[\s\S]*?FixedTimeEquals\(observedRoot, retained\) && freshAuthority\(\)[\s\S]*?storage.EnrollAnchor\(store, observedRoot, digest, Fresh\)[\s\S]*?storage.Observe\(\).Enrolled[\s\S]*?genesis.Matches\(storage.ReadAnchor\(store, observedRoot\)\)/);
    assert.match(transaction, /ZeroMemory\(protectedRoot\)[\s\S]*?ZeroMemory\(observedRoot\)[\s\S]*?ZeroMemory\(digest\)/);
    assert.doesNotMatch(transaction, /\b(?:File|Directory|Registry|Native)\.|Delete\(|Reset\(/);
    assert.match(fixture, /FileMode.CreateNew, FileSystemRights.FullControl,\s*FileShare.Read, 4096, FileOptions.None, security\);[\s\S]*?retained.Write\(protectedRoot\);\s*retained.Flush\(flushToDisk: true\)/);
    assert.match(fixture, /EnrollFixture\(fixture, sid.Value, store, protectedRoot,\s*digest, fresh, interruptAfterCreate: fault == "anchor-create",\s*interruptAfterWrite: fault == "anchor-write", interruptAfterFlush: fault == "anchor-flush"\)/);
    assert.match(fixture, /Existing or denied enrollment generated a replacement root[\s\S]*?Enrollment evidence lost[\s\S]*?Same enrollment transaction retried[\s\S]*?Existing enrollment evidence permitted replacement root[\s\S]*?Independently reopened enrollment failed/);
    assert.match(program, /CefLibraryCommitWindowsFixture.Run\(fixtureVolume, fixtureStatus\);\s*CefLibraryEnrollmentWindowsFixture.Run\(\);/);
    assert.doesNotMatch(broker, /CefLibraryEnrollmentTransaction|ICefLibraryEnrollmentStorage|CefLibraryEnrollmentWindowsFixture/);
});


test('independent installed store registration binds retained profile and never authorizes implicit enrollment', async () => {
    const registration = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryRegistrationLease.cs', 'utf8');
    const registered = await readFile('apps/broker/Veil.VolumeBroker/CefRegisteredProfileLease.cs', 'utf8');
    const profile = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedProfileLease.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    assert.match(registration, /impersonated is not null \|\| !identity.IsSystem[\s\S]*?Environment.ProcessPath, expected/);
    assert.match(registration, /"VEIL", "library-registration.json"\);\s*AdminOnlyFile.RequireProtectedExecutable\(path\);\s*var file = new FileStream\(path, FileMode.Open, FileAccess.Read, FileShare.Read\)/);
    assert.match(registration, /!remaining.Remove\(property.Name\)[\s\S]*?version != 1[\s\S]*?TextEquals\(root.GetProperty\("volumeId"\), volumeId, StringComparison.Ordinal\)[\s\S]*?TextEquals\(root.GetProperty\("volumeGuid"\), volumeGuid, StringComparison.OrdinalIgnoreCase\)[\s\S]*?TextEquals\(root.GetProperty\("profilePath"\), registeredProfile, StringComparison.Ordinal\)[\s\S]*?Guid.TryParseExact[\s\S]*?store == Guid.Empty/);
    assert.match(registration, /AdminOnlyFile.RequireProtectedExecutable\(path\);\s*Native.RequireCanonicalSingleLinkImage\(file.SafeFileHandle, path\);[\s\S]*?file.ReadExactly\(bytes\);[\s\S]*?AdminOnlyFile.RequireProtectedExecutable\(path\);\s*Native.RequireCanonicalSingleLinkImage\(file.SafeFileHandle, path\)/);
    assert.match(registration, /ReadPinned\(registration, path\).AsSpan\(\).SequenceEqual\(original\)[\s\S]*?CefLibraryProtectedRootLease.OpenInstalled\(store, \(\) => \{ RequireCurrent\(\); return true; \}\)/);
    assert.match(registered, /new CefRegisteredProfileLease\(registration, path, original, profile, volumeId, volumeGuid, root\)/);
    assert.match(registered, /OpenLibraryRegistration\(\)[\s\S]*?CefLibraryRegistrationLease.OpenInstalled\(volumeId, volumeGuid, registeredRoot,\s*\(\) => \{ RequireCurrent\(\); return true; \}\)/);
    assert.match(profile, /RequireEmptyLibraryForEnrollment\(\)[\s\S]*?if \(profileLock is null\)[\s\S]*?CefProtectedDirectoryLease.Open\(layout.LibraryGenerationRoot, volume, readStatus\)[\s\S]*?Directory.EnumerateFileSystemEntries\(layout.EngineRoot\)[\s\S]*?layout.LibraryFile[\s\S]*?layout.LibraryStageFile[\s\S]*?Directory.EnumerateFileSystemEntries\(layout.LibraryGenerationRoot\).Any\(\)[\s\S]*?CheckEmpty\(\);\s*RequireCurrent\(\);\s*CheckEmpty\(\);\s*RequireCurrent\(\);/);
    assert.match(fixture, /emptyProfile.RequireEmptyLibraryForEnrollment\(\)[\s\S]*?unownedEmpty.RequireEmptyLibraryForEnrollment\(\)[\s\S]*?Enrollment preflight changed existing evidence/);
    assert.match(fixture, /Valid independent library registration refused[\s\S]*?\("rootPath", "untrusted"\), \("fresh", true\)[\s\S]*?OpenInstalled\("synthetic", fixtureVolume, profileFixture/);
    assert.doesNotMatch(registration, /FileMode.Create|Directory.CreateDirectory|EnrollNew\(|RandomNumberGenerator|RegistryHive.CurrentUser/);
    const coordinator = broker.slice(broker.indexOf('private async Task<CefLibraryRecoveryFinalizationResult> CoordinateRegisteredMigrationCompletionAsync('), broker.indexOf('// Trusted internal bridge only. A signed completion authorization has'));
    const read = 'using (var registration = profile.OpenLibraryRegistration())';
    assert.equal(coordinator.split(read).length, 2);
    assert.match(coordinator, /using \(var registration = profile.OpenLibraryRegistration\(\)\)\s*store = registration.ReadStore\(\);/);
    assert.doesNotMatch(broker.replace(read, ''), /OpenLibraryRegistration|CefLibraryRegistrationLease|RequireEmptyLibraryForEnrollment/);
});


test('service root enrollment uses explicit fresh authority and retains create-only root evidence', async () => {
    const enrollment = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryProtectedRootEnrollment.cs', 'utf8');
    const registry = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryAnchorRegistryEnrollment.cs', 'utf8');
    const registration = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryRegistrationLease.cs', 'utf8');
    const profile = await readFile('apps/broker/Veil.VolumeBroker/CefRegisteredProfileLease.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefLibraryEnrollmentWindowsFixture.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    assert.match(enrollment, /EnrollInstalled\(Guid store, Func<bool> fresh\)[\s\S]*?RequireServiceIdentity\(\);[\s\S]*?EnrollmentAnchorExists\(store\)[\s\S]*?EnrollNew\(id, blob, digest, check\)/);
    assert.match(enrollment, /#if VEIL_CEF_PROFILE_ACCESS_TEST\s*internal static CefLibraryEnrollmentResult EnrollRootFixture[\s\S]*?#endif/);
    assert.match(enrollment, /if \(!fresh\(\)\) return CefLibraryEnrollmentResult.Refused;[\s\S]*?using var storage = new EnrollmentStorage[\s\S]*?new CefLibraryEnrollmentTransaction\(\).Enroll\(store, storage, fresh\)/);
    assert.match(enrollment, /RequireDirectory\(handle, path\);[\s\S]*?RequireDescriptor\(ReadDescriptor\(handle\), sid\)[\s\S]*?Native.RequireCanonicalSingleLinkImage\(retained.SafeFileHandle, filePath\)/);
    assert.match(enrollment, /if \(id != store \|\| !Observe\(\).Empty\)[\s\S]*?ProtectNewRoot\(store\)/);
    assert.match(enrollment, /!Observe\(\).Empty[\s\S]*?FileMode.CreateNew, FileSystemRights.FullControl,\s*FileShare.Read, 4096, FileOptions.None, security\);\s*RequireCurrent\(\);\s*retained.Write\(protectedRoot\);\s*retained.Flush\(flushToDisk: true\)/);
    assert.match(enrollment, /RandomNumberGenerator.GetBytes\(CefLibraryGenerationChain.TagSize\)[\s\S]*?CryptProtectData\(ref data, null, ref context, IntPtr.Zero, IntPtr.Zero, 1, out output\)[\s\S]*?Unprotect\(store, result\)[\s\S]*?FixedTimeEquals\(plaintext, roundtrip\)[\s\S]*?ZeroMemory\(roundtrip\)[\s\S]*?ZeroMemory\(plaintext\)/);
    assert.match(registry, /EnrollmentAnchorExists\(Guid store\)[\s\S]*?RegistryHive.LocalMachine, RegistryView.Registry64[\s\S]*?RegOpenKeyExW\(root.Handle, name, OpenLink, Read64, out var leaf\);[\s\S]*?if \(error != 0 && error != 2\) throw new Win32Exception/);
    assert.match(registration, /EnrollExplicitly\(Action requireUnprovisionedProfile,\s*Action<Func<bool>> provision, Action requireEmptyProfile, Func<bool> freshAuthority\)[\s\S]*?requireUnprovisionedProfile\(\);\s*CefLibraryProtectedRootLease.RequireUnusedInstalledRoot\(store, Fresh\);[\s\S]*?new CefLibraryInitializationTransaction\(\).Run\(Fresh, Preflight,\s*current => CefLibraryEnrollmentApprovalLease.ClaimInstalled\(store, original, current\),\s*approval => approval.RequireCurrent\(\), provision, requireEmptyProfile,\s*current => CefLibraryProtectedRootLease.EnrollInstalled\(store, current\)\)[\s\S]*?finally \{ retired = true; \}/);
    assert.match(profile, /EnrollLibraryExplicitly\(CefProcessTokenObserver.LaunchTokenLease token,\s*Func<bool> independentlyFresh\)[\s\S]*?if \(!independentlyFresh\(\)\) return CefLibraryEnrollmentResult.Refused;[\s\S]*?registration.EnrollExplicitly\(profile.RequireUnprovisionedLibraryForEnrollment,\s*approved => ProvisionLibraryGenerationRoot\(token, approved\),\s*RequireEmptyLibraryForEnrollment, independentlyFresh\)/);
    assert.match(fixture, /Shared enrollment adapter receipt mismatch[\s\S]*?Shared enrollment evidence mismatch[\s\S]*?Shared enrollment overwrote root[\s\S]*?Shared enrollment overwrote anchor[\s\S]*?Shared enrollment allowed retry[\s\S]*?Shared enrollment failed independent DPAPI reopen/);
    assert.doesNotMatch(enrollment, /FileMode.OpenOrCreate|FileMode.Truncate|File.Delete|Directory.CreateDirectory|RegistryHive.CurrentUser/);
    assert.doesNotMatch(broker, /EnrollInstalled\(|EnrollExplicitly\(/);
});


test('dormant explicit enrollment is serialized with authenticated owner retirement', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const transaction = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryEnrollmentTransaction.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefLibraryEnrollmentCoordinatorTests.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(broker, /libraryEnrollmentCoordinator = new CefLibraryEnrollmentCoordinator\(\s*\(\) => ReferenceEquals\(authenticatedGeneration, authority\) &&\s*CandidateAuthorityCurrent\(libraryGeneration\)\)/);
    assert.match(broker, /libraryEnrollmentCoordinator\?\.Revoke\(\);\s*libraryEnrollmentCoordinator = null;\s*authenticatedGeneration\?\.Revoke\(\)/);
    const entry = broker.slice(broker.indexOf('private async Task<CefLibraryEnrollmentResult> EnrollRegisteredLibraryAsync'), broker.indexOf('private async Task<CefLibraryCommitResult> CommitRegisteredLibraryAsync'));
    assert.match(entry, /await serial.WaitAsync\(cancellation\).ConfigureAwait\(false\);[\s\S]*?ReferenceEquals\(unlockOwner, expectedGeneration\)[\s\S]*?coordinator.EnrollUnderGate\(\(\) => IdleOwner\(\) && independentlyFresh\(\), current =>/);
    assert.match(entry, /LaunchTokenLease.Acquire\(ownerHandle, owner\)[\s\S]*?token.RequireCurrent\(\);[\s\S]*?CefRegisteredProfileLease.OpenInstalled\(config.VolumeId, config.VolumeGuid,\s*config.PipeName, backend.Status, Current\);[\s\S]*?profile.GetEnvironmentSnapshot\(token\);[\s\S]*?profile.EnrollLibraryExplicitly\(token, Current\)/);
    assert.match(entry, /result == CefLibraryEnrollmentResult.RecoveryRequired[\s\S]*?ClearAuthenticatedOwner\(\);[\s\S]*?finally \{ serial.Release\(\); \}/);
    assert.match(transaction, /if \(recoveryRequired\) return CefLibraryEnrollmentResult.RecoveryRequired;[\s\S]*?if \(retired \|\| attempted \|\| cancellation.IsCancellationRequested\)[\s\S]*?attempted = true;[\s\S]*?var result = enroll\(Current\);[\s\S]*?finally \{ Revoke\(\); \}/);
    assert.match(fixture, /Canceled enrollment reached storage[\s\S]*?Revoked queued enrollment reached storage[\s\S]*?Missing independent freshness permitted enrollment or retry[\s\S]*?Duplicate enrollment executed[\s\S]*?Interrupted enrollment admitted retry[\s\S]*?Late cancellation changed exact receipt[\s\S]*?Reentrant owner retirement bypassed[\s\S]*?Thrown enrollment did not quarantine/);
    assert.equal([...broker.matchAll(/\bEnrollRegisteredLibraryAsync\(/g)].length, 1);
    assert.doesNotMatch(protocol, /EnrollRegisteredLibrary|EnrollLibraryExplicitly|CefLibraryEnrollment/);
});


test('independent enrollment approval is consumed durably before creating any root', async () => {
    const approval = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryEnrollmentApproval.cs', 'utf8');
    const lease = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryEnrollmentApprovalLease.cs', 'utf8');
    const registration = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryRegistrationLease.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefLibraryEnrollmentApprovalTests.cs', 'utf8');
    const program = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    assert.match(approval, /approval.Length != Size[\s\S]*?VEILNEW1[\s\S]*?new Guid\(approval.Slice\(8, 16\)\) != store[\s\S]*?FixedTimeEquals\(approval.Slice\(24, 32\), SHA256.HashData\(registration\)\)[\s\S]*?approval\[56\.\.\].IndexOfAnyExcept/);
    assert.match(approval, /VEILUSE1[\s\S]*?SHA256.HashData\(approval, claim.AsSpan\(8\)\)/);
    assert.match(lease, /ClaimInstalled\(Guid store,[\s\S]*?RequireService\(\);[\s\S]*?SpecialFolder.CommonApplicationData[\s\S]*?ClaimCore/);
    assert.match(lease, /library-enrollment.approval[\s\S]*?library-enrollment.claim[\s\S]*?FileMode.Open, FileAccess.Read, FileShare.Read[\s\S]*?CefLibraryEnrollmentApproval.Require\(approved, store, registration\)[\s\S]*?FileMode.CreateNew, FileSystemRights.FullControl,[\s\S]*?claim.Write\(claimed\);\s*claim.Flush\(flushToDisk: true\);[\s\S]*?lease.RequireCurrent\(\)/);
    assert.match(lease, /Native.RequireCanonicalSingleLinkImage\(file.SafeFileHandle, path\)[\s\S]*?DiscretionaryAclProtected[\s\S]*?common.AccessMask != 0x1f01ff/);
    assert.match(lease, /ReadExact\(approval, approvalPath, approved.Length, fixtureSid\)[\s\S]*?ReadExact\(claim, claimPath, claimed.Length, fixtureSid\)/);
    assert.match(registration, /new CefLibraryInitializationTransaction\(\).Run\(Fresh, Preflight,\s*current => CefLibraryEnrollmentApprovalLease.ClaimInstalled\(store, original, current\),\s*approval => approval.RequireCurrent\(\), provision, requireEmptyProfile,\s*current => CefLibraryProtectedRootLease.EnrollInstalled\(store, current\)\)/);
    assert.doesNotMatch(lease, /File.Delete|FileMode.OpenOrCreate|FileMode.Truncate|Directory.CreateDirectory/);
    assert.match(fixture, /"success", "missing", "wrong", "denied", "partial", "revoked"[\s\S]*?Unexpected enrollment claim evidence[\s\S]*?Consumed approval claim was modified/);
    assert.match(program, /CefLibraryEnrollmentApprovalTests.Run\(\);/);
});


test('generation namespace provisioning is relative create-only under retained user token and exclusive profile', async () => {
    const pin = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedDirectoryLease.cs', 'utf8');
    const profile = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedProfileLease.cs', 'utf8');
    const token = await readFile('apps/broker/Veil.VolumeBroker/CefProcessTokenObserver.cs', 'utf8');
    const registered = await readFile('apps/broker/Veil.VolumeBroker/CefRegisteredProfileLease.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const create = pin.slice(pin.indexOf('internal CefProtectedDirectoryLease CreateLibraryGenerationChild()'), pin.indexOf('private static SafeFileHandle OpenAccess'));
    assert.match(create, /WindowsIdentity.GetCurrent\(true\)[\s\S]*?impersonated is null[\s\S]*?OpenAccess\(path, 0xA5\)[\s\S]*?RequireSameIdentity\(handle, parent\)[\s\S]*?const string name = "library-generations"/);
    assert.match(create, /RootDirectory = parent.DangerousGetHandle\(\)[\s\S]*?Attributes = 0x1040[\s\S]*?NtCreateLibraryDirectory\(out child, 0x00100081, ref attributes,\s*out var io, IntPtr.Zero, 0x10, 3, 2, 0x00200021, IntPtr.Zero, 0\)[\s\S]*?io.Information.ToUInt64\(\) != 2[\s\S]*?RequireDirectory\(child, childPath, volume\)[\s\S]*?result.RequireLibraryDirectoryAccess\(\)/);
    assert.doesNotMatch(create, /readStatus|authorityCurrent|FileMode.OpenOrCreate|Directory.Delete|SetAccessControl/);
    assert.match(profile, /ProvisionLibraryGenerationRoot\(SafeAccessTokenHandle access, Func<bool> approved\)[\s\S]*?profileLock is null \|\| provisionedLibrary is not null \|\| !approved\(\)[\s\S]*?RequireUserAccess\(access\);[\s\S]*?RequireNoLegacy\(\);[\s\S]*?WindowsIdentity.RunImpersonated\(access,\s*\(\) => directories\[\^4\].CreateLibraryGenerationChild\(\)\);[\s\S]*?created.RequireCurrent\(readStatus\);[\s\S]*?provisionedLibrary = created;[\s\S]*?RequireEmptyLibraryForEnrollment\(\);[\s\S]*?catch \{ retired = true; throw; \}/);
    assert.match(token, /ProvisionLibraryGenerationRoot\(CefProtectedProfileLease profile, Func<bool> approved\)[\s\S]*?DuplicateTokenEx\(duplicate, 0x000C,[\s\S]*?RequireDuplicate\(duplicateSnapshot, snapshot\)[\s\S]*?profile.ProvisionLibraryGenerationRoot\(access, Approved\)[\s\S]*?RequireSame\(snapshot,/);
    assert.match(registered, /token.ProvisionLibraryGenerationRoot\(profile, \(\) =>[\s\S]*?RequireCurrent\(\);\s*return approved\(\);[\s\S]*?token.RequireCurrent\(\);/);
    assert.match(fixture, /Denied provisioning created namespace[\s\S]*?Unowned provisioning created namespace[\s\S]*?Legacy evidence changed during provisioning[\s\S]*?Denied user create-directory access was bypassed[\s\S]*?Retained generation directory was renamed[\s\S]*?Retained generation directory was deleted[\s\S]*?Provisioned namespace was lost[\s\S]*?Directory.Move\(recoveryRoot, releasedRoot\);\s*Directory.Move\(releasedRoot, recoveryRoot\);/);
    assert.doesNotMatch(broker, /ProvisionLibraryGenerationRoot|CreateLibraryGenerationChild/);
});


test('one initialization retains claimed approval across user provisioning and key enrollment', async () => {
    const transaction = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryEnrollmentTransaction.cs', 'utf8');
    const registration = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryRegistrationLease.cs', 'utf8');
    const root = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryProtectedRootEnrollment.cs', 'utf8');
    const profile = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedProfileLease.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefLibraryEnrollmentCoordinatorTests.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const init = transaction.slice(transaction.indexOf('internal sealed class CefLibraryInitializationTransaction'));
    assert.match(init, /Interlocked.Exchange\(ref attempted, 1\)[\s\S]*?if \(!fresh\(\)\) return CefLibraryEnrollmentResult.Refused;\s*preflight\(\);\s*if \(!fresh\(\)\) return CefLibraryEnrollmentResult.Refused;\s*claimAttempted = true;\s*using var approval = claim\(fresh\);/);
    assert.match(init, /bool Approved\(\)\s*\{\s*if \(!fresh\(\)\) return false;\s*requireApproval\(approval\);\s*return fresh\(\);\s*\}[\s\S]*?preflight\(\);\s*if \(!Approved\(\)\) return CefLibraryEnrollmentResult.RecoveryRequired;\s*provision\(Approved\);\s*bool Ready\(\)\s*\{\s*if \(!Approved\(\)\) return false;\s*requireEmpty\(\);\s*return Approved\(\);\s*\}[\s\S]*?var result = enroll\(Ready\);[\s\S]*?result == CefLibraryEnrollmentResult.Enrolled\s*\? result : CefLibraryEnrollmentResult.RecoveryRequired/);
    assert.match(init, /!claimAttempted && error is OperationCanceledException\s*\? CefLibraryEnrollmentResult.Refused : CefLibraryEnrollmentResult.RecoveryRequired/);
    assert.match(root, /RequireUnusedInstalledRoot\(Guid store, Func<bool> fresh\)[\s\S]*?RequireServiceIdentity\(\);[\s\S]*?new EnrollmentStorage[\s\S]*?EnrollmentAnchorExists\(store\)[\s\S]*?if \(!storage.Observe\(\).Empty\)/);
    assert.match(profile, /RequireUnprovisionedLibraryForEnrollment\(\)[\s\S]*?profileLock is null \|\| provisionedLibrary is not null[\s\S]*?layout.LibraryFile[\s\S]*?layout.LibraryStageFile[\s\S]*?layout.LibraryGenerationRoot/);
    assert.match(registration, /requireUnprovisionedProfile\(\);\s*CefLibraryProtectedRootLease.RequireUnusedInstalledRoot\(store, Fresh\);/);
    assert.match(fixture, /Provisioning preceded durable approval[\s\S]*?Enrollment lacks retained approval or namespace[\s\S]*?Initialization evidence mismatch[\s\S]*?Approval custody release mismatch[\s\S]*?Initialization transaction reused[\s\S]*?Consumed claim or retained evidence allowed new initialization/);
    assert.equal([...broker.matchAll(/\bEnrollRegisteredLibraryAsync\(/g)].length, 1);
    assert.doesNotMatch(protocol, /EnrollRegisteredLibrary|EnrollLibraryExplicitly|CefLibraryInitialization/);
});


test('integrated Windows initialization uses real disposable approval, directory, DPAPI and registry custody', async () => {
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefLibraryInitializationWindowsFixture.cs', 'utf8');
    const program = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    assert.match(fixture, /RegistryHive.CurrentUser, RegistryView.Registry64[\s\S]*?Directory.CreateTempSubdirectory\("veil-init-"\)/);
    assert.match(fixture, /CefLibraryProtectedProfileLease|CefProtectedProfileLease.OpenExclusive/);
    assert.match(fixture, /new CefLibraryInitializationTransaction\(\).Run\(Fresh, Preflight,\s*current => CefLibraryEnrollmentApprovalLease.ClaimFixture[\s\S]*?approval.RequireCurrent\(\);[\s\S]*?profile.ProvisionLibraryGenerationRoot\(identity.AccessToken, approved\);[\s\S]*?profile.RequireEmptyLibraryForEnrollment, ready =>[\s\S]*?CefLibraryProtectedRootLease.EnrollRootFixture/);
    assert.match(fixture, /Integrated Windows evidence mismatch[\s\S]*?Fresh Windows lifetime reused consumed approval or evidence[\s\S]*?Retry changed root[\s\S]*?Retry changed claim/);
    assert.match(fixture, /CefLibraryProtectedRootLease.OpenFixture[\s\S]*?bound.ReadAnchor\(\)[\s\S]*?profile.InspectLibraryRecovery\(genesis\)[\s\S]*?inspection.RequireUserAccess\(identity.AccessToken\)[\s\S]*?inspection.Inspect\(bound.Key, beforeRoot!\)/);
    assert.doesNotMatch(fixture, /RegistryHive.LocalMachine|ClaimInstalled\(|EnrollInstalled\(|OpenInstalled\(/);
    assert.match(program, /CefLibraryInitializationWindowsFixture.Run\(fixtureVolume, fixtureStatus, fixtureWindows\);/);
});


test('shared bound commit storage retains key, prefix and stage through exact anchor advance', async () => {
    const pin = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedDirectoryLease.cs', 'utf8');
    const profile = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedProfileLease.cs', 'utf8');
    const root = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryProtectedRootLease.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefLibraryInitializationWindowsFixture.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    assert.match(pin, /LibraryRecoverySnapshot Open[\s\S]*?var handle = OpenAccess\(root, 0xA1\);[\s\S]*?RequireDirectory\(handle, root, volume\)/);
    assert.match(pin, /#if VEIL_CEF_PROFILE_ACCESS_TEST\s*if \(access is null\) return operation\(\); \/\/ standalone fixture only\s*#endif\s*if \(access is null\) throw new UnauthorizedAccessException/);
    assert.match(profile, /AuthorizeLibraryAppend\([\s\S]*?RequireUserAccess\(access\);[\s\S]*?layout.LibraryFile[\s\S]*?layout.LibraryStageFile[\s\S]*?LibraryRecoverySnapshot.Open/);
    assert.match(root, /CommitInstalled\([\s\S]*?=>\s*CommitInstalledCore\(access, payload, transactionCurrent, null, null\);/);
    assert.match(root, /private CefLibraryCommitResult CommitInstalledCore\([\s\S]*?RequireServiceIdentity\(\);\s*return CommitBound\(access, payload, transactionCurrent,\s*\(expected, published, check\) => CefLibraryAnchorRegistryReader.AdvanceExisting\(expected, blob,\s*Key, published, check\)/);
    assert.match(root, /using var storage = new BoundCommitStorage\(this, access, expected, Current, advance\);\s*if \(migration is not null\)\s*\{\s*if \(allowedUrl is null\) throw new InvalidOperationException\("Missing broker migration URL policy\."\);\s*receipt = CefMigrationOwnedCommit.CommitBound\(migration, payload, Key, expected, blob,\s*storage, journal, allowedUrl, Current\);\s*if \(receipt is CefLibraryCommitResult.RecoveryRequired or CefLibraryCommitResult.CommittedRecoveryRequired\)\s*\{\s*retired = true;\s*key\?\.Revoke\(\);\s*\}\s*return receipt;\s*\}\s*receipt = new CefLibraryJournalCommit\(\).Run\(Key, expected, blob, payload, storage, journal, Current\)/);
    assert.match(root, /access.ReadPrefix\(generation\)[\s\S]*?stage.ReadPublished\(generation\)[\s\S]*?stage = access.CreateStage\(generation, encoded, current\);\s*phase = 1;[\s\S]*?stage.Publish\(\);\s*phase = 2;[\s\S]*?return advance\(original, published, \(\) => \{ _ = Observe\(\); return current\(\); \}\)/);
    assert.match(fixture, /generation <= 2[\s\S]*?profile.AuthorizeLibraryAppend[\s\S]*?bound.CommitFixture[\s\S]*?Bound commit failed independent Windows chain recovery/);
    assert.doesNotMatch(broker, /CommitInstalled|AuthorizeLibraryAppend|BoundCommitStorage/);
});


test('private registered commit acquires custody under broker gate and rechecks stage-safe authority', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const registered = await readFile('apps/broker/Veil.VolumeBroker/CefRegisteredProfileLease.cs', 'utf8');
    const profile = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedProfileLease.cs', 'utf8');
    const token = await readFile('apps/broker/Veil.VolumeBroker/CefProcessTokenObserver.cs', 'utf8');
    const coordinator = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryCommitTransaction.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefLibraryCommitTests.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const entry = broker.slice(broker.indexOf('private async Task<CefLibraryCommitResult> CommitRegisteredLibraryAsync('),
        broker.indexOf('private async Task<CefLibraryRecoveryFinalizationResult> FinalizeRegisteredLibraryRecoveryAsync('));
    assert.match(entry, /payload.Length is <= 0 or > CefLibraryGenerationChain.MaximumPayloadBytes[\s\S]*?byte\[\] owned = payload.ToArray\(\);[\s\S]*?await serial.WaitAsync\(cancellation\).ConfigureAwait\(false\);[\s\S]*?ReferenceEquals\(unlockOwner, expectedGeneration\)[\s\S]*?coordinator.CommitOwnedUnderGate\(IdleOwner, current =>[\s\S]*?LaunchTokenLease.Acquire\(ownerHandle, owner\)[\s\S]*?CefRegisteredProfileLease.OpenInstalled[\s\S]*?profile.CommitLibrary\(token, owned, Current\)[\s\S]*?ClearAuthenticatedOwner\(\);[\s\S]*?finally \{ serial.Release\(\); \}[\s\S]*?finally \{ CryptographicOperations.ZeroMemory\(owned\); \}/);
    assert.match(registered, /if \(append is null\)\s*RequireCurrent\(\);\s*else\s*\{[\s\S]*?ReadPinned\(registration, registrationPath\)[\s\S]*?tokenCurrent is null \|\| !tokenCurrent\(\) \|\| !append.RequireCurrent\(\)[\s\S]*?ReadPinned\(registration, registrationPath\)[\s\S]*?CefLibraryRegistrationLease.OpenInstalled\(volumeId, volumeGuid, registeredRoot, Current\)[\s\S]*?library.OpenExistingRoot\(\)[\s\S]*?append = owned;\s*tokenCurrent = checkToken;\s*if \(migration is null\)\s*receipt = root.CommitInstalled\(owned, payload.Span, Current\);\s*else\s*receipt = root.CommitMigrationInstalled\(owned, migration, payload.Span, allowedUrl!, Current\);\s*return receipt/);
    assert.match(token, /WithLibraryAppendAccess\([\s\S]*?DuplicateTokenEx\(duplicate, 0x000C,[\s\S]*?RequireDuplicate\(duplicateSnapshot, snapshot\)[\s\S]*?RequireSame\(snapshot,[\s\S]*?using var append = profile.AuthorizeLibraryAppend\(access, anchor\);[\s\S]*?return commit\(append, Current\)/);
    assert.match(profile, /if \(!appendOwnsGenerations \|\| !string.Equals\(entry, layout.LibraryGenerationRoot, StringComparison.Ordinal\)\)\s*Inspect\(entry, depth \+ 1\);/);
    assert.match(profile, /Legacy evidence appeared during append[\s\S]*?owner.InspectExistingTree\(appendOwnsGenerations: true\);[\s\S]*?owner.profileLock.RequireCurrent\(owner.readStatus\);[\s\S]*?RequireAuthority\(owner.volume, owner.readStatus, owner.authorityCurrent\);/);
    assert.match(coordinator, /CommitOwnedUnderGate\([\s\S]*?if \(recoveryRequired\) return CefLibraryCommitResult.RecoveryRequired;[\s\S]*?if \(!Current\(\)\) return CefLibraryCommitResult.Refused;[\s\S]*?var result = commit\(Current\);[\s\S]*?if \(result is CefLibraryCommitResult.RecoveryRequired or CefLibraryCommitResult.CommittedRecoveryRequired\) recoveryRequired = true;[\s\S]*?catch \{ recoveryRequired = true; throw; \}/);
    assert.match(fixture, /Owned commit acquired custody outside gate[\s\S]*?Revoked queued owned commit acquired custody[\s\S]*?Sequential owned commits failed[\s\S]*?Owned commit recovery quarantine bypassed[\s\S]*?Late cancellation changed owned commit receipt/);
    assert.equal([...broker.matchAll(/\bCommitRegisteredLibraryAsync\(/g)].length, 2);
    assert.equal([...broker.matchAll(/\bCommitRegisteredMigrationAsync\(/g)].length, 2);
    assert.equal([...broker.matchAll(/\bAcceptRegisteredMigrationOnceAsync\(/g)].length, 1);
    assert.doesNotMatch(protocol, /CommitRegisteredLibrary|CommitLibrary|CommitOwnedUnderGate/);
});


test('durable library journal contract arms before mutation and never enables installed callers', async () => {
    const journal = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryRecoveryJournal.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefLibraryCommitTests.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const root = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryProtectedRootLease.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(journal, /bytes.Length != Size \|\| !bytes\[\.\.8\]\.SequenceEqual\("VEILJRN1"u8\) \|\| bytes\[8\] > 1/);
    assert.match(journal, /clean is null \|\| clean.Armed \|\| !expected.Matches\(clean.Anchor\)[\s\S]*?if \(!Replace\(clean, armed\) \|\| !Current\(\)\) return Recovery\(\);[\s\S]*?new CefLibraryCommitTransaction\(\).Commit/);
    assert.match(journal, /result != CefLibraryCommitResult.Committed[\s\S]*?committed = true;[\s\S]*?!candidate.Matches\(storage.ReadAnchor\(\)\)[\s\S]*?!armed.Matches\(Read\(\)\)[\s\S]*?Replace\(armed, armed.Complete\(candidate\)\)/);
    assert.match(journal, /journal.ReplaceFlushed\(before.CopyRecord\(\), after.CopyRecord\(\)\) && after.Matches\(Read\(\)\)/);
    assert.match(journal, /if \(quarantine && !completed\) key.Revoke\(\);/);
    assert.match(fixture, /Stage preceded exact journal arm[\s\S]*?Interrupted journal lost armed evidence[\s\S]*?Fresh journal admission[\s\S]*?Fresh quarantine attempted repair/);
    assert.doesNotMatch(journal, /\b(?:File|Directory|Registry|Native|Protocol)\./);
    assert.doesNotMatch(broker + protocol, /CefLibraryJournalCommit|CefLibraryRecoveryJournal/);
    assert.equal([...root.matchAll(/\bnew CefLibraryJournalCommit\(/g)].length, 1);
});



// Keep an exact allowlist, not just a count: a new read-only operation must
// never silently enlarge the set of journal mutation entry points.
function requireInstalledJournalRoutes(root) {
    const routes = [
        ['InspectRecoveryEvidenceInstalled', 'store, blob, check, readOnly: true'],
        ['InspectMigrationCompletionInstalled', 'store, blob, check, readOnly: true'],
        ['InspectMigrationRestartInstalled', 'store, blob, check, readOnly: true'],
        ['ReadMigrationBaselineInstalled', 'store, blob, check, readOnly: true'],
        ['WithMigrationObservationsInstalled', 'store, blob, check, readOnly: true'],
        ['FinalizeRecoveryInstalled', 'store, blob, check'],
        ['CompleteMigrationInstalled', 'store, blob, check'],
        ['CommitInstalledCore', 'store, blob, check'],
    ];
    const calls = /RecoveryJournalLease\.OpenInstalled\s*\(/g;
    assert.equal([...root.matchAll(calls)].length, routes.length);
    for (const [name, args] of routes) {
        const method = root.match(new RegExp(
            '^    (?:internal|private) [^\\r\\n]*\\b' + name +
            '(?:<T>)?\\([\\s\\S]*?^    \\}', 'm'));
        assert.ok(method, 'Missing journal route: ' + name);
        assert.equal([...method[0].matchAll(calls)].length, 1, name);
        assert.deepEqual([...method[0].matchAll(/RecoveryJournalLease\.OpenInstalled\s*\(([^()\r\n]*)\)/g)]
            .map(match => match[1]), [args], name + ' journal access mode');
    }
}

test('protected journal registry is existing-only and shares anchor writer exclusion', async () => {
    const adapter = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryRecoveryJournalRegistry.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefLibraryRecoveryJournalRegistryTests.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const root = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryProtectedRootLease.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(adapter, /RequireSystem\(\);[\s\S]*?CefSystemBaselineWriterLock.AcquireLibraryAnchor\(\);[\s\S]*?OpenCore\(RegistryHive.LocalMachine, JournalRoot/);
    assert.match(adapter, /#if VEIL_CEF_PROFILE_ACCESS_TEST[\s\S]*?OpenCore\(RegistryHive.CurrentUser,[\s\S]*?#endif/);
    assert.equal([...adapter.matchAll(/RegistryHive.CurrentUser/g)].length, 1);
    assert.match(adapter, /RegOpenKeyExW\(root.Handle, store.ToString\("N"\), OpenLink, Read64 \| 2/);
    assert.match(adapter, /retained.Matches\(Read\(freshLeaf\)\)[\s\S]*?retained.Matches\(Read\(leaf\)\)/);
    assert.match(adapter, /!after.Anchor.Matches\(readAnchor\(\)\)[\s\S]*?!expected.SequenceEqual\(ReadRecord\(\)\)[\s\S]*?leaf.SetValue\(JournalValue,[\s\S]*?RegFlushKey\(leaf.Handle\)[\s\S]*?!replacement.SequenceEqual\(ReadRecord\(\)\)[\s\S]*?!after.Anchor.Matches\(readAnchor\(\)\)/);
    assert.doesNotMatch(adapter, /CreateSubKey|RegCreateKey|DeleteSubKey|DeleteValue/);
    assert.match(adapter, /thread != Environment.CurrentManagedThreadId/);
    assert.match(fixture, /Missing journal was silently created[\s\S]*?Journal cleared before independent anchor advanced[\s\S]*?Reopened journal lost evidence/);
    assert.doesNotMatch(broker + protocol, /RecoveryJournalLease/);
    requireInstalledJournalRoutes(root);
});


test('recovery journal enrollment requires fresh authority, exact genesis and create-only evidence', async () => {
    const enrollment = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryRecoveryJournalEnrollment.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefLibraryRecoveryJournalRegistryTests.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const root = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryProtectedRootEnrollment.cs', 'utf8');
    assert.match(enrollment, /RequireSystem\(\);[\s\S]*?CefSystemBaselineWriterLock.AcquireLibraryAnchor\(\)[\s\S]*?RegistryHive.LocalMachine/);
    assert.match(enrollment, /FixedTimeEquals\(expectedDigest, SHA256.HashData\(protectedRoot\)\)[\s\S]*?genesis.Matches\(ReadStableCore[\s\S]*?root.ValueCount != 0 \|\| root.SubKeyCount != 0[\s\S]*?CreateEnrollmentLeaf\(root, name, descriptor\)[\s\S]*?!freshAuthority\(\)[\s\S]*?leaf.SetValue\(RecoveryJournalValue,[\s\S]*?RegFlushKey\(leaf.Handle\)[\s\S]*?ReadEnrollmentJournal\(observed, fixtureSid\)/);
    assert.match(enrollment, /#if VEIL_CEF_PROFILE_ACCESS_TEST[\s\S]*?RegistryHive.CurrentUser[\s\S]*?#endif/);
    assert.doesNotMatch(enrollment, /DeleteSubKey|DeleteValue|RegDelete/);
    assert.match(fixture, /Partial enrollment was repaired[\s\S]*?Repeated journal enrollment accepted[\s\S]*?Repeated journal enrollment changed evidence/);
    assert.doesNotMatch(broker, /EnrollRecoveryJournal\(/);
    assert.equal([...root.matchAll(/\bEnrollRecoveryJournal\(/g)].length, 1);
});


test('installed initialization requires journal absence and all three enrollment receipts under retained approval', async () => {
    const root = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryProtectedRootEnrollment.cs', 'utf8');
    const registry = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryRecoveryJournalEnrollment.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefLibraryInitializationWindowsFixture.cs', 'utf8');
    const transaction = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryEnrollmentTransaction.cs', 'utf8');
    assert.match(root, /RequireUnusedInstalledRoot\([\s\S]*?RequireUnusedRecoveryJournal\(\);\s*if \(!storage.Observe\(\).Empty\)[\s\S]*?RequireUnusedRecoveryJournal\(\);/);
    assert.match(root, /EnrollInstalled\([\s\S]*?using var writer = CefSystemBaselineWriterLock.AcquireLibraryAnchor\(\);\s*CefLibraryAnchorRegistryReader.RequireUnusedRecoveryJournal\(\);[\s\S]*?EnrollNew\(id, blob, digest, check\) ==\s*CefLibraryAnchorRegistryReader.WriteResult.FlushedAndObserved && check\(\) &&\s*CefLibraryAnchorRegistryReader.EnrollRecoveryJournal\(id, blob, digest, check\) ==\s*CefLibraryAnchorRegistryReader.WriteResult.FlushedAndObserved/);
    assert.match(registry, /RequireUnusedRecoveryJournal\(\)[\s\S]*?RegistryHive.LocalMachine[\s\S]*?RequireEmptyJournalCore[\s\S]*?using var root = Open\(software, name\);\s*RequireProtected\(root, sid\);\s*if \(root.ValueCount != 0 \|\| root.SubKeyCount != 0\)/);
    assert.match(transaction, /!storage.EnrollAnchor\(store, observedRoot, digest, Fresh\)[\s\S]*?return CefLibraryEnrollmentResult.RecoveryRequired/);
    assert.match(fixture, /journal-success[\s\S]*?journal-existing[\s\S]*?journal-missing[\s\S]*?journal-after-create[\s\S]*?journal-after-write/);
    assert.match(fixture, /Integrated journal presence mismatch[\s\S]*?Partial journal erased or repaired[\s\S]*?Integrated journal genesis mismatch[\s\S]*?Retry changed journal evidence[\s\S]*?Independent journal reopen failed/);
});


test('installed append always uses durable journal and preserves committed recovery receipt', async () => {
    const root = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryProtectedRootLease.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const registered = await readFile('apps/broker/Veil.VolumeBroker/CefRegisteredProfileLease.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefLibraryInitializationWindowsFixture.cs', 'utf8');
    const portable = await readFile('tests/security/NetworkPolicyCheck/CefLibraryCommitTests.cs', 'utf8');
    assert.match(root, /private CefLibraryCommitResult CommitInstalledCore\([\s\S]*?RequireServiceIdentity\(\);\s*return CommitBound\([\s\S]*?RecoveryJournalLease.OpenInstalled\(store, blob, check\),\s*migration, allowedUrl\);/);
    assert.match(root, /#if VEIL_CEF_PROFILE_ACCESS_TEST\s*if \(openJournal is null\)[\s\S]*?new CefLibraryCommitTransaction\(\).Commit[\s\S]*?#endif\s*\/\/ The journal lease[\s\S]*?if \(openJournal is null\) throw[\s\S]*?using var journal = openJournal\(Current\);[\s\S]*?var expected = ReadAnchor\(\);[\s\S]*?new CefLibraryJournalCommit\(\).Run/);
    assert.match(root, /CefLibraryJournalCommitResult.CommittedRecoveryRequired => CefLibraryCommitResult.CommittedRecoveryRequired/);
    assert.match(registered, /receipt = root.CommitInstalled[\s\S]*?catch when \(receipt is CefLibraryCommitResult.Committed or CefLibraryCommitResult.CommittedRecoveryRequired\)[\s\S]*?return CefLibraryCommitResult.CommittedRecoveryRequired/);
    assert.match(broker, /receipt = profile.CommitLibrary[\s\S]*?catch when \(receipt is CefLibraryCommitResult.Committed or CefLibraryCommitResult.CommittedRecoveryRequired\)[\s\S]*?if \(\(result is CefLibraryCommitResult.RecoveryRequired or CefLibraryCommitResult.CommittedRecoveryRequired\) &&[\s\S]*?ClearAuthenticatedOwner\(\)/);
    assert.match(fixture, /Journal bound migration commit failed[\s\S]*?Journal successor mismatch[\s\S]*?Journal interruption did not require recovery[\s\S]*?Interrupted bound journal evidence lost[\s\S]*?Fresh bound migration bypassed journal quarantine[\s\S]*?Quarantined bound commit modified generation namespace/);
    assert.match(portable, /Committed recovery receipt downgraded[\s\S]*?Committed recovery allowed retry under same owner/);
});


test('journal crash fixture uses real child termination and a fresh mutex and process', async () => {
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefLibraryJournalCrashFixture.cs', 'utf8');
    const storage = await readFile('tests/security/CefProcessBindingCheck/CefLibraryCommitWindowsFixture.cs', 'utf8');
    const program = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    assert.match(program, /args is \["--journal-crash-fixture"[\s\S]*?CefLibraryJournalCrashFixture.Child[\s\S]*?CefLibraryJournalCrashFixture.Run\(fixtureVolume\)/);
    assert.match(fixture, /inner.ReplaceFlushed\(expected, replacement\)[\s\S]*?checkpoint\(CefLibraryRecoveryJournalRecord.Parse\(replacement\).Armed \? "arm" : "clean"\)/);
    assert.match(storage, /checkpoint\?\.Invoke\("stage"\)[\s\S]*?stage.Publish\(\)[\s\S]*?checkpoint\?\.Invoke\("publish"\)[\s\S]*?if \(advanced\) checkpoint\?\.Invoke\("anchor"\)/);
    assert.match(fixture, /Console.Out.Flush\(\);[\s\S]*?Thread.Sleep\(Timeout.Infinite\)/);
    assert.match(fixture, /new\[\] \{ "arm", "stage", "publish", "anchor", "clean" \}[\s\S]*?writer.TryEnter\(\)[\s\S]*?child.Kill\(\)[\s\S]*?writer.TryEnter\(5000\)[\s\S]*?Forced termination did not surface mutex abandonment/);
    assert.match(fixture, /using \(var freshWriter = CefLibraryAnchorWriterFixture.Create\(fixture\)\)[\s\S]*?Start\(fixture, store, volume, clean \? "append" : "refuse"\)[\s\S]*?Fresh process changed quarantined persistent evidence[\s\S]*?Clean restart chain failed independent authentication/);
    assert.match(fixture, /result == CefLibraryJournalCommitResult.RecoveryRequired && probe.Writes == 0[\s\S]*?storage.AnchorCalls == 0 && key.IsRevoked/);
    assert.doesNotMatch(fixture, /RegistryHive.LocalMachine|OpenInstalled\(|AcquireLibraryAnchor\(/);
    assert.doesNotMatch(broker, /journal-crash-fixture|CefLibraryJournalCrashFixture/);
});


test('recovery evidence is read-only, reobserved and permits review of anchored successor only', async () => {
    const evidence = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryRecoveryEvidence.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefLibraryRecoveryEvidenceTests.cs', 'utf8');
    const program = await readFile('tests/security/NetworkPolicyCheck/Program.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const root = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryProtectedRootLease.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(evidence, /var first = Observe\(key, store, protectedRoot, storage, current\);\s*var second = Observe\(key, store, protectedRoot, storage, current\);[\s\S]*?FixedTimeEquals\(first.CopyFingerprint\(\), second.CopyFingerprint\(\)\)/);
    assert.match(evidence, /prior.RequireRoot\(store, protectedRoot\);[\s\S]*?prior.IsImmediateSuccessor\(anchor\)[\s\S]*?catalog.Committed > prior.Generation \+ 1[\s\S]*?key.InspectRecovery\(prior, protectedRoot, names,[\s\S]*?key.ProposeAnchor\(prior, candidateBytes\)[\s\S]*?candidate.Matches\(anchor\)/);
    assert.match(evidence, /byte\[\] staged = Read\(CefLibraryGenerationCatalog.Name\(pending, true\), true\);\s*CryptographicOperations.ZeroMemory\(staged\);/);
    assert.match(evidence, /evidence.Disposition != CefLibraryRecoveryDisposition.ArmedAnchored[\s\S]*?VEILREC1[\s\S]*?SHA256.HashData\(registration\)[\s\S]*?evidence.CopyFingerprint\(\)[\s\S]*?approval\[88\.\.\].IndexOfAnyExcept/);
    assert.doesNotMatch(evidence, /\b(?:File|Directory|Registry|Native|Protocol)\.|ReplaceFlushed\(|AdvanceAnchor\(|StageNew\(|PublishNew\(/);
    assert.doesNotMatch(broker + root + protocol, /CefLibraryRecoveryInspector|CefLibraryRecoveryApproval/);
    assert.match(fixture, /"tampered-prefix"[\s\S]*?"changed-between"[\s\S]*?Recovery evidence disposition mismatch[\s\S]*?Invalid recovery approval accepted|Invalid recovery approval accepted[\s\S]*?Recovery evidence disposition mismatch/);
    assert.match(program, /CefLibraryRecoveryEvidenceTests.Run\(\);/);
});


test('Windows evidence retains pending entries and opens journal with read-only rights', async () => {
    const pin = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedDirectoryLease.cs', 'utf8');
    const profile = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedProfileLease.cs', 'utf8');
    const root = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryProtectedRootLease.cs', 'utf8');
    const registry = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryRecoveryJournalRegistry.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefLibraryJournalCrashFixture.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(pin, /retainPending && catalog.Pending is int pending[\s\S]*?CreateFileW\(filePath, 0x80000000, FileShare.Read[\s\S]*?RequireRegularFile[\s\S]*?snapshot.pendingFile = new FileStream/);
    assert.match(pin, /RequirePendingCurrent\(\)[\s\S]*?RequireSameIdentity\(pendingFile.SafeFileHandle, observed\)/);
    assert.match(pin, /ReadEvidenceEntry\(string name\)[\s\S]*?RequireAllCurrent\(\)[\s\S]*?pendingFile.ReadExactly\(bytes\)[\s\S]*?RequireAllCurrent\(\)/);
    assert.match(registry, /readOnly\s*\? RegOpenKeyExW\(root.Handle, store.ToString\("N"\), OpenLink, Read64, out var handle\)/);
    assert.match(registry, /if \(readOnly\) throw new UnauthorizedAccessException\("Read-only recovery journal."\)/);
    assert.match(profile, /InspectLibraryRecoveryEvidence[\s\S]*?retainPending: true[\s\S]*?InspectEvidence[\s\S]*?if \(!accessVerified\)[\s\S]*?CefLibraryRecoveryInspector.Inspect/);
    assert.match(root, /InspectRecoveryEvidenceInstalled[\s\S]*?RequireServiceIdentity\(\)[\s\S]*?OpenInstalled\(store, blob, check, readOnly: true\)[\s\S]*?using var journal = openJournal\(Current\)[\s\S]*?inspection.RequireUserAccess\(access\)[\s\S]*?inspection.InspectEvidence/);
    assert.match(fixture, /Native crash evidence classification mismatch[\s\S]*?Recovery evidence permitted competing write[\s\S]*?Read-only journal accepted write/);
    assert.doesNotMatch(broker + protocol, /InspectRecoveryEvidenceInstalled|InspectLibraryRecoveryEvidence|ReadEvidenceEntry/);
});


test('signed recovery review binds independently trusted key and consumes evidence slot once', async () => {
    const review = await readFile('apps/broker/Veil.VolumeBroker/CefLibrarySignedRecoveryReview.cs', 'utf8');
    const claim = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryRecoveryClaimRegistry.cs', 'utf8');
    const portable = await readFile('tests/security/NetworkPolicyCheck/CefLibraryRecoveryClaimTests.cs', 'utf8');
    const windows = await readFile('tests/security/CefProcessBindingCheck/CefLibraryRecoveryClaimRegistryTests.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const root = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryProtectedRootLease.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(review, /VEIL-CEF-RECOVERY-REVIEW-SIGNATURE-v1[\s\S]*?CefLibraryRecoveryApproval.Require[\s\S]*?FixedTimeEquals\(SHA256.HashData\(publicKey\), independentlyTrustedKeyDigest\)[\s\S]*?ImportSubjectPublicKeyInfo[\s\S]*?1\.2\.840\.10045\.3\.1\.7[\s\S]*?IeeeP1363FixedFieldConcatenation/);
    assert.match(review, /return evidence.Store.ToString\("N"\) \+ "-" \+ Convert.ToHexString\(evidence.CopyFingerprint\(\)\).ToLowerInvariant\(\)/);
    assert.match(review, /Interlocked.Exchange\(ref attempted, 1\)[\s\S]*?CefLibrarySignedRecoveryReview.Require[\s\S]*?storage.Exists\(slot\)[\s\S]*?!Same\(observe\(\)\)[\s\S]*?mutationAttempted = true;[\s\S]*?storage.CreateNewFlushed\(slot, claim\)[\s\S]*?storage.ReadRecord\(slot\)[\s\S]*?!Same\(observe\(\)\)[\s\S]*?storage.ReadRecord\(slot\)/);
    assert.match(claim, /RequireSystem\(\);[\s\S]*?AcquireLibraryAnchor\(\)[\s\S]*?OpenCore\(RegistryHive.LocalMachine, ClaimRoot/);
    assert.match(claim, /#if VEIL_CEF_PROFILE_ACCESS_TEST[\s\S]*?OpenCore\(RegistryHive.CurrentUser[\s\S]*?#endif/);
    assert.match(claim, /created = CreateEnrollmentLeaf\(root, slot, descriptor\);[\s\S]*?created.SetValue\(ClaimValue,[\s\S]*?RegFlushKey\(created.Handle\)[\s\S]*?RegFlushKey\(root.Handle\)[\s\S]*?claim.SequenceEqual\(ReadRecord\(name\)\)/);
    assert.doesNotMatch(claim, /DeleteSubKey|DeleteValue|CreateSubKey|RegistryHive.CurrentConfig/);
    assert.doesNotMatch(broker + protocol, /CefLibrarySignedRecoveryReview|CefLibraryRecoveryClaimTransaction|RecoveryClaimLease/);
    assert.doesNotMatch(root, /CefLibrarySignedRecoveryReview|CefLibraryRecoveryClaimTransaction/);
    assert.match(portable, /Claim receipt mismatch[\s\S]*?Claim transaction reused[\s\S]*?Re-signed approval bypassed consumed evidence slot/);
    assert.match(windows, /Missing claim container was created[\s\S]*?Interrupted claim slot lost[\s\S]*?Fresh registry lease reused claim[\s\S]*?Fresh claim attempt altered evidence/);
});


test('recovery reviewer trust uses separate protected read-only registry custody', async () => {
    const trust = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryRecoveryReviewerTrust.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefLibraryRecoveryReviewerTrustTests.cs', 'utf8');
    const program = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(trust, /RequireSystem\(\);[\s\S]*?AcquireLibraryAnchor\(\)[\s\S]*?OpenCore\(RegistryHive.LocalMachine, TrustRoot/);
    assert.match(trust, /#if VEIL_CEF_PROFILE_ACCESS_TEST[\s\S]*?OpenCore\(RegistryHive.CurrentUser[\s\S]*?#endif/);
    assert.match(trust, /RequireProtected\(leaf, sid\)[\s\S]*?RegQueryValueExW\(leaf.Handle, PinValue[\s\S]*?type != 3 \|\| size != 32/);
    assert.match(trust, /FixedTimeEquals\(pin, ReadPin\(leaf, sid\)\)[\s\S]*?FixedTimeEquals\(pin, ReadPin\(freshLeaf, sid\)\)[\s\S]*?FixedTimeEquals\(pin, ReadPin\(leaf, sid\)\)/);
    assert.doesNotMatch(trust, /SetValue\(|CreateSubKey|RegCreateKey|DeleteSubKey|DeleteValue/);
    assert.doesNotMatch(broker + protocol, /RecoveryReviewerTrustLease|ReadTrustedDigest/);
    assert.match(fixture, /Missing trust container was created[\s\S]*?Trust pin was externally mutable[\s\S]*?CefLibrarySignedRecoveryReview.Require[\s\S]*?Sign\(untrusted\)/);
    assert.match(program, /CefLibraryRecoveryReviewerTrustTests.Run\(\)/);
});


test('recovery package custody keeps detached signatures and pinned trust live through claim', async () => {
    const model = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryRecoveryApprovalPackage.cs', 'utf8');
    const lease = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryRecoveryPackageLease.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefLibraryRecoveryPackageWindowsTests.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(model, /bytes.Length != Size[\s\S]*?VEILRPK1[\s\S]*?bytes.ToArray\(\)/);
    assert.match(model, /package.Require\(pin, registered, reviewed\);[\s\S]*?FixedTimeEquals\(expected, source.ReadPackage\(\)\)[\s\S]*?FixedTimeEquals\(pin, source.ReadTrustedDigest\(\)\)[\s\S]*?CefLibraryRecoveryClaimTransaction\(\).Claim/);
    assert.match(lease, /OpenInstalled\([\s\S]*?RequireService\(\)[\s\S]*?trust.ReadTrustedDigest/);
    assert.match(lease, /FileName\(evidence\)[\s\S]*?FileMode.Open, FileAccess.Read, FileShare.Read[\s\S]*?Native.RequireCanonicalSingleLinkImage[\s\S]*?file.Length != CefLibraryRecoveryApprovalPackage.Size/);
    assert.doesNotMatch(lease, /FileMode.Create|FileMode.Truncate|File.Delete|File.Write|\.SetValue\(/);
    assert.doesNotMatch(broker + protocol, /CefLibraryRecoveryPackageLease|CefLibraryPackagedRecoveryClaim/);
    assert.match(fixture, /Missing package was created[\s\S]*?Invalid package evidence changed[\s\S]*?FileAccess.Write[\s\S]*?Changed trust accepted package signature/);
});


test('signed recovery finalization mutates only journal after exact one-shot claim and retained evidence', async () => {
    const finalization = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryRecoveryFinalization.cs', 'utf8');
    const portable = await readFile('tests/security/NetworkPolicyCheck/CefLibraryRecoveryFinalizationTests.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefLibraryJournalCrashFixture.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(finalization, /Interlocked.Exchange\(ref attempted, 1\)[\s\S]*?CefLibraryRecoveryDisposition.ArmedAnchored[\s\S]*?package.Require\(pin, registered, reviewed\)/);
    assert.match(finalization, /new CleanProjection\(evidenceStorage, journal, anchor, before, after\)[\s\S]*?!Same\(Observe\(\), reviewed\)[\s\S]*?CefLibraryPackagedRecoveryClaim\(\).Claim[\s\S]*?claimed = true;[\s\S]*?claims.ReadRecord\(slot\)[\s\S]*?journalAttempted = true;[\s\S]*?journal.ReplaceFlushed\(before, after\)[\s\S]*?Same\(observedClean, projected\)[\s\S]*?Finalized/);
    assert.match(finalization, /finally \{ key.Revoke\(\); \}/);
    assert.equal([...finalization.matchAll(/journal\.ReplaceFlushed\(/g)].length, 1);
    assert.doesNotMatch(finalization, /AdvanceAnchor\(|PublishNew\(|StageNew\(|File\.|Directory\.|DeleteSubKey|SetValue\(/);
    assert.doesNotMatch(broker + protocol, /new CefLibraryRecoveryFinalization\(|CefLibraryRecoveryFinalization\.Run/);
    assert.doesNotMatch(protocol, /CefLibraryRecoveryFinalization|FinalizeRegisteredLibraryRecovery/);
    assert.match(portable, /Finalization receipt mismatch[\s\S]*?Finalization changed immutable evidence[\s\S]*?Fresh finalization replay changed persistent evidence/);
    assert.match(fixture, /RecoveryReviewerTrustLease.OpenFixture[\s\S]*?CefLibraryRecoveryPackageLease.OpenFixture[\s\S]*?RecoveryClaimLease.OpenFixture[\s\S]*?Signed native crash finalization failed[\s\S]*?Native finalization modified generation bytes[\s\S]*?Fresh child could not append after signed finalization/);
});


test('bound recovery retains registration token and native evidence under dormant serialized owner gate', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const token = await readFile('apps/broker/Veil.VolumeBroker/CefProcessTokenObserver.cs', 'utf8');
    const registered = await readFile('apps/broker/Veil.VolumeBroker/CefRegisteredProfileLease.cs', 'utf8');
    const root = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryProtectedRootLease.cs', 'utf8');
    const profile = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedProfileLease.cs', 'utf8');
    const registration = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryRegistrationLease.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefLibraryInitializationWindowsFixture.cs', 'utf8');
    const entry = broker.slice(broker.indexOf('private async Task<CefLibraryRecoveryFinalizationResult> FinalizeRegisteredLibraryRecoveryAsync('), broker.indexOf('private static string? LockCode'));
    assert.match(entry, /await serial.WaitAsync\(cancellation\).ConfigureAwait\(false\);[\s\S]*?IdleOwner\(\) && independentlyAuthorized\(\) && IdleOwner\(\)[\s\S]*?admitted = true;[\s\S]*?LaunchTokenLease.Acquire[\s\S]*?profile.FinalizeLibraryRecovery\(token, Current\)[\s\S]*?if \(admitted && ReferenceEquals\(unlockOwner, expectedGeneration\)\)[\s\S]*?ClearAuthenticatedOwner\(\);[\s\S]*?finally \{ serial.Release\(\); \}/);
    assert.equal([...broker.matchAll(/\bFinalizeRegisteredLibraryRecoveryAsync\(/g)].length, 2);
    assert.doesNotMatch(protocol, /FinalizeRegisteredLibraryRecovery|FinalizeLibraryRecovery|FinalizeRecoveryInstalled/);
    assert.match(token, /WithLibraryRecoveryToken<T>\([\s\S]*?DuplicateTokenEx\(duplicate, 0x000C,[\s\S]*?RequireDuplicate\(duplicateSnapshot, snapshot\)[\s\S]*?RequireSame\(snapshot,[\s\S]*?return recover\(access, Current\)/);
    assert.match(registered, /FinalizeLibraryRecovery\([\s\S]*?CefLibraryRegistrationLease.OpenInstalled[\s\S]*?library.OpenExistingRoot\(\)[\s\S]*?library.CopyRecoveryRegistration\(\)[\s\S]*?token.WithLibraryRecoveryToken[\s\S]*?library.RequireCurrent\(\);[\s\S]*?root.FinalizeRecoveryInstalled\(profile, access, registrationBytes, Bound\)[\s\S]*?finally \{ retired = true; \}/);
    assert.match(registration, /CopyRecoveryRegistration\(\)\s*\{\s*RequireCurrent\(\);\s*return original.ToArray\(\)/);
    assert.match(root, /FinalizeRecoveryInstalled[\s\S]*?RequireServiceIdentity\(\)[\s\S]*?RecoveryJournalLease.OpenInstalled[\s\S]*?RecoveryReviewerTrustLease.OpenInstalled[\s\S]*?CefLibraryRecoveryPackageLease.OpenInstalled[\s\S]*?RecoveryClaimLease.OpenInstalled/);
    assert.match(root, /using var journal = openJournal\(Current\);\s*using var inspection = profile.InspectLibraryRecoveryEvidence\(ReadAnchor\(\)\);\s*inspection.RequireUserAccess\(access\);[\s\S]*?using var trust = openTrust\(check\);[\s\S]*?using var package = openPackage\(reviewed, trust, check\);[\s\S]*?using var claims = openClaims\(reviewed, check\);[\s\S]*?new CefLibraryRecoveryFinalization\(\).Run/);
    assert.match(profile, /FinalizeEvidence\([\s\S]*?if \(!accessVerified\)[\s\S]*?CefLibraryRecoveryInspector.Inspect[\s\S]*?CefLibraryRecoveryDisposition.ArmedAnchored[\s\S]*?return run\(reviewed, storage, Current\);[\s\S]*?owner.retired = true; key.Revoke\(\)/);
    assert.match(fixture, /Unanchored bound recovery did not refuse[\s\S]*?Bound signed recovery failed[\s\S]*?Bound recovery key remained usable[\s\S]*?Bound recovery modified immutable evidence/);
});


test('detached review export contains only bounded identities and remains disconnected from normal requests', async () => {
    const model = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryRecoveryReviewExport.cs', 'utf8');
    const registered = await readFile('apps/broker/Veil.VolumeBroker/CefRegisteredProfileLease.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const reviewer = await readFile('scripts/prepare-cef-recovery-review.ps1', 'utf8');
    const entry = broker.slice(broker.indexOf('private async Task<CefLibraryRecoveryReviewExport?> ExportRegisteredLibraryRecoveryReviewAsync('), broker.indexOf('private static string? LockCode'));
    assert.match(entry, /await serial.WaitAsync\(cancellation\).ConfigureAwait\(false\);[\s\S]*?IdleOwner\(\) && independentlyAuthorized\(\) && IdleOwner\(\)[\s\S]*?LaunchTokenLease.Acquire[\s\S]*?profile.ExportLibraryRecoveryReview\(token, Current\)[\s\S]*?return Current\(\) \? record : null;[\s\S]*?ClearAuthenticatedOwner\(\)/);
    assert.equal([...broker.matchAll(/\bExportRegisteredLibraryRecoveryReviewAsync\(/g)].length, 2);
    assert.doesNotMatch(protocol, /ExportRegisteredLibraryRecoveryReview|ExportLibraryRecoveryReview|VEILREX1/);
    assert.match(registered, /ExportLibraryRecoveryReview\([\s\S]*?library.CopyRecoveryRegistration\(\)[\s\S]*?WithLibraryRecoveryToken<CefLibraryRecoveryReviewExport\?>[\s\S]*?root.InspectRecoveryEvidenceInstalled\(profile, access, Bound\)[\s\S]*?CefLibraryRecoveryReviewExport.Create\(observed, registrationBytes\)[\s\S]*?return Bound\(\) \? record : null/);
    assert.match(model, /Size = 89[\s\S]*?VEILREX1[\s\S]*?SHA256.HashData\(registration, bytes.AsSpan\(25, 32\)\)[\s\S]*?fingerprint.CopyTo\(bytes, 57\)/);
    assert.match(model, /EligibleForReview => record\[24\] == 4[\s\S]*?if \(!EligibleForReview[\s\S]*?VEILREC1/);
    assert.doesNotMatch(model, /File\.|Directory\.|Registry\.|ReplaceFlushed|SignData\(/);
    assert.match(reviewer, /ConfirmIndependentReview[\s\S]*?if \(-not \$ConfirmIndependentReview\)[\s\S]*?Length -ne 89[\s\S]*?VEILREX1[\s\S]*?\$bytes\[24\] -ne 4[\s\S]*?VEILREC1[\s\S]*?VEIL-CEF-RECOVERY-REVIEW-SIGNATURE-v1[\s\S]*?ShouldProcess[\s\S]*?FileMode\]::CreateNew/);
    assert.doesNotMatch(reviewer, /SignData\(|Start-Service|Mount-DiskImage|Remove-Item|SetValue\(/);
});


test('recovery maintenance admits one independently elevated administrator connection and exact owner generation', async () => {
    const admission = await readFile('apps/broker/Veil.VolumeBroker/CefRecoveryMaintenanceAdmission.cs', 'utf8');
    const connection = await readFile('apps/broker/Veil.VolumeBroker/CefRecoveryMaintenanceConnection.cs', 'utf8');
    const token = await readFile('apps/broker/Veil.VolumeBroker/CefProcessTokenObserver.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const tests = await readFile('tests/security/NetworkPolicyCheck/CefRecoveryMaintenanceAdmissionTests.cs', 'utf8');
    assert.match(admission, /Size = 9[\s\S]*?VEILMNT1[\s\S]*?1 => CefRecoveryMaintenanceOperation.ExportReview[\s\S]*?2 => CefRecoveryMaintenanceOperation.Finalize/);
    assert.match(admission, /identity.SessionId != owner.SessionId[\s\S]*?identity.UserSid, owner.UserSid[\s\S]*?IntegrityRid != 0x3000[\s\S]*?!administrator.EnabledAdministrator/);
    assert.match(admission, /Interlocked.Exchange\(ref attempted, 1\)[\s\S]*?ReferenceEquals\(generation, expectedGeneration\)[\s\S]*?RequireSame\(administrator, observe\(\), owner\)[\s\S]*?Retire\(\)/);
    assert.match(connection, /CefRecoveryMaintenanceRequest.Parse\(frame\)[\s\S]*?Native.Identify\(pipe\)[\s\S]*?ObserveRecoveryAdministrator\(pipe, process, identity\)[\s\S]*?Interlocked.Exchange\(ref used, 1\)/);
    const containmentProject = await readFile('tests/security/CefContainmentCheck/CefContainmentCheck.csproj', 'utf8');
    const bindingProject = await readFile('tests/security/CefProcessBindingCheck/CefProcessBindingCheck.csproj', 'utf8');
    const brokerProject = await readFile('apps/broker/Veil.VolumeBroker/Veil.VolumeBroker.csproj', 'utf8');
    assert.match(token, /#if VEIL_CEF_BROKER \|\| VEIL_CEF_PROFILE_ACCESS_TEST\s*\/\/ Observe the live primary token[\s\S]*?internal static CefRecoveryAdministratorObservation ObserveRecoveryAdministrator\([\s\S]*?\n#endif\s*\/\/ Inspect raw TokenGroups/);
    assert.match(containmentProject, /VEIL_CEF_CONTAINMENT_TEST/);
    assert.doesNotMatch(containmentProject, /VEIL_CEF_BROKER|VEIL_CEF_PROFILE_ACCESS_TEST|CefRecoveryMaintenanceAdmission\.cs|CefRecoveryMaintenanceConnection\.cs/);
    assert.match(bindingProject, /VEIL_CEF_PROFILE_ACCESS_TEST/);
    assert.match(bindingProject, /CefRecoveryMaintenanceAdmission\.cs/);
    assert.match(bindingProject, /CefRecoveryMaintenanceConnection\.cs/);
    assert.match(brokerProject, /VEIL_CEF_BROKER/);
    assert.match(token, /ObserveRecoveryAdministrator\([\s\S]*?MatchesPipeClient\(pipe, process, expected\)[\s\S]*?ReadTokenSnapshot\(primary, expected, false\)[\s\S]*?HasAdministratorGroup\(primary, enabledBuiltinOnly: true\)[\s\S]*?pipe.RunAsClient[\s\S]*?ReadTokenSnapshot\(caller.AccessToken, expected, false, impersonation: true\)[\s\S]*?actual.AuthenticationId != before.AuthenticationId[\s\S]*?before != after[\s\S]*?MatchesPipeClient\(pipe, process, expected\)/);
    const start = broker.indexOf('DispatchRecoveryMaintenanceAsync(CefRecoveryMaintenanceConnection');
    const end = broker.indexOf('private static string? LockCode', start);
    assert.ok(start >= 0 && end > start);
    const dispatch = broker.slice(start, end);
    assert.match(dispatch, /await serial.WaitAsync\(cancellation\)[\s\S]*?CandidateAuthorityCurrent\(currentGeneration\)[\s\S]*?connection.Bind\(generation, owner\)[\s\S]*?admission.Begin\(operation, generation, owner\)[\s\S]*?finally \{ serial.Release\(\); \}[\s\S]*?admission.Current\(operation, generation, owner\)[\s\S]*?ExportRegisteredLibraryRecoveryReviewAsync\(generation, Authorized, cancellation\)[\s\S]*?FinalizeRegisteredLibraryRecoveryAsync\(generation, Authorized, cancellation\)[\s\S]*?admission\?.Retire\(\)/);
    assert.equal([...broker.matchAll(/\bDispatchRecoveryMaintenanceAsync\(/g)].length, 2);
    assert.doesNotMatch(protocol, /CefRecoveryMaintenance|VEILMNT1|DispatchRecoveryMaintenance/);
    assert.match(tests, /Invalid maintenance admission accepted[\s\S]*?Maintenance live check mismatch[\s\S]*?Retired maintenance revived[\s\S]*?Maintenance admission reused/);
});


test('maintenance transport is a separate local one-message endpoint with disabled service lifecycle', async () => {
    const transport = await readFile('apps/broker/Veil.VolumeBroker/CefRecoveryMaintenanceTransport.cs', 'utf8');
    const reply = await readFile('apps/broker/Veil.VolumeBroker/CefRecoveryMaintenanceReply.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const native = await readFile('apps/broker/Veil.VolumeBroker/Native.cs', 'utf8');
    const service = await readFile('apps/broker/Veil.VolumeBroker/BrokerService.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefRecoveryMaintenanceTransportTests.cs', 'utf8');
    assert.match(transport, /PipeName = "VEIL.VolumeBroker.RecoveryMaintenance.v1"[\s\S]*?D:P\(D;;GA;;;NU\)\(A;;GA;;;SY\)\(A;;0x0012019b;;;BA\)/);
    assert.equal(0x0012019b & 4, 0);
    assert.match(transport, /CreateInstalled\(\)[\s\S]*?WindowsIdentity.GetCurrent\(true\)[\s\S]*?!identity.IsSystem[\s\S]*?Environment.ProcessPath, installed[\s\S]*?return Create\(PipeName, Descriptor\)/);
    assert.match(transport, /CreateNamedPipeW\([\s\S]*?Duplex \| First \| Overlapped,\s*Message \| ReadMessage \| RejectRemote, 1, 4096, 4096/);
    assert.match(transport, /ReadRequestAsync[\s\S]*?CancelAfter\(TimeSpan.FromSeconds\(5\)\)[\s\S]*?PipeTransmissionMode.Message[\s\S]*?new byte\[CefRecoveryMaintenanceRequest.Size \+ 1\][\s\S]*?ReadAsync[\s\S]*?count != CefRecoveryMaintenanceRequest.Size \|\| !pipe.IsMessageComplete[\s\S]*?CefRecoveryMaintenanceRequest.Parse\(exact\)/);
    // Count each approved read site separately; the result endpoint is not
    // an extra read on the existing maintenance connection.
    const maintenanceRead = transport.slice(transport.indexOf('internal static async Task<byte[]> ReadRequestAsync('), transport.indexOf('internal static async Task WriteReplyAsync('));
    const closeRead = transport.slice(transport.indexOf('internal static async Task AwaitClientCloseAsync('), transport.indexOf('[StructLayout'));
    const resultRead = transport.slice(transport.indexOf('internal static async Task<CefMigrationCompletionResultQuery> ReadResultQueryAsync('), transport.indexOf('internal static async Task WriteResultReportAsync('));
    assert.equal([...maintenanceRead.matchAll(/pipe\.ReadAsync\(/g)].length, 1);
    assert.equal([...closeRead.matchAll(/pipe\.ReadAsync\(/g)].length, 1);
    assert.equal([...resultRead.matchAll(/pipe\.ReadAsync\(/g)].length, 1);
    assert.equal([...transport.matchAll(/pipe\.ReadAsync\(/g)].length, 3);
    assert.match(reply, /HeaderSize = 9[\s\S]*?MaximumSize = HeaderSize \+ CefLibraryRecoveryReviewExport.Size[\s\S]*?VEILMNR1/);
    const endpoint = broker.slice(broker.indexOf('private async Task ServeRecoveryMaintenanceOnceAsync('), broker.indexOf('private static string? LockCode'));
    assert.match(endpoint, /ReadRequestAsync\(pipe, stop\)[\s\S]*?CefRecoveryMaintenanceConnection.Open\(pipe, request\)[\s\S]*?DispatchRecoveryMaintenanceAsync\(connection, stop\)[\s\S]*?FromResult\(operation, result.Export, result.Finalization\)[\s\S]*?CompletionUncertain[\s\S]*?WriteReplyAsync\(pipe, reply\)/);
    assert.equal([...broker.matchAll(/\bServeRecoveryMaintenanceOnceAsync\(/g)].length, 2);
    assert.doesNotMatch(native + service + protocol, /CefRecoveryMaintenanceTransport|ServeRecoveryMaintenanceOnceAsync|VEILMNR1/);
    assert.match(fixture, /duplicate server was admitted[\s\S]*?two-messages[\s\S]*?Malformed maintenance message admitted[\s\S]*?Maintenance response framing mismatch/);
});


test('maintenance client authenticates installed service before one send and preserves uncertain receipt', async () => {
    const client = await readFile('apps/broker/Veil.VolumeBroker/CefRecoveryMaintenanceClient.cs', 'utf8');
    const server = await readFile('apps/broker/Veil.VolumeBroker/CefRecoveryMaintenanceServerLease.cs', 'utf8');
    const command = await readFile('apps/broker/Veil.VolumeBroker/CefRecoveryMaintenanceCommand.cs', 'utf8');
    const program = await readFile('apps/broker/Veil.VolumeBroker/Program.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefRecoveryMaintenanceTransportTests.cs', 'utf8');
    assert.match(server, /OpenSCManagerW\(null, null, 1\)[\s\S]*?OpenServiceW\(manager, "Veil.VolumeBroker", 5\)[\s\S]*?RequireConfiguration\(service, path\)[\s\S]*?ReadRunningPid\(service\)[\s\S]*?RequirePipeServer\(pipe, pid\)[\s\S]*?ObserveRuntimeToken\(process, identity\)[\s\S]*?RequireSystem\(identity, token, pid, path\)[\s\S]*?Native.RequireCanonicalSingleLinkImage/);
    assert.match(server, /RequireCurrent\(\)[\s\S]*?Native.SameLiveProcess\(process, fresh\)[\s\S]*?CefRuntimeTokenSnapshot.RequireSame\(token, actual\)[\s\S]*?RequireSystem\(identity, actual, pid, path\)/);
    assert.match(server, /identity.SessionId != 0[\s\S]*?identity.UserSid != "S-1-5-18"[\s\S]*?token.Token.IntegrityRid != 0x4000/);
    assert.match(server, /GetNamedPipeServerProcessId\(pipe.SafePipeHandle, out uint observed\)[\s\S]*?GetNamedPipeServerSessionId\(pipe.SafePipeHandle, out uint session\)/);
    assert.match(server, /QueryServiceConfigW[\s\S]*?config.Type != 0x10[\s\S]*?config.Account\) != "LocalSystem"/);
    assert.match(client, /Connect\(CefRecoveryMaintenanceTransport.PipeName\)[\s\S]*?CefRecoveryMaintenanceServerLease.Open\(pipe\)[\s\S]*?ExchangeAsync\(pipe, operation, server.RequireCurrent/);
    assert.match(client, /requireServer\(\);\s*timeout.Token.ThrowIfCancellationRequested\(\);\s*attempted = true;[\s\S]*?pipe.WriteAsync[\s\S]*?pipe.ReadAsync[\s\S]*?CefRecoveryMaintenanceReply.Parse[\s\S]*?requireServer\(\);[\s\S]*?return new\(reply, attempted\)/);
    const maintenanceExchange = client.slice(client.indexOf('private static async Task<CefRecoveryMaintenanceClientResult> ExchangeAsync('), client.indexOf('[DllImport'));
    const resultExchange = client.slice(client.indexOf('private static async Task<CefMigrationCompletionResultReport?> ExchangeResultAsync('), client.indexOf('internal static NamedPipeClientStream ConnectAdministratorInstalled()'));
    for (const exchange of [maintenanceExchange, resultExchange]) {
        assert.equal([...exchange.matchAll(/pipe\.WriteAsync\(/g)].length, 1);
        assert.equal([...exchange.matchAll(/pipe\.ReadAsync\(/g)].length, 1);
    }
    assert.equal([...client.matchAll(/pipe\.WriteAsync\(/g)].length, 2);
    assert.equal([...client.matchAll(/pipe\.ReadAsync\(/g)].length, 2);
    assert.doesNotMatch(client, /while\s*\(|foreach\s*\(|Thread.Sleep\(/);
    assert.match(program, /args is \["--cef-recovery-export", "--confirm-maintenance"\][\s\S]*?RunAsync\(CefRecoveryMaintenanceOperation.ExportReview\)[\s\S]*?args is \["--cef-recovery-finalize", "--confirm-maintenance"\][\s\S]*?RunAsync\(CefRecoveryMaintenanceOperation.Finalize\)/);
    assert.match(command, /RequestAttempted[\s\S]*?do not retry automatically[\s\S]*?CompletionUncertain/);
    assert.match(command, /library-registration.json[\s\S]*?library-review-[\s\S]*?FileMode.CreateNew[\s\S]*?file.Flush\(true\)[\s\S]*?file.ReadExactly\(readback\)/);
    assert.doesNotMatch(command, /File.Delete\(|FileMode.Create,|FileMode.OpenOrCreate|StartService\(/);
    assert.match(fixture, /before-send[\s\S]*?after-send[\s\S]*?lost-response[\s\S]*?Client exchange did not preserve send boundary[\s\S]*?Fake maintenance service was admitted[\s\S]*?Review evidence overwritten/);
});


test('SCM owns disabled maintenance listener and drains it before securing the volume', async () => {
    const lifetime = await readFile('apps/broker/Veil.VolumeBroker/CefRecoveryMaintenanceLifetime.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const service = await readFile('apps/broker/Veil.VolumeBroker/BrokerService.cs', 'utf8');
    const transport = await readFile('apps/broker/Veil.VolumeBroker/CefRecoveryMaintenanceTransport.cs', 'utf8');
    const config = await readFile('apps/broker/Veil.VolumeBroker/BrokerConfig.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefRecoveryMaintenanceTransportTests.cs', 'utf8');
    assert.match(lifetime, /InstalledEnabled => false;[\s\S]*?CreateLinkedTokenSource\(serviceStop\)[\s\S]*?enabled \? RunWorker\(run, stop.Token\) : Task.CompletedTask/);
    assert.match(lifetime, /try \{ await stop.CancelAsync\(\).ConfigureAwait\(false\); \}\s*finally \{ await worker.ConfigureAwait\(false\); \}/);
    assert.match(lifetime, /if \(!worker.IsCompleted\)\s*throw new InvalidOperationException/);
    assert.match(service, /broker.SecureVolumeAsync\(\).GetAwaiter\(\).GetResult\(\);[\s\S]*?CefRecoveryMaintenanceLifetime.Start\(CefRecoveryMaintenanceLifetime.InstalledEnabled,\s*broker.RunRecoveryMaintenanceAsync, stop.Token\);[\s\S]*?Report\(Running\)/);
    assert.match(service, /maintenance.DrainAsync\(\).GetAwaiter\(\).GetResult\(\);[\s\S]*?maintenance.Dispose\(\);[\s\S]*?sessionWorker.GetAwaiter\(\).GetResult\(\);[\s\S]*?broker.SecureVolumeAsync\(\).GetAwaiter\(\).GetResult\(\)/);
    const loop = broker.slice(broker.indexOf('internal async Task RunRecoveryMaintenanceAsync('), broker.indexOf('private async Task ServeRecoveryMaintenanceOnceAsync('));
    assert.match(loop, /using var pipe = CefRecoveryMaintenanceTransport.CreateInstalled\(\);\s*while \(!stop.IsCancellationRequested\)[\s\S]*?WaitForConnectionAsync\(stop\)[\s\S]*?ServeRecoveryMaintenanceOnceAsync\(pipe, stop\)[\s\S]*?finally[\s\S]*?pipe.Disconnect\(\)/);
    assert.equal([...broker.matchAll(/\bRunRecoveryMaintenanceAsync\(/g)].length, 1);
    assert.equal([...service.matchAll(/broker\.RunRecoveryMaintenanceAsync/g)].length, 1);
    assert.doesNotMatch(config, /MaintenanceEnabled|RecoveryMaintenance|InstalledEnabled/);
    assert.match(transport, /AwaitClientCloseAsync\([\s\S]*?CancelAfter\(TimeSpan.FromSeconds\(5\)\)[\s\S]*?new byte\[1\][\s\S]*?ReadAsync\(ignored.AsMemory\(\), timeout.Token\)/);
    assert.match(broker, /WriteReplyAsync\(pipe, reply\)[\s\S]*?AwaitClientCloseAsync\(pipe, stop\)/);
    assert.match(fixture, /Server released identity before client check[\s\S]*?Retained maintenance reply identity unavailable[\s\S]*?server.Disconnect\(\)/);
});


test('VM-only owner entry holds real unlock without opening profile state or either engine', async () => {
    const project = await readFile('apps/desktop/Veil.Desktop.csproj','utf8');
    const program = await readFile('apps/desktop/Program.cs','utf8');
    const entry = await readFile('apps/desktop/Engine/CefRecoveryVmOwnerEntry.cs','utf8');
    const session = await readFile('apps/desktop/ProtectedProfileSession.cs','utf8');
    const pump = await readFile('apps/desktop/Engine/CefPreflightNotificationPump.cs','utf8');
    const notifications = await readFile('apps/desktop/ProtectedSessionNotifications.cs','utf8');
    const common = await readFile('scripts/package-common.ps1','utf8');
    assert.match(project, /Condition="'\$\(Configuration\)' == 'CefRecoveryOwnerVm'">[\s\S]*?VEIL_CEF_RECOVERY_OWNER_VM[\s\S]*?VEIL CEF Recovery Owner VM Only/);
    assert.match(program, /#if VEIL_CEF_RECOVERY_OWNER_VM\s*return CefRecoveryVmOwnerEntry.Run\(args\);\s*#else/);
    assert.match(entry, /#if VEIL_CEF_RECOVERY_OWNER_VM[\s\S]*?args is not \["--cef-recovery-hold-owner", "--confirm-disposable-vm"\]/);
    const early = entry.slice(entry.indexOf('internal static int Run('), entry.indexOf('private static int RunInstalledOwner('));
    assert.match(early, /args is not \["--cef-recovery-hold-owner", "--confirm-disposable-vm"\]\) return 2;[\s\S]*?if \(!OperatingSystem.IsWindows\(\) \|\| !ExternalAddress.Installed\) return 2;[\s\S]*?return RunInstalledOwner\(\);/);
    assert.match(early, /\[MethodImpl\(MethodImplOptions.NoInlining\)\]/);
    assert.doesNotMatch(early, /new Application|new BrowserActivation|BrokerClientConfig.Load|ProtectedProfileSession.TryOpen/);
    assert.match(entry, /private static int RunInstalledOwner\(\)\s*\{\s*try \{ RequireEnvironment\(\); \}\s*catch \(Exception error\) when \(error is not OutOfMemoryException\) \{ return 2; \}\s*try\s*\{\s*using var activation = new BrowserActivation\(\);/);
    const ci = await readFile('.github/workflows/veil-checks.yml','utf8');
    const refusal = ci.slice(ci.indexOf('Compile isolated recovery owner desktop and verify refusal outside install'), ci.indexOf('Compile isolated CEF preflight entry'));
    assert.match(refusal, /UseShellExecute = \$false[\s\S]*?ArgumentList.Add\(\$arg\)[\s\S]*?Testing VM owner refusal:[\s\S]*?WaitForExit\(30000\)[\s\S]*?Kill\(\$true\)[\s\S]*?WaitForExit\(5000\)[\s\S]*?throw "VM owner refusal timed out: \$argsText"[\s\S]*?ExitCode -ne 2/);
    assert.match(entry, /BrowserActivation\(\)[\s\S]*?!activation.Primary[\s\S]*?BrokerClientConfig.Load\(BrokerClientConfig.ProductPath, development: false\)[\s\S]*?CefPreflightNotificationPump[\s\S]*?broker.QueryRegisteredVolume\(\) is not null/);
    assert.match(entry, /ProtectedProfileSession.TryOpen\(broker, notifications, out password\);\s*ProtectedProfileSession.ClearPassword\(password\);\s*password = null;[\s\S]*?session.RequireRecoveryVmOwner\(\)/);
    assert.match(entry, /HoldLimit = TimeSpan.FromMinutes\(10\)/);
    assert.match(entry, /clock.Elapsed >= HoldLimit \|\| notifications.LockRequested[\s\S]*?RequireEnvironment\(\);\s*session.RequireRecoveryVmOwner\(\);[\s\S]*?ownerLost = true;[\s\S]*?application.Shutdown\(\)/);
    assert.match(entry, /finally \{ timer.Stop\(\); \}[\s\S]*?session.CompleteRecoveryVmCleanup\(\);[\s\S]*?return ownerLost \|\| notifications.LockRequested \? 1 : 0;[\s\S]*?ProtectedProfileSession.ClearPassword\(password\);[\s\S]*?session\?\.Dispose\(\)/);
    assert.match(entry, /ProfileGate.RejectElevated\(\)[\s\S]*?identity.IsSystem[\s\S]*?process.SessionId <= 0[\s\S]*?S-1-5-32-544[\s\S]*?SystemProductName[\s\S]*?VirtualBox[\s\S]*?OperationalStatus.Down or OperationalStatus.NotPresent[\s\S]*?AdminOnlyFile.RequireProtectedExecutable\(brokerDll\)[\s\S]*?VEIL CEF Recovery VM Validation Only/);
    assert.doesNotMatch(entry,/new BrowserWindow|new DownloadVault|CreateEngine\(|AcquireCefPreparationLease\(|FileStream|\.Forward\(|activation.Start\(|\.Unlock\(|--cef-recovery-finalize|--cef-recovery-export/);
    assert.match(session, /#if VEIL_CEF_RECOVERY_OWNER_VM[\s\S]*?internal void RequireRecoveryVmOwner\(\)[\s\S]*?!attachedHere[\s\S]*?RequireBrokerOwner\(\);[\s\S]*?notifications.LockRequested[\s\S]*?internal void CompleteRecoveryVmCleanup\(\)[\s\S]*?CefPreflightCleanup.RequireClosed\(guid, attachedHere, broker.QueryRegisteredVolume,\s*broker.Lock, broker.Detach\);[\s\S]*?disposed = true;[\s\S]*?#endif/);
    assert.match(pump, /#if VEIL_CEF_PREFLIGHT_ONLY \|\| VEIL_CEF_RECOVERY_OWNER_VM/);
    assert.match(notifications, /#if VEIL_CEF_PREFLIGHT_ONLY \|\| VEIL_CEF_RECOVERY_OWNER_VM/);
    assert.match(common, /function Assert-VeilNotRecoveryVmBroker[\s\S]*?VEIL CEF Recovery Owner VM Only[\s\S]*?throw 'Recovery VM-only desktop refused/);
});


test('enrollment claim retains the exact reviewed bytes before consumption', async () => {
    const approval = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryEnrollmentApproval.cs','utf8');
    const lease = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryEnrollmentApprovalLease.cs','utf8');
    assert.match(approval,/RequireReview\([\s\S]*?Require\(approval, store, registration\)[\s\S]*?review.Length != ReviewSize[\s\S]*?VEILREV1[\s\S]*?review.Slice\(8, 48\).SequenceEqual\(approval.Slice\(8, 48\)\)[\s\S]*?FixedTimeEquals\(approval\[56\.\.\], SHA256.HashData\(review\)\)/);
    assert.match(lease,/library-enrollment.review[\s\S]*?new FileStream\(reviewPath, FileMode.Open, FileAccess.Read, FileShare.Read\)[\s\S]*?RequireReview\(approved, reviewed, store, registration\)[\s\S]*?ReadExact\(review, reviewPath, reviewed.Length, sid\)[\s\S]*?FileMode.CreateNew/);
    assert.match(lease,/ReadExact\(review, reviewPath, reviewed.Length, fixtureSid\).AsSpan\(\).SequenceEqual\(reviewed\)/);
    assert.match(lease,/finally \{ try \{ approval.Dispose\(\); \} finally \{ review.Dispose\(\); \} \}/);
});


test('registered migration stays dormant and reuses the exact retained journal and owner gate', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const root = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryProtectedRootLease.cs', 'utf8');
    const registered = await readFile('apps/broker/Veil.VolumeBroker/CefRegisteredProfileLease.cs', 'utf8');
    const owned = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationOwnedCommit.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefLibraryInitializationWindowsFixture.cs', 'utf8');
    const start = broker.indexOf('private async Task<byte[]> CommitRegisteredMigrationAsync(');
    const end = broker.indexOf('private async Task<CefLibraryCommitResult> CommitRegisteredLibraryAsync(', start);
    assert.ok(start >= 0 && end > start);
    const bridge = broker.slice(start, end);
    assert.match(bridge, /request.MatchesPayload\(payload.Span\) && peerCurrent\(\)[\s\S]*?CommitRegisteredLibraryAsync\(expectedGeneration, payload, cancellation,\s*request, Veil.Shared.CefMigrationUrlPolicy.Allowed, peerCurrent\)/);
    assert.match(bridge, /CefLibraryCommitResult.CommittedRecoveryRequired => new Veil.Shared.CefMigrationWireReply\(\s*Veil.Shared.CefMigrationWireStatus.CommittedRecoveryRequired/);
    assert.equal([...broker.matchAll(/\bCommitRegisteredMigrationAsync\(/g)].length, 2);
    assert.equal([...broker.matchAll(/\bAcceptRegisteredMigrationOnceAsync\(/g)].length, 1);
    assert.doesNotMatch(protocol, /CommitRegisteredMigration|CefMigrationWire|CommitMigration/);
    assert.match(broker, /coordinator.CommitOwnedUnderGate\(IdleOwner, current =>[\s\S]*?profile.CommitMigration\(token, migration, owned, allowedUrl!, Current\)/);
    assert.match(registered, /return token.WithLibraryAppendAccess\(profile, root.ReadAnchor\(\)[\s\S]*?root.CommitMigrationInstalled\(owned, migration, payload.Span, allowedUrl!, Current\)/);
    assert.match(root, /CommitMigrationInstalled\([\s\S]*?ArgumentNullException.ThrowIfNull\(request\);\s*ArgumentNullException.ThrowIfNull\(allowedUrl\);\s*return CommitInstalledCore\(access, payload, transactionCurrent, request, allowedUrl\);/);
    assert.match(root, /private CefLibraryCommitResult CommitInstalledCore\([\s\S]*?RequireServiceIdentity\(\);\s*return CommitBound\([\s\S]*?RecoveryJournalLease.OpenInstalled\(store, blob, check\),\s*migration, allowedUrl\);/);
    requireInstalledJournalRoutes(root);
    assert.match(root, /using var journal = openJournal\(Current\);\s*var expected = ReadAnchor\(\);\s*using var storage = new BoundCommitStorage[\s\S]*?CefMigrationOwnedCommit.CommitBound\(migration, payload, Key, expected, blob,\s*storage, journal, allowedUrl, Current\)/);
    assert.match(owned, /journal.ReadRecord\(\)[\s\S]*?key.ReadAnchoredPayload[\s\S]*?ExecuteJournaled/);
    assert.match(fixture, /Bound migration accepted destructive append[\s\S]*?Journal bound migration commit failed[\s\S]*?Bound migration authenticated readback mismatch[\s\S]*?Fresh bound migration bypassed journal quarantine/);
});


test('migration message transport remains separate, bounded and owner-bound without installed dispatch', async () => {
    const exchange = await readFile('apps/shared/CefMigrationMessageExchange.cs', 'utf8');
    const peer = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationPeerLease.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefMigrationMessageTests.cs', 'utf8');
    assert.match(exchange, /pipe.ReadMode != PipeTransmissionMode.Message/);
    assert.match(exchange, /ReadPartAsync\(channel, header, false, ownerCurrent, timeout.Token\)[\s\S]*?CefMigrationWireRequest.Parse\(header\);\s*payload = new byte\[request.PayloadLength\];[\s\S]*?ReadPartAsync\(channel, payload, true, ownerCurrent, timeout.Token\)[\s\S]*?!request.MatchesPayload\(payload\)/);
    assert.match(exchange, /sent = true;[\s\S]*?channel.WriteAsync\(frame, timeout.Token\)[\s\S]*?ZeroMemory\(frame\)[\s\S]*?ReadPartAsync\(channel, reply, true, serverCurrent, timeout.Token\)[\s\S]*?CefMigrationWireReply.Parse\(request, reply\)/);
    assert.match(exchange, /Interlocked.Exchange\(ref attempted, 1\) != 0\) return new\(null, true\)/);
    assert.match(exchange, /Interlocked.Exchange\(ref attempted, 1\) != 0\) return false/);
    assert.match(exchange, /await dispatch\(request, payload, Current, operation.Token\)[\s\S]*?CefMigrationWireReply.Parse\(request, reply\)[\s\S]*?channel.WriteAsync\(reply, delivery.Token\)[\s\S]*?ZeroMemory\(payload\)/);
    assert.match(peer, /Native.Identify\(pipe\)[\s\S]*?actual != owner \|\| !Native.SameLiveProcess\(peer, ownerProcess\)[\s\S]*?ObserveRuntimeToken\(peer, owner\)[\s\S]*?RequireSame\(token,[\s\S]*?ObserveRuntimeToken\(ownerProcess, owner\)/);
    assert.match(peer, /!ReferenceEquals\(generation, expectedGeneration\) \|\| owner != expectedOwner[\s\S]*?Native.MatchesPipeClient\(pipe, peer, owner\)[\s\S]*?Native.SameLiveProcess\(peer, ownerProcess\)[\s\S]*?RequireSame\(token, CefProcessTokenObserver.ObserveRuntimeToken\(peer, owner\)\)/);
    assert.match(peer, /\(\) => ownerCurrent\(\) && Current\(expectedGeneration, expectedOwner, ownerProcess\) && ownerCurrent\(\)/);
    assert.doesNotMatch(protocol, /CefMigrationPeerLease|CefMigrationMessageExchange|CefMigrationPipeChannel|CefMigrationLocalEndpoint/);
    const endpointStart = broker.indexOf('private async Task AcceptRegisteredMigrationOnceAsync(');
    const endpointEnd = broker.indexOf('private async Task<byte[]> CommitRegisteredMigrationAsync(', endpointStart);
    assert.ok(endpointStart >= 0 && endpointEnd > endpointStart);
    assert.doesNotMatch(broker.slice(0, endpointStart) + broker.slice(endpointEnd), /CefMigrationPeerLease|CefMigrationLocalEndpoint/);
    assert.doesNotMatch(broker, /CefMigrationMessageExchange|CefMigrationPipeChannel/);
    assert.doesNotMatch(exchange + peer, /CreateNamedPipe|WaitForConnection|new NamedPipeServerStream/);
    assert.match(fixture, /split-message[\s\S]*?migration connection replay[\s\S]*?server-revoked[\s\S]*?migration send replay/);
});


test('migration local endpoint shares the retained owner gate and remains uncalled by service lifecycle', async () => {
    const endpoint = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationLocalEndpoint.cs', 'utf8');
    const token = await readFile('apps/broker/Veil.VolumeBroker/CefProcessTokenObserver.cs', 'utf8');
    const peer = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationPeerLease.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefMigrationLocalEndpointTests.cs', 'utf8');
    const program = await readFile('tests/security/CefProcessBindingCheck/Program.cs', 'utf8');
    assert.match(endpoint, /PipeName = "VEIL.VolumeBroker.LibraryMigration.v1"/);
    assert.match(endpoint, /CreateInstalled\(string registeredSid\)[\s\S]*?impersonated is not null \|\| !identity.IsSystem[\s\S]*?Environment.ProcessPath, installed[\s\S]*?return Create\(PipeName, registeredSid\)/);
    assert.match(endpoint, /D:P\(D;;GA;;;NU\)\(A;;GA;;;SY\)\(A;;0x0012019b;;;/);
    assert.match(endpoint, /CreateNamedPipeW\(@"\\\\.\\pipe\\" \+ name, 0x40080003, 0xE, 1,/);
    assert.match(endpoint, /DataAccess = 0x0012019b/);
    assert.match(endpoint, /CreateFileW\(@"\\\\.\\pipe\\" \+ name, DataAccess, 0, IntPtr.Zero, 3, 0x40120000, IntPtr.Zero\)/);
    assert.match(endpoint, /using var pipe = Connect\(PipeName\);\s*using var server = CefRecoveryMaintenanceServerLease.Open\(pipe\);[\s\S]*?server.RequireCurrent\(\); return true;/);
    assert.match(token, /RequireMigrationPipeToken\([\s\S]*?MatchesPipeClient\(pipe, process, expected\)[\s\S]*?RequireSame\(retained, ObserveRuntimeToken\(process, expected\)\)[\s\S]*?pipe.RunAsClient[\s\S]*?actual.AuthenticationId != retained.AuthenticationId \|\| actual.Token != retained.Token[\s\S]*?RequireSame\(retained, ObserveRuntimeToken\(process, expected\)\)/);
    assert.match(peer, /bool MessageCurrent\(\)[\s\S]*?RequireMigrationPipeToken\(pipe, peer, owner, token\)[\s\S]*?if \(!MessageCurrent\(\)\)[\s\S]*?dispatch\(request, payload, MessageCurrent, stop\)/);
    assert.equal([...broker.matchAll(/\bAcceptRegisteredMigrationOnceAsync\(/g)].length, 1);
    assert.equal([...broker.matchAll(/\bCommitRegisteredMigrationAsync\(/g)].length, 2);
    assert.match(broker, /AcceptRegisteredMigrationOnceAsync\([\s\S]*?CreateInstalled\(config.UserSid\)[\s\S]*?WaitForConnectionAsync\(connect.Token\)[\s\S]*?await serial.WaitAsync\(stop\)[\s\S]*?CandidateAuthorityCurrent\(currentGeneration\)[\s\S]*?Native.OpenForWait\(owner, currentHandle\)[\s\S]*?finally \{ serial.Release\(\); \}[\s\S]*?CefMigrationPeerLease.Open\(pipe, owner, retained, generation\)[\s\S]*?CommitRegisteredMigrationAsync\(generation, request, payload, current, cancellation\)[\s\S]*?AwaitClientCloseAsync\(pipe, stop\)/);
    assert.match(broker, /migration is not null && \(allowedUrl is null \|\| peerCurrent is null \|\| !migration.MatchesPayload\(payload.Span\)\)/);
    assert.match(broker, /CandidateAuthorityCurrent\(expectedGeneration\) &&\s*\(migration is null \|\| \(!migrationReview\.BlocksMigration && !migrationProposal\.ClaimOccupied &&\s*peerCurrent!\(\) && ReferenceEquals\(unlockOwner, expectedGeneration\)\)\)[\s\S]*?coordinator.CommitOwnedUnderGate\(IdleOwner, current =>/);
    assert.doesNotMatch(protocol, /AcceptRegisteredMigration|CefMigrationLocalEndpoint|CommitRegisteredMigration/);
    assert.match(fixture, /Migration duplicate endpoint admitted[\s\S]*?Foreign migration owner admitted[\s\S]*?Foreign migration generation admitted[\s\S]*?Native migration receipt or dispatch mismatch[\s\S]*?Second migration message reached dispatch[\s\S]*?Unauthenticated migration server received bytes/);
    assert.match(program, /await CefMigrationLocalEndpointTests.Run\(\);/);
});


test('desktop migration client reuses service verification without broker mutation entry points', async () => {
    const project = await readFile('apps/desktop/Veil.Desktop.csproj', 'utf8');
    const endpoint = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationLocalEndpoint.cs', 'utf8');
    const observer = await readFile('apps/broker/Veil.VolumeBroker/CefProcessTokenObserver.cs', 'utf8');
    const native = await readFile('apps/broker/Veil.VolumeBroker/Native.cs', 'utf8');
    const adapter = await readFile('apps/desktop/Engine/CefMigrationDesktopClient.cs', 'utf8');
    const publisher = await readFile('apps/desktop/Engine/CefMigrationAsyncPublisher.cs', 'utf8');
    const publication = await readFile('apps/desktop/Engine/CefLibraryMigrationPublication.cs', 'utf8');
    const exchange = await readFile('apps/shared/CefMigrationMessageExchange.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefMigrationAsyncPublisherTests.cs', 'utf8');
    const program = await readFile('tests/security/NetworkPolicyCheck/Program.cs', 'utf8');
    assert.match(project, /DefineConstants>\$\(DefineConstants\);VEIL_CEF_MIGRATION_CLIENT/);
    for (const file of ['CefMigrationLocalEndpoint.cs', 'CefRecoveryMaintenanceServerLease.cs', 'Native.cs', 'ClientIdentity.cs', 'CefProcessTokenObserver.cs'])
        assert.ok(project.includes('../broker/Veil.VolumeBroker/' + file));
    assert.doesNotMatch(project, /broker\/Veil.VolumeBroker\/(?:Broker.cs|BrokerService.cs|Protocol.cs|CefMigrationPeerLease.cs|CefRegisteredProfileLease.cs)/);
    assert.match(endpoint, /#if !VEIL_CEF_MIGRATION_CLIENT\s*internal static NamedPipeServerStream CreateInstalled\([\s\S]*?#endif\s*private static NamedPipeClientStream Connect/);
    assert.match(native, /#if !VEIL_CEF_MIGRATION_CLIENT\s*\/\/ The crash watcher[\s\S]*?TerminateCefChildAndWait[\s\S]*?#endif\s*internal static bool IsRunning/);
    assert.match(observer, /#if !VEIL_CEF_MIGRATION_CLIENT\s*\/\/ Disconnected preparation primitive[\s\S]*?LaunchTokenLease[\s\S]*?DuplicateTokenEx[\s\S]*?#endif\s*private static SafeAccessTokenHandle OpenQueryToken/);
    assert.match(adapter, /new\(store, anchor, binding, CefMigrationLocalEndpoint.SendInstalledAsync\)/);
    assert.match(adapter, /new\(binding, CefMigrationUrlPolicy.Allowed, observe, authorized\)/);
    assert.match(endpoint, /using var server = CefRecoveryMaintenanceServerLease.Open\(pipe\);\s*entered = true;[\s\S]*?server.RequireCurrent\(\); return true; \}, cancellation, beforeSend\)/);
    assert.match(endpoint, /if \(observed is not null\) return observed;[\s\S]*?return new\(null, entered\)/);
    assert.match(exchange, /RequireCurrent\(serverCurrent, timeout.Token\);\s*\/\/ Caller-owned UI[\s\S]*?if \(beforeSend is not null && !beforeSend\(\)\) return new\(null, false\);\s*timeout.Token.ThrowIfCancellationRequested\(\);\s*sent = true;/);
    assert.match(publication, /internal async Task<CefMigrationPublicationResult> ConfirmAsync[\s\S]*?if \(!Current\(\) \|\| !scratch.Confirm[\s\S]*?enteredWriter = true;\s*var receipt = await publish\(binding, payload, Current, cancellation\);[\s\S]*?CryptographicOperations.ZeroMemory\(payload\)[\s\S]*?Retire\(\)/);
    assert.match(publisher, /ReferenceEquals\(binding, expected\)[\s\S]*?Interlocked.Exchange\(ref attempted, 1\)[\s\S]*?await transport\(request, payload, cancellation, BeforeSend\)[\s\S]*?result.RequestAttempted \? Uncertain\(\) : Refused\(\)/);
    assert.match(fixture, /Source observed outside owner thread[\s\S]*?Async migration blocked or completed before receipt[\s\S]*?Concurrent confirmation admitted[\s\S]*?Async candidate was not cleared[\s\S]*?Consumed async preview retried/);
    assert.match(program, /await CefMigrationAsyncPublisherTests.RunAsync\(\);/);
});


test('registered migration requires independent exact approval and fixed metadata URL policy before protected writes', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const generation = await readFile('apps/broker/Veil.VolumeBroker/CefSessionObservationPolicy.cs', 'utf8');
    const approval = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationApproval.cs', 'utf8');
    const lease = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationApprovalLease.cs', 'utf8');
    const policy = await readFile('apps/shared/CefMigrationUrlPolicy.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const desktop = await readFile('apps/desktop/Veil.Desktop.csproj', 'utf8');
    const windows = await readFile('tests/security/CefProcessBindingCheck/CefMigrationApprovalWindowsTests.cs', 'utf8');
    const portable = await readFile('tests/security/NetworkPolicyCheck/CefMigrationApprovalPolicyTests.cs', 'utf8');
    assert.match(generation, /class CefAuthenticatedGeneration[\s\S]*?MigrationApprovalGeneration \{ get; \} = Guid.NewGuid\(\)/);
    assert.match(approval, /OwnerDigest\(ClientIdentity owner, Guid generation\)[\s\S]*?hash.AppendData\(generation.ToByteArray\(\)\)/);
    assert.match(approval, /SHA256.HashData\(request.CopyRecord\(\).AsSpan\(24\)\)/);
    assert.match(approval, /Expiry > now.UtcTicks && Expiry - now.UtcTicks <= TimeSpan.FromMinutes\(5\).Ticks[\s\S]*?FixedTimeEquals\(bytes.AsSpan\(24, 32\), CandidateDigest\(request\)\)[\s\S]*?FixedTimeEquals\(bytes.AsSpan\(56, 32\), OwnerDigest\(owner, generation\)\)/);
    assert.match(lease, /ClaimInstalled\([\s\S]*?RequireService\(\);[\s\S]*?ClaimCore\(Path.Combine\(Environment.GetFolderPath\(Environment.SpecialFolder.CommonApplicationData\),\s*"VEIL"\)/);
    assert.match(lease, /FileMode.Open, FileAccess.Read, FileShare.Read[\s\S]*?CefMigrationApproval.Parse\(exact\)[\s\S]*?record.Matches\(request, owner, generation, DateTimeOffset.UtcNow\)[\s\S]*?record.Id.ToString\("N"\)[\s\S]*?FileMode.CreateNew[\s\S]*?claim.Write\(claimed\);\s*claim.Flush\(flushToDisk: true\);[\s\S]*?lease.RequireCurrent\(\)/);
    assert.match(lease, /Native.RequireCanonicalSingleLinkImage[\s\S]*?DiscretionaryAclProtected[\s\S]*?common.AccessMask != 0x1f01ff/);
    assert.match(lease, /internal void RequireCurrent\(\)[\s\S]*?record.Matches\(request, owner, generation, DateTimeOffset.UtcNow\)[\s\S]*?ReadExact\(approval, approvalPath[\s\S]*?ReadExact\(claim, claimPath[\s\S]*?catch \{ retired = true; throw; \}/);
    assert.doesNotMatch(lease, /File.Delete|FileMode.OpenOrCreate|FileMode.Create,|Directory.CreateDirectory/);
    assert.match(policy, /authority.IndexOfAny\('@', '%'\) >= 0[\s\S]*?value < 32 \|\| value == 127[\s\S]*?uri.IsWellFormedOriginalString\(\)[\s\S]*?uri.UserInfo.Length == 0/);
    assert.doesNotMatch(policy, /Dns\.|HttpClient|Socket|File\.|Navigate\(/);
    assert.match(broker, /AcceptRegisteredMigrationOnceAsync\(CancellationToken stop\)/);
    assert.match(broker, /request, Veil.Shared.CefMigrationUrlPolicy.Allowed, peerCurrent\)/);
    assert.match(broker, /coordinator.CommitOwnedUnderGate\(IdleOwner, current =>[\s\S]*?migration.MatchesPayload\(owned\)[\s\S]*?CefLibraryMigrationPayload.TryDecode\(owned, allowedUrl!, out _\)[\s\S]*?CefMigrationApprovalLease.ClaimInstalled\(migration, owner,\s*authority.MigrationApprovalGeneration, current\)[\s\S]*?using var approval = claimed;[\s\S]*?approval.RequireCurrent\(\)[\s\S]*?CefRegisteredProfileLease.OpenInstalled[\s\S]*?profile.CommitMigration\(token, migration, owned, allowedUrl!, Current\)/);
    assert.equal([...broker.matchAll(/CefMigrationApprovalLease.ClaimInstalled\(/g)].length, 1);
    assert.equal([...broker.matchAll(/\bAcceptRegisteredMigrationOnceAsync\(/g)].length, 1);
    assert.doesNotMatch(protocol + desktop, /CefMigrationApprovalLease|CefMigrationApproval.cs|MigrationApprovalGeneration/);
    assert.match(windows, /partial[\s\S]*?revoked[\s\S]*?Consumed migration claim overwritten/);
    assert.match(portable, /New unlock reused old approval[\s\S]*?Expired approval accepted[\s\S]*?Tampered candidate approved/);
});


test('migration baseline is independently authenticated under read-only retained custody with dormant dispatch', async () => {
    const reader = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationBaselineReader.cs', 'utf8');
    const baseline = await readFile('apps/desktop/Engine/CefMigrationBaseline.cs', 'utf8');
    const profile = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedProfileLease.cs', 'utf8');
    const root = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryProtectedRootLease.cs', 'utf8');
    const registered = await readFile('apps/broker/Veil.VolumeBroker/CefRegisteredProfileLease.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefLibraryCommitTests.cs', 'utf8');
    const windows = await readFile('tests/security/CefProcessBindingCheck/CefLibraryInitializationWindowsFixture.cs', 'utf8');
    assert.match(reader, /key.IsRevoked \|\| !current\(\)[\s\S]*?storage.ReadJournal\(\)[\s\S]*?journal.Armed \|\| !expected.Matches\(journal.Anchor\) \|\| !expected.Matches\(storage.ReadAnchor\(\)\)/);
    assert.match(reader, /RequireClean\(\);\s*expected.RequireRoot\(expected.StoreId, protectedRoot\);[\s\S]*?Take\(CefLibraryGenerationCatalog.MaximumGenerations \+ 2\)[\s\S]*?catalog.Pending is not null \|\| catalog.Committed != expected.Generation[\s\S]*?key.ReadAnchoredPayload\(expected, protectedRoot, names,[\s\S]*?storage.ReadOwnedEntry\(CefLibraryGenerationCatalog.Name\(generation\)\)\);\s*RequireClean\(\);[\s\S]*?FromAuthenticated[\s\S]*?names.SequenceEqual[\s\S]*?RequireClean\(\);\s*return baseline/);
    assert.match(reader, /catch \{ key.Revoke\(\); throw; \}\s*finally \{ if \(payload is not null\) CryptographicOperations.ZeroMemory\(payload\); \}/);
    assert.doesNotMatch(reader, /StageNew|PublishNew|AdvanceAnchor|ReplaceFlushed|CommitInstalled/);
    assert.match(baseline, /new Guid\(anchor.Slice\(8, 16\)\) != store[\s\S]*?generation == 0[\s\S]*?payload is not null[\s\S]*?snapshot = new\(0, new\(\[\], \[\], \[\]\)\)[\s\S]*?TryDecode\(payload, CefMigrationUrlPolicy.Allowed, out var decoded\)[\s\S]*?return new\(store, anchor.ToArray\(\), new\(generation, snapshot\)\)/);
    assert.match(profile, /ReadMigrationBaseline\(CefLibraryKeyLease key,[\s\S]*?if \(!accessVerified\)[\s\S]*?accessVerified = false;[\s\S]*?CefMigrationBaselineReader.Read\(key, anchor, protectedRoot,\s*new EvidenceStorage\(snapshot, readAnchor, readJournal\), Current\)/);
    assert.match(root, /ReadMigrationBaselineInstalled\([\s\S]*?RequireServiceIdentity\(\);[\s\S]*?RecoveryJournalLease.OpenInstalled\(store, blob, check, readOnly: true\)[\s\S]*?private Veil.Desktop.CefMigrationBaseline ReadMigrationBaselineBound[\s\S]*?using var journal = openJournal\(Current\);\s*using var inspection = profile.InspectLibraryRecovery\(ReadAnchor\(\)\);\s*inspection.RequireUserAccess\(access\);\s*return inspection.ReadMigrationBaseline\(Key, blob, ReadAnchor, journal.ReadRecord, Current\);[\s\S]*?finally \{ retired = true; key\?\.Revoke\(\); \}/);
    assert.match(registered, /ReadMigrationBaseline\([\s\S]*?CefLibraryRegistrationLease.OpenInstalled[\s\S]*?library.OpenExistingRoot\(\)[\s\S]*?WithLibraryRecoveryToken<Veil.Desktop.CefMigrationBaseline\?>[\s\S]*?library.RequireCurrent\(\);[\s\S]*?root.ReadMigrationBaselineInstalled\(profile, access, Bound\);\s*return Bound\(\) \? baseline : null;[\s\S]*?finally \{ retired = true; \}/);
    assert.match(broker, /ReadRegisteredMigrationBaselineAsync\([\s\S]*?await serial.WaitAsync\(cancellation\)[\s\S]*?CandidateAuthorityCurrent\(expectedGeneration\)[\s\S]*?peerCurrent\(\)[\s\S]*?LaunchTokenLease.Acquire\(ownerHandle, owner\)[\s\S]*?CefRegisteredProfileLease.OpenInstalled[\s\S]*?profile.ReadMigrationBaseline\(token, Current\);\s*token.RequireCurrent\(\);[\s\S]*?bool DeliveryCurrent\(\)[\s\S]*?token.RequireCurrent\(\);[\s\S]*?await deliver\(baseline, DeliveryCurrent, cancellation\)[\s\S]*?ClearAuthenticatedOwner\(\);[\s\S]*?finally \{ serial.Release\(\); \}/);
    assert.equal([...broker.matchAll(/\bReadRegisteredMigrationBaselineAsync\(/g)].length, 2);
    assert.equal([...broker.matchAll(/\bAcceptRegisteredMigrationBaselineOnceAsync\(/g)].length, 1);
    assert.match(broker, /AcceptRegisteredMigrationBaselineOnceAsync\([\s\S]*?CreateBaselineInstalled\(config.UserSid\)[\s\S]*?peer.RespondBaselineAsync[\s\S]*?ReadRegisteredMigrationBaselineAsync\(generation, deliver, current, cancellation\)/);
    assert.doesNotMatch(protocol, /ReadMigrationBaseline|CefMigrationBaseline/);
    assert.match(fixture, /RunMigrationBaseline\(\)[\s\S]*?Baseline anchor was mutable[\s\S]*?Baseline read mutated storage/);
    assert.match(windows, /Authenticated baseline genesis mismatch[\s\S]*?Authenticated baseline committed snapshot mismatch[\s\S]*?Armed journal exposed a migration baseline/);
});

test('baseline delivery has separate pipe and retained serialized authority', async () => {
    const wire = await readFile('apps/desktop/Engine/CefMigrationBaselineWire.cs', 'utf8');
    const endpoint = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationLocalEndpoint.cs', 'utf8');
    const peer = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationPeerLease.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(endpoint, /BaselinePipeName = "VEIL.VolumeBroker.LibraryMigrationRead.v1"/);
    assert.match(endpoint, /ReadBaselineInstalledAsync[\s\S]*?Connect\(BaselinePipeName\)[\s\S]*?CefRecoveryMaintenanceServerLease.Open\(pipe\)[\s\S]*?server.RequireCurrent\(\)[\s\S]*?RequestAsync/);
    assert.match(peer, /RespondBaselineAsync[\s\S]*?Interlocked.Exchange\(ref used, 1\)[\s\S]*?RequireMigrationPipeToken\(pipe, peer, owner, token\)[\s\S]*?dispatch\(deliver, MessageCurrent, stop\)/);
    assert.match(wire, /Interlocked.Exchange\(ref delivered, 1\)[\s\S]*?CancelAfter\(TimeSpan.FromSeconds\(5\)\)[\s\S]*?RequireCurrent\(Authorized, delivery.Token\)[\s\S]*?WriteAsync\(frame, delivery.Token\)[\s\S]*?RequireCurrent\(Authorized, delivery.Token\)[\s\S]*?ZeroMemory\(frame\)/);
    assert.doesNotMatch(protocol, /AcceptRegisteredMigrationBaseline|ReadRegisteredMigrationBaseline|ReadBaselineInstalled/);
});

test('detached migration approval issuer independently reviews exact source and remains dormant', async () => {
    const issuer = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationApprovalIssuer.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const desktop = await readFile('apps/desktop/Veil.Desktop.csproj', 'utf8');
    assert.match(issuer, /Interlocked.Exchange\(ref consumed, 1\)[\s\S]*?owned = candidate.ToArray\(\)[\s\S]*?request.MatchesPayload\(owned\)/);
    assert.match(issuer, /observeBaseline\(\)[\s\S]*?request.MatchesDestination[\s\S]*?Detach\(observeSource\(\)\)[\s\S]*?CefMigrationCandidatePolicy.IsAppend[\s\S]*?SameProjection\(source, added\)/);
    assert.match(issuer, /EqualsExact\(pair.Second.Visited\)/);
    assert.match(issuer, /bool StillExact\(\)[\s\S]*?observeBaseline\(\)[\s\S]*?SameProjection\(old.Data, fresh.Binding.Snapshot.Data\)[\s\S]*?Detach\(observeSource\(\)\)/);
    assert.match(issuer, /!StillExact\(\) \|\| !review\(new\([\s\S]*?\|\| !StillExact\(\)[\s\S]*?CefMigrationApproval.Create\(Guid.NewGuid\(\), request, owner, generation,[\s\S]*?DateTimeOffset.UtcNow.AddMinutes\(2\)/);
    assert.match(issuer, /finally \{ if \(owned is not null\) CryptographicOperations.ZeroMemory\(owned\); \}/);
    assert.doesNotMatch(broker + protocol + desktop, /CefMigrationApprovalIssuer/);
    assert.doesNotMatch(issuer, /FileStream|FileInfo|CreateNew|NamedPipe|CommitOwnedUnderGate/);
});

test('dormant protected migration approval publisher never replaces or activates an approval', async () => {
    const publisher = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationApprovalPublisher.cs', 'utf8');
    const lease = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationApprovalLease.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const desktop = await readFile('apps/desktop/Veil.Desktop.csproj', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefMigrationApprovalWindowsTests.cs', 'utf8');
    assert.match(publisher, /PublishInstalled\([\s\S]*?SpecialFolder.CommonApplicationData[\s\S]*?CefMigrationApprovalLease.RequireService, null/);
    assert.match(publisher, /Interlocked.Exchange\(ref attempted, 1\)[\s\S]*?DirectoryPins.Open\(directory, sid\)[\s\S]*?issuer.Issue\(request, candidate, review, cancellation\)/);
    assert.match(publisher, /approval.Matches\(request, owner, generation, DateTimeOffset.UtcNow\)/);
    assert.match(publisher, /FileMode.CreateNew, FileSystemRights.FullControl,\s*FileShare.None[\s\S]*?file.Write\(record\);\s*file.Flush\(flushToDisk: true\);[\s\S]*?CefMigrationApprovalLease.ReadExact\(file, stage/);
    assert.match(publisher, /publicationAttempted = true;\s*using \(var file = new FileInfo\(stage\).Create[\s\S]*?Require\(\);\s*\/\/ Only privileged[\s\S]*?File.Move\(stage, destination, overwrite: false\);[\s\S]*?ReadExact\(published, destination[\s\S]*?Require\(\);/);
    assert.match(publisher, /publicationAttempted \? CefMigrationApprovalPublicationResult.PublicationUncertain/);
    assert.match(publisher, /FileShare.ReadWrite, IntPtr.Zero,\s*FileMode.Open, 0x02200000[\s\S]*?GetFinalPathNameByHandleW[\s\S]*?FileAttributes.ReparsePoint/);
    assert.match(publisher, /GetAccessRules\(true, true, typeof\(SecurityIdentifier\)\)[\s\S]*?!allowed.Contains\(rule.IdentityReference.Value\)/);
    assert.match(lease, /internal static byte\[\] ReadExact\(/);
    assert.doesNotMatch(publisher, /File.Delete|Directory.Delete|File.Replace|FileMode.OpenOrCreate|FileMode.Truncate/);
    assert.doesNotMatch(broker + protocol + desktop, /CefMigrationApprovalPublisher|PublishFixture\(/);
    assert.match(fixture, /RunPublisher\(sid, owner\)[\s\S]*?Published record did not match reviewed request[\s\S]*?Existing approval overwritten[\s\S]*?Publisher replay admitted/);
});

test('installed migration publication requires separate protected reviewer trust and exact signed approval', async () => {
    const signed = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationSignedReview.cs', 'utf8');
    const trust = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryRecoveryReviewerTrust.cs', 'utf8');
    const issuer = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationApprovalIssuer.cs', 'utf8');
    const publisher = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationApprovalPublisher.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const desktop = await readFile('apps/desktop/Veil.Desktop.csproj', 'utf8');
    assert.match(trust, /OpenMigrationInstalled\([\s\S]*?RequireSystem\(\);[\s\S]*?OpenCore\(RegistryHive.LocalMachine, "VEIL.CefLibraryMigrationTrust"/);
    assert.match(signed, /VEIL-CEF-MIGRATION-REVIEW-SIGNATURE-v1/);
    assert.match(signed, /FixedTimeEquals\(pin, observePin\(\)\)[\s\S]*?FixedTimeEquals\(pin, SHA256.HashData\(publicKey\)\)/);
    assert.match(signed, /approval.Matches\(request, owner, generation, now\)[\s\S]*?TimeSpan.FromMinutes\(2\)[\s\S]*?ImportSubjectPublicKeyInfo[\s\S]*?1\.2\.840\.10045\.3\.1\.7[\s\S]*?IeeeP1363FixedFieldConcatenation[\s\S]*?RequirePin\(\)/);
    assert.match(issuer, /IssueSigned\([\s\S]*?signed.Require\(request, owner, generation\)[\s\S]*?signed, cancellation\)/);
    assert.match(issuer, /var approval = signed is null[\s\S]*?CefMigrationApproval.Create[\s\S]*?: signed.Require\(request, owner, generation\)/);
    assert.match(publisher, /PublishInstalled\([\s\S]*?Interlocked.Exchange\(ref attempted, 1\)[\s\S]*?OpenMigrationInstalled\([\s\S]*?trust.ReadTrustedDigest[\s\S]*?alreadyConsumed: true/);
    assert.match(publisher, /issuer.IssueSigned\(request, candidate, signed, cancellation\)[\s\S]*?signed.Require\(request, owner, generation\).CopyRecord\(\)/);
    assert.doesNotMatch(protocol + desktop, /CefMigrationSignedReview|OpenMigrationInstalled/);
    assert.doesNotMatch(signed, /SignData\(|GenerateKey\(|File\.|Registry\./);
});

test('legacy migration source remains bounded, retained and read-only', async () => {
    const projection = await readFile('apps/broker/Veil.VolumeBroker/CefLegacyMigrationProjection.cs', 'utf8');
    const source = await readFile('apps/broker/Veil.VolumeBroker/CefLegacyMigrationSource.cs', 'utf8');
    const pin = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedDirectoryLease.cs', 'utf8');
    const profile = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedProfileLease.cs', 'utf8');
    const registered = await readFile('apps/broker/Veil.VolumeBroker/CefRegisteredProfileLease.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(projection, /MaximumBytes = 2 \* 1024 \* 1024/);
    assert.match(projection, /StringComparer.OrdinalIgnoreCase[\s\S]*?TryAdd[\s\S]*?Ambiguous legacy field/);
    assert.match(projection, /Required\(root, "Bookmarks"\)[\s\S]*?Required\(root, "History"\)[\s\S]*?TryGetValue\("BookmarkFolders"[\s\S]*?CefMigrationUrlPolicy.Allowed/);
    assert.match(pin, /internal FileStream OpenReadOnly\(\)[\s\S]*?0x80000000, FileShare.Read[\s\S]*?FileMode.Open, 0x00200000[\s\S]*?RequireSameIdentity\(handle, source\)/);
    assert.match(source, /browser-state.json.new[\s\S]*?Interrupted legacy state save/);
    assert.match(source, /OpenRegularFile\([\s\S]*?"browser-state.json"[\s\S]*?RunImpersonated\(access, pin.OpenReadOnly\)/);
    assert.match(source, /FixedTimeEquals\(digest, SHA256.HashData\(bytes\)\)[\s\S]*?CefLegacyMigrationProjection.Parse\(bytes\)[\s\S]*?Require\(\)/);
    assert.match(source, /catch \{ retired = true; throw; \}[\s\S]*?ZeroMemory\(bytes\)/);
    assert.match(profile, /WithLegacyMigrationSource<T>[\s\S]*?profileLock is null[\s\S]*?CefLegacyMigrationSource.Open\(layout.ProductRoot[\s\S]*?inspect\(source.Observe\)/);
    assert.match(registered, /WithLegacyMigrationSource<T>[\s\S]*?token.WithLibraryRecoveryToken<T>[\s\S]*?profile.WithLegacyMigrationSource[\s\S]*?finally \{ retired = true; \}/);
    assert.doesNotMatch(source, /FileMode.Create|File.Delete|File.Move|File.Write|Directory.Create/);
    assert.doesNotMatch(broker + protocol, /WithLegacyMigrationSource|CefLegacyMigrationSource/);
});

test('legacy busy-writer fixture verifies sharing violation before closing and readback', async () => {
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefLegacyMigrationSourceWindowsTests.cs', 'utf8');
    assert.match(fixture, /if \(mode == "busy"\)\s*\{\s*\/\/[\s\S]*?using \(var writer = new FileStream\(path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite\)\)\s*\{[\s\S]*?NativeErrorCode == 32[\s\S]*?Check\(sharingDenied,[^\n]+\);\s*\}[\s\S]*?using \(var reopened = Open\(\)\)[\s\S]*?Legacy source did not reopen[\s\S]*?File.ReadAllBytes\(path\).SequenceEqual\(original\)/);
    assert.doesNotMatch(fixture, /using var writer = mode == "busy"/);
});

test('joint migration observations retain source and authenticated destination during synchronous read-only review', async () => {
    const joint = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationJointObservation.cs', 'utf8');
    const root = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryProtectedRootLease.cs', 'utf8');
    const registered = await readFile('apps/broker/Veil.VolumeBroker/CefRegisteredProfileLease.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(joint, /VEIL-CEF-MIGRATION-JOINT-v1[\s\S]*?baseline.CopyAnchor\(\)[\s\S]*?Encode\(baseline.Binding.Snapshot[\s\S]*?Encode\(new\(0, source\)/);
    assert.match(joint, /thread != Environment.CurrentManagedThreadId[\s\S]*?if \(busy\) \{ retired = true; throw/);
    assert.match(joint, /var baseline = readBaseline\(\);\s*Require\(\);\s*var source = readSource\(\);\s*Require\(\);[\s\S]*?FixedTimeEquals\(fingerprint, observed\)/);
    assert.match(joint, /_ = scope.Observe\(\);\s*T result = inspect\(scope.Observe\);[\s\S]*?_ = scope.Observe\(\);\s*return result;\s*\}\s*finally \{ scope.retired = true; \}/);
    assert.match(joint, /ZeroMemory\(destination\)[\s\S]*?ZeroMemory\(origin\)/);
    assert.match(root, /WithMigrationObservationsInstalled<T>[\s\S]*?RequireServiceIdentity\(\);[\s\S]*?RecoveryJournalLease.OpenInstalled\(store, blob, check, readOnly: true\)/);
    assert.match(root, /private T WithMigrationObservationsBound<T>[\s\S]*?using var journal = openJournal\(Current\);\s*using var inspection = profile.InspectLibraryRecovery\(ReadAnchor\(\)\);\s*return profile.WithLegacyMigrationSource\(access, Current, source =>[\s\S]*?inspection.RequireUserAccess\(access\);\s*return inspection.ReadMigrationBaseline\(Key, blob, ReadAnchor, journal.ReadRecord, Current\);[\s\S]*?CefMigrationJointObservation.Run\(ReadBaseline, source, Current, inspect\)[\s\S]*?finally \{ retired = true; key\?\.Revoke\(\); \}/);
    assert.match(registered, /WithMigrationObservations<T>[\s\S]*?CefLibraryRegistrationLease.OpenInstalled[\s\S]*?library.OpenExistingRoot\(\)[\s\S]*?token.WithLibraryRecoveryToken<T>[\s\S]*?library.RequireCurrent\(\)[\s\S]*?root.WithMigrationObservationsInstalled\(profile, access, Bound, inspect\)[\s\S]*?if \(!Bound\(\)\) throw[\s\S]*?finally \{ retired = true; \}/);
    assert.doesNotMatch(joint, /File\.|Registry\.|PublishInstalled|CommitOwnedUnderGate/);
    assert.doesNotMatch(broker + protocol, /WithMigrationObservations|CefMigrationJointObservation/);
});


test('installed journal allowlist refuses additional writers and read-only mode changes', async () => {
    const root = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryProtectedRootLease.cs', 'utf8');
    requireInstalledJournalRoutes(root);
    assert.throws(() => requireInstalledJournalRoutes(root.replace(
        'RecoveryJournalLease.OpenInstalled(store, blob, check, readOnly: true)',
        'RecoveryJournalLease.OpenInstalled(store, blob, check)')), { code: 'ERR_ASSERTION' });
    assert.throws(() => requireInstalledJournalRoutes(root +
        '\nRecoveryJournalLease.OpenInstalled(store, blob, check)'), { code: 'ERR_ASSERTION' });
    assert.throws(() => requireInstalledJournalRoutes(root.replace(
        'WithMigrationObservationsInstalled<T>', 'UnlistedMigrationObservationsInstalled<T>')), { code: 'ERR_ASSERTION' });
});

test('detached migration review export and signer remain separate from installed dispatch', async () => {
    const material = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewExport.cs', 'utf8');
    const signer = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewSigner.cs', 'utf8');
    const registered = await readFile('apps/broker/Veil.VolumeBroker/CefRegisteredProfileLease.cs', 'utf8');
    const token = await readFile('apps/broker/Veil.VolumeBroker/CefProcessTokenObserver.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(material, /HeaderSize = 328;[\s\S]*?MaximumBytes = HeaderSize \+ 3 \* CefMigrationWireRequest.MaximumPayloadBytes/);
    assert.match(material, /CefMigrationApprovalIssuer\(owner, generation, Current,[\s\S]*?observe\(\).Baseline,[\s\S]*?observe\(\).Source[\s\S]*?issuer.Issue\(request, owned/);
    assert.match(material, /approval.Matches\(request, owner, generation, now\)[\s\S]*?FromMinutes\(2\)[\s\S]*?request.MatchesDestination[\s\S]*?request.MatchesPayload\(candidate\)/);
    assert.match(material, /CefMigrationCandidatePolicy.IsAppend[\s\S]*?incoming.Revision != 0[\s\S]*?FixedTimeEquals\(source, expectedSource\)/);
    assert.match(material, /if \(!returned && package is not null\) CryptographicOperations.ZeroMemory\(package\)/);
    assert.match(signer, /Interlocked.Exchange\(ref attempted, 1\)[\s\S]*?package.ToArray\(\)/);
    assert.match(signer, /FixedTimeEquals\(pin, observePin\(\)\)[\s\S]*?!review\(material.Review\) \|\| !Trusted\(\)[\s\S]*?CefMigrationReviewExport.Read\(owned, owner, generation, DateTimeOffset.UtcNow\)[\s\S]*?if \(!Trusted\(\)\) return null;[\s\S]*?signer.SignData\(CefMigrationSignedReview.SigningMessage\(record\)/);
    assert.match(signer, /new CefMigrationSignedReview\(record, signature, key, observePin\)[\s\S]*?signed.Require\(verified.Request, owner, generation\)[\s\S]*?return Trusted\(\)/);
    assert.match(token, /VerifiedMigrationOwner\(\)\s*\{\s*RequireCurrent\(\);\s*return sourceSnapshot.Token.Identity;/);
    assert.match(registered, /ExportMigrationReview\([\s\S]*?token.VerifiedMigrationOwner\(\)[\s\S]*?WithMigrationObservations\(token, Current, observe =>[\s\S]*?CefMigrationReviewExport.Create\(request, owned, owner, generation, observe, Current, cancellation\)[\s\S]*?if \(!returned && package is not null\)[\s\S]*?ZeroMemory\(package\)/);
    assert.doesNotMatch(material + signer, /File\.|Registry\.|PublishInstalled|ExportECPrivateKey|ExportPkcs8PrivateKey|ECDsa.Create\(/);
    assert.doesNotMatch(protocol, /ExportMigrationReview|CefMigrationReviewSigner/);
    assert.doesNotMatch(broker, /CefMigrationReviewSigner/);
    assert.doesNotMatch(protocol, /CefMigrationReviewExport/);
    assert.doesNotMatch(broker, /CefMigrationReviewExport\.(Create|Read)\(/);
});

test('independent migration review wire is bounded, correlated and dormant', async () => {
    const wire = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewWire.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(wire, /HeaderSize = 60;[\s\S]*?VEILMRQ1[\s\S]*?nonce.TryWriteBytes[\s\S]*?SHA256.HashData\(frame.AsSpan\(HeaderSize\)/);
    assert.match(wire, /ReadLength\(header\) != body.Length[\s\S]*?FixedTimeEquals\(header.Slice\(28, 32\), SHA256.HashData\(body\)\)/);
    assert.match(wire, /VEILMRP1[\s\S]*?SHA256.HashData\(header, reply.AsSpan\(8, 32\)\)/);
    assert.match(wire, /FixedTimeEquals\(reply.Slice\(8, 32\), SHA256.HashData\(header\)\)[\s\S]*?FixedTimeEquals\(reply.Slice\(40, 96\), material.Approval.CopyRecord\(\)\)[\s\S]*?signed.Require\(material.Request, owner, generation\)/);
    assert.match(wire, /RetainPin\(Func<byte\[\]> observePin\)[\s\S]*?pin.Length != 32[\s\S]*?FixedTimeEquals\(pin, observePin\(\)\)/);
    // The original review and the completion handoff are independent
    // exchanges. Require exactly one consumed attempt in each role, and
    // a separately consumed readiness signal, with no extra global sites.
    const legacy = wire.slice(wire.indexOf('internal sealed class CefMigrationReviewExchange'),
        wire.indexOf('internal static class CefMigrationCompletionHandoffWire'));
    const handoff = wire.slice(wire.search(/internal sealed class CefMigrationCompletionHandoff\b/));
    assert.ok(legacy.startsWith('internal sealed class CefMigrationReviewExchange') &&
        handoff.startsWith('internal sealed class CefMigrationCompletionHandoff'));
    for (const exchange of [legacy, handoff]) {
        const send = exchange.slice(exchange.indexOf(' SendAsync('), exchange.indexOf(' ReceiveAsync('));
        const receive = exchange.slice(exchange.indexOf(' ReceiveAsync('));
        assert.match(send, /Interlocked.Exchange\(ref attempted, 1\) != 0\) return null;/);
        assert.match(receive, /Interlocked.Exchange\(ref attempted, 1\) != 0\) return false;/);
        assert.equal([...send.matchAll(/Interlocked.Exchange\(ref attempted, 1\)/g)].length, 1);
        assert.equal([...receive.matchAll(/Interlocked.Exchange\(ref attempted, 1\)/g)].length, 1);
        assert.equal([...exchange.matchAll(/Interlocked.Exchange\(ref attempted, 1\)/g)].length, 2);
    }
    assert.equal([...wire.matchAll(/Interlocked.Exchange\(ref attempted, 1\)/g)].length, 4);
    assert.equal([...legacy.matchAll(/Interlocked.Exchange\(ref signalled, 1\)/g)].length, 0);
    assert.equal([...handoff.matchAll(/Interlocked.Exchange\(ref signalled, 1\)/g)].length, 1);
    assert.equal([...wire.matchAll(/Interlocked.Exchange\(ref signalled, 1\)/g)].length, 1);
    assert.match(wire, /channel.IsMessageComplete != \(final && offset == target.Length\)/);
    assert.match(wire, /SendAsync\([\s\S]*?RetainPin\(observePin\)[\s\S]*?CefMigrationReviewExport.Read\(frame.AsSpan[\s\S]*?_ = pinned\(\);[\s\S]*?channel.WriteAsync\(frame, token\)[\s\S]*?ZeroMemory\(frame\)[\s\S]*?DecodeReply\(header, reply, material, owner, generation, pinned\)/);
    assert.match(wire, /ReceiveAsync\([\s\S]*?ReadAsync\(channel, header, false[\s\S]*?new byte\[CefMigrationReviewWire.ReadLength\(header\)\][\s\S]*?ReadAsync\(channel, body, true[\s\S]*?RequireBody\(header, body\)[\s\S]*?CefMigrationReviewExport.Read\(body[\s\S]*?await review\(body, ReviewCurrent, token\)[\s\S]*?RequireBody\(header, body\)[\s\S]*?DecodeReply\(header, reply, material, owner, generation, pinned\)[\s\S]*?channel.WriteAsync\(reply, token\)/);
    assert.match(wire, /finally \{ if \(body is not null\) CryptographicOperations.ZeroMemory\(body\); \}/);
    assert.doesNotMatch(wire, /NamedPipeServerStream|NamedPipeClientStream|PublishInstalled|ClaimInstalled|File\.|Registry\./);
    assert.doesNotMatch(broker + protocol, /CefMigrationReviewWire|CefMigrationReviewExchange/);
});

test('independent review endpoint authenticates exact reviewer before disclosure and full reply before acceptance', async () => {
    const transport = await readFile('apps/broker/Veil.VolumeBroker/CefRecoveryMaintenanceTransport.cs', 'utf8');
    const connector = await readFile('apps/broker/Veil.VolumeBroker/CefRecoveryMaintenanceClient.cs', 'utf8');
    const peer = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewPeerLease.cs', 'utf8');
    const client = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewClient.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(transport, /ReviewPipeName = "VEIL.VolumeBroker.LibraryMigrationReview.v1"/);
    assert.match(transport, /CreateReviewInstalled\(\)[\s\S]*?!identity.IsSystem[\s\S]*?return Create\(ReviewPipeName, Descriptor\)/);
    assert.match(connector, /ConnectReviewInstalled\(\) =>\s*Connect\(CefRecoveryMaintenanceTransport.ReviewPipeName\)/);
    assert.match(peer, /OpenInstalledAsync[\s\S]*?!identity.IsSystem[\s\S]*?reviewer.ImagePath, InstalledReviewerPath[\s\S]*?OpenCoreAsync\([\s\S]*?true, cancellation\)/);
    assert.match(peer, /count != 24 \|\| !pipe.IsMessageComplete[\s\S]*?VEILMRH1[\s\S]*?Native.Identify\(pipe\)[\s\S]*?actual != reviewer \|\| !Native.SameLiveProcess\(peer, expectedProcess\)/);
    assert.match(peer, /ObserveRecoveryAdministrator\(pipe, peer, reviewer\)[\s\S]*?CefRecoveryAdministratorPolicy.Require\(admin, owner\)[\s\S]*?AdminOnlyFile.RequireProtectedExecutable\(InstalledReviewerPath\)[\s\S]*?FileShare.Read/);
    assert.match(peer, /#if VEIL_CEF_PROFILE_ACCESS_TEST[\s\S]*?RequireMigrationPipeToken\(pipe, peer, reviewer, token\);\s*#else\s*throw new UnauthorizedAccessException/);
    assert.match(peer, /private void RequireCurrent\(\)[\s\S]*?Native.MatchesPipeClient[\s\S]*?Native.SameLiveProcess[\s\S]*?RequireSame\(token, CefProcessTokenObserver.ObserveRuntimeToken\(peer, reviewer\)\)[\s\S]*?RequireCanonicalSingleLinkImage/);
    assert.match(peer, /count > 0 && lease.pipe.IsMessageComplete\) lease.RequireMessage\(\)/);
    assert.match(peer, /WriteAsync\(ReadOnlyMemory<byte> buffer, CancellationToken cancellation\)\s*\{\s*lease.RequireMessage\(\);\s*return lease.pipe.WriteAsync/);
    assert.match(peer, /Interlocked.Exchange\(ref attempted, 1\)[\s\S]*?owner != expectedOwner \|\| generation != expectedGeneration[\s\S]*?RequireMessage\(\);[\s\S]*?CefMigrationReviewExchange\(\).SendAsync[\s\S]*?finally\s*\{\s*if \(owned is not null\) CryptographicOperations.ZeroMemory\(owned\);\s*Interlocked.Exchange\(ref retired, 1\);/);
    assert.match(client, /ConnectReviewInstalled\(\)[\s\S]*?CefRecoveryMaintenanceServerLease.Open\(pipe\)[\s\S]*?server.RequireCurrent\(\)[\s\S]*?ReceiveContextAsync/);
    assert.match(client, /!current\(\)\) return false;[\s\S]*?channel.WriteAsync\(hello, admission.Token\)[\s\S]*?CefMigrationReviewContextWire.ReadAsync\(channel, hello, current,[\s\S]*?if \(!current\(\)\) return false;[\s\S]*?receive\(context, channel, operation.Token\)/);
    assert.doesNotMatch(protocol, /CreateReviewInstalled|CefMigrationReviewPeerLease|CefMigrationReviewClient/);
    assert.doesNotMatch(broker, /CreateReviewInstalled|CefMigrationReviewClient/);
    assert.equal([...broker.matchAll(/CefMigrationReviewPeerLease/g)].length, 2);
});

test('installed independent review reobserves protected pin across awaits and opens only existing reviewer signing key', async () => {
    const trust = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationInstalledReviewTrust.cs', 'utf8');
    const session = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewTrustSession.cs', 'utf8');
    const registry = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryRecoveryReviewerTrust.cs', 'utf8');
    const key = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewerKey.cs', 'utf8');
    const peer = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewPeerLease.cs', 'utf8');
    const client = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewClient.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(trust, /OpenBroker\(Func<bool> current\)[\s\S]*?using var trust = [\w.]+\.OpenMigrationInstalled\(current\);\s*return trust.ReadTrustedDigest\(\);/);
    assert.match(trust, /OpenReviewer\(ClientIdentity owner, Func<bool> current\)[\s\S]*?using var trust = [\w.]+\.OpenMigrationReviewerInstalled\(owner, current\);\s*return trust.ReadTrustedDigest\(\);/);
    assert.doesNotMatch(trust, /await\s+\w|Task\.Run|SetValue\(|CreateSubKey\(/);
    assert.match(registry, /OpenMigrationReviewerInstalled\([\s\S]*?InstalledReviewerPath[\s\S]*?Native.ObserveProcess\(process.SafeHandle\)[\s\S]*?CefRecoveryAdministratorPolicy.Require\([\s\S]*?AcquireLibraryAnchor\(\)[\s\S]*?OpenCore\(RegistryHive.LocalMachine, "VEIL.CefLibraryMigrationTrust"/);
    assert.match(session, /pin = readFresh\(\).ToArray\(\);[\s\S]*?pin.Length != 32[\s\S]*?lock \(gate\)[\s\S]*?retired \|\| busy[\s\S]*?FixedTimeEquals\(pin, observed\)[\s\S]*?return pin.ToArray\(\);[\s\S]*?catch \{ retired = true; throw; \}/);
    assert.match(session, /public void Dispose\(\)\s*\{\s*lock \(gate\) \{ retired = true; \}/);
    assert.match(peer, /SendInstalledAsync\([\s\S]*?Interlocked.Exchange\(ref installedAttempted, 1\)[\s\S]*?administrator is null \|\| image is null[\s\S]*?RequireMessage\(\);[\s\S]*?using var trust = CefMigrationInstalledReviewTrust.OpenBroker\(Current\);[\s\S]*?SendAsync\(expectedOwner, expectedGeneration, package, trust.ReadTrustedDigest, cancellation\)/);
    assert.match(peer, /#if VEIL_CEF_PROFILE_ACCESS_TEST\s+internal\s+#else\s+private\s+#endif\s+async Task<CefMigrationReviewSignature\?> SendAsync/);
    assert.match(client, /using var trust = CefMigrationInstalledReviewTrust.OpenReviewer\(owner, Current\);[\s\S]*?CefMigrationReviewerKey.SignInstalled\(package.Span, owner, generation,[\s\S]*?trust.ReadTrustedDigest, live, material => review\(material, token\), token\)[\s\S]*?CefMigrationReviewExchange\(\).ReceiveAsync\(channel, owner, generation,\s*trust.ReadTrustedDigest, Current, Sign, stop\)/);
    assert.match(key, /SignInstalled\([\s\S]*?InstalledReviewerPath[\s\S]*?SignCore\(KeyName,/);
    assert.match(key, /CngKey.Open\(name, CngProvider.MicrosoftSoftwareKeyStorageProvider, CngKeyOpenOptions.None\)[\s\S]*?key.IsMachineKey \|\| key.IsEphemeral[\s\S]*?CngAlgorithm.ECDsaP256[\s\S]*?key.ExportPolicy != CngExportPolicies.None \|\| key.KeyUsage != CngKeyUsages.Signing[\s\S]*?new ECDsaCng\(key\)[\s\S]*?CefMigrationReviewSigner\(\).Sign/);
    assert.doesNotMatch(key, /CngKey.Create\(|CngKey.Import\(|\.Delete\(|ExportECPrivateKey|ExportPkcs8PrivateKey/);
    assert.doesNotMatch(broker + protocol, /CefMigrationInstalledReviewTrust|CefMigrationReviewerKey|CefMigrationReviewTrustSession/);
});

test('review context comes only from authenticated broker and binds the exact hello before review', async () => {
    const wire = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewContextWire.cs', 'utf8');
    const peer = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewPeerLease.cs', 'utf8');
    const client = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewClient.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(wire, /HeaderSize = 64;[\s\S]*?MaximumSidBytes = 184;[\s\S]*?MaximumPathBytes = 4096;[\s\S]*?StrictUtf8 = new\(false, true\)/);
    assert.match(wire, /VEILMRC1[\s\S]*?hello\[8..\].CopyTo[\s\S]*?generation.TryWriteBytes/);
    assert.match(wire, /FixedTimeEquals\(hello\[8..\], frame.Slice\(8, 16\)\)[\s\S]*?frame.Length != HeaderSize \+ sidLength \+ pathLength[\s\S]*?RequireFields\(owner, generation\)/);
    assert.match(wire, /WriteAsync\(ICefMigrationMessageChannel[\s\S]*?RequireCurrent\(current, cancellation\);[\s\S]*?await channel.WriteAsync\(frame, cancellation\)[\s\S]*?RequireCurrent\(current, cancellation\);[\s\S]*?ZeroMemory\(frame\)/);
    assert.match(wire, /new byte\[MaximumBytes \+ 1\][\s\S]*?if \(!channel.IsMessageComplete\) continue;[\s\S]*?Decode\(hello.Span, frame.AsSpan\(0, offset\)\)[\s\S]*?RequireCurrent\(current, cancellation\);[\s\S]*?ZeroMemory\(frame\)/);
    assert.match(peer, /hello\[..count\][\s\S]*?result.RequireMessage\(\)/);
    assert.match(peer, /owned = package.ToArray\(\);[\s\S]*?RequireMessage\(\);[\s\S]*?CefMigrationReviewExport.Read\(owned, owner, generation, DateTimeOffset.UtcNow\)[\s\S]*?CefMigrationReviewContextWire.WriteAsync\(channel, hello, owner, generation, Current,[\s\S]*?CefMigrationReviewExchange\(\).SendAsync\(channel,\s*owned, owner, generation, Pinned, Current, cancellation\)/);
    assert.match(peer, /FixedTimeEquals\(initialPin, observePin\(\)\)[\s\S]*?_ = Pinned\(\);[\s\S]*?CefMigrationReviewContextWire.WriteAsync[\s\S]*?_ = Pinned\(\);/);
    assert.match(client, /ReceiveInstalledAsync\(Func<bool> reviewerCurrent, Func<CefMigrationApprovalReview, CancellationToken, bool> review/);
    assert.match(client, /CefRecoveryMaintenanceServerLease.Open\(pipe\)[\s\S]*?ReceiveContextAsync\(pipe, Current, async \(context, channel, stop\) =>[\s\S]*?var owner = context.Owner;\s*var generation = context.Generation;[\s\S]*?OpenReviewer\(owner, Current\)/);
    assert.match(client, /await channel.WriteAsync\(hello, admission.Token\)[\s\S]*?CefMigrationReviewContextWire.ReadAsync\(channel, hello, current,[\s\S]*?receive\(context, channel, operation.Token\)/);
    assert.doesNotMatch(client, /ReceiveInstalledAsync\(ClientIdentity|Environment.GetCommandLineArgs|ReceiveBoundAsync/);
    assert.doesNotMatch(broker + protocol, /CefMigrationReviewContextWire|ReceiveContextAsync/);
});

test('standalone migration reviewer shows exact text and requires explicit bounded confirmation', async () => {
    const root = 'apps/tools/Veil.MigrationReviewer/';
    const project = await readFile(root + 'Veil.MigrationReviewer.csproj', 'utf8');
    const program = await readFile(root + 'Program.cs', 'utf8');
    const dialog = await readFile(root + 'ReviewerDialog.cs', 'utf8');
    const display = await readFile(root + 'ReviewText.cs', 'utf8');
    const manifest = await readFile(root + 'reviewer.manifest', 'utf8');
    const client = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewClient.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const workflow = await readFile('.github/workflows/veil-checks.yml', 'utf8');
    assert.match(project, /<OutputType>WinExe<\/OutputType>[\s\S]*?<UseWindowsForms>true<\/UseWindowsForms>[\s\S]*?<PlatformTarget>x64<\/PlatformTarget>/);
    assert.match(manifest, /requestedExecutionLevel level="asInvoker" uiAccess="false"/);
    assert.match(program, /args is not \["--review-migration"\][\s\S]*?InstalledReviewerPath[\s\S]*?return 2;/);
    assert.match(program, /!new WindowsPrincipal\(identity\).IsInRole\(WindowsBuiltInRole.Administrator\)[\s\S]*?!Environment.UserInteractive[\s\S]*?token.Token.IntegrityRid != 0x3000/);
    assert.match(program, /using var exePin = Open\(path\);\s*using var appPin = Open\(app\);\s*using var brokerPin = Open\(library\);[\s\S]*?RequireSame\(token,[\s\S]*?Require\(exePin, path\);[\s\S]*?Require\(brokerPin, library\);/);
    assert.match(program, /new CefMigrationReviewClient\(\).ReceiveInstalledAsync\(Current,\s*ReviewerDialog.Confirm, deadline.Token\)/);
    assert.match(client, /material => review\(material, token\), token/);
    assert.match(dialog, /AddTab\(0, "Identity \/ summary"[\s\S]*?AddTab\(1, "Existing destination"[\s\S]*?AddTab\(2, "Source to append"[\s\S]*?AddTab\(3, "Resulting destination"/);
    assert.match(dialog, /ReadOnly = true,[\s\S]*?WordWrap = false,[\s\S]*?text.Text, content, StringComparison.Ordinal/);
    assert.match(dialog, /Enabled = false[\s\S]*?approve.Click \+= [\s\S]*?cancellation.IsCancellationRequested \|\| !confirmations.All\(check => check.Checked\)[\s\S]*?approved = true/);
    assert.match(dialog, /Checked = false[\s\S]*?confirmations.All\(item => item is not null && item.Checked\)/);
    assert.match(dialog, /timer.Tick[\s\S]*?approved = false;[\s\S]*?DialogResult.Cancel[\s\S]*?dialog.ShowDialog\(\) == DialogResult.OK && dialog.approved && !cancellation.IsCancellationRequested/);
    assert.match(display, /UnicodeCategory.Control or UnicodeCategory.Format[\s\S]*?UnicodeCategory.LineSeparator[\s\S]*?result.Append\("\\\\u\{"/);
    assert.match(display, /Title: \{Literal\(entry.Title\)\}[\s\S]*?URL: \{Literal\(entry.Url\)\}[\s\S]*?Visited: \{entry.Visited.ToString\("O"[\s\S]*?Folder: \{entry.FolderId/);
    assert.doesNotMatch(program + dialog, /Process.Start\(|File.Write|Registry\.|AcceptButton\s*=|CngKey.Create\(|Navigate\(/);
    assert.doesNotMatch(broker + protocol, /ReviewerDialog|Veil.MigrationReviewer.csproj/);
    assert.match(workflow, /Compile independent migration reviewer and verify refusal outside install[\s\S]*?Veil.MigrationReviewer.csproj[\s\S]*?--review-migration --owner 101[\s\S]*?child.ExitCode -ne 2/);
});

test('independent reviewer launch scope retains actual process and cancels on custody loss', async () => {
    const lifetime = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewerLifetime.cs', 'utf8');
    const launch = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewerLaunchScope.cs', 'utf8');
    const token = await readFile('apps/broker/Veil.VolumeBroker/CefProcessTokenObserver.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(token, /ObserveReviewAdministratorPrimary\([\s\S]*?ObserveRuntimeToken\(process, expected\)[\s\S]*?OpenQueryToken\(process\)[\s\S]*?ReadTokenSnapshot\(primary, expected, false\)[\s\S]*?HasAdministratorGroup\(primary, enabledBuiltinOnly: true\)[\s\S]*?RequireSame\(before, observed\)[\s\S]*?var after = ReadTokenSnapshot\(primary, expected, false\);[\s\S]*?RequireSame\(before, new\(after.Token, after.AuthenticationId, after.TokenId, after.ModifiedId\)\)[\s\S]*?RequireSame\(before, ObserveRuntimeToken\(process, expected\)\)/);
    assert.match(lifetime, /AcquireInstalled\([\s\S]*?CefMigrationApprovalLease.RequireService\(\);[\s\S]*?Acquire\(launched, owner, generation, ownerCurrent, installed: true\)/);
    assert.match(lifetime, /var reviewer = Native.ObserveProcess\(launched\);[\s\S]*?reviewer.ProcessId == owner.ProcessId[\s\S]*?Native.OpenForWait\(reviewer, launched\)[\s\S]*?Native.SameLiveProcess\(launched, retained\)/);
    assert.match(lifetime, /InstalledReviewerPath[\s\S]*?ObserveReviewAdministratorPrimary\(retained, reviewer\)[\s\S]*?CefRecoveryAdministratorPolicy.Require\(administrator, owner\)[\s\S]*?administrator.TokenId != token.TokenId/);
    assert.match(lifetime, /Current\(ClientIdentity expectedOwner, Guid expectedGeneration\)[\s\S]*?lock \(gate\)[\s\S]*?owner != expectedOwner \|\| generation != expectedGeneration[\s\S]*?Native.ObserveProcess\(process\) != reviewer[\s\S]*?RequireSame\(token,[\s\S]*?CefRecoveryAdministratorPolicy.RequireSame\(administrator,[\s\S]*?retired = true; return false;/);
    assert.match(lifetime, /WatchAsync\([\s\S]*?!Current\(owner, generation\)[\s\S]*?operation.Cancel\(\);[\s\S]*?Task.Delay\(100, stop\)/);
    assert.match(lifetime, /Dispose\(\)[\s\S]*?lock \(gate\)[\s\S]*?retired = disposed = true;\s*process.Dispose\(\)/);
    assert.match(launch, /lock \(gate\)[\s\S]*?if \(attempted\) return null;[\s\S]*?attempted = running = true;[\s\S]*?owned = package.ToArray\(\)[\s\S]*?RunCoreAsync\(owner, generation, owned,[\s\S]*?CefMigrationApprovalLease.RequireService\(\)[\s\S]*?CefMigrationReviewExport.Read\(owned, owner, generation,[\s\S]*?ReviewerFiles.Open\(\)[\s\S]*?CreateReviewInstalled\(\)/);
    assert.match(launch, /connection.CancelAfter\(TimeSpan.FromSeconds\(15\)\)[\s\S]*?if \(!BoundOwner\(\)\) return null;[\s\S]*?authority.CreateSuspendedReviewer\(custody, BoundOwner, connection.Token\)/);
    assert.match(launch, /AcquireInstalled\(launched!, owner, generation, BoundOwner\)[\s\S]*?lifetime.WatchAsync\(operation, stop.Token\)[\s\S]*?child.ResumeRetainedRoot\(launched!\)[\s\S]*?WaitForConnectionAsync\(connection.Token\)[\s\S]*?OpenInstalledAsync\(pipe, lifetime.ProcessHandle,\s*lifetime.Reviewer, owner, generation, Current, operation.Token\)[\s\S]*?peer.SendInstalledAsync\(owner, generation, owned, operation.Token\)[\s\S]*?if \(signed is null \|\| !Current\(\) \|\| !BoundOwner\(\)\) return null;/);
    assert.match(launch, /finally\s*\{\s*if \(owned is not null\) CryptographicOperations.ZeroMemory\(owned\);[\s\S]*?drained = Drain\(\);[\s\S]*?running = false;[\s\S]*?finally\s*\{\s*stop.Cancel\(\);\s*await watcher.ConfigureAwait\(false\);\s*\}/);
    assert.match(launch, /"Veil.MigrationReviewer.exe", "Veil.MigrationReviewer.dll",[\s\S]*?"Veil.VolumeBroker.dll", "Veil.MigrationReviewer.deps.json", "Veil.MigrationReviewer.runtimeconfig.json"[\s\S]*?AdminOnlyFile.RequireProtectedExecutable\(path\)[\s\S]*?FileMode.Open, FileAccess.Read, FileShare.Read[\s\S]*?Native.RequireCanonicalSingleLinkImage/);
    assert.doesNotMatch(lifetime + launch, /Process.Start\(|CreateProcessAsUser|LogonUser|TerminateProcess|File.Write|PublishInstalled/);
    assert.doesNotMatch(broker + protocol, /CefMigrationReviewerLifetime/);
    assert.doesNotMatch(protocol, /RunSessionInstalledAsync/);
});

test('reviewer administrator group check uses query-only token and rejects disabled or deny-only SID', async () => {
    const observer = await readFile('apps/broker/Veil.VolumeBroker/CefProcessTokenObserver.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefMigrationReviewerLifetimeTests.cs', 'utf8');
    const start = observer.indexOf('internal static CefRecoveryAdministratorObservation ObserveRecoveryAdministrator(');
    const end = observer.indexOf('internal sealed class ReviewAdministratorLaunchLease', start);
    assert.ok(start >= 0 && end > start);
    const primary = observer.slice(start, end);
    assert.equal([...primary.matchAll(/using var primary = OpenQueryToken\(process\);/g)].length, 2);
    assert.equal([...primary.matchAll(/HasAdministratorGroup\(primary, enabledBuiltinOnly: true\)/g)].length, 2);
    assert.doesNotMatch(primary, /new WindowsIdentity\(primary.DangerousGetHandle\(\)\)|DuplicateTokenEx|OpenQueryToken\(process,/);
    assert.match(primary, /pipe.RunAsClient[\s\S]*?IsInRole\(WindowsBuiltInRole.Administrator\)/);
    assert.match(observer, /ReadVariable\(token, 2\); \/\/ TokenGroups[\s\S]*?count > 4096[\s\S]*?count \* entrySize > length[\s\S]*?attributes = unchecked\(\(uint\)Marshal.ReadInt32\(buffer, entry \+ IntPtr.Size\)\)[\s\S]*?if \(enabledBuiltinOnly\)[\s\S]*?IsEnabledBuiltinAdministrator\(value, attributes\)/);
    assert.match(observer, /IsEnabledBuiltinAdministrator\(string sid, uint attributes\) =>\s*sid == "S-1-5-32-544" && \(attributes & 0x00000004u\) != 0 &&\s*\(attributes & 0x00000010u\) == 0/);
    assert.match(observer, /OpenQueryToken\(SafeProcessHandle process, uint access = 8\)/);
    assert.match(fixture, /"S-1-5-32-544", 0x14, false[\s\S]*?primary.EnabledAdministrator == expectedAdministrator/);
});

test('independent reviewer administrator token is bound to authorized source and created logon', async () => {
    const observer = await readFile('apps/broker/Veil.VolumeBroker/CefProcessTokenObserver.cs', 'utf8');
    const policy = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewerAuthorityPolicy.cs', 'utf8');
    const launch = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewerLaunchScope.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const start = observer.indexOf('internal sealed class ReviewAdministratorLaunchLease');
    const end = observer.indexOf('internal static void RequireMigrationPipeToken', start);
    assert.ok(start >= 0 && end > start);
    const lease = observer.slice(start, end);
    assert.match(lease, /AcquireInstalled\([\s\S]*?CefMigrationApprovalLease.RequireService\(\);[\s\S]*?Acquire\(authorizedSource, owner, generation, authorized\)/);
    assert.match(lease, /generation == Guid.Empty \|\| !authorized\(\)[\s\S]*?Native.ObserveProcess\(authorizedSource\)[\s\S]*?ObserveReviewAdministratorPrimary\(authorizedSource, identity\)[\s\S]*?CefRecoveryAdministratorPolicy.Require\(original, owner\)[\s\S]*?Native.OpenForWait\(identity, authorizedSource\)/);
    assert.match(lease, /Native.SameLiveProcess\(authorizedSource, retained\)[\s\S]*?OpenQueryToken\(retained, 0x0008 \| 0x0002\)[\s\S]*?before.TokenId != original.TokenId[\s\S]*?HasAdministratorGroup\(primary, enabledBuiltinOnly: true\)[\s\S]*?DuplicateTokenEx\(primary, 0x000B, IntPtr.Zero, 2, 1, out var created\)/);
    assert.match(lease, /copied.Token != before.Token \|\| copied.AuthenticationId != before.AuthenticationId[\s\S]*?copied.TokenId == before.TokenId[\s\S]*?HasAdministratorGroup\(copy, enabledBuiltinOnly: true\)[\s\S]*?copied != ReadTokenSnapshot\(copy, identity, false\)/);
    assert.match(lease, /Current\(ClientIdentity expectedOwner, Guid expectedGeneration\)[\s\S]*?owner != expectedOwner \|\| generation != expectedGeneration \|\| !authorized\(\)[\s\S]*?RequireSame\(original,[\s\S]*?copied != ReadTokenSnapshot\(duplicate, original.Identity, false\)[\s\S]*?retired = true; return false;/);
    assert.match(lease, /CreateSuspendedReviewer\([\s\S]*?if \(attempted\)[\s\S]*?attempted = true;[\s\S]*?!Current\(owner, generation\) \|\| !filesCurrent\(\)[\s\S]*?CreateRetainedReviewerRoot\(duplicate, custody, completion\);[\s\S]*?custody.VerifyRetainedRoot\(child =>[\s\S]*?CefMigrationReviewerAuthorityPolicy.RequireCreated\(original,[\s\S]*?ObserveReviewAdministratorPrimary\(child, actual\), owner, CefMigrationReviewPeerLease.InstalledReviewerPath\)/);
    assert.match(policy, /Require\(source, owner\);[\s\S]*?Require\(created, owner\);[\s\S]*?source.Identity.ProcessId == created.Identity.ProcessId[\s\S]*?created.AuthenticationId != source.AuthenticationId[\s\S]*?created.Identity.UserSid, source.Identity.UserSid[\s\S]*?created.ElevationType != source.ElevationType[\s\S]*?created.Identity.ImagePath, fixedImage/);
    assert.match(launch, /administratorAuthorized\(\) && OwnerCurrent\(\)[\s\S]*?ReviewAdministratorLaunchLease.AcquireInstalled\(\s*authorizedAdministrator, owner, generation, Authorized\)[\s\S]*?ReviewerFiles.Open\(\)[\s\S]*?authority.CreateSuspendedReviewer/);
    assert.match(launch, /bool BoundOwner\(\)[\s\S]*?!authority.Current\(owner, generation\)[\s\S]*?files.RequireCurrent\(\);[\s\S]*?authority.Current\(owner, generation\) && OwnerCurrent\(\)/);
    assert.match(lease, /retired = disposed = true;\s*duplicate.Dispose\(\);\s*source.Dispose\(\)/);
    assert.doesNotMatch(lease, /LogonUser|TokenLinkedToken|AdjustTokenPrivileges|Process.Start\(|CreateProcessAsUser/);
    assert.doesNotMatch(broker + protocol, /ReviewAdministratorLaunchLease|CefMigrationReviewerAuthorityPolicy/);
});

test('fixed reviewer creation retains native escrow and requires verified completion and drain', async () => {
    const process = await readFile('apps/desktop/Engine/CefContainedProcess.cs', 'utf8');
    const launch = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewerLaunchScope.cs', 'utf8');
    const observer = await readFile('apps/broker/Veil.VolumeBroker/CefProcessTokenObserver.cs', 'utf8');
    const client = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewClient.cs', 'utf8');
    const completion = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewCompletion.cs', 'utf8');
    const fixture = await readFile('tests/security/CefContainmentCheck/Program.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(process, /#if VEIL_CEF_BROKER[\s\S]*?CreateRetainedReviewerRoot\(SafeAccessTokenHandle token, CreationCustody custody, bool completion = false\)[\s\S]*?token.IsInvalid \|\| token.IsClosed[\s\S]*?"VEIL", "Tools", "Veil.MigrationReviewer.exe"[\s\S]*?\["SystemRoot"\] = windows, \["WINDIR"\] = windows[\s\S]*?CreateSuspendedCore\(image, environment, null, token, custody, reviewer: true, completionReviewer: completion\)/);
    assert.match(process, /if \(reviewer\) command.Append\(completionReviewer \? " --complete-migration" : " --review-migration"\);[\s\S]*?if \(reviewer && userToken is not null\)[\s\S]*?Marshal.StringToHGlobalUni\(@"winsta0\\default"\)[\s\S]*?startup.Startup.Desktop = desktop;[\s\S]*?CreateProcessAsUserW\(userToken, image, command, IntPtr.Zero, IntPtr.Zero, false, flags,/);
    assert.match(process, /if \(retainedPeerJobs.Length == 0\) return WaitForNaturalJobExit\(remaining\);\s*return WaitForRetainedCreationExit\(remaining\);/);
    assert.match(observer, /CreateSuspendedReviewer\([\s\S]*?CreateRetainedReviewerRoot\(duplicate, custody, completion\);[\s\S]*?custody.VerifyRetainedRoot\(child =>[\s\S]*?RequireCreated\(original,[\s\S]*?if \(!Current\(owner, generation\) \|\| !filesCurrent\(\)\)/);
    assert.match(launch, /private readonly CefContainedProcess.CreationCustody custody = new\(\);[\s\S]*?CleanupPending[\s\S]*?custody.HasRetainedProcess/);
    assert.match(launch, /TryDrainAfterRun\(\)[\s\S]*?if \(running\) return false;[\s\S]*?child.TerminateAndDrain\(5000\);\s*child.Dispose\(\);\s*child = null;[\s\S]*?custody.TryDrainAndRelease\(5000\)[\s\S]*?return false;[\s\S]*?files\?\.Dispose\(\)/);
    assert.match(launch, /return drained && !cancellation.IsCancellationRequested \? signed : null;/);
    assert.match(launch, /files = ReviewerFiles.Open\(\);[\s\S]*?CreateReviewInstalled\(\)[\s\S]*?CreateSuspendedReviewer\(custody, BoundOwner, connection.Token\)[\s\S]*?custody.VerifyRetainedRoot\(root =>[\s\S]*?Native.OpenForWait\(actual, root\)[\s\S]*?Native.SameLiveProcess\(root, launched\)[\s\S]*?child = custody.TakeVerified\(\)[\s\S]*?AcquireInstalled\(launched!, owner, generation, BoundOwner\)[\s\S]*?child.ResumeRetainedRoot\(launched!\)/);
    assert.match(launch, /if \(signed is null \|\| !Current\(\) \|\| !BoundOwner\(\)\) return null;[\s\S]*?CefMigrationReviewCompletion.WriteAsync\(CefMigrationPipeChannel.Open\(pipe\),\s*BoundOwner, completion.Token\)[\s\S]*?if \(!child.WaitForNaturalJobExit\(5000\) \|\| child.ReadExitCode\(\) != 0 \|\| !BoundOwner\(\)\)\s*return null;\s*return signed;/);
    assert.match(client, /if \(!await new CefMigrationReviewExchange\(\).ReceiveAsync[\s\S]*?return false;[\s\S]*?completion.CancelAfter\(TimeSpan.FromSeconds\(5\)\);[\s\S]*?CefMigrationReviewCompletion.ReadAsync\(channel, Current,/);
    assert.match(completion, /"VEILMRD1"u8[\s\S]*?channel.WriteAsync\(Record.ToArray\(\), cancellation\)[\s\S]*?cancellation.ThrowIfCancellationRequested\(\);[\s\S]*?new byte\[9\][\s\S]*?channel.IsMessageComplete[\s\S]*?used == 8 && frame.AsSpan\(0, used\).SequenceEqual\(Record\) && current\(\)/);
    assert.match(fixture, /CreateRetainedReviewerFixture\(image, reviewEnvironment, reviewCustody,[\s\S]*?reviewCustody.VerifyRetainedRoot[\s\S]*?reviewCustody.TryDrainAndRelease\(5000\)[\s\S]*?reviewCustody.TakeVerified\(\)[\s\S]*?reviewer.ResumeRetainedRoot\(retained!\)[\s\S]*?reviewer.WaitForNaturalJobExit\(5000\)[\s\S]*?reviewer.TerminateAndDrain\(5000\)/);
    assert.doesNotMatch(launch, /launchAuthorizedReviewer|Func<SafeAccessTokenHandle|Process.Start\(|LogonUser|PublishInstalled/);
    assert.doesNotMatch(broker + protocol, /CreateRetainedReviewerRoot|CreateSuspendedReviewer|CefMigrationReviewCompletion/);
    assert.doesNotMatch(protocol, /RunSessionInstalledAsync/);
});

test('installed review scope has exclusive process-wide custody and verified release', async () => {
    const slot = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewSessionSlot.cs', 'utf8');
    const launch = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewerLaunchScope.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(slot, /if \(retained is not null\) return null;[\s\S]*?retained = candidate;[\s\S]*?active = ticket;/);
    assert.match(slot, /if \(active is not null\) return false;[\s\S]*?active = ticket = new Ticket\(retained\)/);
    assert.match(slot, /if \(!ReferenceEquals\(active, ticket\) \|\| active is null\) return false;\s*if \(drained\) retained = null;\s*active = null;/);
    assert.match(launch, /private static readonly CefMigrationReviewSessionSlot<CefMigrationReviewerLaunchScope> sessions = new\(\);/);
    assert.match(launch, /private CefMigrationReviewerLaunchScope\(\) \{ \}/);
    assert.match(launch, /private async Task<CefMigrationReviewSignature\?> RunInstalledAsync/);
    assert.match(launch, /sessions.TryStartUnderGateAsync\(serial, scope, admissionCurrent, cancellation\).ConfigureAwait\(false\);[\s\S]*?if \(ticket is null\) return null;[\s\S]*?await scope.RunInstalledAsync[\s\S]*?drained = !scope.CleanupPending;[\s\S]*?finally[\s\S]*?sessions.CompleteRun\(ticket, drained\)/);
    assert.match(launch, /TryDrainPendingInstalled\(\)[\s\S]*?RequireService\(\);[\s\S]*?sessions.TryStartDrain\(out var ticket\)[\s\S]*?ticket.Scope.TryDrainAfterRun\(\) && !ticket.Scope.CleanupPending;[\s\S]*?finally \{ sessions.Complete\(ticket, drained\); \}/);
    assert.doesNotMatch(protocol, /RunSessionInstalledAsync/);
});

test('broker review revocation and drain are wired without activating review IPC', async () => {
    const slot = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewSessionSlot.cs', 'utf8');
    const launch = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewerLaunchScope.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(slot, /internal void Revoke\(\)[\s\S]*?if \(retained is not null\) revoked = true;/);
    assert.match(slot, /CompleteRun\(Ticket ticket, bool drained\)[\s\S]*?lock \(gate\)[\s\S]*?return Complete\(ticket, drained\) && drained && current;/);
    assert.match(launch, /bool Current\(\) => sessions.Current\(ticket\) && ownerCurrent\(\) && sessions.Current\(ticket\);/);
    assert.match(launch, /accepted = sessions.CompleteRun\(ticket, drained\) && current;[\s\S]*?return accepted && !cancellation.IsCancellationRequested \? signature : null;/);
    assert.match(broker, /private void ClearAuthenticatedOwner\(\)[\s\S]*?RevokeSessionInstalled\(\);[\s\S]*?authenticatedGeneration\?\.Revoke\(\)/);
    assert.match(broker, /private void RetryUnresolvedCefStops\(\)\s*\{\s*RetryReviewSession\(\);/);
    assert.equal((broker.match(/if \(CefMigrationReviewerLaunchScope\.SessionOccupied &&\s*request\.Command is BrokerCommand\.Lock or BrokerCommand\.Detach or BrokerCommand\.Unlock or BrokerCommand\.StageCefChild/g) ?? []).length, 2);
    assert.match(broker, /SessionOccupied\)\s*throw new InvalidOperationException\("CEF reviewer lifetime remains unconfirmed; service cleanup refused\."\);[\s\S]*?backend\.Lock\(\)/);
    assert.match(broker, /SessionOccupied\)\s*throw new InvalidOperationException\("CEF reviewer lifetime remains unconfirmed; crash relock deferred\."\)/);
    assert.match(broker, /completedPreflight is null &&\s*!CefMigrationReviewerLaunchScope\.SessionOccupied,/);
    assert.doesNotMatch(protocol, /CefMigrationReviewerLaunchScope|RunSessionInstalledAsync|TryDrainPendingInstalled/);
    assert.equal((broker.match(/RunSessionInstalledAsync\(/g) ?? []).length, 1);
});


test('review admission and final acceptance share broker serialization without holding it through review', async () => {
    const slot = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewSessionSlot.cs', 'utf8');
    const launch = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewerLaunchScope.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(slot, /TryStartUnderGateAsync\([\s\S]*?await serial.WaitAsync\(cancellation\)[\s\S]*?Occupied \|\| !current\(\)[\s\S]*?return TryStart\(candidate\);[\s\S]*?finally \{ serial.Release\(\); \}/);
    assert.match(launch, /await sessions.TryStartUnderGateAsync\(serial, scope, admissionCurrent, cancellation\)[\s\S]*?await scope.RunInstalledAsync[\s\S]*?finally[\s\S]*?await serial.WaitAsync\(\)[\s\S]*?finalCurrent\(\)[\s\S]*?sessions.CompleteRun\(ticket, drained\) && current;[\s\S]*?if \(!drained\) cleanupPending\(\);[\s\S]*?finally \{ serial.Release\(\); \}/);
    assert.match(broker, /private async Task<CefMigrationReviewSignature\?> RunRegisteredMigrationReviewAsync\([\s\S]*?ReferenceEquals\(unlockOwner, expectedGeneration\) && CandidateAuthorityCurrent\(expectedGeneration\)[\s\S]*?authenticatedOwner == expectedOwner/);
    assert.match(broker, /retained = Native.OpenForWait\(expectedOwner, ownerHandle\);[\s\S]*?RunSessionInstalledAsync\(serial, expectedOwner,[\s\S]*?UnderGateCurrent\(\) && RetainedCurrent\(\), EnsureCefStopRetry,[\s\S]*?finally \{ retained\?\.Dispose\(\); \}/);
    assert.equal((broker.match(/RunRegisteredMigrationReviewAsync\(/g) ?? []).length, 2);
    assert.doesNotMatch(protocol, /RunRegisteredMigrationReviewAsync|TryStartUnderGateAsync/);
});

test('reviewed migration publication reopens exact joint custody and preserves uncertain outcome', async () => {
    const review = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewPublication.cs', 'utf8');
    const registered = await readFile('apps/broker/Veil.VolumeBroker/CefRegisteredProfileLease.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(review, /Interlocked.Exchange\(ref attempted, 1\)/);
    assert.match(review, /owned = candidate.ToArray\(\);\s*review = package.ToArray\(\);[\s\S]*?CefMigrationReviewExport.Read\(review, owner, generation, DateTimeOffset.UtcNow\)/);
    assert.match(review, /request.CopyRecord\(\).AsSpan\(\).SequenceEqual\(material.Request.CopyRecord\(\)\)[\s\S]*?request.MatchesPayload\(owned\)[\s\S]*?exactProof.Approval.AsSpan\(\).SequenceEqual\(material.Approval.CopyRecord\(\)\)/);
    assert.match(review, /observeFresh\(observe =>[\s\S]*?Matches\(material, observe\(\)\)[\s\S]*?bool Exact\(\)[\s\S]*?_ = observe\(\);[\s\S]*?material.Approval.Matches/);
    assert.match(review, /receipt = uncertain;\s*receipt = publish\(issuer, owned, exactProof, Exact\);/);
    assert.match(review, /if \(result != receipt\) return invoked \? uncertain : refused;[\s\S]*?return receipt == refused \? refused : uncertain;/);
    assert.match(review, /Same\(reviewed.Baseline, baseline.Binding.Snapshot\)[\s\S]*?Same\(new\(0, reviewed.Source\), new\(0, fresh.Source\)\)/);
    assert.match(review, /ZeroMemory\(owned\)[\s\S]*?ZeroMemory\(review\)/);
    assert.match(registered, /PublishReviewedMigration\([\s\S]*?CefMigrationApprovalLease.RequireService\(\);[\s\S]*?token.VerifiedMigrationOwner\(\)[\s\S]*?new CefMigrationReviewPublication\(\).Run[\s\S]*?inspect => WithMigrationObservations\(token, Current, inspect\)[\s\S]*?new CefMigrationApprovalPublisher\(\).PublishInstalled\(/);
    assert.doesNotMatch(review, /File\.|Registry\.|await |Task.Run\(/);
    assert.doesNotMatch(protocol, /PublishReviewedMigration|CefMigrationReviewPublication/);
    assert.doesNotMatch(broker, /CefMigrationReviewPublication/);
});

test('dormant broker orchestration binds export, review and publication to one unlock', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const flow = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewOrchestration.cs', 'utf8');
    const start = broker.indexOf('private async Task<CefMigrationApprovalPublicationResult> ReviewAndPublishRegisteredMigrationAsync(');
    const end = broker.indexOf('private async Task<CefMigrationReviewSignature?> RunRegisteredMigrationReviewAsync(', start);
    assert.ok(start >= 0 && end > start);
    const route = broker.slice(start, end);
    assert.match(route, /ReferenceEquals\(authenticatedGeneration, authority\)[\s\S]*?authority.MigrationApprovalGeneration == reviewGeneration/);
    assert.match(route, /bool Export\([\s\S]*?using var token = CefProcessTokenObserver.LaunchTokenLease.Acquire[\s\S]*?profile.ExportMigrationReview\([\s\S]*?retainPackage\(package\);[\s\S]*?RunRegisteredMigrationReviewAsync\(/);
    assert.match(route, /!Current\(\) \|\| !AdministratorAuthorized\(\) \|\| !Current\(\)[\s\S]*?using var token = CefProcessTokenObserver.LaunchTokenLease.Acquire[\s\S]*?using var profile = CefRegisteredProfileLease.OpenInstalled[\s\S]*?publicationStarted\(\);\s*return profile.PublishReviewedMigration\(/);
    assert.match(route, /migrationReview.RunAsync\(serial, claim!\.Candidate, Export, Current, Review, Publish, cancellation\)/);
    assert.match(flow, /owned = candidate.ToArray\(\)[\s\S]*?await serial.WaitAsync\(cancellation\)[\s\S]*?BlocksMigration[\s\S]*?Active = reserved = true;[\s\S]*?export\(owned,[\s\S]*?finally \{ serial.Release\(\); \}[\s\S]*?await review\(package!, cancellation\)/);
    assert.match(flow, /if \(proof is null\) return refused;[\s\S]*?await serial.WaitAsync\(cancellation\)[\s\S]*?cancellation.IsCancellationRequested \|\| !current\(\)[\s\S]*?publish\(owned, package!, proof,[\s\S]*?receipt = uncertain;/);
    assert.match(flow, /if \(receipt != refused\) receipt = uncertain;[\s\S]*?if \(receipt == uncertain\) PublicationUncertain = true;/);
    assert.match(flow, /ZeroMemory\(owned\)[\s\S]*?ZeroMemory\(package\)[\s\S]*?if \(reserved\)[\s\S]*?await serial.WaitAsync\(\)[\s\S]*?Active = false;/);
    assert.match(flow, /BlocksMigration => Active \|\| PublicationUncertain;/);
    assert.match(broker, /migration is null \|\| \(!migrationReview\.BlocksMigration && !migrationProposal\.ClaimOccupied &&\s*peerCurrent!\(\)/);
    assert.equal((broker.match(/ReviewAndPublishRegisteredMigrationAsync\(/g) ?? []).length, 2);
    assert.doesNotMatch(protocol, /ReviewAndPublishRegisteredMigrationAsync|CefMigrationReviewOrchestration/);
    assert.doesNotMatch(flow, /File\.|Registry\.|LaunchTokenLease|DuplicateTokenEx|Process.Start/);
});


test('migration administrator connection binds exact proposal and live retained peer without starting transport', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const admission = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationAdministratorAdmission.cs', 'utf8');
    const connection = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationAdministratorConnection.cs', 'utf8');
    assert.match(admission, /Size = 8 \+ CefMigrationWireRequest.Size;[\s\S]*?VEILMRA1[\s\S]*?CefMigrationWireRequest.Parse\(frame\[8\.\.\]\)/);
    assert.match(admission, /if \(attempted \|\| retired\) return false;\s*attempted = true;[\s\S]*?return Current\(/);
    assert.match(admission, /ReferenceEquals\(generation, expectedGeneration\)[\s\S]*?owner != expectedOwner[\s\S]*?approvalGeneration != expectedApprovalGeneration[\s\S]*?request.CopyRecord\(\).AsSpan\(\).SequenceEqual\(expectedRequest.CopyRecord\(\)\)[\s\S]*?CefRecoveryAdministratorPolicy.RequireSame\(administrator, observe\(\), owner\)/);
    assert.match(connection, /OpenInstalled\([\s\S]*?CefMigrationApprovalLease.RequireService\(\);[\s\S]*?pipe.IsMessageComplete[\s\S]*?CefMigrationAdministratorRequest.Parse\(frame\)[\s\S]*?Native.Identify\(pipe\)[\s\S]*?ObserveRecoveryAdministrator\(pipe, process, identity\)/);
    assert.match(connection, /private CefRecoveryAdministratorObservation Observe\(\)[\s\S]*?Native.MatchesPipeClient\(pipe, process, identity\)[\s\S]*?ObserveReviewAdministratorPrimary\(process, identity\)[\s\S]*?Native.MatchesPipeClient\(pipe, process, identity\)/);
    assert.match(connection, /Interlocked.Exchange\(ref reviewStarted, 1\)[\s\S]*?if \(!Authorized\(\)\) return null;[\s\S]*?await run\(process, Authorized\)[\s\S]*?return Authorized\(\) \? proof : null;/);
    assert.match(broker, /ReviewAndPublishRegisteredMigrationAsync\([\s\S]*?CefMigrationAdministratorConnection administrator,[\s\S]*?administrator.Current\(expectedGeneration, owner, reviewGeneration, request\)[\s\S]*?administrator.RunReviewAsync\(expectedGeneration, owner!, reviewGeneration, request,[\s\S]*?administrator.Begin\(expectedGeneration, capturedOwner, reviewGeneration, request\)[\s\S]*?try \{ if \(bound\) administrator.Retire\(\); \}/);
    assert.doesNotMatch(connection, /CreateNamedPipe|CreateReviewInstalled|WaitForConnection|Process.Start|DuplicateTokenEx|RunAsClient/);
    assert.doesNotMatch(protocol, /CefMigrationAdministratorConnection|CefMigrationAdministratorAdmission|CefMigrationAdministratorRequest/);
    assert.equal((broker.match(/CefMigrationAdministratorConnection\.OpenInstalled\(/g) ?? []).length, 1);
});


test('administrator request has a separate dormant endpoint and exact publication receipt', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const transport = await readFile('apps/broker/Veil.VolumeBroker/CefRecoveryMaintenanceTransport.cs', 'utf8');
    const client = await readFile('apps/broker/Veil.VolumeBroker/CefRecoveryMaintenanceClient.cs', 'utf8');
    const wire = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationAdministratorTransport.cs', 'utf8');
    const receipt = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationAdministratorReceipt.cs', 'utf8');
    assert.match(transport, /AdministratorPipeName = "VEIL.VolumeBroker.LibraryMigrationAdministrator.v1"/);
    assert.match(transport, /CreateAdministratorInstalled\(\)[\s\S]*?!identity.IsSystem[\s\S]*?return Create\(AdministratorPipeName, Descriptor\)/);
    assert.match(client, /ConnectAdministratorInstalled\(\) =>\s*Connect\(CefRecoveryMaintenanceTransport.AdministratorPipeName\)/);
    assert.match(wire, /new byte\[CefMigrationAdministratorRequest.Size \+ 1\][\s\S]*?count != CefMigrationAdministratorRequest.Size \|\| !pipe.IsMessageComplete[\s\S]*?CefMigrationAdministratorRequest.Parse\(exact\)/);
    assert.match(wire, /ConnectAdministratorInstalled\(\)[\s\S]*?CefRecoveryMaintenanceServerLease.Open\(pipe\)[\s\S]*?ExchangeAsync\(pipe, request, server.RequireCurrent, cancellation\)/);
    assert.match(wire, /requireServer\(\);\s*timeout.Token.ThrowIfCancellationRequested\(\);\s*attempted = true;[\s\S]*?pipe.WriteAsync[\s\S]*?CefMigrationAdministratorReceipt.Parse\(request, buffer.AsSpan\(0, count\)\);\s*requireServer\(\)/);
    assert.match(wire, /OutcomeUncertain => RequestAttempted &&[\s\S]*?Receipt is null \|\| Receipt == CefMigrationApprovalPublicationResult.PublicationUncertain/);
    assert.match(receipt, /VEILMAR1[\s\S]*?request.Digest\(\).CopyTo\(frame, 8\)[\s\S]*?FixedTimeEquals\(frame.Slice\(8, 32\), request.Digest\(\)\)/);
    assert.doesNotMatch(protocol, /CreateAdministratorInstalled|CefMigrationAdministratorTransport|ConnectAdministratorInstalled/);
    assert.doesNotMatch(broker, /ConnectAdministratorInstalled/);
    assert.doesNotMatch(wire, /WaitForConnectionAsync|WaitNamedPipe|ReviewAndPublishRegisteredMigrationAsync|CommitRegisteredMigrationAsync/);
});


test('pending owner proposal is memory-only exact and one-shot under broker gate', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const slot = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationPendingProposal.cs', 'utf8');
    assert.match(slot, /GetElapsedTime\(item.Timestamp\) >= Lifetime[\s\S]*?ZeroMemory\(item.Candidate\)/);
    assert.match(slot, /pending is not null \|\| active is not null[\s\S]*?owned = candidate.ToArray\(\)[\s\S]*?request.MatchesPayload\(owned\)[\s\S]*?validate\(owned\)[\s\S]*?pending = new\(/);
    assert.match(slot, /ReferenceEquals\(item.Generation, generation\)[\s\S]*?item.Owner == owner[\s\S]*?item.ApprovalGeneration == approvalGeneration[\s\S]*?SequenceEqual\(request.CopyRecord\(\)\)[\s\S]*?request.MatchesPayload\(item.Candidate\)/);
    assert.match(slot, /active = pending;\s*pending = null;[\s\S]*?ReferenceEquals\(active, claim\) && !revoked/);
    assert.match(slot, /Complete\(Claim claim\)[\s\S]*?!ReferenceEquals\(active, claim\)[\s\S]*?ZeroMemory\(claim.Candidate\)[\s\S]*?active = null;/);
    assert.match(slot, /Revoke\(\)[\s\S]*?ZeroMemory\(item.Candidate\)[\s\S]*?if \(active is not null\) revoked = true;/);
    assert.match(broker, /StageRegisteredMigrationProposalAsync\([\s\S]*?await serial.WaitAsync\(cancellation\)[\s\S]*?CandidateAuthorityCurrent\(expectedGeneration\)[\s\S]*?peerCurrent\(\)[\s\S]*?migrationProposal.TryStage\([\s\S]*?CefLibraryMigrationPayload.TryDecode\(bytes, Veil.Shared.CefMigrationUrlPolicy.Allowed, out _\)/);
    assert.match(broker, /migrationProposal.Matches\(expectedGeneration, capturedOwner, reviewGeneration, request\)[\s\S]*?administrator.Begin\(expectedGeneration, capturedOwner, reviewGeneration, request\)[\s\S]*?if \(!bound\) return[\s\S]*?claim = migrationProposal.TryClaim\([\s\S]*?migrationReview.RunAsync\(serial, claim!\.Candidate/);
    assert.match(broker, /claim is not null && migrationProposal.Current\(claim\)/);
    assert.match(broker, /await serial.WaitAsync\(\)\.ConfigureAwait\(false\);\s*try \{ migrationProposal.Complete\(claim\); \}/);
    assert.match(broker, /private void ClearAuthenticatedOwner\(\)[\s\S]*?migrationProposal.Revoke\(\);[\s\S]*?RevokeSessionInstalled\(\)/);
    assert.equal((broker.match(/StageRegisteredMigrationProposalAsync\(/g) ?? []).length, 2);
    assert.doesNotMatch(protocol, /CefMigrationPendingProposal|StageRegisteredMigrationProposalAsync/);
    assert.doesNotMatch(slot, /File\.|Registry\.|NamedPipe|Process.Start/);
});


test('dormant administrator dispatcher retains exact receipt and expires idle pending proposal', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const flow = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewOrchestration.cs', 'utf8');
    const slot = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationPendingProposal.cs', 'utf8');
    const start = broker.indexOf('private async Task RunMigrationAdministratorRequestsAsync(');
    const end = broker.indexOf('private async Task<CefMigrationReviewSignature?> RunRegisteredMigrationReviewAsync(', start);
    assert.ok(start >= 0 && end > start);
    const dispatch = broker.slice(start, end);
    assert.match(dispatch, /using var pipe = CefRecoveryMaintenanceTransport.CreateAdministratorInstalled\(\);\s*while \(!stop.IsCancellationRequested\)[\s\S]*?WaitForConnectionAsync\(stop\)[\s\S]*?ServeMigrationAdministratorOnceAsync\(pipe, stop\)[\s\S]*?finally \{ pipe.Disconnect\(\); \}/);
    assert.match(dispatch, /ReadRequestAsync\(pipe, stop\)[\s\S]*?CefMigrationAdministratorRequest.Parse\(frame\)[\s\S]*?CefMigrationAdministratorConnection.OpenInstalled\(pipe, frame\)[\s\S]*?await serial.WaitAsync\(stop\)[\s\S]*?CandidateAuthorityCurrent\(currentGeneration\)[\s\S]*?finally \{ serial.Release\(\); \}[\s\S]*?ReviewAndPublishRegisteredMigrationAsync\(generation, request, connection, stop\)/);
    assert.match(dispatch, /catch \(Exception error\) when \(error is not OutOfMemoryException\)[\s\S]*?result = CefMigrationApprovalPublicationResult.PublicationUncertain;[\s\S]*?await serial.WaitAsync\(\)[\s\S]*?migrationReview.MarkPublicationUncertain\(\);[\s\S]*?finally \{ serial.Release\(\); \}/);
    assert.match(dispatch, /WriteReceiptAsync\(pipe, request, result\)[\s\S]*?AwaitClientCloseAsync\(pipe, stop\)/);
    assert.match(flow, /MarkPublicationUncertain\(\) => PublicationUncertain = true;/);
    assert.match(slot, /ClaimOccupied => active is not null;/);
    assert.match(broker, /MonitorAuthenticatedGenerationAsync\(CefAuthenticatedGeneration expected\)[\s\S]*?Task.Delay\(TimeSpan.FromSeconds\(1\)\)[\s\S]*?await serial.WaitAsync\(\);[\s\S]*?if \(!ReferenceEquals\(authenticatedGeneration, expected\)\) return;\s*migrationProposal.Expire\(\);/);
    assert.equal((broker.match(/RunMigrationAdministratorRequestsAsync\(/g) ?? []).length, 1);
    assert.equal((broker.match(/ServeMigrationAdministratorOnceAsync\(/g) ?? []).length, 2);
    assert.doesNotMatch(protocol, /RunMigrationAdministratorRequestsAsync|ServeMigrationAdministratorOnceAsync/);
});


test('owner proposal submission uses separate request and staging receipt domains without commit', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const endpoint = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationLocalEndpoint.cs', 'utf8');
    const peer = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationPeerLease.cs', 'utf8');
    const exchange = await readFile('apps/shared/CefMigrationMessageExchange.cs', 'utf8');
    const wire = await readFile('apps/shared/CefMigrationWire.cs', 'utf8');
    const start = broker.indexOf('private async Task AcceptRegisteredMigrationProposalOnceAsync(');
    const end = broker.indexOf('private async Task AcceptRegisteredMigrationBaselineOnceAsync(', start);
    assert.ok(start >= 0 && end > start);
    const route = broker.slice(start, end);
    assert.match(route, /CreateProposalInstalled\(config.UserSid\)[\s\S]*?CandidateAuthorityCurrent\(currentGeneration\)[\s\S]*?Native.OpenForWait\(owner, currentHandle\)[\s\S]*?CefMigrationPeerLease.Open\(pipe, owner, retained, generation\)[\s\S]*?peer.ReceiveProposalAsync\([\s\S]*?StageRegisteredMigrationProposalAsync\(generation, request, payload, current, cancellation\)[\s\S]*?AwaitClientCloseAsync\(pipe, stop\)/);
    assert.doesNotMatch(route, /CommitRegisteredMigrationAsync|ReviewAndPublishRegisteredMigrationAsync|LaunchTokenLease/);
    assert.match(endpoint, /ProposalPipeName = "VEIL.VolumeBroker.LibraryMigrationProposal.v1"/);
    assert.match(endpoint, /CreateProposalInstalled\(string registeredSid\)[\s\S]*?!identity.IsSystem[\s\S]*?return Create\(ProposalPipeName, registeredSid\)/);
    assert.match(endpoint, /SendProposalInstalledAsync\([\s\S]*?Connect\(ProposalPipeName\)[\s\S]*?CefRecoveryMaintenanceServerLease.Open\(pipe\)[\s\S]*?SendProposalAsync\(/);
    assert.match(peer, /internal Task<bool> ReceiveProposalAsync\([\s\S]*?Interlocked.Exchange\(ref used, 1\)[\s\S]*?exchange.ReceiveProposalAsync[\s\S]*?RequireMigrationPipeToken\(pipe, peer, owner, token\)[\s\S]*?if \(!MessageCurrent\(\)\) return Task.FromResult\(false\);[\s\S]*?dispatch\(request, payload, MessageCurrent, stop\)/);
    assert.match(exchange, /SendProposalAsync\([\s\S]*?VEILMIP1[\s\S]*?sent = true;[\s\S]*?CefMigrationProposalReply.Parse\(request, reply\)/);
    assert.match(exchange, /ReceiveProposalAsync\([\s\S]*?ReadPartAsync\(channel, header, false,[\s\S]*?VEILMIP1[\s\S]*?VEILMIG1[\s\S]*?CefMigrationWireRequest.Parse\(header\)[\s\S]*?request.MatchesPayload\(payload\)[\s\S]*?await dispatch\(request, payload, Current, timeout.Token\)[\s\S]*?new CefMigrationProposalReply\(staged\).Encode\(request\)[\s\S]*?ZeroMemory\(payload\)/);
    assert.match(wire, /CefMigrationProposalReply\(bool Staged\)[\s\S]*?VEILMPS1[\s\S]*?request.Digest\(\).CopyTo\(bytes, 8\)[\s\S]*?FixedTimeEquals\(bytes.Slice\(8, 32\), request.Digest\(\)\)/);
    assert.equal((broker.match(/AcceptRegisteredMigrationProposalOnceAsync\(/g) ?? []).length, 1);
    assert.doesNotMatch(protocol, /AcceptRegisteredMigrationProposalOnceAsync|SendProposalInstalledAsync|CefMigrationProposalReply/);
});


test('migration restart retains interrupted publication evidence and refuses consumption', async () => {
    const publisher = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationApprovalPublisher.cs', 'utf8');
    const lease = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationApprovalLease.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefMigrationApprovalWindowsTests.cs', 'utf8');
    assert.match(publisher, /DirectoryPins.Open\(directory, sid\)[\s\S]*?pins.ObservePublicationEvidence\(\);[\s\S]*?evidence == CefMigrationPublicationEvidence.Interrupted[\s\S]*?return CefMigrationApprovalPublicationResult.PublicationUncertain;[\s\S]*?evidence != CefMigrationPublicationEvidence.Empty[\s\S]*?issuer.Issue/);
    assert.match(publisher, /ObservePublicationEvidence\(\)[\s\S]*?RequireCurrent\(\);\s*var result = CefMigrationPublicationEvidence.Empty;[\s\S]*?Directory.EnumerateFileSystemEntries\(pins\[\^1\].Path, "library-migration\*",\s*SearchOption.TopDirectoryOnly\)[\s\S]*?CefMigrationPublicationEvidence.Interrupted;[\s\S]*?break;[\s\S]*?CefMigrationPublicationEvidence.ApprovalPresent;[\s\S]*?RequireCurrent\(\);\s*return result;/);
    assert.match(lease, /ClaimInstalled\([\s\S]*?RequireService\(\);\s*using var pins = CefMigrationApprovalPublisher.DirectoryPins.Open\([\s\S]*?pins.ObservePublicationEvidence\(\) != CefMigrationPublicationEvidence.ApprovalPresent[\s\S]*?throw new UnauthorizedAccessException[\s\S]*?return ClaimCore/);
    assert.doesNotMatch(publisher + lease, /File.Delete|Directory.Delete|File.Move\([^;]*overwrite: true/);
    assert.match(fixture, /orphan-stage[\s\S]*?orphan-claim[\s\S]*?unknown-evidence[\s\S]*?approval-with-stage[\s\S]*?Restart evidence classification[\s\S]*?Restart evidence was modified[\s\S]*?New publisher admitted unresolved evidence/);
});


test('migration recovery observation authenticates independently and exports evidence without mutation', async () => {
    const recovery = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationRecoveryObservation.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefMigrationRecoveryObservationTests.cs', 'utf8');
    assert.match(recovery, /ReadInstalled\([\s\S]*?CefMigrationApprovalLease.RequireService\(\);[\s\S]*?ObserveReviewAdministratorPrimary\(/);
    assert.match(recovery, /void Require\(\)[\s\S]*?identity\(\);[\s\S]*?!ownerCurrent\(\)[\s\S]*?CefRecoveryAdministratorPolicy.RequireSame\(administrator, observe\(\), owner\)[\s\S]*?!ownerCurrent\(\)[\s\S]*?identity\(\);/);
    assert.match(recovery, /DirectoryPins.Open\(directory, sid\)[\s\S]*?EnumerateFileSystemEntries\(directory, "library-migration\*", SearchOption.TopDirectoryOnly\)[\s\S]*?Take\(3\)[\s\S]*?names.Length > 2/);
    assert.match(recovery, /new FileStream\(approvalPath, FileMode.Open, FileAccess.Read, FileShare.Read\)[\s\S]*?ReadExact\(approvalFile, approvalPath, CefMigrationApproval.Size, sid\)[\s\S]*?CefMigrationApproval.Parse\(record\)[\s\S]*?approval.Id.ToString\("N"\)[\s\S]*?claimName != stem \+ ".claim"/);
    assert.match(recovery, /FixedTimeEquals\(claim, approval.ClaimRecord\(\)\)[\s\S]*?Require\(\);\s*if \(!Inventory\(\).SequenceEqual\(names, StringComparer.Ordinal\)[\s\S]*?ReadExact\(approvalFile[\s\S]*?ReadExact\(claimFile[\s\S]*?Require\(\);[\s\S]*?Inventory\(\).SequenceEqual/);
    assert.match(recovery, /VEILMRE1[\s\S]*?digest.AppendData\(approval\);[\s\S]*?digest.AppendData\(claim\);/);
    assert.doesNotMatch(recovery, /File.Delete|Directory.Delete|File.Move|FileMode.Create|FileAccess.Write|ClaimInstalled|PublishInstalled|WaitForConnection/);
    assert.doesNotMatch(broker + protocol, /CefMigrationRecoveryObservation|CefMigrationRecoveryEvidence/);
    assert.match(fixture, /wrong-stage[\s\S]*?wrong-claim[\s\S]*?same-user[\s\S]*?token-change[\s\S]*?owner-revoked[\s\S]*?inventory-change[\s\S]*?Recovery observation altered evidence/);
});


test('joint migration recovery samples both protected evidence domains without granting recovery authority', async () => {
    const joint = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationJointRecoveryObservation.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefMigrationJointRecoveryTests.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(joint, /Size = 8 \+ CefMigrationRecoveryEvidence.Size \+ CefLibraryRecoveryReviewExport.Size/);
    assert.match(joint, /VEILMJR1[\s\S]*?migration.CopyRecord\(\).CopyTo\(bytes, 8\)[\s\S]*?library.CopyRecord\(\).CopyTo\(bytes, 8 \+ CefMigrationRecoveryEvidence.Size\)/);
    assert.match(joint, /Parse\(ReadOnlySpan<byte> bytes\)[\s\S]*?CefMigrationRecoveryEvidence.Parse\(bytes.Slice[\s\S]*?CefLibraryRecoveryReviewExport.Parse\(bytes\[/);
    assert.match(joint, /ReadInstalled\([\s\S]*?CefMigrationApprovalLease.RequireService\(\);[\s\S]*?token.RequireCurrent\(\);[\s\S]*?token.VerifiedMigrationOwner\(\) != owner[\s\S]*?CefRecoveryAdministratorPolicy.RequireSame[\s\S]*?ObserveReviewAdministratorPrimary/);
    assert.match(joint, /using var profile = openProfile\(Current\);\s*var evidence = profile.ExportLibraryRecoveryReview\(token, Current\);[\s\S]*?CefMigrationRecoveryObservation.ReadInstalled\(owner, administratorProcess, administrator, Current\)/);
    assert.match(joint, /expectedStore == Guid.Empty[\s\S]*?var m1 = observeMigration\(\);[\s\S]*?var l1 = observeLibrary\(\);[\s\S]*?l1.Store != expectedStore[\s\S]*?var m2 = observeMigration\(\);[\s\S]*?Same\(m1.CopyRecord\(\), m2.CopyRecord\(\)\)[\s\S]*?var l2 = observeLibrary\(\);[\s\S]*?l2.Store != expectedStore[\s\S]*?Same\(l1.CopyRecord\(\), l2.CopyRecord\(\)\)[\s\S]*?var m3 = observeMigration\(\);[\s\S]*?Same\(m2.CopyRecord\(\), m3.CopyRecord\(\)\)[\s\S]*?return Current\(\) \? result : null;/);
    assert.match(joint, /CryptographicOperations.FixedTimeEquals\(a, b\)/);
    assert.doesNotMatch(joint, /File.Delete|File.Move|FileMode.Create|ClaimInstalled|PublishInstalled|BuildUnsignedApproval|FinalizeLibraryRecovery|WaitForConnection/);
    assert.doesNotMatch(broker + protocol, /CefMigrationJointRecoveryEvidence|CefMigrationJointRecoveryObservation/);
    assert.match(fixture, /middle-change[\s\S]*?last-change[\s\S]*?foreign-store[\s\S]*?registration-change[\s\S]*?anchor-change[\s\S]*?late-cancel[\s\S]*?Joint observation order[\s\S]*?Foreign joint evidence domain accepted/);
});


test('durable migration claim retains exact consumed request while legacy evidence remains nonbinding', async () => {
    const approval = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationApproval.cs', 'utf8');
    const lease = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationApprovalLease.cs', 'utf8');
    const recovery = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationRecoveryObservation.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefMigrationApprovalPolicyTests.cs', 'utf8');
    assert.match(approval, /CefMigrationBoundClaim[\s\S]*?Size = 8 \+ 32 \+ CefMigrationWireRequest.Size[\s\S]*?VEILMCL2[\s\S]*?approval.ClaimRecord\(\).CopyTo\(bytes, 8\)[\s\S]*?request.CopyRecord\(\).CopyTo\(bytes, 40\)/);
    assert.match(approval, /FixedTimeEquals\(bytes.Slice\(8, 32\), approval.ClaimRecord\(\)\)[\s\S]*?CefMigrationWireRequest.Parse\(bytes\[40\.\.\]\)[\s\S]*?!approval.MatchesCandidate\(request\)/);
    assert.match(lease, /record.Matches\(request, owner, generation, DateTimeOffset.UtcNow\)[\s\S]*?CefMigrationBoundClaim.Create\(record, request\).CopyRecord\(\)[\s\S]*?FileMode.CreateNew[\s\S]*?claim.Write\(claimed\);\s*claim.Flush\(flushToDisk: true\)/);
    assert.match(recovery, /length != 32 && length != CefMigrationBoundClaim.Size[\s\S]*?ReadExact\(claimFile, claimPath!, \(int\)length, sid\)[\s\S]*?if \(bound\) _ = CefMigrationBoundClaim.Parse\(approval, claim\);[\s\S]*?FixedTimeEquals\(claim, approval.ClaimRecord\(\)\)/);
    assert.match(recovery, /bound \? CefMigrationRecoveryDisposition.BoundClaimed :\s*claimFile is not null \? CefMigrationRecoveryDisposition.Claimed/);
    assert.match(fixture, /Foreign candidate bound to claim[\s\S]*?Corrupt bound claim accepted[\s\S]*?Malformed or legacy claim accepted as bound/);
});


test('migration transaction correlation requires exact anchored authenticated append and stable observations', async () => {
    const match = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationTransactionMatch.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefMigrationTransactionMatchTests.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(match, /claim.Request[\s\S]*?request.StoreId != expectedStore[\s\S]*?CefLibraryRecoveryInspector.Inspect\(key, expectedStore, protectedRoot, observed, Current\)[\s\S]*?evidence.Disposition != CefLibraryRecoveryDisposition.ArmedAnchored/);
    assert.match(match, /!journal.Armed \|\| !prior.IsImmediateSuccessor\(successor\)[\s\S]*?prior.Generation != request.Generation/);
    assert.match(match, /key.ReadAnchoredPayload\(prior, protectedRoot, prefix,[\s\S]*?CefMigrationBaseline.FromAuthenticated\(expectedStore, prior.CopyRecord\(\), previous\)[\s\S]*?request.MatchesDestination\(expectedStore, prior.Generation, baseline.Binding.Snapshot.Revision,[\s\S]*?key.ReadAnchoredPayload\(successor, protectedRoot, names,[\s\S]*?request.MatchesPayload\(candidate\)[\s\S]*?CefMigrationCandidatePolicy.IsAppend/);
    assert.match(match, /var fresh = CefLibraryRecoveryInspector.Inspect[\s\S]*?FixedTimeEquals\(evidence.CopyFingerprint\(\), fresh.CopyFingerprint\(\)\)[\s\S]*?return fresh/);
    assert.match(match, /ZeroMemory\(previous\)[\s\S]*?ZeroMemory\(candidate\)[\s\S]*?if \(!accepted\) key.Revoke\(\)/);
    assert.match(match, /StableStorage[\s\S]*?RequireSame\(ref anchor, value.CopyRecord\(\)\)[\s\S]*?RequireSame\(ref journal, value\)[\s\S]*?names.SequenceEqual\(value, StringComparer.Ordinal\)[\s\S]*?SHA256.HashData\(value\)[\s\S]*?FixedTimeEquals\(initial, digest\)/);
    assert.doesNotMatch(match, /File.Delete|File.Move|ReplaceFlushed|AdvanceAnchor|ClaimInstalled|PublishInstalled|FinalizeLibraryRecovery/);
    assert.doesNotMatch(broker + protocol, /CefMigrationTransactionMatch/);
    assert.match(fixture, /wrong-anchor[\s\S]*?wrong-revision[\s\S]*?wrong-payload[\s\S]*?destructive[\s\S]*?unanchored[\s\S]*?changed-read[\s\S]*?Migration transaction correlation/);
});


test('matched migration recovery retains protected claim and read-only registered library custody', async () => {
    const recovery = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationRecoveryObservation.cs', 'utf8');
    const joint = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationJointRecoveryObservation.cs', 'utf8');
    const profile = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedProfileLease.cs', 'utf8');
    const root = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryProtectedRootLease.cs', 'utf8');
    const registered = await readFile('apps/broker/Veil.VolumeBroker/CefRegisteredProfileLease.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefMigrationRecoveryObservationTests.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(recovery, /WithConsumedEvidenceInstalled[\s\S]*?RequireService\(\);[\s\S]*?ReadCore[\s\S]*?correlate\)/);
    assert.match(recovery, /using var approvalFile = new FileStream\(approvalPath, FileMode.Open, FileAccess.Read, FileShare.Read\)[\s\S]*?using var claimFile[\s\S]*?if \(!bound \|\| claimFile is null\) return null;[\s\S]*?if \(!active \|\| failed\) return false;[\s\S]*?ReadExact\(approvalFile[\s\S]*?ReadExact\(claimFile[\s\S]*?failed = true;[\s\S]*?!correlate\(CefMigrationBoundClaim.Parse\(approval, claim\), EvidenceCurrent\)[\s\S]*?!EvidenceCurrent\(\)\) return null;[\s\S]*?finally \{ active = false; \}/);
    assert.match(joint, /ReadMatchedInstalled[\s\S]*?WithConsumedEvidenceInstalled[\s\S]*?claim.Request.StoreId != expectedStore[\s\S]*?using var profile = openProfile\(evidenceCurrent\)[\s\S]*?profile.ExportLibraryRecoveryReview\(token, evidenceCurrent, claim\)[\s\S]*?library.EligibleForReview[\s\S]*?migration\?.Disposition != CefMigrationRecoveryDisposition.BoundClaimed/);
    assert.match(registered, /root.InspectRecoveryEvidenceInstalled\(profile, access, Bound, claim\)[\s\S]*?CefLibraryRecoveryReviewExport.Create\(observed, registrationBytes\)/);
    assert.match(root, /using var journal = openJournal\(Current\)[\s\S]*?using var inspection = profile.InspectLibraryRecoveryEvidence\(observed\)[\s\S]*?inspection.RequireUserAccess\(access\)[\s\S]*?inspection.InspectMatchedMigration\(claim, Key, store, blob, ReadAnchor, journal.ReadRecord, Current\)/);
    assert.match(profile, /InspectMatchedMigration[\s\S]*?if \(!accessVerified\)[\s\S]*?accessVerified = false;[\s\S]*?CefMigrationTransactionMatch.Inspect\(claim, key, store, protectedRoot,\s*new EvidenceStorage\(snapshot, readAnchor, readJournal\), Current\)/);
    assert.doesNotMatch(broker + protocol, /ReadMatchedInstalled|WithConsumedEvidenceInstalled|InspectMatchedMigration/);
    assert.match(fixture, /scope-success[\s\S]*?scope-legacy[\s\S]*?scope-inventory[\s\S]*?Bound recovery handle not retained[\s\S]*?Bound scope authority escaped/);
    requireInstalledJournalRoutes(root);
});


test('matched migration recovery uses distinct evidence and independently pinned signed decision domains', async () => {
    const joint = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationJointRecoveryObservation.cs', 'utf8');
    const decision = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationSignedRecoveryDecision.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefMigrationSignedRecoveryDecisionTests.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(joint, /CefMigrationMatchedRecoveryEvidence[\s\S]*?VEILMMR1[\s\S]*?migration.Disposition != CefMigrationRecoveryDisposition.BoundClaimed \|\| !library.EligibleForReview/);
    assert.match(joint, /CefMigrationMatchedRecoveryEvidence\? ReadMatchedInstalled[\s\S]*?WithConsumedEvidenceInstalled[\s\S]*?return CefMigrationMatchedRecoveryEvidence.Create\(migration, library\)/);
    assert.match(decision, /VEILMRD1[\s\S]*?SHA256.HashData\(reviewed.CopyRecord\(\), bytes.AsSpan\(24, 32\)\)[\s\S]*?challenge.CopyTo[\s\S]*?expires.UtcTicks/);
    assert.match(decision, /VEIL-CEF-MIGRATION-RECOVERY-DECISION-SIGNATURE-v1[\s\S]*?expiry - now <= TimeSpan.FromMinutes\(2\).Ticks/);
    assert.match(decision, /FixedTimeEquals\(owned.AsSpan\(24, 32\), SHA256.HashData\(evidence\)\)[\s\S]*?FixedTimeEquals\(owned.AsSpan\(56, 32\), challenge\)[\s\S]*?FixedTimeEquals\(pin, SHA256.HashData\(key\)\)[\s\S]*?FixedTimeEquals\(pin, observePin\(\)\)/);
    assert.match(decision, /!Trusted\(\) \|\| !current\(\) \|\| !Same\(\)[\s\S]*?ImportSubjectPublicKeyInfo[\s\S]*?1\.2\.840\.10045\.3\.1\.7[\s\S]*?IeeeP1363FixedFieldConcatenation[\s\S]*?return current\(\) && Trusted\(\) && Same\(\) && current\(\) && Trusted\(\) && Fresh\(\) && current\(\)/);
    assert.doesNotMatch(decision, /File.Delete|File.Move|ReplaceFlushed|AdvanceAnchor|FinalizeLibraryRecovery|SignData\(/);
    // The dormant completion bridge may use only the existing fixed-size
    // signature/key constants. No signed-decision execution or evidence
    // construction is permitted in Broker.cs or the ordinary protocol.
    const route = broker.slice(broker.indexOf('private async Task<CefLibraryRecoveryFinalizationResult> CompleteRegisteredMigrationAndReportAsync('), broker.indexOf('// Operation-local read-only result listener.'));
    const bounds = 'signature.Length != CefMigrationSignedRecoveryDecision.SignatureSize ||';
    const keyBounds = 'publicKey.Length != CefMigrationSignedRecoveryDecision.PublicKeySize)';
    assert.equal(route.split(bounds).length, 2);
    assert.equal(route.split(keyBounds).length, 2);
    assert.match(route, /signature.Length != CefMigrationSignedRecoveryDecision.SignatureSize \|\|\s*publicKey.Length != CefMigrationSignedRecoveryDecision.PublicKeySize\) return CefLibraryRecoveryFinalizationResult.Refused;[\s\S]*?await serial.WaitAsync\(stop\)/);
    assert.doesNotMatch(broker.replace(bounds, '').replace(keyBounds, '') + protocol, /CefMigrationSignedRecoveryDecision|CefMigrationMatchedRecoveryEvidence/);
    assert.match(fixture, /Unmatched evidence accepted in matched domain[\s\S]*?foreign-challenge[\s\S]*?changed-fresh[\s\S]*?pin-rotation[\s\S]*?late-expiry[\s\S]*?Signed migration recovery decision/);
});

test('one-use migration recovery review binds installed matched custody and isolated trust', async () => {
    const session = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationRecoveryReviewSession.cs', 'utf8');
    const trust = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryRecoveryReviewerTrust.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefMigrationRecoveryReviewSessionTests.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(trust, /OpenMigrationRecoveryInstalled\(Func<bool> current\)[\s\S]*?RequireSystem\(\);[\s\S]*?AcquireLibraryAnchor\(\)[\s\S]*?OpenCore\(RegistryHive.LocalMachine, "VEIL.CefLibraryMigrationRecoveryTrust", null, RequireSystem, current, writer\)/);
    assert.match(session, /started = clock.GetTimestamp\(\);\s*expires = clock.GetUtcNow\(\).AddMinutes\(2\);\s*challenge = RandomNumberGenerator.GetBytes/);
    assert.match(session, /observeMatched\(\) is not \{ \} first[\s\S]*?observeMatched\(\) is not \{ \} second[\s\S]*?FixedTimeEquals\(first.CopyRecord\(\), second.CopyRecord\(\)\)[\s\S]*?FixedTimeEquals\(pin, observePin\(\)\)/);
    assert.match(session, /Interlocked.Exchange\(ref attempted, 1\)[\s\S]*?owner == expectedOwner && generation == expectedGeneration[\s\S]*?clock.GetElapsedTime\(started\) < TimeSpan.FromMinutes\(2\)/);
    assert.match(session, /ReadInt64LittleEndian\(exact.AsSpan\(88\)\) > expires.UtcTicks[\s\S]*?withTrust\(observePin =>[\s\S]*?if \(invoked\) \{ repeated = true; return false; \}[\s\S]*?FixedTimeEquals\(pin, fresh\)[\s\S]*?CefMigrationSignedRecoveryDecision.Verify\(exact, signed, key, challenge, reviewed,[\s\S]*?return result && invoked && verified && !repeated && Current\(\)/);
    assert.match(session, /CefMigrationApprovalLease.RequireService\(\);\s*token.RequireCurrent\(\);\s*if \(token.VerifiedMigrationOwner\(\) != owner\) return false;[\s\S]*?CefRecoveryAdministratorPolicy.RequireSame\(administrator,/);
    assert.match(session, /BeginInstalled\([\s\S]*?OpenMigrationRecoveryInstalled\(Current\)[\s\S]*?CefMigrationRecoveryReviewSession.Begin[\s\S]*?ReadMatchedInstalled[\s\S]*?trust.ReadTrustedDigest, Current/);
    assert.match(session, /VerifyInstalled\([\s\S]*?session.VerifyOnce[\s\S]*?ReadMatchedInstalled[\s\S]*?OpenMigrationRecoveryInstalled\(Current\)[\s\S]*?return verify\(trust.ReadTrustedDigest\)/);
    assert.doesNotMatch(session, /OpenMigrationInstalled\(|RecoveryReviewerTrustLease.OpenInstalled\(|File.Delete|File.Move|ReplaceFlushed|FinalizeLibraryRecovery|SignData\(/);
    assert.doesNotMatch(broker + protocol, /CefInstalledMigrationRecoveryReviewSession|CefMigrationRecoveryReviewSession/);
    assert.match(fixture, /wrong-owner[\s\S]*?pin-changed[\s\S]*?trust-double-callback[\s\S]*?Session replay[\s\S]*?Unsafe challenge issued[\s\S]*?Challenge custody/);
});

test('independent migration recovery signer requires explicit exact review and isolated existing key', async () => {
    const request = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationRecoveryReviewRequest.cs', 'utf8');
    const session = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationRecoveryReviewSession.cs', 'utf8');
    const signer = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationRecoveryReviewSigner.cs', 'utf8');
    const key = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationRecoveryReviewerKey.cs', 'utf8');
    const trust = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryRecoveryReviewerTrust.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefMigrationRecoveryReviewSignerTests.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(request, /VEILMRQ1[\s\S]*?evidence.CopyRecord\(\).CopyTo\(bytes, 8\)[\s\S]*?challenge.CopyTo[\s\S]*?expires.UtcTicks/);
    assert.match(request, /bytes.Length != Size[\s\S]*?byte\[\] owned = bytes.ToArray\(\);[\s\S]*?IndexOfAnyExcept\(\(byte\)0\) < 0[\s\S]*?expiry <= 0 \|\| expiry > DateTimeOffset.MaxValue.UtcTicks[\s\S]*?CefMigrationMatchedRecoveryEvidence.Parse\(owned.AsSpan[\s\S]*?new\(owned\)/);
    assert.match(request, /Fresh\(DateTimeOffset now\) => Expires > now && Expires - now <= TimeSpan.FromMinutes\(2\)/);
    assert.match(session, /CopyReviewRequest\(\) => CefMigrationRecoveryReviewRequest.Create\(reviewed, challenge, expires\).CopyRecord\(\)/);
    assert.match(signer, /Interlocked.Exchange\(ref attempted, 1\)[\s\S]*?CefMigrationRecoveryReviewRequest.Parse\(package\)[\s\S]*?clock.GetElapsedTime\(started\) < TimeSpan.FromMinutes\(2\)/);
    assert.match(signer, /key.Length != CefMigrationSignedRecoveryDecision.PublicKeySize[\s\S]*?FixedTimeEquals\(pin, observePin\(\)\)[\s\S]*?!Trusted\(\) \|\| !approve\(reviewed\) \|\| !Trusted\(\)[\s\S]*?reviewed.CreateDecision\(\)[\s\S]*?SigningMessage\(decision\)[\s\S]*?signer.SignData/);
    assert.match(signer, /ImportSubjectPublicKeyInfo\(key, out int consumed\)[\s\S]*?verifier.VerifyData[\s\S]*?!Trusted\(\)\) return null;/);
    assert.match(key, /VEIL.LibraryMigration.RecoveryReviewer.P256.v1[\s\S]*?WindowsIdentity.GetCurrent\(true\)[\s\S]*?InstalledReviewerPath[\s\S]*?CefRecoveryAdministratorPolicy.RequireSame\(administrator/);
    assert.match(key, /byte\[\] Pin\(\)[\s\S]*?using var trust = [\w.]+\s*\.OpenMigrationRecoveryReviewerInstalled\(owner, administrator, Current\);[\s\S]*?return trust.ReadTrustedDigest\(\);[\s\S]*?CngKey.Open\(KeyName, CngProvider.MicrosoftSoftwareKeyStorageProvider, CngKeyOpenOptions.None\)[\s\S]*?key.IsMachineKey \|\| key.IsEphemeral[\s\S]*?key.ExportPolicy != CngExportPolicies.None \|\| key.KeyUsage != CngKeyUsages.Signing[\s\S]*?CefMigrationRecoveryReviewSigner\(\).Sign/);
    assert.match(trust, /OpenMigrationRecoveryReviewerInstalled\(ClientIdentity owner,[\s\S]*?RequireSame\(expected,[\s\S]*?OpenCore\(RegistryHive.LocalMachine, "VEIL.CefLibraryMigrationRecoveryTrust", null, Identity, current, writer\)/);
    assert.doesNotMatch(key + signer, /CngKey.Create\(|CngKey.Import\(|\.Delete\(|ExportECPrivateKey|ExportPkcs8PrivateKey|OpenMigrationReviewerInstalled\(|File.Write|FinalizeLibraryRecovery/);
    assert.doesNotMatch(broker + protocol, /CefMigrationRecoveryReviewSigner|CefMigrationRecoveryReviewerKey|CopyReviewRequest/);
    assert.match(fixture, /rejected[\s\S]*?cancel-during[\s\S]*?pin-changed[\s\S]*?generic-evidence[\s\S]*?mutated-review-copy[\s\S]*?Signer\/verifier round trip failed[\s\S]*?Recovery signer replay/);
});

test('migration recovery consumption persists exact signed proof without replacement or retry', async () => {
    const consume = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationRecoveryConsumption.cs', 'utf8');
    const disk = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationRecoveryConsumptionFile.cs', 'utf8');
    const session = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationRecoveryReviewSession.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefMigrationRecoveryConsumptionTests.cs', 'utf8');
    const native = await readFile('tests/security/CefProcessBindingCheck/CefMigrationRecoveryConsumptionWindowsTests.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(consume, /VEILMRC1[\s\S]*?request.CopyTo[\s\S]*?decision.CopyTo[\s\S]*?signature.CopyTo[\s\S]*?publicKey.CopyTo/);
    assert.match(consume, /byte\[\] owned = bytes.ToArray\(\);[\s\S]*?FixedTimeEquals\(result.Request.CreateDecision\(\), result.CopyDecision\(\)\)/);
    assert.match(consume, /Interlocked.Exchange\(ref attempted, 1\)[\s\S]*?!verify\(proof\) \|\| !Current\(\)[\s\S]*?receipt = CefMigrationRecoveryConsumptionResult.ConsumptionUncertain;\s*receipt = write\(proof, Current\);[\s\S]*?Consumed && !Current\(\)/);
    assert.match(disk, /Name = "migration-recovery.consumed"/);
    assert.match(disk, /EmptyInstalled\(\)[\s\S]*?RequireService\(\);[\s\S]*?DirectoryPins.Open\(InstalledDirectory, null\)[\s\S]*?Inventory\(InstalledDirectory, pins\).Length == 0/);
    assert.match(disk, /"migration-recovery\*", SearchOption.TopDirectoryOnly[\s\S]*?Take\(2\)/);
    assert.match(disk, /Inventory\(directory, pins\).Length != 0[\s\S]*?ConsumptionUncertain[\s\S]*?creationAttempted = true;\s*using var file = new FileInfo\(destination\).Create\(FileMode.CreateNew,[\s\S]*?FileShare.None, 4096, FileOptions.WriteThrough, security\);[\s\S]*?file.Write\(record\);\s*file.Flush\(flushToDisk: true\);[\s\S]*?ReadExact\(file, destination, record.Length, sid\)[\s\S]*?Inventory\(directory, pins\).SequenceEqual[\s\S]*?return CefMigrationRecoveryConsumptionResult.Consumed/);
    assert.match(disk, /return creationAttempted \? CefMigrationRecoveryConsumptionResult.ConsumptionUncertain/);
    assert.match(session, /BeginInstalled\([\s\S]*?OpenMigrationRecoveryInstalled\(Current\)[\s\S]*?!CefMigrationRecoveryConsumptionFile.EmptyInstalled\(\)[\s\S]*?result is not null && Current\(\) && CefMigrationRecoveryConsumptionFile.EmptyInstalled\(\)/);
    assert.match(session, /private bool VerifyInstalled\(/);
    assert.match(session, /ConsumeInstalled\([\s\S]*?session.IsLive\(owner, generation\)[\s\S]*?SHA256.HashData\(proof.CopyPublicKey\(\)\)[\s\S]*?trust.ReadTrustedDigest\(\)[\s\S]*?ReadMatchedInstalled[\s\S]*?FixedTimeEquals\(proof.Request.Evidence.CopyRecord\(\), observed.CopyRecord\(\)\)[\s\S]*?consumption.Run\(session.CopyReviewRequest\(\)[\s\S]*?trust = [\w.]+.OpenMigrationRecoveryInstalled\(Current\)[\s\S]*?VerifyInstalled\(owner, generation, proof.CopyDecision\(\), proof.CopySignature\(\), proof.CopyPublicKey\(\)[\s\S]*?Fresh, CefMigrationRecoveryConsumptionFile.WriteInstalled[\s\S]*?finally \{ trust\?.Dispose\(\); \}/);
    assert.doesNotMatch(consume + disk, /File.Delete|Directory.Delete|File.Move|File.Replace|FileMode.OpenOrCreate|FileMode.Truncate|FinalizeLibraryRecovery|AdvanceAnchor/);
    assert.doesNotMatch(broker + protocol, /ConsumeInstalled|CefMigrationRecoveryConsumptionFile|CefMigrationRecoveryConsumedRecord/);
    assert.match(fixture, /invalid-signature[\s\S]*?fresh-after[\s\S]*?write-throw[\s\S]*?Consumption replay/);
    assert.match(native, /partial[\s\S]*?unknown[\s\S]*?revoked-create[\s\S]*?unprotected[\s\S]*?Restart admitted existing recovery consumption evidence/);
});

test('retained recovery consumption reconciliation is historical and read-only', async () => {
    const reconcile = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationRecoveryReconciliation.cs', 'utf8');
    const disk = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationRecoveryConsumptionFile.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefMigrationRecoveryReconciliationTests.cs', 'utf8');
    const native = await readFile('tests/security/CefProcessBindingCheck/CefMigrationRecoveryConsumptionWindowsTests.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(reconcile, /Unresolved, Empty, MatchedHistoricalSignature/);
    assert.match(reconcile, /expectedStore == Guid.Empty[\s\S]*?request.Store != expectedStore[\s\S]*?FixedTimeEquals\(request.CreateDecision\(\), decision\)[\s\S]*?SHA256.HashData\(key\)[\s\S]*?FixedTimeEquals\(pin, observePin\(\)\)[\s\S]*?observed.Store == expectedStore[\s\S]*?FixedTimeEquals\(evidence, observed.CopyRecord\(\)\)/);
    assert.match(reconcile, /!Trusted\(\) \|\| !Same\(\)[\s\S]*?ImportSubjectPublicKeyInfo\(key, out int consumed\)[\s\S]*?verifier.KeySize != 256[\s\S]*?1\.2\.840\.10045\.3\.1\.7[\s\S]*?verifier.VerifyData\(CefMigrationSignedRecoveryDecision.SigningMessage\(decision\), signature,[\s\S]*?return Trusted\(\) && Same\(\) && Trusted\(\) && current\(\)/);
    assert.match(reconcile, /InspectInstalled\([\s\S]*?RequireService\(\);[\s\S]*?token.RequireCurrent\(\);[\s\S]*?token.VerifiedMigrationOwner\(\) != owner[\s\S]*?CefRecoveryAdministratorPolicy.RequireSame\(administrator,[\s\S]*?OpenMigrationRecoveryInstalled\(Current\)[\s\S]*?CefMigrationRecoveryConsumptionFile.InspectInstalled\(Current, \(proof, retained\) =>[\s\S]*?ReadMatchedInstalled\(expectedStore, owner, token,[\s\S]*?trust.ReadTrustedDigest, retained/);
    assert.doesNotMatch(reconcile, /CefMigrationSignedRecoveryDecision.Verify\(|VerifyOnce\(|ConsumeInstalled\(|WriteInstalled\(|File.Delete|File.Move|FinalizeLibraryRecovery|AdvanceAnchor|OpenMigrationInstalled\(/);
    const start = disk.indexOf('private static CefMigrationRecoveryReconciliationResult InspectCore(');
    const end = disk.indexOf('private static string[] Inventory(', start);
    assert.ok(start >= 0 && end > start);
    const read = disk.slice(start, end);
    assert.match(read, /DirectoryPins.Open\(directory, sid\)[\s\S]*?names.Length == 0[\s\S]*?Inventory\(directory, pins\).Length == 0[\s\S]*?names.SequenceEqual\(new\[\] \{ Name \}, StringComparer.Ordinal\)[\s\S]*?FileMode.Open, FileAccess.Read, FileShare.Read[\s\S]*?CefMigrationApprovalLease.ReadExact[\s\S]*?CefMigrationRecoveryConsumedRecord.Parse\(exact\)/);
    assert.match(read, /!active \|\| failed \|\| Environment.CurrentManagedThreadId != thread[\s\S]*?Inventory\(directory, pins\).SequenceEqual\(names, StringComparer.Ordinal\)[\s\S]*?FixedTimeEquals\(exact,[\s\S]*?ReadExact\(file, path, exact.Length, sid\)[\s\S]*?failed = true;[\s\S]*?Retained\(\) && inspect\(proof, Retained\) && Retained\(\)[\s\S]*?finally \{ active = false; \}/);
    assert.doesNotMatch(read, /FileMode.Create|FileAccess.Write|\.Write\(|File.Delete|File.Move|Directory.Delete/);
    assert.doesNotMatch(broker + protocol, /CefMigrationRecoveryReconciliation|MatchesHistoricalSignature/);
    assert.match(fixture, /expired-history[\s\S]*?rotated-pin[\s\S]*?late-change[\s\S]*?Historical signature became live approval/);
    assert.match(native, /partial-read[\s\S]*?changed-inventory[\s\S]*?bad-acl-read[\s\S]*?corrupt-read[\s\S]*?Recovery consumption handle not retained[\s\S]*?Recovery inspection guard escaped[\s\S]*?Recovery inspection modified original evidence/);
});

test('migration recovery resumption requires a new domain and exact retained historical proof', async () => {
    const resume = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationRecoveryResumeSession.cs', 'utf8');
    const reconcile = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationRecoveryReconciliation.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefMigrationRecoveryResumeSessionTests.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(resume, /Size = 112[\s\S]*?VEILMRS1[\s\S]*?store.TryWriteBytes[\s\S]*?generation.TryWriteBytes[\s\S]*?proofDigest.CopyTo\(request, 40\)[\s\S]*?RandomNumberGenerator.Fill\(request.AsSpan\(72, 32\)\)[\s\S]*?expires.UtcTicks/);
    assert.match(resume, /VEIL-CEF-MIGRATION-RECOVERY-RESUMPTION-SIGNATURE-v1/);
    assert.match(resume, /observeVerified\(\) is not \{ \} first[\s\S]*?observeVerified\(\) is not \{ \} second[\s\S]*?FixedTimeEquals\(first.CopyRecord\(\), second.CopyRecord\(\)\)[\s\S]*?FixedTimeEquals\(pin, observePin\(\)\)/);
    assert.match(resume, /Interlocked.Exchange\(ref attempted, 1\)[\s\S]*?owner == expectedOwner && generation == expectedGeneration[\s\S]*?clock.GetElapsedTime\(started\) < TimeSpan.FromMinutes\(2\)[\s\S]*?FixedTimeEquals\(request, exact\)/);
    assert.match(resume, /FixedTimeEquals\(pin, SHA256.HashData\(key\)\)[\s\S]*?FixedTimeEquals\(proofDigest, SHA256.HashData\(fresh.CopyRecord\(\)\)\)[\s\S]*?verifier.VerifyData\(SigningMessage\(exact\), signed,[\s\S]*?return Trusted\(\) && Same\(\) && Trusted\(\) && Current\(\)/);
    assert.match(reconcile, /MatchesHistoricalSignature\(proof, expectedStore,[\s\S]*?trust.ReadTrustedDigest, retained\) &&\s*\(inspectVerified is null \|\| \(retained\(\) && inspectVerified\(proof, retained\) && retained\(\)\)\)/);
    assert.match(resume, /CefMigrationApprovalLease.RequireService\(\);[\s\S]*?token.RequireCurrent\(\);[\s\S]*?CefRecoveryAdministratorPolicy.RequireSame\(administrator,[\s\S]*?CefMigrationRecoveryReconciliation.InspectInstalled[\s\S]*?observed = CefMigrationRecoveryConsumedRecord.Parse\(proof.CopyRecord\(\)\)[\s\S]*?MatchedHistoricalSignature && current\(\)/);
    assert.match(resume, /BeginInstalled\([\s\S]*?OpenMigrationRecoveryInstalled\(Current\)[\s\S]*?CefMigrationRecoveryResumeSession.Begin[\s\S]*?VerifyInstalled\([\s\S]*?return session.VerifyOnce/);
    assert.doesNotMatch(resume, /File.Delete|File.Move|File.Write|FinalizeLibraryRecovery|AdvanceAnchor|ConsumeInstalled\(|WriteInstalled\(|CefMigrationSignedRecoveryDecision.Verify\(/);
    assert.doesNotMatch(broker + protocol, /CefMigrationRecoveryResumeSession|CefInstalledMigrationRecoveryResumeSession/);
    assert.match(fixture, /foreign-request[\s\S]*?old-signature[\s\S]*?old-domain[\s\S]*?late-change[\s\S]*?Resumption replay[\s\S]*?Unsafe resumption challenge issued/);
});

test('independent resumption signer reviews exact historical proof and fresh broker challenge', async () => {
    const resume = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationRecoveryResumeSession.cs', 'utf8');
    const signer = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationRecoveryResumeSigner.cs', 'utf8');
    const key = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationRecoveryReviewerKey.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefMigrationRecoveryResumeSignerTests.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(resume, /this.proof = CefMigrationRecoveryConsumedRecord.Parse\(proof.CopyRecord\(\)\);\s*proofDigest = SHA256.HashData\(this.proof.CopyRecord\(\)\);[\s\S]*?CopyReviewPackage\(\) => CefMigrationRecoveryResumeReview.Create\(request, proof\).CopyRecord\(\)/);
    assert.match(signer, /VEILMRP1[\s\S]*?request.CopyTo[\s\S]*?proof.CopyRecord\(\).CopyTo[\s\S]*?byte\[\] owned = bytes.ToArray\(\);[\s\S]*?VEILMRS1[\s\S]*?IndexOfAnyExcept\(\(byte\)0\)[\s\S]*?expiry <= 0[\s\S]*?proof.Request.Store != result.Store[\s\S]*?FixedTimeEquals\(owned.AsSpan\(48, 32\), SHA256.HashData\(proof.CopyRecord\(\)\)\)/);
    assert.match(signer, /Interlocked.Exchange\(ref attempted, 1\)[\s\S]*?reviewed.Store == expectedStore[\s\S]*?reviewed.Generation == expectedGeneration[\s\S]*?reviewed.Fresh\(clock.GetUtcNow\(\)\)[\s\S]*?clock.GetElapsedTime\(started\) < TimeSpan.FromMinutes\(2\)/);
    assert.match(signer, /FixedTimeEquals\(pin, observePin\(\)\)[\s\S]*?FixedTimeEquals\(key, proof.CopyPublicKey\(\)\)[\s\S]*?VerifyData\(CefMigrationSignedRecoveryDecision.SigningMessage\(proof.CopyDecision\(\)\),[\s\S]*?!approve\(reviewed\)[\s\S]*?CefMigrationRecoveryResumeSession.SigningMessage\(request\)[\s\S]*?signer.SignData[\s\S]*?verifier.VerifyData\(message, signature/);
    assert.match(key, /SignResumeInstalled\([\s\S]*?WindowsIdentity.GetCurrent\(true\)[\s\S]*?InstalledReviewerPath[\s\S]*?CefRecoveryAdministratorPolicy.RequireSame\(administrator,[\s\S]*?OpenMigrationRecoveryReviewerInstalled\(owner, administrator, Current\)[\s\S]*?CngKey.Open\(KeyName, CngProvider.MicrosoftSoftwareKeyStorageProvider, CngKeyOpenOptions.None\)[\s\S]*?key.ExportPolicy != CngExportPolicies.None \|\| key.KeyUsage != CngKeyUsages.Signing[\s\S]*?CefMigrationRecoveryResumeSigner\(\).Sign\(package, expectedStore, expectedGeneration, signer,/);
    assert.doesNotMatch(signer + key, /CngKey.Create\(|CngKey.Import\(|\.Delete\(|ExportECPrivateKey|ExportPkcs8PrivateKey|File.Write|FinalizeLibraryRecovery/);
    assert.doesNotMatch(protocol, /CefMigrationRecoveryResumeSigner|SignResumeInstalled|CopyReviewPackage/);
    assert.doesNotMatch(broker, /CefMigrationRecoveryResumeSigner|SignResumeInstalled/);
    assert.equal([...broker.matchAll(/completion\.CopyReviewPackage\(\)/g)].length, 1);
    assert.equal([...broker.matchAll(/CopyReviewPackage/g)].length, 1);
    assert.match(fixture, /old-bad-signature[\s\S]*?old-foreign-key[\s\S]*?wrong-proof[\s\S]*?cancel-during[\s\S]*?mutated-review-copy[\s\S]*?Resumption signer\/verifier round trip failed[\s\S]*?Resumption signer replay/);
});

test('resumption intent persists only exact guarded evidence and never authorizes recovery', async () => {
    const resume = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationRecoveryResumeSession.cs', 'utf8');
    const disk = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationRecoveryConsumptionFile.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(resume, /VEILMRI1[\s\S]*?package.CopyTo[\s\S]*?signature.CopyTo[\s\S]*?key.CopyTo[\s\S]*?FixedTimeEquals\(result.Review.Proof.CopyPublicKey\(\), result.CopyPublicKey\(\)\)/);
    assert.match(resume, /!active \|\| failed \|\| Environment.CurrentManagedThreadId != thread[\s\S]*?Trusted\(\) && Same\(\) && Trusted\(\) && Current\(\)[\s\S]*?failed = true[\s\S]*?persist\(intent, Guard\) && Guard\(\)[\s\S]*?finally \{ active = false; \}/);
    assert.match(resume, /RecordOnce\([\s\S]*?VerifyOnce\([\s\S]*?receipt = CefMigrationRecoveryConsumptionResult.ConsumptionUncertain;\s*receipt = writer\(intent, guard\)[\s\S]*?Consumed && !accepted/);
    assert.match(resume, /RecordInstalledIntent\([\s\S]*?OpenMigrationRecoveryInstalled\(Current\)[\s\S]*?session.RecordOnce[\s\S]*?CefMigrationRecoveryResumeIntentFile.Persist/);
    assert.match(disk, /Inventory\(InstalledDirectory, pins\).Length == 0 &&\s*!CefMigrationRecoveryResumeIntentFile.AnyReserved/);
    assert.match(disk, /names.Length == 0[\s\S]*?!CefMigrationRecoveryResumeIntentFile.AnyReserved\(directory, pins\)/);
    const intent = disk.slice(disk.indexOf('internal static class CefMigrationRecoveryResumeIntentFile'));
    assert.match(intent, /migration-resumption.intent[\s\S]*?migration-resumption\*[\s\S]*?FileMode.CreateNew[\s\S]*?FileOptions.WriteThrough[\s\S]*?Flush\(flushToDisk: true\)[\s\S]*?ReadExact\(file, destination, record.Length, sid\)/);
    assert.doesNotMatch(intent, /File.Delete|File.Move|File.Replace|FileMode.OpenOrCreate|FinalizeLibraryRecovery|AdvanceAnchor/);
    assert.doesNotMatch(broker + protocol, /RecordInstalledIntent|CefMigrationRecoveryResumeIntent/);
});

test('retained resumption intent matches both historical signatures without new authority', async () => {
    const reconcile = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationRecoveryReconciliation.cs', 'utf8');
    const disk = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationRecoveryConsumptionFile.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(reconcile, /MatchesHistoricalIntent\([\s\S]*?review.Store != expectedStore[\s\S]*?FixedTimeEquals\(review.Proof.CopyRecord\(\), original.CopyRecord\(\)\)[\s\S]*?FixedTimeEquals\(key, original.CopyPublicKey\(\)\)/);
    assert.match(reconcile, /bool Historical\(\) => MatchesHistoricalSignature\(original, expectedStore, observeMatched, observePin, current\);[\s\S]*?!Trusted\(\) \|\| !Historical\(\) \|\| !Trusted\(\)[\s\S]*?VerifyData\(CefMigrationRecoveryResumeSession.SigningMessage\(review.CopyRequest\(\)\),[\s\S]*?return Trusted\(\) && Historical\(\) && Trusted\(\) && current\(\)/);
    assert.match(reconcile, /InspectIntentInstalled\([\s\S]*?OpenMigrationRecoveryInstalled\(Current\)[\s\S]*?CefMigrationRecoveryResumeIntentFile.InspectIntentInstalled\(Current, \(intent, retainedIntent\) =>[\s\S]*?CefMigrationRecoveryConsumptionFile.InspectInstalled\(retainedIntent, \(proof, retainedBoth\) =>[\s\S]*?MatchesHistoricalIntent\(intent, proof, expectedStore,[\s\S]*?trust.ReadTrustedDigest, retainedBoth/);
    const start = disk.indexOf('private static CefMigrationRecoveryReconciliationResult InspectCore(', disk.indexOf('internal static class CefMigrationRecoveryResumeIntentFile'));
    const end = disk.indexOf('private static string[] Inventory(', start);
    const read = disk.slice(start, end);
    assert.ok(start >= 0 && end > start);
    assert.match(read, /DirectoryPins.Open\(directory, sid\)[\s\S]*?FileMode.Open, FileAccess.Read, FileShare.Read[\s\S]*?ReadExact\(file, path, CefMigrationRecoveryResumeIntent.Size, sid\)[\s\S]*?CefMigrationRecoveryResumeIntent.Parse\(exact\)/);
    assert.match(read, /!active \|\| failed \|\| Environment.CurrentManagedThreadId != thread[\s\S]*?FixedTimeEquals\(exact,[\s\S]*?failed = true[\s\S]*?Retained\(\) && inspect\(proof, Retained\) && Retained\(\)[\s\S]*?finally \{ active = false; \}/);
    assert.doesNotMatch(read, /FileMode.Create|FileAccess.Write|\.Write\(|File.Delete|File.Move|Directory.Delete/);
    assert.doesNotMatch(broker + protocol, /InspectIntentInstalled|MatchesHistoricalIntent/);
});

test('migration completion prediction retains real armed evidence and only projects a clean journal', async () => {
    const match = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationTransactionMatch.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefMigrationTransactionMatchTests.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const plan = match.slice(match.indexOf('internal static CompletionPlan? PlanCompletion('), match.indexOf('// The real adapter owns retained namespace custody.'));
    assert.match(plan, /new StableStorage\(storage\)[\s\S]*?Inspect\(claim, key, expectedStore, protectedRoot, stable, Current\)[\s\S]*?!armed.Armed \|\| !armed.Anchor.IsImmediateSuccessor\(anchor\)[\s\S]*?armed.Complete\(anchor\).CopyRecord\(\)/);
    assert.match(plan, /new CompletionProjection\(stable, anchor, before, after\)[\s\S]*?projected\?.Disposition != CefLibraryRecoveryDisposition.Clean[\s\S]*?var fresh = Inspect[\s\S]*?FixedTimeEquals\(matched.CopyFingerprint\(\), fresh.CopyFingerprint\(\)\)[\s\S]*?var again = CefLibraryRecoveryInspector.Inspect[\s\S]*?FixedTimeEquals\(projected.CopyFingerprint\(\), again.CopyFingerprint\(\)\)[\s\S]*?finally \{ if \(!accepted\) key.Revoke\(\); \}/);
    assert.match(plan, /!anchor.Matches\(observed\)[\s\S]*?!before.AsSpan\(\).SequenceEqual\(inner.ReadJournal\(\)\)[\s\S]*?return after.ToArray\(\)/);
    assert.doesNotMatch(plan, /ReplaceFlushed|File.Write|File.Delete|AdvanceAnchor|FinalizeLibraryRecovery/);
    assert.doesNotMatch(broker + protocol, /PlanCompletion|CompletionProjection/);
    assert.match(fixture, /Completion projection modified real evidence[\s\S]*?Completion plan binding mismatch[\s\S]*?Predicted clean fingerprint mismatch/);
});

test('fresh migration completion authorization is bound to retained intent and exact plan', async () => {
    const auth = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationCompletionAuthorization.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefMigrationTransactionMatchTests.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(auth, /Size = 144[\s\S]*?VEILMFA1[\s\S]*?store.TryWriteBytes[\s\S]*?generation.TryWriteBytes[\s\S]*?intentDigest.CopyTo\(request, 40\)[\s\S]*?planDigest.CopyTo\(request, 72\)[\s\S]*?RandomNumberGenerator.Fill\(request.AsSpan\(104, 32\)\)[\s\S]*?expires.UtcTicks/);
    assert.match(auth, /VEIL-CEF-MIGRATION-COMPLETION-AUTHORIZATION-v1/);
    assert.match(auth, /DigestPlan\([\s\S]*?FixedTimeEquals\(armed, library.CopyRecord\(\).AsSpan\(57, 32\)\)[\s\S]*?!old.Armed \|\| next.Armed[\s\S]*?old.Complete\(next.Anchor\).CopyRecord\(\)[\s\S]*?VEIL-CEF-MIGRATION-COMPLETION-PLAN-v1[\s\S]*?digest.AppendData\(after\)/);
    assert.match(auth, /FixedTimeEquals\(expectedPlan, DigestPlan\(fresh, store\)\)[\s\S]*?MatchesHistoricalIntent\(intent, original, store, Evidence, observePin, current\)/);
    assert.match(auth, /Interlocked.Exchange\(ref attempted, 1\)[\s\S]*?owner == expectedOwner && generation == expectedGeneration[\s\S]*?clock.GetElapsedTime\(started\) < TimeSpan.FromMinutes\(2\)[\s\S]*?FixedTimeEquals\(request, exact\)[\s\S]*?FixedTimeEquals\(intentDigest, SHA256.HashData\(intent.CopyRecord\(\)\)\)/);
    assert.match(auth, /bool Same\(\)[\s\S]*?if \(!historyVerified\)[\s\S]*?historyVerified = Match\(intent, original, store, planDigest, observe, observePin, Trusted\);[\s\S]*?FixedTimeEquals\(planDigest, DigestPlan\(fresh, store\)\)[\s\S]*?FixedTimeEquals\(original.Request.Evidence.CopyRecord\(\), fresh.Evidence.CopyRecord\(\)\)[\s\S]*?verifier.VerifyData\(SigningMessage\(exact\), signed,[\s\S]*?if \(!Trusted\(\) \|\| !Same\(\) \|\| !Trusted\(\)\) return false;[\s\S]*?return Trusted\(\) && Same\(\) && Trusted\(\) && Current\(\)/);
    assert.doesNotMatch(auth, /File.Write|File.Delete|ReplaceFlushed|AdvanceAnchor|FinalizeLibraryRecovery|SignData\(/);
    // Only the length guard of the trusted completion bridge may name
    // the fresh authorization type; signing and parsing remain separate.
    const route = broker.slice(broker.indexOf('private async Task<CefLibraryRecoveryFinalizationResult> CompleteRegisteredMigrationAndReportAsync('), broker.indexOf('// Operation-local read-only result listener.'));
    const bounds = 'reviewed.Length != CefMigrationCompletionAuthorization.Size ||';
    assert.equal(route.split(bounds).length, 2);
    assert.match(route, /completionGeneration == Guid.Empty \|\| reviewed.Length != CefMigrationCompletionAuthorization.Size \|\|[\s\S]*?return CefLibraryRecoveryFinalizationResult.Refused;[\s\S]*?await serial.WaitAsync\(stop\)/);
    assert.doesNotMatch(broker.replace(bounds, '') + protocol, /CefMigrationCompletionAuthorization|VEILMFA1/);
    assert.match(fixture, /old-domain[\s\S]*?changed-plan[\s\S]*?late-change[\s\S]*?Completion authorization replay[\s\S]*?Unmatched completion plan admitted/);
});

test('completion reviewer receives exact owned plan and signs only after independent consent', async () => {
    const auth = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationCompletionAuthorization.cs', 'utf8');
    const signer = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationRecoveryResumeSigner.cs', 'utf8');
    const key = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationRecoveryReviewerKey.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefMigrationTransactionMatchTests.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const completion = signer.slice(signer.indexOf('internal sealed class CefMigrationCompletionSigner'));
    assert.match(auth, /reviewPackage = CefMigrationCompletionReview.Create\(request, intent, observation\).CopyRecord\(\)[\s\S]*?CopyReviewPackage\(\) => reviewPackage.ToArray\(\)/);
    assert.match(auth, /VEILMFP1[\s\S]*?intent.CopyRecord\(\).CopyTo[\s\S]*?Append\(plan.ArmedFingerprint, 32\)[\s\S]*?Append\(plan.AfterJournal, CefLibraryRecoveryJournalRecord.Size\)[\s\S]*?var result = Parse\(bytes\)/);
    assert.match(auth, /new CefMigrationCompletionReview\(owned\)[\s\S]*?FixedTimeEquals\(owned.AsSpan\(48, 32\), SHA256.HashData\(intent.CopyRecord\(\)\)\)[\s\S]*?FixedTimeEquals\(owned.AsSpan\(80, 32\),[\s\S]*?DigestPlan\(result.Observation, result.Store\)/);
    assert.match(completion, /Interlocked.Exchange\(ref attempted, 1\)[\s\S]*?reviewed.Store == expectedStore[\s\S]*?reviewed.Generation == expectedGeneration[\s\S]*?reviewed.Fresh\(clock.GetUtcNow\(\)\)/);
    assert.match(completion, /FixedTimeEquals\(key, proof.CopyPublicKey\(\)\)[\s\S]*?FixedTimeEquals\(key, intent.CopyPublicKey\(\)\)[\s\S]*?VerifyData\(CefMigrationSignedRecoveryDecision.SigningMessage[\s\S]*?VerifyData\(CefMigrationRecoveryResumeSession.SigningMessage[\s\S]*?!approve\(reviewed\)[\s\S]*?CefMigrationCompletionAuthorization.SigningMessage\(request\)[\s\S]*?signer.SignData[\s\S]*?verifier.VerifyData\(message, signature/);
    assert.match(key, /SignCompletionInstalled\([\s\S]*?WindowsIdentity.GetCurrent\(true\)[\s\S]*?InstalledReviewerPath[\s\S]*?OpenMigrationRecoveryReviewerInstalled[\s\S]*?CngKey.Open\(KeyName,[\s\S]*?key.ExportPolicy != CngExportPolicies.None \|\| key.KeyUsage != CngKeyUsages.Signing[\s\S]*?new CefMigrationCompletionSigner\(\).Sign/);
    assert.doesNotMatch(completion + key, /File.Write|File.Delete|ReplaceFlushed|AdvanceAnchor|CngKey.Create|CngKey.Import/);
    assert.doesNotMatch(broker + protocol, /CefMigrationCompletionSigner|SignCompletionInstalled|VEILMFP1/);
    assert.match(fixture, /sign-bad-history[\s\S]*?sign-bad-resume[\s\S]*?sign-cancel-during[\s\S]*?sign-mutate-copy[\s\S]*?Completion signer\/verifier round trip failed[\s\S]*?Completion signer replay/);
});


test('installed completion observation derives exact plan under protected read-only custody', async () => {
    const profile = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedProfileLease.cs', 'utf8');
    const root = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryProtectedRootLease.cs', 'utf8');
    const registered = await readFile('apps/broker/Veil.VolumeBroker/CefRegisteredProfileLease.cs', 'utf8');
    const joint = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationJointRecoveryObservation.cs', 'utf8');
    const auth = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationCompletionAuthorization.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefLibraryInitializationWindowsFixture.cs', 'utf8');
    assert.match(profile, /InspectMigrationCompletion\([\s\S]*?if \(!accessVerified\)[\s\S]*?accessVerified = false;[\s\S]*?CefMigrationTransactionMatch.PlanCompletion\(claim, key, store, protectedRoot,\s*new EvidenceStorage\(snapshot, readAnchor, readJournal\), Current\)/);
    assert.match(root, /InspectMigrationCompletionInstalled[\s\S]*?RequireServiceIdentity\(\);[\s\S]*?OpenInstalled\(store, blob, check, readOnly: true\)[\s\S]*?private CefMigrationTransactionMatch.CompletionPlan\? InspectMigrationCompletionBound[\s\S]*?using var journal = openJournal\(Current\)[\s\S]*?profile.InspectLibraryRecoveryEvidence\(ReadAnchor\(\)\)[\s\S]*?inspection.RequireUserAccess\(access\)[\s\S]*?inspection.InspectMigrationCompletion\(claim, Key, store, blob, ReadAnchor, journal.ReadRecord, Current\)[\s\S]*?finally \{ retired = true; key\?\.Revoke\(\); \}/);
    assert.match(registered, /ExportMigrationCompletion\([\s\S]*?CefLibraryRegistrationLease.OpenInstalled[\s\S]*?library.OpenExistingRoot\(\)[\s\S]*?library.CopyRecoveryRegistration\(\)[\s\S]*?WithLibraryRecoveryToken[\s\S]*?root.InspectMigrationCompletionInstalled\(profile, access, Bound, claim\)[\s\S]*?CefLibraryRecoveryReviewExport.Create\(evidence, registrationBytes\)[\s\S]*?finally \{ retired = true; \}/);
    assert.match(joint, /ReadCompletionInstalled[\s\S]*?WithConsumedEvidenceInstalled[\s\S]*?claim.Request.StoreId != expectedStore[\s\S]*?profile.ExportMigrationCompletion\(token, evidenceCurrent, claim\)[\s\S]*?CefMigrationMatchedRecoveryEvidence.Create\(migration, result.Library\)[\s\S]*?DigestPlan\(completion, expectedStore\)/);
    assert.match(auth, /CefInstalledMigrationCompletionAuthorization[\s\S]*?OpenMigrationRecoveryInstalled\(Current\)[\s\S]*?InspectIntentInstalled\(Current, \(intent, retainedIntent\)[\s\S]*?InspectInstalled\(retainedIntent, \(proof, retainedBoth\)[\s\S]*?ReadCompletionInstalled[\s\S]*?inspect\(intent, proof, Observe, trust.ReadTrustedDigest, retainedBoth\)/);
    assert.match(auth, /VerifyInstalled[\s\S]*?Interlocked.Exchange\(ref attempted, 1\)[\s\S]*?WithEvidence[\s\S]*?session.VerifyOnce/);
    assert.doesNotMatch(protocol, /CefInstalledMigrationCompletionAuthorization|ReadCompletionInstalled|ExportMigrationCompletion|InspectMigrationCompletion/);
    assert.doesNotMatch(broker, /ReadCompletionInstalled|ExportMigrationCompletion|InspectMigrationCompletion/);
    assert.equal([...broker.matchAll(/CefInstalledMigrationCompletionAuthorization/g)].length, 4);
    assert.match(fixture, /Unanchored completion plan admitted[\s\S]*?completion-valid[\s\S]*?completion-revoked[\s\S]*?completion-wrong-claim[\s\S]*?Completion root lifetime remained usable[\s\S]*?Completion observation mutated generation files/);
    requireInstalledJournalRoutes(root);
});

test('completion execution record consumes exact fresh signed approval before any journal mutation', async () => {
    const auth = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationCompletionAuthorization.cs', 'utf8');
    const disk = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationRecoveryConsumptionFile.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefMigrationTransactionMatchTests.cs', 'utf8');
    const native = await readFile('tests/security/CefProcessBindingCheck/CefMigrationRecoveryConsumptionWindowsTests.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const execution = disk.slice(disk.indexOf('internal static class CefMigrationCompletionExecutionFile'));
    assert.match(auth, /VEILMFE1[\s\S]*?review.CopyTo[\s\S]*?signature.CopyTo[\s\S]*?key.CopyTo[\s\S]*?FixedTimeEquals\(result.Review.Intent.CopyPublicKey\(\), result.CopyPublicKey\(\)\)/);
    assert.match(auth, /!active \|\| failed \|\| Environment.CurrentManagedThreadId != thread[\s\S]*?Trusted\(\) && Same\(\) && Trusted\(\) && Current\(\)[\s\S]*?failed = true[\s\S]*?CefMigrationCompletionExecutionRecord.Create\(CopyReviewPackage\(\), signed, key\)[\s\S]*?persist\(record, Guard\) && Guard\(\)[\s\S]*?finally \{ active = false; \}/);
    assert.match(auth, /RecordOnce\([\s\S]*?VerifyOnce\([\s\S]*?receipt = CefMigrationRecoveryConsumptionResult.ConsumptionUncertain;\s*receipt = writer\(record, guard\)[\s\S]*?Consumed && !accepted/);
    assert.match(auth, /RecordInstalledExecution\([\s\S]*?Interlocked.Exchange\(ref attempted, 1\)[\s\S]*?WithEvidence[\s\S]*?!CefMigrationCompletionExecutionFile.EmptyInstalled\(\)[\s\S]*?session.RecordOnce[\s\S]*?CefMigrationCompletionExecutionFile.Persist[\s\S]*?Consumed && !matched/);
    assert.match(disk, /!CefMigrationRecoveryResumeIntentFile.AnyReserved\(InstalledDirectory, pins\) &&\s*!CefMigrationCompletionExecutionFile.AnyReserved\(InstalledDirectory, pins\)/);
    assert.match(execution, /migration-finalization.execution[\s\S]*?migration-finalization\*[\s\S]*?FileMode.CreateNew[\s\S]*?FileOptions.WriteThrough[\s\S]*?Flush\(flushToDisk: true\)[\s\S]*?ReadExact\(file, destination, record.Length, sid\)/);
    assert.match(execution, /FileMode.Open, FileAccess.Read, FileShare.Read[\s\S]*?CefMigrationCompletionExecutionRecord.Parse\(exact\)[\s\S]*?finally \{ active = false; \}/);
    assert.doesNotMatch(execution, /File.Delete|File.Move|File.Replace|FileMode.OpenOrCreate|FinalizeLibraryRecovery|AdvanceAnchor|ReplaceFlushed/);
    assert.doesNotMatch(broker + protocol, /RecordInstalledExecution|CefMigrationCompletionExecutionRecord|VEILMFE1/);
    assert.match(fixture, /execution-bad-signature[\s\S]*?execution-guard-latched[\s\S]*?Execution guard escaped[\s\S]*?Completion execution replay admitted/);
    assert.match(native, /execution-partial[\s\S]*?execution-orphan[\s\S]*?Execution record readback mismatch[\s\S]*?Orphan execution marker admitted earlier stage[\s\S]*?Restart admitted existing execution marker/);
});


test('historical completion restart classifies exact authenticated armed or clean state without authorization', async () => {
    const match = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationTransactionMatch.cs', 'utf8');
    const reconcile = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationRecoveryReconciliation.cs', 'utf8');
    const profile = await readFile('apps/broker/Veil.VolumeBroker/CefProtectedProfileLease.cs', 'utf8');
    const root = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryProtectedRootLease.cs', 'utf8');
    const registered = await readFile('apps/broker/Veil.VolumeBroker/CefRegisteredProfileLease.cs', 'utf8');
    const joint = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationJointRecoveryObservation.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefMigrationTransactionMatchTests.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(match, /ObserveRestart\([\s\S]*?var stable = new StableStorage\(storage\)[\s\S]*?before.AsSpan\(\).SequenceEqual\(actual\)[\s\S]*?!after.AsSpan\(\).SequenceEqual\(actual\)[\s\S]*?CefLibraryRecoveryInspector.Inspect\(key, expectedStore, protectedRoot, stable, Current\)[\s\S]*?new CompletionProjection\(stable, anchor, after, before\)[\s\S]*?PlanCompletion\(claim, key, expectedStore, protectedRoot, historic, Current\)[\s\S]*?actual.AsSpan\(\).SequenceEqual\(stable.ReadJournal\(\)\)[\s\S]*?finally \{ if \(!accepted\) key.Revoke\(\); \}/);
    assert.match(reconcile, /CefMigrationCompletionRestartState[\s\S]*?Unresolved, ArmedObserved, CleanObserved/);
    assert.match(reconcile, /Classify\([\s\S]*?FixedTimeEquals\(review.Intent.CopyRecord\(\), intent.CopyRecord\(\)\)[\s\S]*?DigestPlan\(fresh.Observation, expectedStore\)[\s\S]*?state != fresh.State[\s\S]*?MatchesHistoricalIntent\(intent, original, expectedStore,[\s\S]*?VerifyData\(CefMigrationCompletionAuthorization.SigningMessage\(review.CopyRequest\(\)\),[\s\S]*?return Trusted\(\) && History\(\) && Trusted\(\) && current\(\) \? state : unresolved/);
    assert.match(profile, /InspectMigrationRestart\([\s\S]*?if \(!accessVerified\)[\s\S]*?accessVerified = false;[\s\S]*?ObserveRestart\(claim, key, store, protectedRoot,[\s\S]*?new EvidenceStorage\(snapshot, readAnchor, readJournal\), reviewed, Current\)/);
    assert.match(root, /InspectMigrationRestartInstalled[\s\S]*?OpenInstalled\(store, blob, check, readOnly: true\)[\s\S]*?private CefMigrationCompletionRestartObservation\? InspectMigrationRestartBound[\s\S]*?using var journal = openJournal\(Current\)[\s\S]*?inspection.RequireUserAccess\(access\)[\s\S]*?inspection.InspectMigrationRestart\(claim, Key, store, blob, ReadAnchor, journal.ReadRecord, reviewed, Current\)[\s\S]*?finally \{ retired = true; key\?\.Revoke\(\); \}/);
    assert.match(registered, /ExportMigrationRestart\([\s\S]*?library.CopyRecoveryRegistration\(\)[\s\S]*?root.InspectMigrationRestartInstalled\(profile, access, Bound, claim, reviewed\)[\s\S]*?restart.Plan.ArmedFingerprint[\s\S]*?CefLibraryRecoveryReviewExport.Create\(evidence, registrationBytes\)/);
    assert.match(joint, /ReadRestartInstalled[\s\S]*?WithConsumedEvidenceInstalled[\s\S]*?profile.ExportMigrationRestart\(token, evidenceCurrent, claim, reviewed\)[\s\S]*?new CefMigrationCompletionRestartEvidence\(result.Restart.State, completion\)/);
    assert.match(reconcile, /ClassifyInstalled[\s\S]*?InspectExecutionInstalled\(Current, \(execution, retainedExecution\)[\s\S]*?InspectIntentInstalled\(retainedExecution, \(intent, retainedIntent\)[\s\S]*?InspectInstalled\(retainedIntent, \(proof, retainedAll\)[\s\S]*?ReadRestartInstalled[\s\S]*?execution.Review.Observation.Plan, cancellation\), trust.ReadTrustedDigest, retainedAll/);
    assert.doesNotMatch(reconcile + match, /ReplaceFlushed|File.Delete|File.Move|AdvanceAnchor|RecordInstalledExecution|VerifyOnce\(/);
    assert.doesNotMatch(broker + protocol, /ClassifyInstalled|ReadRestartInstalled|CefMigrationCompletionReconciliation|InspectMigrationRestart/);
    assert.match(fixture, /restart-armed[\s\S]*?restart-clean[\s\S]*?restart-bad-signature[\s\S]*?restart-state-change[\s\S]*?Restart reconciliation modified real evidence/);
    requireInstalledJournalRoutes(root);
});

test('migration journal execution requires fresh signed durable marker and exact single replacement', async () => {
    const execute = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationJournalCompletion.cs', 'utf8');
    const auth = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationCompletionAuthorization.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefMigrationTransactionMatchTests.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const root = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryProtectedRootLease.cs', 'utf8');
    assert.match(auth, /internal bool IsLive\(ClientIdentity expectedOwner, Guid expectedGeneration\) =>[\s\S]*?owner == expectedOwner && generation == expectedGeneration[\s\S]*?clock.GetUtcNow\(\) < expires && clock.GetElapsedTime\(started\) < TimeSpan.FromMinutes\(2\)/);
    assert.match(execute, /Interlocked.Exchange\(ref attempted, 1\)[\s\S]*?session.IsLive\(owner, generation\)[\s\S]*?FixedTimeEquals\(pin, observePin\(\)\)[\s\S]*?session.IsLive\(owner, generation\)/);
    assert.match(execute, /CefMigrationRecoveryEvidence.Create\(CefMigrationRecoveryDisposition.BoundClaimed,[\s\S]*?approval.CopyRecord\(\), claim.CopyRecord\(\)[\s\S]*?PlanCompletion\(claim, key, store, root, storage, Current\)[\s\S]*?CefMigrationMatchedRecoveryEvidence.Create\(migration, library\)/);
    assert.match(execute, /session.RecordOnce\([\s\S]*?marker = record.CopyRecord\(\);[\s\S]*?persist\(record, guard\)[\s\S]*?receipt != CefMigrationRecoveryConsumptionResult.Consumed[\s\S]*?inspectMarker\([\s\S]*?FixedTimeEquals\(marker, record.CopyRecord\(\)\)[\s\S]*?!SameArmed\(\) \|\| !JournalMatches\(plan.BeforeJournal\) \|\| !Retained\(\)/);
    assert.match(execute, /journalAttempted = true;\s*if \(!journal.ReplaceFlushed\(plan.BeforeJournal, plan.AfterJournal\)[\s\S]*?JournalMatches\(plan.AfterJournal\)[\s\S]*?ObserveRestart\(claim, key, store, root, storage, plan, Retained\)[\s\S]*?CleanObserved[\s\S]*?retained && !scopeViolation && finished && journalAttempted && Current\(\)/);
    assert.match(execute, /!active \|\| entered \|\| Environment.CurrentManagedThreadId != thread[\s\S]*?scopeViolation = true[\s\S]*?retainedFailed = true[\s\S]*?finally \{ active = false; \}[\s\S]*?CompletionUncertain[\s\S]*?finally \{ key.Revoke\(\); \}/);
    assert.equal([...execute.matchAll(/journal\.ReplaceFlushed\(/g)].length, 1);
    assert.doesNotMatch(execute, /File\.|Directory\.|AdvanceAnchor|StageNew|PublishNew|OpenInstalled/);
    assert.doesNotMatch(broker + protocol, /CefMigrationJournalCompletion/);
    assert.match(fixture, /journal-bad-signature[\s\S]*?journal-marker-mismatch[\s\S]*?journal-write-throw-after[\s\S]*?journal-marker-repeat-callback[\s\S]*?Journal mutation preceded exact durable marker[\s\S]*?Journal execution replay or key lifetime escaped/);
    requireInstalledJournalRoutes(root);
});


test('installed migration execution retains all native custody and adds only exact writer route', async () => {
    const auth = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationCompletionAuthorization.cs', 'utf8');
    const recovery = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationRecoveryObservation.cs', 'utf8');
    const registered = await readFile('apps/broker/Veil.VolumeBroker/CefRegisteredProfileLease.cs', 'utf8');
    const root = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryProtectedRootLease.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefLibraryInitializationWindowsFixture.cs', 'utf8');
    const native = await readFile('tests/security/CefProcessBindingCheck/CefMigrationRecoveryObservationTests.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(auth, /CompleteInstalledExecution\([\s\S]*?Interlocked.Exchange\(ref attempted, 1\)[\s\S]*?session.IsLive\(owner, generation\)[\s\S]*?token.VerifiedMigrationOwner\(\) != owner[\s\S]*?OpenMigrationRecoveryInstalled\(Current\)[\s\S]*?InspectIntentInstalled\(Current, \(intent, retainedIntent\)[\s\S]*?InspectInstalled\(retainedIntent, \(proof, retainedBoth\)[\s\S]*?WithConsumedApprovalInstalled[\s\S]*?using var profile = openProfile\(retainedClaim\)[\s\S]*?profile.CompleteMigration\(token, session, owner, generation, intent, proof,[\s\S]*?trust.ReadTrustedDigest, retainedClaim\)/);
    assert.match(auth, /receipt == CefLibraryRecoveryFinalizationResult.Finalized &&\s*\(result != CefMigrationRecoveryReconciliationResult.MatchedHistoricalSignature \|\| !Current\(\)\)[\s\S]*?CompletionUncertain/);
    assert.match(recovery, /WithConsumedApprovalInstalled[\s\S]*?RequireService\(\);[\s\S]*?correlateApproval: correlate[\s\S]*?correlate = \(boundClaim, check\) => correlateApproval\(approval, boundClaim, check\)/);
    assert.match(recovery, /Environment.CurrentManagedThreadId != thread[\s\S]*?EvidenceCurrent\(\)[\s\S]*?finally \{ active = false; \}/);
    assert.match(registered, /CompleteMigration\([\s\S]*?CefLibraryRegistrationLease.OpenInstalled[\s\S]*?library.OpenExistingRoot\(\)[\s\S]*?library.CopyRecoveryRegistration\(\)[\s\S]*?WithLibraryRecoveryToken[\s\S]*?library.RequireCurrent\(\)[\s\S]*?root.CompleteMigrationInstalled[\s\S]*?finally \{ retired = true; \}/);
    assert.match(root, /CompleteMigrationInstalled[\s\S]*?RequireServiceIdentity\(\);[\s\S]*?OpenInstalled\(store, blob, check\)[\s\S]*?CefMigrationCompletionExecutionFile.Persist,[\s\S]*?InspectExecutionInstalled\(check, inspect\)/);
    assert.match(root, /private CefLibraryRecoveryFinalizationResult CompleteMigrationBound[\s\S]*?using var journal = openJournal\(Current\)[\s\S]*?using var inspection = profile.InspectLibraryRecoveryEvidence\(ReadAnchor\(\)\)[\s\S]*?inspection.RequireUserAccess\(access\)[\s\S]*?inspection.FinalizeEvidence\(Key, store, blob, ReadAnchor, journal,[\s\S]*?new CefMigrationJournalCompletion\(\).Run[\s\S]*?persist, inspect => inspectMarker\(check, inspect\), observePin, check[\s\S]*?finally \{ retired = true; key\?\.Revoke\(\); \}/);
    assert.equal([...root.matchAll(/new CefMigrationJournalCompletion\(\)/g)].length, 1);
    assert.match(fixture, /journal-migration-completion[\s\S]*?InspectIntentFixture[\s\S]*?InspectFixture[\s\S]*?executionRoot.CompleteMigrationFixture[\s\S]*?Native migration marker ordering failed[\s\S]*?Native migration journal exact transition mismatch[\s\S]*?Native migration execution modified immutable evidence/);
    assert.match(native, /scope-approval-success[\s\S]*?scope-approval-empty[\s\S]*?Retained approval bytes mismatch/);
    assert.doesNotMatch(protocol, /CompleteInstalledExecution|CompleteMigrationInstalled|CefMigrationJournalCompletion/);
    assert.doesNotMatch(broker, /CompleteMigrationInstalled|CefMigrationJournalCompletion/);
    assert.equal([...broker.matchAll(/CompleteInstalledExecution\(/g)].length, 1);
    requireInstalledJournalRoutes(root);
});


test('completion revalidates live armed evidence without recursive full plan reconstruction', async () => {
    const execute = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationJournalCompletion.cs', 'utf8');
    const auth = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationCompletionAuthorization.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefMigrationTransactionMatchTests.cs', 'utf8');
    const native = await readFile('tests/security/CefProcessBindingCheck/CefLibraryInitializationWindowsFixture.cs', 'utf8');
    assert.match(execute, /authenticatedPlan = null;[\s\S]*?if \(authenticatedPlan is null\)[\s\S]*?PlanCompletion\(claim, key, store, root, storage, Current\)[\s\S]*?DigestPlan\(observation, store\)[\s\S]*?authenticatedPlan = actual;[\s\S]*?CefLibraryRecoveryInspector.Inspect\(key, store, root, storage, Current\)[\s\S]*?FixedTimeEquals\(authenticatedPlan.ArmedFingerprint, evidence.CopyFingerprint\(\)\)[\s\S]*?!JournalMatches\(plan.BeforeJournal\) \|\| !Current\(\)/);
    assert.equal([...execute.matchAll(/CefMigrationTransactionMatch\.PlanCompletion\(/g)].length, 2);
    assert.match(auth, /bool historyVerified = false;[\s\S]*?historyVerified = Match\(intent, original, store, planDigest, observe, observePin, Trusted\)[\s\S]*?return Trusted\(\) && observe\(\) is \{ \} fresh[\s\S]*?verifier.VerifyData\(SigningMessage\(exact\), signed,[\s\S]*?if \(!Trusted\(\) \|\| !Same\(\) \|\| !Trusted\(\)\) return false/);
    assert.match(fixture, /journal-corrupt-during-marker[\s\S]*?journal-corrupt-before-write[\s\S]*?Invalid signature triggered generation scans[\s\S]*?Excessive repeated completion generation scans/);
    assert.match(native, /DIAGNOSTIC: native migration completion invalidSignature=[\s\S]*?elapsedMs=[\s\S]*?live=/);
});

test('native retained marker stage uses bounded live custody without relaxing full pre/post evidence', async () => {
    const execute = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationJournalCompletion.cs', 'utf8');
    const auth = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationCompletionAuthorization.cs', 'utf8');
    const root = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryProtectedRootLease.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefMigrationTransactionMatchTests.cs', 'utf8');
    assert.match(execute, /bool retainedNativeMarkerCustody = false/);
    assert.match(execute, /if \(!retainedNativeMarkerCustody\)\s*result = persist\(record, guard\);[\s\S]*?if \(!activeMarker \|\| markerFailed \|\| Environment.CurrentManagedThreadId != thread\)[\s\S]*?Current\(\) && JournalMatches\(plan.BeforeJournal\) && Current\(\)[\s\S]*?markerFailed = true;[\s\S]*?persist\(record, MarkerCurrent\)[\s\S]*?ConsumptionUncertain[\s\S]*?finally \{ activeMarker = false; \}/);
    assert.match(auth, /if \(!Guard\(\)\) return false;[\s\S]*?return Guard\(\) && persist\(record, Guard\) && Guard\(\);/);
    assert.match(execute, /!SameArmed\(\) \|\| !JournalMatches\(plan.BeforeJournal\) \|\| !Retained\(\)[\s\S]*?journal.ReplaceFlushed/);
    assert.match(root, /inspection.FinalizeEvidence[\s\S]*?new CefMigrationJournalCompletion\(\).Run[\s\S]*?retainedNativeMarkerCustody: true/);
    assert.equal([...root.matchAll(/retainedNativeMarkerCustody: true/g)].length, 1);
    assert.match(fixture, /foreach \(bool retainedNativeMarkerCustody in new\[\] \{ false, true \}\)[\s\S]*?journal-pin-during-marker[\s\S]*?journal-marker-guard-latched[\s\S]*?journal-marker-guard-thread[\s\S]*?Marker guard escaped its write scope/);
});



test('native completion scans keep full authority at mutation boundaries without recursive callbacks', async () => {
    const execute = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationJournalCompletion.cs', 'utf8');
    const auth = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationCompletionAuthorization.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefMigrationTransactionMatchTests.cs', 'utf8');
    assert.match(execute, /bool ScanCurrent\(\) => retainedNativeMarkerCustody[\s\S]*?!key.IsRevoked && session.IsLive\(owner, generation\)[\s\S]*?: Current\(\);/);
    assert.match(execute, /if \(!Current\(\) \|\| !JournalMatches\(plan.BeforeJournal\)\) return null;[\s\S]*?PlanCompletion\(claim, key, store, root, storage, ScanCurrent\)[\s\S]*?actual is null \|\| !JournalMatches\(plan.BeforeJournal\) \|\| !Current\(\)/);
    assert.match(execute, /Inspect\(key, store, root, storage, ScanCurrent\)[\s\S]*?FixedTimeEquals\(authenticatedPlan.ArmedFingerprint, evidence.CopyFingerprint\(\)\)[\s\S]*?!JournalMatches\(plan.BeforeJournal\) \|\| !Current\(\)/);
    assert.match(execute, /!SameArmed\(\) \|\| !JournalMatches\(plan.BeforeJournal\) \|\| !Retained\(\)[\s\S]*?journal.ReplaceFlushed[\s\S]*?!JournalMatches\(plan.AfterJournal\) \|\| !Retained\(\)[\s\S]*?ObserveRestart\(claim, key, store, root, storage, plan, ScanCurrent\)[\s\S]*?CleanObserved &&\s*JournalMatches\(plan.AfterJournal\) && Retained\(\)/);
    assert.match(auth, /if \(retainedNativeEvidence\)[\s\S]*?observe\(\) is not \{ \} first[\s\S]*?Match\(intent, original, store, planDigest, \(\) => first, observePin, Trusted\)[\s\S]*?observe\(\) is \{ \} after[\s\S]*?FixedTimeEquals\(planDigest, DigestPlan\(after, store\)\)[\s\S]*?FixedTimeEquals\(original.Request.Evidence.CopyRecord\(\), after.Evidence.CopyRecord\(\)\)[\s\S]*?Trusted\(\)/);
    assert.match(fixture, /journal-expiry-during-scan[\s\S]*?journal-pin-during-scan[\s\S]*?journal-authority-during-scan[\s\S]*?journal-expiry-during-clean-scan[\s\S]*?journal-pin-during-clean-scan[\s\S]*?authorityChecks < genericAuthorityChecks/);
});

test('installed completion result observes only the exact attempted marker without restoring authority', async () => {
    const auth = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationCompletionAuthorization.cs', 'utf8');
    const reconcile = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationRecoveryReconciliation.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefMigrationTransactionMatchTests.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    assert.match(auth, /CompleteInstalledExecution\([\s\S]*?reviewed.ToArray\(\), exactSignature = signature.ToArray\(\),\s*exactKey = publicKey.ToArray\(\)[\s\S]*?FixedTimeEquals\(session.CopyRequest\(\), exactRequest\)[\s\S]*?CefMigrationCompletionExecutionRecord.Create\(session.CopyReviewPackage\(\),\s*exactSignature, exactKey\)[\s\S]*?Volatile.Write\(ref executionAttempt, new ExecutionAttempt\(owner, generation, expected\)\)[\s\S]*?profile.CompleteMigration\(token, session, owner, generation, intent, proof,\s*exactRequest, exactSignature, exactKey/);
    assert.equal([...auth.matchAll(/Volatile\.Write\(ref executionAttempt/g)].length, 1);
    const result = auth.slice(auth.indexOf('internal CefMigrationCompletionRestartState ObserveInstalledExecutionResult('));
    assert.match(result, /Volatile.Read\(ref executionAttempt\)[\s\S]*?attempt.Owner != owner \|\| attempt.Generation != generation[\s\S]*?cancellation.IsCancellationRequested[\s\S]*?return CefMigrationCompletionRestartState.Unresolved;[\s\S]*?ClassifyInstalled\(store, owner, token, administratorProcess,[\s\S]*?cancellation, attempt.Marker\)/);
    assert.doesNotMatch(result, /RecordOnce|VerifyOnce|CompleteMigration|ReplaceFlushed|Persist|File.Delete|IsLive\(/);
    assert.match(reconcile, /expectedExecution is not null && !MatchesExpectedExecution\(execution, expectedExecution\)[\s\S]*?return unresolved;[\s\S]*?var review = execution.Review/);
    assert.match(reconcile, /MatchesExpectedExecution\(CefMigrationCompletionExecutionRecord actual,\s*CefMigrationCompletionExecutionRecord expected\) =>\s*CryptographicOperations.FixedTimeEquals\(actual.CopyRecord\(\), expected.CopyRecord\(\)\)/);
    assert.match(reconcile, /InspectExecutionInstalled\(Current, \(execution, retainedExecution\) =>\s*\(expectedExecution is null \|\| MatchesExpectedExecution\(execution, expectedExecution\)\) &&\s*retainedExecution\(\) && CefMigrationRecoveryResumeIntentFile.InspectIntentInstalled[\s\S]*?retainedAll, expectedExecution\)/);
    assert.match(fixture, /restart-exact-clean-marker[\s\S]*?restart-exact-armed-marker[\s\S]*?restart-other-challenge[\s\S]*?restart-other-signature[\s\S]*?restart-exact-invalid-signature[\s\S]*?Wrong execution marker reached protected observation/);
    assert.doesNotMatch(broker + protocol, /ObserveInstalledExecutionResult|MatchesExpectedExecution/);
});

test('completion result report is fixed, context-bound, and never an authorization', async () => {
    const auth = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationCompletionAuthorization.cs', 'utf8');
    const reconcile = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationRecoveryReconciliation.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefMigrationTransactionMatchTests.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const report = reconcile.slice(reconcile.indexOf('internal sealed class CefMigrationCompletionResultReport'));
    const adapter = auth.slice(auth.indexOf('internal CefMigrationCompletionResultReport? ObserveInstalledExecutionReport('), auth.indexOf('// Read-only post-attempt diagnosis'));
    assert.match(report, /ChallengeSize = 32;[\s\S]*?Size = 73;/);
    assert.match(report, /challenge.Length == ChallengeSize && challenge.IndexOfAnyExcept\(\(byte\)0\) >= 0/);
    assert.match(report, /byte\[\] nonce = challenge.ToArray\(\);[\s\S]*?!ValidChallenge\(nonce\) \|\| !current\(\)[\s\S]*?var state = classify\(\);[\s\S]*?state is not \(CefMigrationCompletionRestartState.ArmedObserved or\s*CefMigrationCompletionRestartState.CleanObserved\) \|\| !current\(\)[\s\S]*?SHA256.HashData\(expected.CopyRecord\(\), bytes.AsSpan\(41, 32\)\);[\s\S]*?return current\(\) \? ParseExpected\(bytes, nonce, expected\) : null/);
    assert.match(report, /bytes.Length != Size \|\| !ValidChallenge\(challenge\)[\s\S]*?byte\[\] owned = bytes.ToArray\(\);[\s\S]*?SequenceEqual\("VEILMFR1"u8\)[\s\S]*?owned\[8\] is not \(1 or 2\)[\s\S]*?FixedTimeEquals\(owned.AsSpan\(9, 32\), challenge\)[\s\S]*?FixedTimeEquals\(owned.AsSpan\(41, 32\), SHA256.HashData\(expected.CopyRecord\(\)\)\)/);
    assert.match(adapter, /attempt.Owner != owner \|\| attempt.Generation != generation[\s\S]*?ValidChallenge\(challenge.Span\)[\s\S]*?Environment.CurrentManagedThreadId != thread[\s\S]*?RequireService\(\)[\s\S]*?token.RequireCurrent\(\)[\s\S]*?CefRecoveryAdministratorPolicy.RequireSame[\s\S]*?token.VerifiedMigrationOwner\(\) == owner[\s\S]*?ReferenceEquals\(attempt, Volatile.Read\(ref executionAttempt\)\)[\s\S]*?failed = true/);
    assert.match(adapter, /CefMigrationCompletionResultReport.Observe\(attempt.Marker, challenge,[\s\S]*?ClassifyInstalled\(store, owner, token, administratorProcess,[\s\S]*?administrator, Current, administratorCurrent, openProfile, cancellation, attempt.Marker\), Current\)/);
    assert.doesNotMatch(report + adapter, /RecordOnce|VerifyOnce|ReplaceFlushed|File.Delete|Persist|IsLive\(/);
    assert.doesNotMatch(broker + protocol, /ObserveInstalledExecutionReport|CefMigrationCompletionResultReport|VEILMFR1/);
    assert.match(fixture, /report-clean[\s\S]*?report-unresolved[\s\S]*?report-revoked-after[\s\S]*?report-mutable-challenge[\s\S]*?report-wrong-marker[\s\S]*?report-digest-change[\s\S]*?Invalid report accepted or detached record changed/);
});

test('isolated migration result IPC uses exact one-message read-only context and retained peer identity', async () => {
    const auth = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationCompletionAuthorization.cs', 'utf8');
    const reconcile = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationRecoveryReconciliation.cs', 'utf8');
    const transport = await readFile('apps/broker/Veil.VolumeBroker/CefRecoveryMaintenanceTransport.cs', 'utf8');
    const client = await readFile('apps/broker/Veil.VolumeBroker/CefRecoveryMaintenanceClient.cs', 'utf8');
    const fixture = await readFile('tests/security/CefProcessBindingCheck/CefRecoveryMaintenanceTransportTests.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const query = reconcile.slice(reconcile.indexOf('internal sealed class CefMigrationCompletionResultQuery'));
    const server = auth.slice(auth.indexOf('internal async Task ServeInstalledExecutionReportAsync('), auth.indexOf('// Read-only post-attempt diagnosis'));
    const exchange = client.slice(client.indexOf('internal static async Task<CefMigrationCompletionResultReport?> QueryResultInstalledAsync('), client.indexOf('internal static NamedPipeClientStream ConnectAdministratorInstalled()'));
    assert.match(query, /Size = 72;[\s\S]*?"VEILMFQ1"u8.CopyTo\(bytes\);[\s\S]*?RandomNumberGenerator.Fill\(bytes.AsSpan\(8, 32\)\);[\s\S]*?SHA256.HashData\(expected.CopyRecord\(\), bytes.AsSpan\(40, 32\)\)/);
    assert.match(query, /if \(!Matches\(expected\)\) throw new InvalidDataException[\s\S]*?ParseExpected\(bytes, CopyChallenge\(\), expected\)/);
    assert.match(transport, /ResultPipeName = "VEIL.VolumeBroker.LibraryMigrationResult.v1"[\s\S]*?CreateResultInstalled\(\)[\s\S]*?RequireService\(\);[\s\S]*?Create\(ResultPipeName, Descriptor\)/);
    assert.match(transport, /ReadResultQueryAsync\([\s\S]*?CefMigrationCompletionResultQuery.Size \+ 1[\s\S]*?count != CefMigrationCompletionResultQuery.Size \|\| !pipe.IsMessageComplete[\s\S]*?CefMigrationCompletionResultQuery.Parse/);
    assert.match(server, /using \(pipe\)[\s\S]*?ReadResultQueryAsync[\s\S]*?attempt.Owner != owner \|\| attempt.Generation != generation[\s\S]*?!query.Matches\(attempt.Marker\)[\s\S]*?Native.Identify\(pipe\)[\s\S]*?using \(process\)[\s\S]*?RequireSame\(administrator,[\s\S]*?ObserveRecoveryAdministrator\(pipe, process, identity\), owner\)/);
    assert.match(server, /Native.MatchesPipeClient\(pipe, process, identity\)[\s\S]*?ObserveReviewAdministratorPrimary\(process, identity\)[\s\S]*?if \(!Current\(\)\) return;[\s\S]*?ObserveInstalledExecutionReport\(owner, generation, query.CopyChallenge\(\), token,[\s\S]*?if \(report is null \|\| !Current\(\)\) return;[\s\S]*?WriteResultReportAsync[\s\S]*?AwaitClientCloseAsync/);
    assert.match(exchange, /RequireAdministrator\(\);[\s\S]*?Connect\(CefRecoveryMaintenanceTransport.ResultPipeName\)[\s\S]*?CefRecoveryMaintenanceServerLease.Open\(pipe\)[\s\S]*?server.RequireCurrent\(\)[\s\S]*?CefMigrationCompletionResultQuery.Create\(expected\)[\s\S]*?requireServer\(\);[\s\S]*?pipe.WriteAsync[\s\S]*?count != CefMigrationCompletionResultReport.Size \|\| !pipe.IsMessageComplete[\s\S]*?query.ParseResponse[\s\S]*?requireServer\(\);[\s\S]*?return report/);
    assert.doesNotMatch(server + exchange + query, /ReplaceFlushed|RecordOnce|File.Delete|Persist|CompleteMigration|WaitNamedPipe/);
    assert.doesNotMatch(protocol, /ServeInstalledExecutionReportAsync|CreateResultInstalled|QueryResultInstalledAsync|VEILMFQ1/);
    assert.doesNotMatch(broker, /QueryResultInstalledAsync|VEILMFQ1/);
    assert.equal([...broker.matchAll(/ServeInstalledExecutionReportAsync\(/g)].length, 2);
    assert.equal([...broker.matchAll(/CreateResultInstalled\(/g)].length, 2);
    assert.match(fixture, /ResultQueryFraming\(\)[\s\S]*?"valid", "short", "oversized", "split", "wrong-domain", "zero-challenge", "cancelled"[\s\S]*?ReadResultQueryAsync/);
});

test('result listener is operation-local, one shot, and serialized only after connection', async () => {
    const auth = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationCompletionAuthorization.cs', 'utf8');
    const reconcile = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationRecoveryReconciliation.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const service = await readFile('apps/broker/Veil.VolumeBroker/BrokerService.cs', 'utf8');
    const program = await readFile('apps/broker/Veil.VolumeBroker/Program.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefMigrationTransactionMatchTests.cs', 'utf8');
    const bridge = broker.slice(broker.indexOf('private async Task AcceptRegisteredMigrationResultOnceAsync('), broker.indexOf('// Dormant read-only bridge. Keep the exact owner generation serialized'));
    assert.match(reconcile, /class CefMigrationCompletionResultAdmission\(ClientIdentity owner, Guid generation\)[\s\S]*?generation == Guid.Empty \|\| actualOwner != owner \|\| actualGeneration != generation[\s\S]*?cancellation.IsCancellationRequested\) return false;[\s\S]*?Interlocked.CompareExchange\(ref reserved, 1, 0\) == 0/);
    assert.match(auth, /record ExecutionAttempt\(ClientIdentity Owner, Guid Generation, CefMigrationCompletionExecutionRecord Marker\)[\s\S]*?Admission \{ get; \} = new\(Owner, Generation\)/);
    assert.match(auth, /TryReserveResultListener\(ClientIdentity owner, Guid generation, CancellationToken cancellation\)[\s\S]*?Volatile.Read\(ref executionAttempt\)[\s\S]*?attempt.Admission.TryReserve\(owner, generation, cancellation\)/);
    assert.match(bridge, /!config.Development[\s\S]*?!CefMigrationReviewerLaunchScope.SessionOccupied[\s\S]*?ReferenceEquals\(unlockOwner, expectedGeneration\) && CandidateAuthorityCurrent\(expectedGeneration\)/);
    assert.match(bridge, /await serial.WaitAsync\(stop\)[\s\S]*?authenticatedOwner is not \{ \} currentOwner[\s\S]*?authenticatedGeneration is not \{ \} currentAuthority[\s\S]*?completion.TryReserveResultListener\(currentOwner, completionGeneration, stop\)[\s\S]*?authority = currentAuthority;[\s\S]*?CreateResultInstalled\(\);[\s\S]*?finally \{ serial.Release\(\); \}[\s\S]*?connect.CancelAfter\(TimeSpan.FromSeconds\(15\)\);[\s\S]*?WaitForConnectionAsync\(connect.Token\)[\s\S]*?await serial.WaitAsync\(stop\)/);
    assert.match(bridge, /ReferenceEquals\(authenticatedGeneration, authority\) &&\s*authenticatedOwner == owner && IdleOwner\(\)[\s\S]*?ReferenceEquals\(authenticatedGeneration, authority\) && authenticatedOwner == owner[\s\S]*?LaunchTokenLease.Acquire\(ownerHandle, owner\)[\s\S]*?token.RequireCurrent\(\);[\s\S]*?ServeInstalledExecutionReportAsync\(pipe, owner, completionGeneration, token,[\s\S]*?CefRegisteredProfileLease.OpenInstalled[\s\S]*?TokenCurrent\(\) && retained\(\)\), stop\)[\s\S]*?finally \{ serial.Release\(\); \}[\s\S]*?finally \{ pipe\?\.Dispose\(\); \}/);
    assert.equal([...broker.matchAll(/\bAcceptRegisteredMigrationResultOnceAsync\(/g)].length, 1);
    assert.doesNotMatch(service + program + protocol, /AcceptRegisteredMigrationResultOnceAsync|ServeInstalledExecutionReportAsync|CreateResultInstalled|TryReserveResultListener/);
    assert.doesNotMatch(bridge, /while\s*\(|Task.Run\(|CompleteInstalledExecution|RecordOnce|ReplaceFlushed|File.Delete/);
    assert.match(fixture, /admission-valid[\s\S]*?admission-wrong-owner[\s\S]*?admission-concurrent[\s\S]*?Parallel.For\(0, 16,[\s\S]*?admitted == 1[\s\S]*?Result listener reservation reused/);
});

test('signed completion workflow holds serialization until owner retirement even if report fails', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const reconcile = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationRecoveryReconciliation.cs', 'utf8');
    const service = await readFile('apps/broker/Veil.VolumeBroker/BrokerService.cs', 'utf8');
    const program = await readFile('apps/broker/Veil.VolumeBroker/Program.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefMigrationTransactionMatchTests.cs', 'utf8');
    const route = broker.slice(broker.indexOf('private async Task<CefLibraryRecoveryFinalizationResult> CompleteRegisteredMigrationAndReportAsync('), broker.indexOf('// Operation-local read-only result listener.'));
    const workflow = reconcile.slice(reconcile.indexOf('internal static class CefMigrationCompletionWorkflow'));
    assert.match(route, /completionGeneration == Guid.Empty \|\| reviewed.Length != CefMigrationCompletionAuthorization.Size[\s\S]*?signature.Length != CefMigrationSignedRecoveryDecision.SignatureSize[\s\S]*?publicKey.Length != CefMigrationSignedRecoveryDecision.PublicKeySize[\s\S]*?reviewed.ToArray\(\), exactSignature = signature.ToArray\(\), exactKey = publicKey.ToArray\(\);[\s\S]*?await serial.WaitAsync\(stop\)/);
    assert.match(route, /CefMigrationReviewerLaunchScope.CompletionSessionCurrent\(reviewerSession\)[\s\S]*?ReferenceEquals\(unlockOwner, expectedGeneration\) && CandidateAuthorityCurrent\(expectedGeneration\) &&\s*CefMigrationReviewerLaunchScope.CompletionSessionCurrent\(reviewerSession\)[\s\S]*?ReferenceEquals\(authenticatedGeneration, authority\) && authenticatedOwner == owner[\s\S]*?administratorCurrent\(\)[\s\S]*?LaunchTokenLease.Acquire\(ownerHandle, owner\)/);
    assert.match(route, /token.RequireCurrent\(\);[\s\S]*?CefRegisteredProfileLease.OpenInstalled[\s\S]*?TokenCurrent\(\) && retained\(\)[\s\S]*?admitted = true;[\s\S]*?CefMigrationCompletionWorkflow.RunAsync\([\s\S]*?completion.CompleteInstalledExecution\(owner, completionGeneration, exactRequest, exactSignature, exactKey,\s*token, administratorProcess, TokenCurrent, administratorCurrent, OpenProfile, stop\)/);
    assert.match(route, /!TokenCurrent\(\) \|\| !completion.TryReserveResultListener\(owner, completionGeneration, stop\)[\s\S]*?CreateResultInstalled\(\)[\s\S]*?connect.CancelAfter\(TimeSpan.FromSeconds\(15\)\)[\s\S]*?WaitForConnectionAsync\(connect.Token\)[\s\S]*?if \(!TokenCurrent\(\)\) return;[\s\S]*?ServeInstalledExecutionReportAsync\(pipe, owner, completionGeneration, token,\s*TokenCurrent, OpenProfile, stop\)[\s\S]*?if \(ReferenceEquals\(unlockOwner, expectedGeneration\)\) ClearAuthenticatedOwner\(\);[\s\S]*?return admitted \? CefLibraryRecoveryFinalizationResult.CompletionUncertain : CefLibraryRecoveryFinalizationResult.Refused;[\s\S]*?finally \{ serial.Release\(\); \}/);
    assert.equal([...route.matchAll(/serial.WaitAsync\(/g)].length, 1);
    assert.equal([...route.matchAll(/serial.Release\(/g)].length, 1);
    assert.equal([...broker.matchAll(/\bCompleteRegisteredMigrationAndReportAsync\(/g)].length, 2);
    assert.doesNotMatch(service + program + protocol, /CompleteRegisteredMigrationAndReportAsync|CefMigrationCompletionWorkflow/);
    assert.doesNotMatch(route, /Task.Run\(|while\s*\(|File.Delete|ReplaceFlushed|RecordOnce/);
    assert.match(workflow, /var receipt = CefLibraryRecoveryFinalizationResult.CompletionUncertain;[\s\S]*?receipt = execute\(\) switch[\s\S]*?_ => CefLibraryRecoveryFinalizationResult.CompletionUncertain[\s\S]*?catch \(Exception error\) when \(error is not OutOfMemoryException\)[\s\S]*?if \(receipt != CefLibraryRecoveryFinalizationResult.Refused\)[\s\S]*?await observe\(\)[\s\S]*?catch \(Exception error\) when \(error is not OutOfMemoryException\)[\s\S]*?return receipt;[\s\S]*?finally \{ retire\(\); \}/);
    assert.match(fixture, /workflow-finalized[\s\S]*?workflow-refused[\s\S]*?workflow-execution-throws[\s\S]*?workflow-invalid-receipt[\s\S]*?workflow-query-throws[\s\S]*?workflow-query-cancelled[\s\S]*?workflow-retire-throws[\s\S]*?Workflow ordering or repeat[\s\S]*?Diagnostic query changed execution receipt/);
});

test('completion client retains only exact locally signed context and queries once under the same reviewer', async () => {
    const signer = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationRecoveryResumeSigner.cs', 'utf8');
    const key = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationRecoveryReviewerKey.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const program = await readFile('apps/tools/Veil.MigrationReviewer/Program.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefMigrationTransactionMatchTests.cs', 'utf8');
    const context = signer.slice(signer.indexOf('internal sealed class CefMigrationCompletionClientContext'));
    const installed = key.slice(key.indexOf('internal sealed class CefInstalledMigrationCompletionClient'));
    assert.match(context, /CefMigrationCompletionReview.Parse\(package\)[\s\S]*?signed.Request.ToArray\(\), signature = signed.Signature.ToArray\(\), key = signed.PublicKey.ToArray\(\)[\s\S]*?review.Fresh\(clock.GetUtcNow\(\)\)[\s\S]*?FixedTimeEquals\(pin, observePin\(\)\)[\s\S]*?review.Store != expectedStore \|\| review.Generation != expectedGeneration[\s\S]*?FixedTimeEquals\(review.CopyRequest\(\), request\)/);
    assert.match(context, /CefMigrationCompletionExecutionRecord.Create\(review.CopyRecord\(\), signature, key\)[\s\S]*?ImportSubjectPublicKeyInfo\(key, out int consumed\)[\s\S]*?verifier.KeySize != 256[\s\S]*?1\.2\.840\.10045\.3\.1\.7[\s\S]*?verifier.VerifyData\(CefMigrationCompletionAuthorization.SigningMessage\(request\), signature,[\s\S]*?return new\(marker, pin\)/);
    assert.match(context, /CopySigned\(\) =>\s*new\(expected.Review.CopyRequest\(\), expected.CopySignature\(\), expected.CopyPublicKey\(\)\)/);
    const query = context.slice(context.indexOf('internal async Task<CefMigrationCompletionResultReport?> QueryOnceAsync'));
    assert.match(query, /Interlocked.Exchange\(ref queried, 1\)[\s\S]*?FixedTimeEquals\(pin, observePin\(\)\)[\s\S]*?if \(!Current\(\)\) return null;[\s\S]*?await exchange\(expected, cancellation\)[\s\S]*?return report is not null && Current\(\) \? report : null/);
    assert.doesNotMatch(query, /Fresh\(|SignData|while\s*\(|File\./);
    assert.match(installed, /Native.ObserveProcess\(process.SafeHandle\) != reviewer[\s\S]*?InstalledReviewerPath[\s\S]*?RequireSame\(administrator,[\s\S]*?ObserveReviewAdministratorPrimary\(process.SafeHandle, reviewer\), owner\)/);
    assert.match(installed, /package.ToArray\(\)[\s\S]*?var reviewer = Native.ObserveProcess[\s\S]*?SignCompletionInstalled\(owned, owner, expectedStore,[\s\S]*?if \(signed is null \|\| !Current\(\)\) return null;[\s\S]*?CefMigrationCompletionClientContext.Capture\(owned, expectedStore, expectedGeneration,\s*signed, \(\) => ReadPin\(owner, administrator, Current\), Current, cancellation\)/);
    assert.match(installed, /QueryOnceInstalledAsync\([\s\S]*?RequireCurrent\(owner, reviewer, administrator, reviewerCurrent, cancellation\)[\s\S]*?context.QueryOnceAsync\(CefRecoveryMaintenanceClient.QueryResultInstalledAsync,\s*\(\) => ReadPin\(owner, administrator, Current\), Current, cancellation\)/);
    assert.doesNotMatch(broker + protocol + program, /CefInstalledMigrationCompletionClient|SignForResultInstalled|QueryOnceInstalledAsync|CefMigrationCompletionClientContext/);
    assert.doesNotMatch(installed + context, /File.Write|File.Delete|ReplaceFlushed|CngKey.Create|CngKey.Import|CompleteInstalledExecution/);
    assert.match(fixture, /client-copy-isolation[\s\S]*?client-bad-signature[\s\S]*?client-pin-changed[\s\S]*?client-expired[\s\S]*?client-revoked-after-query[\s\S]*?Client context handoff changed[\s\S]*?Client queried different signed execution[\s\S]*?Client query replay admitted/);
});

test('completion handoff uses distinct authenticated review frames and exact listener readiness', async () => {
    const wire = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewWire.cs', 'utf8');
    const peer = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewPeerLease.cs', 'utf8');
    const client = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewClient.cs', 'utf8');
    const connector = await readFile('apps/broker/Veil.VolumeBroker/CefRecoveryMaintenanceClient.cs', 'utf8');
    const transport = await readFile('apps/broker/Veil.VolumeBroker/CefRecoveryMaintenanceTransport.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const service = await readFile('apps/broker/Veil.VolumeBroker/BrokerService.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const program = await readFile('apps/tools/Veil.MigrationReviewer/Program.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefMigrationTransactionMatchTests.cs', 'utf8');
    const handoff = wire.slice(wire.indexOf('internal static class CefMigrationCompletionHandoffWire'));
    const send = peer.slice(peer.indexOf('internal async Task<CefMigrationCompletionHandoff.PendingReady?> SendCompletionInstalledAsync('));
    const receive = client.slice(client.indexOf('internal async Task<CefMigrationCompletionResultReport?> ReceiveCompletionInstalledAsync('), client.indexOf('private static async Task<bool> ReceiveContextAsync'));
    const route = broker.slice(broker.indexOf('private async Task<CefLibraryRecoveryFinalizationResult> CompleteRegisteredMigrationAndReportAsync('), broker.indexOf('// Operation-local read-only result listener.'));
    assert.match(handoff, /PackageSize = 8 \+ CefMigrationCompletionReview.Size[\s\S]*?ReadySize = 40[\s\S]*?VEILMCQ1[\s\S]*?VEILMCS1[\s\S]*?SHA256.HashData\(review.CopyRecord\(\), frame.AsSpan\(8, 32\)\)[\s\S]*?VEILMCR1[\s\S]*?SHA256.HashData\(expected.CopyRecord\(\), frame.AsSpan\(8, 32\)\)/);
    assert.match(handoff, /ReadExactAsync[\s\S]*?new byte\[size\][\s\S]*?channel.IsMessageComplete != \(offset == size\)[\s\S]*?RequireCurrent\(current, cancellation\)/);
    assert.match(handoff, /SignalReadyAsync\(CancellationToken cancellation\)[\s\S]*?Interlocked.Exchange\(ref signalled, 1\)[\s\S]*?CancelAfter\(TimeSpan.FromSeconds\(5\)\)[\s\S]*?RequireCurrent\(current, timeout.Token\)[\s\S]*?_ = pinned\(\);[\s\S]*?EncodeReady\(expected\)[\s\S]*?_ = pinned\(\);[\s\S]*?RequireCurrent\(current, timeout.Token\)/);
    assert.match(handoff, /SendAsync\(ICefMigrationMessageChannel channel[\s\S]*?Interlocked.Exchange\(ref attempted, 1\)[\s\S]*?review.Store != store \|\| review.Generation != generation[\s\S]*?DecodeSigned\(review, reply\)[\s\S]*?CefMigrationCompletionClientContext.Capture[\s\S]*?validated.CopySigned\(\)[\s\S]*?return new\(channel, expected, current, pinned\)/);
    assert.match(handoff, /ReceiveAsync\(ICefMigrationMessageChannel channel[\s\S]*?Interlocked.Exchange\(ref attempted, 1\)[\s\S]*?await sign\(review.CopyRecord\(\), Live, signing.Token\)[\s\S]*?CefMigrationCompletionClientContext.Capture[\s\S]*?EncodeSigned\(review, exact\)[\s\S]*?waiting.CancelAfter\(TimeSpan.FromMinutes\(5\)\)[\s\S]*?ReadExactAsync\(channel, CefMigrationCompletionHandoffWire.ReadySize[\s\S]*?MatchesReady\(ready, expected\)/);
    assert.match(send, /Interlocked.Exchange\(ref installedAttempted, 1\)[\s\S]*?Interlocked.Exchange\(ref attempted, 1\)[\s\S]*?administrator is null \|\| image is null[\s\S]*?OpenMigrationRecoveryInstalled\(Current\)[\s\S]*?RequireMessage\(\);[\s\S]*?CefMigrationReviewContextWire.WriteAsync\(channel, hello, owner, generation, Current,[\s\S]*?CefMigrationCompletionHandoff\(\).SendAsync[\s\S]*?if \(!handedOff\) Interlocked.Exchange\(ref retired, 1\)/);
    assert.match(receive, /ConnectCompletionReviewInstalled\(\)[\s\S]*?CefRecoveryMaintenanceServerLease.Open\(pipe\)[\s\S]*?server.RequireCurrent\(\)[\s\S]*?CefMigrationReviewContextWire.ReadAsync[\s\S]*?ObserveReviewAdministratorPrimary[\s\S]*?OpenMigrationRecoveryReviewerInstalled\(context.Owner, administrator, Bound\)[\s\S]*?SignForResultInstalled[\s\S]*?CefMigrationCompletionHandoff\(\).ReceiveAsync[\s\S]*?client.QueryOnceInstalledAsync\(Bound, cancellation\)/);
    assert.match(transport, /CompletionReviewPipeName = "VEIL.VolumeBroker.LibraryMigrationCompletionReview.v1"[\s\S]*?CreateCompletionReviewInstalled\(\)[\s\S]*?RequireService\(\);[\s\S]*?Create\(CompletionReviewPipeName, Descriptor\)/);
    assert.match(connector, /ConnectCompletionReviewInstalled\(\) =>\s*Connect\(CefRecoveryMaintenanceTransport.CompletionReviewPipeName\)/);
    assert.match(route, /TryReserveResultListener\(owner, completionGeneration, stop\)[\s\S]*?using var pipe = CefRecoveryMaintenanceTransport.CreateResultInstalled\(\);[\s\S]*?connect.CancelAfter\(TimeSpan.FromSeconds\(15\)\);[\s\S]*?if \(signalReady is not null\)[\s\S]*?!TokenCurrent\(\) \|\| !administratorCurrent\(\)[\s\S]*?await signalReady\(connect.Token\)[\s\S]*?!TokenCurrent\(\) \|\| !administratorCurrent\(\)[\s\S]*?await pipe.WaitForConnectionAsync\(connect.Token\)/);
    assert.doesNotMatch(service + protocol + program, /CreateCompletionReviewInstalled|SendCompletionInstalledAsync|ReceiveCompletionInstalledAsync|VEILMCQ1|VEILMCS1|VEILMCR1/);
    assert.doesNotMatch(broker, /ReceiveCompletionInstalledAsync/);
    assert.equal([...broker.matchAll(/CreateCompletionReviewInstalled\(/g)].length, 1);
    assert.equal([...broker.matchAll(/SendCompletionInstalledAsync\(/g)].length, 1);
    assert.doesNotMatch(handoff, /File\.|Registry\.|CompleteInstalledExecution|CreateNamedPipe|WaitNamedPipe/);
    assert.match(fixture, /handoff-send-valid[\s\S]*?handoff-send-signature[\s\S]*?handoff-ready-revoked[\s\S]*?Readiness replay accepted[\s\S]*?handoff-receive-ready-digest[\s\S]*?handoff-receive-ready-missing[\s\S]*?Handoff receiver replay accepted/);
});

test('completion coordinator binds protected registration and retained peer to one signed execution', async () => {
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const peer = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewPeerLease.cs', 'utf8');
    const wire = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewWire.cs', 'utf8');
    const registration = await readFile('apps/broker/Veil.VolumeBroker/CefLibraryRegistrationLease.cs', 'utf8');
    const service = await readFile('apps/broker/Veil.VolumeBroker/BrokerService.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const program = await readFile('apps/tools/Veil.MigrationReviewer/Program.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefMigrationTransactionMatchTests.cs', 'utf8');
    const route = broker.slice(broker.indexOf('private async Task<CefLibraryRecoveryFinalizationResult> CoordinateRegisteredMigrationCompletionAsync('), broker.indexOf('// Trusted internal bridge only. A signed completion authorization has'));
    assert.match(registration, /Guid ReadStore\(\)\s*\{\s*RequireCurrent\(\);\s*return store;/);
    assert.match(peer, /RequireCompletionAdministrator\(ClientIdentity expectedOwner, Guid expectedGeneration\)[\s\S]*?owner != expectedOwner \|\| generation != expectedGeneration[\s\S]*?RequireCurrent\(\);[\s\S]*?ObserveReviewAdministratorPrimary\(peer, reviewer\), owner\);[\s\S]*?RequireCurrent\(\);\s*return administrator;/);
    assert.match(route, /ReferenceEquals\(authenticatedGeneration, captured\)[\s\S]*?authenticatedOwner == capturedOwner[\s\S]*?CandidateAuthorityCurrent\(expectedGeneration\)[\s\S]*?peer.RequireCompletionAdministrator\(owner, generation\)/);
    assert.match(route, /await serial.WaitAsync\(stop\)[\s\S]*?captured = authority;\s*capturedOwner = owner;\s*generation = authority.MigrationApprovalGeneration;[\s\S]*?LaunchTokenLease.Acquire\(ownerHandle, owner\)[\s\S]*?token.RequireCurrent\(\);[\s\S]*?profile.OpenLibraryRegistration\(\)\)\s*store = registration.ReadStore\(\);/);
    assert.match(route, /CreateCompletionReviewInstalled\(\);[\s\S]*?connect.CancelAfter\(TimeSpan.FromSeconds\(15\)\)[\s\S]*?resumeRetainedReviewer\(\);[\s\S]*?WaitForConnectionAsync\(connect.Token\)[\s\S]*?CefMigrationReviewPeerLease.OpenInstalledAsync\(reviewPipe, reviewerProcess, reviewer,[\s\S]*?peer.RequireCompletionAdministrator\(owner, generation\)/);
    assert.match(route, /CefInstalledMigrationCompletionAuthorization.BeginInstalled\(store, owner, generation,[\s\S]*?peer.SendCompletionInstalledAsync\(owner, generation, store,\s*completion.CopyReviewPackage\(\), stop\)[\s\S]*?if \(pending is null \|\| !TokenCurrent\(\) \|\| !AdministratorCurrent\(\)\) return receipt;[\s\S]*?finally \{ serial.Release\(\); \}[\s\S]*?pending!.ExecuteOnceAsync\(\(signed, signalReady\) =>\s*CompleteRegisteredMigrationAndReportAsync\(expectedGeneration, generation, completion!,\s*signed.Request, signed.Signature, signed.PublicKey, reviewerProcess,\s*AdministratorCurrent, stop, reviewerSession, signalReady\)/);
    assert.match(route, /if \(prepared\)[\s\S]*?await serial.WaitAsync\(\)[\s\S]*?ReferenceEquals\(authenticatedGeneration, captured\)[\s\S]*?authenticatedOwner == capturedOwner[\s\S]*?ClearAuthenticatedOwner\(\);[\s\S]*?finally \{ serial.Release\(\); \}[\s\S]*?peer\?\.Dispose\(\);[\s\S]*?reviewPipe\?\.Dispose\(\);/);
    assert.match(wire, /ExecuteOnceAsync\([\s\S]*?Interlocked.Exchange\(ref executed, 1\)[\s\S]*?return CefLibraryRecoveryFinalizationResult.Refused;[\s\S]*?await execute\(CopySigned\(\), SignalReadyAsync\)[\s\S]*?return CefLibraryRecoveryFinalizationResult.CompletionUncertain;/);
    assert.equal([...wire.matchAll(/Interlocked.Exchange\(ref executed, 1\)/g)].length, 1);
    assert.equal([...broker.matchAll(/\bCoordinateRegisteredMigrationCompletionAsync\(/g)].length, 1);
    assert.doesNotMatch(service + protocol + program, /CoordinateRegisteredMigrationCompletionAsync|ExecuteOnceAsync|RequireCompletionAdministrator/);
    assert.doesNotMatch(route, /Task.Run\(|while\s*\(|File.Delete|ReplaceFlushed/);
    assert.match(fixture, /execute-handoff-success[\s\S]*?execute-handoff-refused[\s\S]*?execute-handoff-exception[\s\S]*?Execution handoff changed signed context[\s\S]*?Execution handoff replay accepted/);
});



test('completion requires exact live launch ticket across both serialized phases', async () => {
    const slot = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewSessionSlot.cs', 'utf8');
    const launch = await readFile('apps/broker/Veil.VolumeBroker/CefMigrationReviewerLaunchScope.cs', 'utf8');
    const broker = await readFile('apps/broker/Veil.VolumeBroker/Broker.cs', 'utf8');
    const protocol = await readFile('apps/broker/Veil.VolumeBroker/Protocol.cs', 'utf8');
    const fixture = await readFile('tests/security/NetworkPolicyCheck/CefMigrationReviewSessionSlotTests.cs', 'utf8');
    const start = broker.indexOf('private async Task<CefLibraryRecoveryFinalizationResult> CoordinateRegisteredMigrationCompletionAsync(');
    const middle = broker.indexOf('private async Task<CefLibraryRecoveryFinalizationResult> CompleteRegisteredMigrationAndReportAsync(', start);
    const end = broker.indexOf('// Operation-local read-only result listener.', middle);
    assert.ok(start >= 0 && middle > start && end > middle);
    const coordinator = broker.slice(start, middle);
    const execution = broker.slice(middle, end);
    assert.match(slot, /active = ticket;\s*launch = ticket;\s*revoked = false;/);
    assert.match(slot, /Current\(Ticket ticket\)[\s\S]*?launch is not null && ReferenceEquals\(launch, ticket\) &&\s*ReferenceEquals\(active, ticket\) && !revoked;/);
    assert.match(slot, /bool current = launch is not null && ReferenceEquals\(launch, ticket\) && !revoked;\s*return Complete\(ticket, drained\) && drained && current;/);
    assert.match(slot, /active = null;\s*launch = null;/);
    assert.match(launch, /CompletionSessionCurrent\(CefMigrationReviewSessionSlot<CefMigrationReviewerLaunchScope>.Ticket ticket\) =>\s*sessions.Current\(ticket\);/);
    for (const phase of [coordinator, execution]) {
        assert.match(phase, /CefMigrationReviewSessionSlot<CefMigrationReviewerLaunchScope>.Ticket reviewerSession/);
        assert.equal([...phase.matchAll(/CefMigrationReviewerLaunchScope\.CompletionSessionCurrent\(reviewerSession\)/g)].length, 2);
        assert.doesNotMatch(phase, /!CefMigrationReviewerLaunchScope.SessionOccupied/);
    }
    assert.match(coordinator, /AdministratorCurrent, stop, reviewerSession, signalReady/);
    assert.doesNotMatch(protocol, /CompletionSessionCurrent|reviewerSession/);
    assert.match(fixture, /Null ticket admitted[\s\S]*?Foreign execution ticket admitted[\s\S]*?Cleanup ticket gained execution authority[\s\S]*?Stale ticket admitted[\s\S]*?Revoked execution admitted/);
});


test('completion reviewer uses a fixed distinct native launch mode', async () => {
    const process = await readFile('apps/desktop/Engine/CefContainedProcess.cs', 'utf8');
    const observer = await readFile('apps/broker/Veil.VolumeBroker/CefProcessTokenObserver.cs', 'utf8');
    const fixture = await readFile('tests/security/CefContainmentCheck/Program.cs', 'utf8');
    assert.match(process, /completionReviewer \? " --complete-migration" : " --review-migration"/);
    assert.match(observer, /CreateRetainedReviewerRoot\(duplicate, custody, completion\);/);
    assert.match(fixture, /args is \["--complete-migration"\][\s\S]*?"completion-natural", "completion-forced"[\s\S]*?completion: mode.StartsWith\("completion-", StringComparison.Ordinal\)/);
});
