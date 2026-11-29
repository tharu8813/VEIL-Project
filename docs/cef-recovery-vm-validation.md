# CEF recovery maintenance: disposable installed VM qualification

Status: NOT RUN. This document and snapshot tooling do not authorize activation.

## Bound trial and prerequisites

Use an offline disposable VirtualBox Windows x64 guest with a known snapshot and no default route. Record the exact candidate commit, signed package inventory, guest UUID and a new trial GUID. The batch manifest and evidence output directory must be administrator-protected. Use the existing guest package and BitLocker procedures; use only synthetic data, a distinct standard user and an independent elevated administrator. Never reuse an actual user's credentials, private signing key or production VHDX. Restore the VM snapshot between destructive scenarios.

The installed listener is hardcoded disabled and CEF startup is disabled. A separately reviewed VM-only candidate and a way to establish the real authenticated owner/library without activating production CEF are still needed for positive maintenance tests. Do not change the installed default or manually forge registry claims to manufacture passing results.

## Preservation observations

With the exact registered service stopped and disabled (or removed), all VEIL processes closed, and the registered VHDX detached, run from elevated Windows PowerShell 5.1 x64 in the guest source tree:

    $trial = [guid]::NewGuid()
    $guest = [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID
    $commit = '<exact 40 lowercase hex commit>'
    .\tests\vm\guest-cef-recovery-preservation.ps1 -Stage Before -Trial $trial -Commit $commit -ExpectedGuest $guest -ConfirmDisposableOfflineVm

After an installer action that is expected to leave recovery data unchanged, stop/disable the service if still installed, confirm detachment, and repeat with `-Stage After`. After an actual reboot with the service kept disabled, use `-Stage AfterReboot` with the same trial. Capture a separate baseline per scenario; never overwrite a failed or partial observation.

The collector writes create-only JSON under C:\VEIL-Batch, records file/ACL digests in the library namespace and four native HKLM64 registry containers, and compares the full encrypted VHDX SHA-256. It can take substantial time for a large image. No mounting/decryption, repair, registry modification or actual maintenance request is performed. Equality shows only observed preservation at quiescent boundaries, not continuous integrity, installed authenticity or a signed approval. An empty/absent namespace must not be counted as coverage of the corresponding populated artifact; inspect inventory before accepting a trial. Full image hashes are for no-write preservation cases only; legitimate recovery mutations require their own expected-change evidence.

## Required installed cases (all NOT RUN)

| ID | Required observation |
|---|---|
| VM-R01 | Default installed maintenance pipe unavailable; ordinary WebView2 starts; CEF stays disabled. |
| VM-R02 | Installed LocalSystem SCM service and exact native pipe identity; independent elevated administrator accepted only for a reviewed VM-only listener candidate. |
| VM-R03 | Registered standard user, filtered administrator, same account, different session, remote client and fake server denied. |
| VM-R04 | Real authenticated owner and existing clean library; export returns detached evidence only. |
| VM-R05 | Forced exit after arm/stage/publish/anchor/clean with fresh process/service observations; quarantine persists. |
| VM-R06 | Anchored-only review export and independently signed approval; mismatched registration, pin, signature, stale evidence and replay refused. |
| VM-R07 | Valid approved finalization writes one durable claim, cleans only matching journal, leaves anchor and generation bytes unchanged; fresh authenticated append succeeds. |
| VM-R08 | Cancellation, client loss and SCM stop during claim/journal transitions; unconfirmed receipt never triggers automatic retry. |
| VM-R09 | Install/upgrade/interrupted update/rollback/removal preserve populated recovery files, registry claims and reviewer pin; use read-only snapshot tooling where no mutation expected. |
| VM-R10 | Actual reboot preserves quarantine, claims, trust and encrypted VHDX; no silent reset or CEF activation. |

For each case retain exact candidate SHA, package digest, guest UUID/boot, pre/post state and native command exit/receipt evidence, and label PASS/FAIL/NOT RUN. Independent review must inspect these artifacts and implementation, not merely a self-reported PASS. No result is claimed by CI. No activation until all required cases and independent security review are verified; if any are unavailable leave both gates disabled.

## Isolated candidate build boundary

The `CefRecoveryVm` broker configuration is distinct from Release, Debug and CefDiagnostic. Build with `dotnet build apps/broker/Veil.VolumeBroker/Veil.VolumeBroker.csproj -c CefRecoveryVm`; output has the product marker `VEIL CEF Recovery VM Validation Only`. Do not distribute or use it in ordinary package paths, which now explicitly reject that marker. CI only compiles it and exercises refusal from an uninstalled path. It never starts the SCM service.

Candidate execution is limited to the existing service and explicit maintenance CLI modes. It requires VirtualBox BIOS identification, every non-loopback network adapter down or not present, native x64, the fixed installed image paths, and an administrator-protected 88-byte binding `ProgramData\VEIL\cef-recovery-vm-validation.sha256` (VEILVMR1, Windows MachineGuid, SHA-256 of the installed apphost and managed broker DLL). This marker is a lab containment check, not independent review or recovery approval. The service additionally requires LocalSystem and rechecks the gate on maintenance authorization; gate failure retires it for the process lifetime. VM model and interface observations are not hardware attestation or proof of continuous isolation.

The dedicated publication procedure below is implemented but not independently reviewed or executed. Do not manually bypass ordinary installer rejection. The production configuration remains hardcoded disabled; no CEF startup changes. All ten VM cases remain NOT RUN.

## VM-only broker publication (service remains disabled)

Prepare a clean ordinary signed VM base installation built from the exact same source commit, using synthetic BitLocker data. Stop and disable its service, close VEIL, and ensure the VHDX is detached. Use a fresh VM snapshot. No automatic startup is performed here.

Prepare a separate candidate directory under protected C:\VEIL-Batch, containing only the four runtime files from the CefRecoveryVm framework-dependent build: Veil.VolumeBroker.exe, Veil.VolumeBroker.dll, Veil.VolumeBroker.deps.json, Veil.VolumeBroker.runtimeconfig.json. Use a disposable VM-trusted signing certificate to Authenticode-sign both the exe and dll before hashing. Do not use a production signing key. Generate candidate.json with kind VEIL-CEF-RECOVERY-VM-1, the exact lowercase 40-hex commit, and files (four objects with name, integer bytes, lowercase SHA-256 sha256). Sign those exact UTF-8 manifest bytes as detached CMS candidate.p7s with the same certificate. Independently verify the manifest digest and signer before publication; this is candidate identity, not a recovery approval.

Run tests/vm/guest-cef-recovery-vm-publication.ps1 with Candidate, Commit, IndependentlyVerifiedManifestSha256, CandidateSignerThumbprint, InstalledSignerThumbprint, ExpectedGuest (VirtualBox UUID), ExpectedMachine (HKLM64 MachineGuid) and ConfirmDisposableOfflineVm. Supports WhatIf and explicit confirmation. The publisher checks the existing signed package, offline identity, stopped/disabled exact LocalSystem service, detached VHDX, and full candidate inventory before staging. The original Broker directory is moved to Program Files\VEIL.recovery-vm-original-broker and never deleted. The staged candidate is moved to the fixed Broker directory and reverified; create-only intent and verified-state records are retained under ProgramData\VEIL\library-recovery-vm-publication. The 88-byte binding is written last, with a private ACL, flush and exact readback. The service remains disabled. Neither the file nor a successful publication is independent security review or recovery approval.

Ordinary package maintenance and legacy installer refuse any publication marker, journal, staging or original directory. The ordinary installed manifest deliberately no longer matches the swapped broker; never repair it by rewriting a production manifest. Restore the disposable VM snapshot after the test, including on interruption. Do not reuse or delete partial publication records. The VM identity is checked at publication; runtime checks the Windows MachineGuid and both image hashes, which is a containment check rather than unique hardware attestation (clones may share a MachineGuid). Dedicated candidate preparation/signing and positive authenticated owner setup still require operator action and independent review. All actual VM cases remain NOT RUN.

## Candidate build and disposable signing automation

On a trusted Windows build workstation, from the exact clean checkout, run tests/vm/build-cef-recovery-vm-candidate.ps1 with Commit and a fresh OutputDirectory outside the source tree. Native Windows PowerShell 5.1 is required; no elevation, certificate or signing required by the build script. Locked restore and framework-dependent CefRecoveryVm publish produce a separate unsigned directory with four runtime files and unsigned.json. Independently verify the exact unsigned manifest SHA-256, and transfer only that directory into protected C:\VEIL-Batch\recovery-vm-unsigned in the disposable offline VM.

Use tests/vm/guest-cef-recovery-vm-sign.ps1 with Commit, IndependentlyVerifiedUnsignedSha256, DisposableSignerThumbprint, ExpectedGuest, ExpectedMachine and ConfirmDisposableOfflineVm. The script requires the existing short-lived test-only certificate created by guest-package.ps1 Sign, with matching Root and TrustedPublisher entries and code-signing EKU. It never creates/imports certificates or exports keys. It rechecks guest identity/isolation and exact unsigned bytes, copies to a fresh fixed candidate directory, retains unsigned.json as a sidecar outside the final six-file inventory, signs exe and dll, ensures other runtime files are unchanged, writes create-only manifest and detached CMS, and invokes the existing candidate verifier. The emitted signed manifest digest still needs independent verification before the separate publication step. No automatic installation or startup. Partial outputs must be preserved; restore a clean disposable snapshot rather than resuming partial signing.

Synthetic tests exercise unsigned tampering, source mismatch, extra files, signing interruption, non-image mutation, guest-check failure, detached CMS and no-overwrite. Real Authenticode signing, candidate publication, service start and authenticated owner setup are NOT RUN.

## Request-free service identity trial

After the reviewed VM publication, run tests/vm/guest-cef-recovery-vm-service-trial.ps1 with Commit, IndependentlyVerifiedManifestSha256, CandidateSignerThumbprint, ExpectedGuest, ExpectedMachine and ConfirmDisposableOfflineVm. It verifies the installed signed candidate and publication records, exact disabled SCM identity, detached BitLocker image and guest isolation. It starts the service in Manual mode, waits up to 60 seconds for SCM state, invokes the VM-only administrator --cef-recovery-probe-server --confirm-maintenance client once (15-second exit wait), checks that the service PID has not changed, then attempts disable and graceful stop even when startup/probe fails. It verifies stopped/disabled/detached state before recording completion. No maintenance request is written to the pipe, no owner is acquired or consumed, and no browser or CEF runtime is opened. A timed-out probe client can be terminated; the service is never force-killed. SCM calls themselves are not hard real-time deadlines. Abrupt operator/VM termination may leave incomplete state; preserve it and restore the snapshot. The protected intent/observation/completion records are not an independent attestation.

This is only the service identity portion of VM-R02, not a positive administrator recovery test. The ordinary desktop authenticates by the existing interactive BitLocker unlock, but its WebView2 session retains profile.lock, conflicting with exclusive broker library access. A separate reviewed owner-only desktop entry must reuse ProtectedProfileSession and keep the same signed, pinned process alive without opening WebView2 or acquiring profile.lock. Do not create fake owner state, change the normal IPC, or reuse an already unlocked volume. Real enrollment and recovery cases still need actual fixtures and independent review. All installed cases remain NOT RUN.

## Separate standard-user owner-only desktop

The CefRecoveryOwnerVm desktop configuration contains a distinct VM-only entry and product marker. Build with dotnet build apps/desktop/Veil.Desktop.csproj -c CefRecoveryOwnerVm. The exact mode is --cef-recovery-hold-owner --confirm-disposable-vm. Ordinary packaging refuses this desktop marker; the separate candidate must not be installed by replacing files or rewriting a client pin manually. A dedicated signed publication procedure that verifies the full desktop inventory, preserves the original, and binds the registered single-client SHA-256 pin to the owner-only apphost is still needed.

The entry requires the fixed installed paths, protected executable/DLLs, VM broker marker, VirtualBox and offline adapters, non-elevated interactive standard user and the existing user-wide launch mutex. The existing interactive ProtectedProfileSession acquires a fresh real BitLocker unlock from detached state; password bytes are cleared promptly. The same process checks broker owner authority without opening profile.lock, vault, profile directory, WebView2 or CEF. No activation listener or recovery command. Independent session notifications and a two-second dispatcher check close on lost authority or isolation. The ten-minute hold is a cooperative deadline, not a hard wall-clock guarantee during blocking IPC or Windows suspension. Cleanup requires acknowledged lock/detach and the exact volume identity; failure or owner loss is not a recovery-success receipt. Normal process-exit watcher remains the fallback. No actual VM authentication or recovery was run.

## Owner desktop candidate preparation

Build on a trusted Windows workstation from the exact clean commit using tests/vm/build-cef-recovery-owner-vm-candidate.ps1 with Commit and a fresh OutputDirectory. Locked restore, framework-dependent CefRecoveryOwnerVm publish and the full bounded recursive runtime inventory produce unsigned.json in a separate directory. The vault executable is excluded from this configuration; unexpected executables are refused. Transfer the unsigned directory into protected C:\VEIL-Batch\recovery-owner-vm-unsigned and independently verify its manifest SHA-256.

Run tests/vm/guest-cef-recovery-owner-vm-sign.ps1 with the exact commit, independently verified unsigned digest, existing disposable signer thumbprint, expected guest and machine GUIDs, and explicit offline disposable confirmation. The candidate has a distinct manifest domain, ordinal inventory, Authenticode apphost and DLL, and detached CMS covering all runtime dependencies. Only the two signed images may change; the unsigned manifest sidecar and partial outputs are preserved. No service start, trust change or installation. Independently verify the signed digest before publication.

The read-only client pin plan refuses a stale original hash, wrong path, unsigned/development backend, or multiple clients; it returns the previous and candidate SHA-256 without changing broker.json. It is not authorization to install. Next implement an isolated, stopped-service publication transaction preserving the original desktop and registration bytes, rechecking the signed candidate and old config, replacing only the client SHA-256 and confirming the final state. No manual config edit or service activation. All installed cases remain NOT RUN.

## Owner desktop publication and exact client pin replacement

After the broker-only candidate has been published and the signed owner candidate prepared, use tests/vm/guest-cef-recovery-owner-vm-publication.ps1 with the exact Commit, BrokerManifestSha256, BrokerSignerThumbprint, OwnerManifestSha256, OwnerSignerThumbprint, OriginalSignerThumbprint, OriginalConfigSha256, ExpectedGuest, ExpectedMachine and ConfirmDisposableOfflineVm. Independently verify the supplied manifest and original registration digests before proceeding. The source is the fixed protected C:\VEIL-Batch\recovery-owner-vm-candidate directory.

The procedure requires the isolated guest, exact stopped/disabled LocalSystem service, detached registered VHDX, no VEIL processes and the maintenance mutex. It verifies the installed VM broker against its publication evidence, the original desktop against the signed ordinary package manifest, and the complete owner candidate inventory. It stages the new desktop, preserves the original directory and exact broker.json bytes, records intent, swaps directories, verifies installed candidate, and replaces only the exact clientSha256 value in broker.json. It confirms both the old backup and new registration bytes. The final create-only 72-byte VEILVMO1 record binds the new registration digest and apphost digest. The VM broker refuses incomplete owner publication remnants or a mismatched binding. Ordinary maintenance also refuses these remnants. No automatic start, rollback, deletion or volume operation. Restore the disposable snapshot after interruption rather than manually repairing state.

The runtime binding is a lab containment check, not independent authorization or continuous attestation of all loaded dependencies. Publication and the actual owner authentication trial remain NOT RUN; verify the installed service and real standard-user session separately.
