using System.IO.Pipes;
using Microsoft.Win32.SafeHandles;
using System.Security.Cryptography;

namespace Veil.VolumeBroker;

internal sealed class Broker(BrokerConfig config, IBitLockerBackend backend, BrokerLog log)
{
    private readonly CefBrokerOperationGate serial = new();
    private int unlockFailures;
    private object? unlockOwner;
    private ClientIdentity? authenticatedOwner;
    private CefAuthenticatedGeneration? authenticatedGeneration;
    // Dormant until an installed, independently verified storage adapter exists.
    private CefLibraryCommitCoordinator? libraryCommitCoordinator;
    private CefLibraryEnrollmentCoordinator? libraryEnrollmentCoordinator;
    private SafeProcessHandle? authenticatedOwnerHandle;
    private CefPendingChild? pendingCefChild;
    private readonly CefDiagnosticSessionSlot<ICefDiagnosticLifetime> diagnosticSession = new();
    private sealed record CandidateStop(SafeProcessHandle Child, CefBrokerOwnedJob? Job, IDisposable? Image, IDisposable? Runtime)
    {
        internal CefRetainedLifetime Lifetime { get; } = new(Runtime, Image, Job, Child);
    }
    private readonly List<CandidateStop> unresolvedCefStops = [];
    private bool cefStopRetryRunning;
    private readonly CefDiagnosticRelock diagnosticRelock = new();
    private sealed record CompletedPreflight(object Generation, SafeProcessHandle Child, CefBrokerOwnedJob Job,
        IDisposable? Image, IDisposable? Runtime, long Issued);
    private CompletedPreflight? completedPreflight;
    private static bool Expired(CompletedPreflight receipt) =>
        System.Diagnostics.Stopwatch.GetElapsedTime(receipt.Issued) >= TimeSpan.FromSeconds(15);

    internal async Task RunAsync(CancellationToken stop, Action? ready = null)
    {
        // The first instance claims the name exclusively; "ready" is announced only once it exists.
        var pipe = Native.CreatePipe(config.PipeName, config.UserSid, first: true);
        log.Write("ready", new { pipe = config.PipeName, backend = config.Backend, development = config.Development });
        try
        {
            ready?.Invoke();
            while (!stop.IsCancellationRequested)
            {
                await pipe.WaitForConnectionAsync(stop);
                var connected = pipe;
                pipe = Native.CreatePipe(config.PipeName, config.UserSid, first: false);
                _ = Task.Run(() => ServeAsync(connected, stop), CancellationToken.None);
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        finally { await pipe.DisposeAsync(); }
    }

    // SCM notifications are delivered by a single service-owned worker.
    // Retire only the matching authenticated session under the same serial
    // gate as unlock, redemption, explicit lock and crash cleanup.
    internal async Task RevokeWindowsSessionAsync(uint sessionId)
    {
        await serial.WaitAsync();
        try
        {
            if (!CefWindowsSessionRevocation.MatchesOwner(authenticatedOwner, sessionId))
                return;
            ClearAuthenticatedOwner();
            RetryUnresolvedCefStops();
            log.Write("cef-session-revoked", new { reason = "windows-session" });
            // Do not force a BitLocker lock or detach here. The desktop lock
            // path and crash watcher retain their existing non-forced rules.
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            log.Write("cef-session-revoke-failed", new { type = error.GetType().Name });
        }
        finally { serial.Release(); }
    }

    /// <summary>Serializes non-forced service cleanup with any in-progress client operation.</summary>
    internal async Task SecureVolumeAsync()
    {
        await serial.WaitAsync();
        try
        {
            ClearAuthenticatedOwner(); // Service cleanup retires CEF authority even if locking fails.
            RetryUnresolvedCefStops();
            if (diagnosticSession.Occupied)
                throw new InvalidOperationException("CEF diagnostic lifetime remains unconfirmed; service cleanup refused.");
            if (CefMigrationReviewerLaunchScope.SessionOccupied)
                throw new InvalidOperationException("CEF reviewer lifetime remains unconfirmed; service cleanup refused.");
            if (!TryCompleteDiagnosticRelock())
                throw new InvalidOperationException("CEF diagnostic relock remains unconfirmed; service cleanup refused.");
            var status = backend.Status();
            if (!status.Attached) return;
            if (!string.Equals(status.VolumeGuid, config.VolumeGuid, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("The attached volume does not match its registration.");
            if (status.Unlocked && backend.Lock() != LockResult.Locked)
                throw new InvalidOperationException("The registered volume refused the non-forced lock.");
            status = backend.Status();
            if (!status.Attached || status.Unlocked || !string.Equals(status.VolumeGuid, config.VolumeGuid, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("The registered volume lock could not be verified.");
            if (unresolvedCefStops.Count != 0)
                throw new InvalidOperationException("CEF candidate exit remains unconfirmed; detach refused.");
            backend.Detach();
            if (backend.Status().Attached) throw new InvalidOperationException("The registered image remains attached.");
            unlockOwner = null;
            ClearAuthenticatedOwner();
        }
        finally { serial.Release(); }
    }

    private async Task ServeAsync(NamedPipeServerStream pipe, CancellationToken stop)
    {
        await using var _ = pipe;
        byte[] buffer = new byte[Protocol.MaxRequestBytes + 1];
        int length = 0;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop);
            timeout.CancelAfter(TimeSpan.FromSeconds(5));
            int newline = -1;
            while (newline < 0 && length < buffer.Length)
            {
                int read = await pipe.ReadAsync(buffer.AsMemory(length), timeout.Token);
                if (read == 0) break;
                newline = Array.IndexOf(buffer, (byte)'\n', length, read);
                length += read;
            }

            // The bounded line is read first so a rejected client still receives its answer;
            // it is parsed only after the client passes the identity checks.
            (ClientIdentity Identity, SafeProcessHandle Handle) binding;
            try { binding = Native.Identify(pipe); }
            catch (Exception) { log.Write("client-rejected", new { reason = "identity" }); await Reply(pipe, Protocol.Error("ClientRejected")); return; }
            using var pipeClient = binding.Handle;
            ClientIdentity client = binding.Identity;
            string? reason = Reject(client);
            // A separately pinned image may reach ONLY the redemption parser,
            // never the ordinary command dispatcher. Actual identity is checked
            // against the retained child under serial, not just its path.
            bool redemptionCandidate = reason == "image" && !config.Development &&
                config.CefChildImage is { } pinnedChild &&
                string.Equals(client.ImagePath, pinnedChild, StringComparison.OrdinalIgnoreCase);
            if (reason is not null && !redemptionCandidate)
            {
                log.Write("client-rejected", new { client.ProcessId, reason });
                await Reply(pipe, Protocol.Error("ClientRejected"));
                return;
            }
            if (newline < 0 || newline > Protocol.MaxRequestBytes)
            {
                log.Write("request-rejected", new { client.ProcessId, code = "BadRequest" });
                await Reply(pipe, Protocol.Error("BadRequest"));
                return;
            }

            BrokerRequest request;
            try { request = Protocol.Parse(buffer.AsSpan(0, newline)); }
            catch (ProtocolException error)
            {
                log.Write("request-rejected", new { client.ProcessId, code = error.Code });
                await Reply(pipe, Protocol.Error(error.Code));
                return;
            }
            finally { CryptographicOperations.ZeroMemory(buffer); }

            byte[] response;
            using (request)
            {
                await serial.WaitAsync(stop);
                try
                {
                    stop.ThrowIfCancellationRequested();
                    if (!Native.MatchesPipeClient(pipe, pipeClient, client))
                        response = Protocol.Error("ClientRejected");
#if VEIL_CEF_DIAGNOSTIC_IPC
                    else if (request.Command == BrokerCommand.CheckCefRuntimeAuthority)
                        response = redemptionCandidate
                            ? CheckCefRuntimeAuthority(request, client, pipeClient) : Protocol.Error("ClientRejected");
#endif
                    else if (redemptionCandidate)
                        response = request.Command == BrokerCommand.RedeemCefChild
                            ? RedeemCefChild(request, client, pipeClient) : Protocol.Error("ClientRejected");
                    else if (request.Command == BrokerCommand.RedeemCefChild)
                        response = Protocol.Error("ClientRejected");
                    else
                        response = await Execute(request, client, pipeClient);
                }
                finally { serial.Release(); }
            }
            await Reply(pipe, response);
        }
        catch (Exception error) when (error is IOException or OperationCanceledException)
        {
            log.Write("connection-error", new { type = error.GetType().Name });
        }
        finally { CryptographicOperations.ZeroMemory(buffer); }
    }

    private string? Reject(ClientIdentity client)
    {
        if (client.SessionId == 0) return "session";
        if (!string.Equals(client.UserSid, config.UserSid, StringComparison.OrdinalIgnoreCase)) return "user";
        if (!config.ClientImages.Any(image => string.Equals(Path.GetFullPath(image), client.ImagePath, StringComparison.OrdinalIgnoreCase)))
            return "image";
        if (!(config.Development && config.AllowUnsignedClients) &&
            (!Native.IsSigned(client.ImagePath) || (!config.Development &&
                !Native.MatchesSha256(client.ImagePath, config.ClientSha256!)))) return "signature";
        return null;
    }

    // Called only for separately pinned child candidates, while holding serial.
    // The response is a one-shot verification receipt; product startup remains disabled.
    private byte[] RedeemCefChild(BrokerRequest request, ClientIdentity client, SafeProcessHandle pipeClient)
    {
        if (request.VolumeId != config.VolumeId ||
            pendingCefChild is not { } pending || !pending.MatchesChild(client) ||
            pending.ProcessResource is not SafeProcessHandle nominated ||
            !Native.SameLiveProcess(nominated, pipeClient))
            return Protocol.Error("CefChildRejected");

        // Only the designated generation can consume the slot. Once it tries,
        // success, refusal, exception or a lost reply cannot make it reusable.
        pendingCefChild = null;
        using (pending)
        {
            try
            {
                if (config.Development || config.CefChildImage is not { } path ||
                    config.CefChildSha256 is not { } hash ||
                    authenticatedOwner is not { } owner || unlockOwner is not { } generation ||
                    authenticatedOwnerHandle is not { } ownerHandle || !Native.IsRunning(ownerHandle))
                    return Protocol.Error("CefChildRejected");

                if (!CandidateAuthorityCurrent(generation) ||
                    !CefChildPreflight.VerifyRedemption(pending, owner, ownerHandle, client, path, hash) ||
                    !CandidateAuthorityCurrent(generation) ||
                    pending.ProcessResource is not SafeProcessHandle childHandle ||
                    Native.ObserveProcess(ownerHandle) != owner ||
                    Native.ObserveProcess(childHandle) != client ||
                    !Native.SameLiveProcess(childHandle, pipeClient) ||
                    pending.JobResource is not CefBrokerOwnedJob job || !job.ContainsVerifiedCandidate(client, childHandle) ||
                    !pending.TryRedeem(owner, client, generation,
                        Native.IsRunning(ownerHandle), Native.IsRunning(childHandle), true, true))
                    return Protocol.Error("CefChildRejected");
                // Keep an independent child object after pending admission is
                // disposed. The owner must confirm this exact exited object.
                var retained = Native.OpenCefTerminationHandle(client, childHandle);
                if (completedPreflight is not null) { retained.Dispose(); return Protocol.Error("CefChildRejected"); }
                if (!ReferenceEquals(pending.DetachJob(), job))
                {
                    retained.Dispose();
                    return Protocol.Error("CefChildRejected");
                }
                var pins = pending.DetachFilePins();
                var receipt = new CompletedPreflight(generation, retained, job, pins.Image, pins.Runtime,
                    System.Diagnostics.Stopwatch.GetTimestamp());
                completedPreflight = receipt;
                _ = MonitorCompletedPreflightAsync(receipt);
                return Protocol.CefChildVerified();
            }
            catch (Exception error) when (error is not OutOfMemoryException)
            {
                log.Write("cef-child-rejected", new { type = error.GetType().Name });
                return Protocol.Error("CefChildRejected");
            }
            finally
            {
                // A rejected redemption never leaves the verified candidate
                // running merely because the one-shot slot was consumed.
                if (completedPreflight is null)
                    StopPendingChild(pending);
            }
        }
    }

#if VEIL_CEF_DIAGNOSTIC_IPC
    // Serialized snapshot for an independently observed private Job member.
    // The current borrowing path cannot activate, so no positive receipt can
    // be produced by the existing suspended probe or legacy redemption.
    private byte[] CheckCefRuntimeAuthority(BrokerRequest request, ClientIdentity client, SafeProcessHandle pipeClient)
    {
        if (config.Development || config.Backend != "bitlocker" || request.VolumeId != config.VolumeId ||
            diagnosticRelock.Pending || unlockOwner is not { } generation || authenticatedGeneration is null ||
            diagnosticSession.Current(generation) is not CefBoundDiagnosticSession bound ||
            !bound.MatchesRuntimeMember(client, pipeClient))
            return Protocol.Error("CefRuntimeAuthorityRefused");
        try
        {
            if (!CandidateAuthorityCurrent(generation))
                return Protocol.Error("CefRuntimeAuthorityRefused");
            diagnosticSession.ObserveCurrent(generation, candidate =>
            {
                if (!ReferenceEquals(candidate, bound))
                    throw new UnauthorizedAccessException("CEF runtime slot changed.");
                bound.RequireRuntimeAuthority(client, pipeClient);
            });
            if (!CandidateAuthorityCurrent(generation) ||
                !ReferenceEquals(diagnosticSession.Current(generation), bound))
                throw new UnauthorizedAccessException("CEF runtime authority changed.");
            return Protocol.CefRuntimeAuthorityCurrent();
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            if (ReferenceEquals(unlockOwner, generation))
                ClearAuthenticatedOwner();
            log.Write("cef-runtime-authority-refused", new { type = error.GetType().Name });
            return Protocol.Error("CefRuntimeAuthorityRefused");
        }
    }
#endif

    private async Task<byte[]> Execute(BrokerRequest request, ClientIdentity client, SafeProcessHandle pipeClient)
    {
        string command = request.Command.ToString();
        if (request.VolumeId != config.VolumeId)
        {
            log.Write("request-rejected", new { client.ProcessId, command, code = "UnknownVolume" });
            return Protocol.Error("UnknownVolume");
        }
        string? code = null;
        try
        {
            if (request.Command is BrokerCommand.Lock or BrokerCommand.Detach)
                ClearAuthenticatedOwner(); // Retire CEF authority before any backend call, even on refusal.
            if (unresolvedCefStops.Count != 0 &&
                request.Command is BrokerCommand.Lock or BrokerCommand.Detach or BrokerCommand.Unlock or BrokerCommand.StageCefChild)
                RetryUnresolvedCefStops();
            if (unresolvedCefStops.Count != 0 &&
                request.Command is BrokerCommand.Detach or BrokerCommand.Unlock or BrokerCommand.StageCefChild)
                return Protocol.Error("CefExitUnconfirmed");
            if (diagnosticSession.CleanupPending || CefMigrationReviewerLaunchScope.SessionOccupied)
                RetryUnresolvedCefStops();
            if (CefMigrationReviewerLaunchScope.SessionOccupied &&
                request.Command is BrokerCommand.Lock or BrokerCommand.Detach or BrokerCommand.Unlock or BrokerCommand.StageCefChild)
                return Protocol.Error("CefExitUnconfirmed");
            if (diagnosticSession.Occupied &&
                request.Command is BrokerCommand.Lock or BrokerCommand.Detach or BrokerCommand.Unlock or BrokerCommand.StageCefChild)
                return Protocol.Error("CefExitUnconfirmed");
            if (diagnosticRelock.Pending && !TryCompleteDiagnosticRelock() &&
                request.Command != BrokerCommand.Status)
                return Protocol.Error("LockRefused");
            // Non-forced Lock remains available even if a disabled candidate exit is unconfirmed.
            var status = backend.Status();
            RefreshAuthenticatedOwner(status);
            bool Registered(BackendStatus current) => current.Attached &&
                string.Equals(current.VolumeGuid, config.VolumeGuid, StringComparison.OrdinalIgnoreCase);
            if (pendingCefChild is { } pending && (pending.IsExpired || !Registered(status) ||
                !status.Unlocked || !status.FullyEncrypted || !status.ProtectionOn ||
                !status.ProtectorPresent || authenticatedOwnerHandle is not { } active ||
                !Native.IsRunning(active)))
                RevokePendingCefChild();
            if (completedPreflight is { } completed && (Expired(completed) || !Registered(status) ||
                !status.Unlocked || !status.FullyEncrypted || !status.ProtectionOn || !status.ProtectorPresent ||
                authenticatedOwnerHandle is not { } receiptOwner || !Native.IsRunning(receiptOwner)))
                RevokeCompletedPreflight();
            if (status.Attached && !Registered(status))
                return Protocol.Error("VolumeMismatch");
            // Revocation above can create a new unresolved stop after the
            // first guard. Do not admit a new candidate in that same request.
            if (CefMigrationReviewerLaunchScope.SessionOccupied &&
                request.Command is BrokerCommand.Lock or BrokerCommand.Detach or BrokerCommand.Unlock or BrokerCommand.StageCefChild)
                return Protocol.Error("CefExitUnconfirmed");
            if (unresolvedCefStops.Count != 0 &&
                request.Command is BrokerCommand.Detach or BrokerCommand.Unlock or BrokerCommand.StageCefChild)
                return Protocol.Error("CefExitUnconfirmed");
            if (diagnosticSession.Occupied &&
                request.Command is BrokerCommand.Lock or BrokerCommand.Detach or BrokerCommand.Unlock or BrokerCommand.StageCefChild)
                return Protocol.Error("CefExitUnconfirmed");
            if (diagnosticRelock.Pending && request.Command != BrokerCommand.Status)
                return Protocol.Error("LockRefused");
            switch (request.Command)
            {
                case BrokerCommand.Status:
                    break;
                case BrokerCommand.AuthenticatedOwner:
                    // Status alone does not establish that this process unlocked
                    // the volume. Never grant this to another allowed image/PID.
                    if (!Registered(status) || !status.Unlocked || !status.FullyEncrypted ||
                        !status.ProtectionOn || !status.ProtectorPresent ||
                        unlockOwner is null || authenticatedOwner != client ||
                        authenticatedOwnerHandle is not { } liveHandle || !Native.SameLiveProcess(liveHandle, pipeClient))
                        code = "NotAuthenticatedOwner";
#if VEIL_CEF_RECOVERY_VM
                    else if (authenticatedGeneration is not null && backend is WindowsBitLockerBackend vmBackend)
                        CefRecoveryVmOwnerEvidence.Observe(client, vmBackend.ObserveTrialDiskNumber);
#endif
                    break;
#if VEIL_CEF_DIAGNOSTIC_IPC
                case BrokerCommand.ProbeCefSuspended:
                    // Only the separately built, signed diagnostic broker
                    // exposes this terminal command. No client paths, keys,
                    // process nomination or permission to resume.
                    if (config.Development || config.Backend != "bitlocker")
                        return Protocol.Error("CefUnavailable");
                    if (!Registered(status) || !status.Unlocked || !status.FullyEncrypted ||
                        !status.ProtectionOn || !status.ProtectorPresent ||
                        unlockOwner is not { } probeGeneration || authenticatedGeneration is null ||
                        authenticatedOwner != client || authenticatedOwnerHandle is not { } probeOwner ||
                        !Native.SameLiveProcess(probeOwner, pipeClient))
                        return Protocol.Error("NotAuthenticatedOwner");
                    if (diagnosticSession.Occupied || diagnosticRelock.Pending ||
                        pendingCefChild is not null || completedPreflight is not null ||
                        unresolvedCefStops.Count != 0)
                        return Protocol.Error("CefChildPending");
                    try
                    {
                        RunDiagnosticCreationProbe(probeGeneration);
                        if (!diagnosticRelock.Pending || !TryCompleteDiagnosticRelock())
                            return Protocol.Error("LockRefused");
                        status = backend.Status();
                        if (!Registered(status) || status.Unlocked || !status.ReadyToUnlock)
                            return Protocol.Error("LockRefused");
                        // Distinct result; ordinary status and code-29
                        // preflight cannot be mistaken for this probe.
                        return Protocol.CefSuspendedProbeVerified(status);
                    }
                    catch (Exception error) when (error is not OutOfMemoryException)
                    {
                        log.Write("cef-creation-probe-refused", new { type = error.GetType().Name });
                        return Protocol.Error("CefChildRejected");
                    }
#endif
                case BrokerCommand.CheckCefChild:
                    // This is an owner-only preflight, not a grant or launch
                    // command. No child is added to the normal pipe allowlist.
                    if (!Registered(status) || !status.Unlocked || !status.FullyEncrypted ||
                        !status.ProtectionOn || !status.ProtectorPresent ||
                        unlockOwner is null || authenticatedOwner != client ||
                        authenticatedOwnerHandle is not { } preflightOwner || !Native.SameLiveProcess(preflightOwner, pipeClient))
                    {
                        code = "NotAuthenticatedOwner";
                        break;
                    }
                    if (config.Development || config.CefChildImage is not { } childPath ||
                        config.CefChildSha256 is not { } childHash)
                    {
                        code = "CefUnavailable";
                        break;
                    }
                    CefChildPreflight.Check(client, preflightOwner, request.ChildHandle!.Value,
                        childPath, childHash);
                    status = backend.Status();
                    if (!RefreshAuthenticatedOwner(status) || !Native.IsRunning(preflightOwner))
                        code = "NotAuthenticatedOwner";
                    break;
                case BrokerCommand.StageCefChild:
                    if (!Registered(status) || !status.Unlocked || !status.FullyEncrypted ||
                        !status.ProtectionOn || !status.ProtectorPresent ||
                        unlockOwner is not { } generation || authenticatedOwner != client ||
                        authenticatedOwnerHandle is not { } stagingOwner || !Native.SameLiveProcess(stagingOwner, pipeClient))
                    {
                        code = "NotAuthenticatedOwner";
                        break;
                    }
                    if (config.Development || config.CefChildImage is not { } stagePath ||
                        config.CefChildSha256 is not { } stageHash)
                    {
                        code = "CefUnavailable";
                        break;
                    }
                    if (pendingCefChild is not null || completedPreflight is not null)
                    {
                        code = "CefChildPending";
                        break;
                    }
                    var candidate = CefChildPreflight.Stage(client, stagingOwner,
                        request.ChildHandle!.Value, stagePath, stageHash, generation,
                        (child, job, image, runtime) => StopOrRetain(new CandidateStop(child, job, image, runtime)));
                    try
                    {
                        status = backend.Status();
                        if (!RefreshAuthenticatedOwner(status) ||
                            !Native.IsRunning(stagingOwner) || candidate.IsExpired)
                        {
                            code = "NotAuthenticatedOwner";
                            break;
                        }
                        pendingCefChild = candidate;
                        _ = MonitorPendingCefChildAsync(candidate, generation);
                    }
                    finally
                    {
                        if (!ReferenceEquals(pendingCefChild, candidate))
                        {
                            try { StopPendingChild(candidate); }
                            finally { candidate.Dispose(); }
                        }
                    }
                    break;
                case BrokerCommand.ConfirmCefPreflight:
                    if (config.Development || !Registered(status) || !status.Unlocked ||
                        !status.FullyEncrypted || !status.ProtectionOn || !status.ProtectorPresent ||
                        authenticatedOwner != client || authenticatedOwnerHandle is not { } confirmOwner ||
                        !Native.SameLiveProcess(confirmOwner, pipeClient) ||
                        completedPreflight is not { } receipt)
                    {
                        code = "CefChildRejected";
                        break;
                    }
                    // Only the authenticated owner can consume a receipt.
                    // Any attempt by that owner is one-shot, even on refusal.
                    completedPreflight = null;
                    bool confirmed = false;
                    try
                    {
                        if (Expired(receipt) || !ReferenceEquals(receipt.Generation, unlockOwner) ||
                            !Native.MatchesExitedNomination(client, confirmOwner, request.ChildHandle!.Value, receipt.Child, 29) ||
                            !receipt.Job.HasNoActiveProcesses())
                        {
                            code = "CefChildRejected";
                            break;
                        }
                        status = backend.Status();
                        if (!RefreshAuthenticatedOwner(status) || Expired(receipt) ||
                            !Native.SameLiveProcess(confirmOwner, pipeClient) || !receipt.Job.HasNoActiveProcesses())
                            code = "CefChildRejected";
                        else confirmed = true;
                    }
                    finally
                    {
                        var resources = new CandidateStop(receipt.Child, receipt.Job, receipt.Image, receipt.Runtime);
                        if (confirmed)
                        {
                            if (!ReleaseCandidate(resources, exitAlreadyConfirmed: true))
                            {
                                RetainForRetry(resources);
                                code = "CefExitUnconfirmed";
                            }
                        }
                        else StopOrRetain(resources);
                    }
                    break;
                case BrokerCommand.Attach when status.Attached:
                    code = "AlreadyAttached"; break;
                case BrokerCommand.Attach:
                    backend.Attach();
                    status = backend.Status();
                    if (!Registered(status) || (!status.ReadyToUnlock && !status.Unlocked))
                    {
                        // Wrong image content or protector: never leave an unexpected volume attached.
                        backend.Detach();
                        code = "VolumeMismatch";
                    }
                    break;
                case BrokerCommand.Unlock when !status.Attached:
                    code = "NotAttached"; break;
                case BrokerCommand.Unlock when status.Unlocked:
                    code = "AlreadyUnlocked"; break;
                case BrokerCommand.Unlock when !status.ReadyToUnlock:
                    code = "NotProtected"; break;
                case BrokerCommand.Unlock:
                    // Acquire the crash-relock handle BEFORE opening protected data.
                    // If this process cannot be watched, no new unlock is allowed.
                    var ownerHandle = Native.OpenForWait(client, pipeClient);
                    if (ownerHandle.IsInvalid)
                    {
                        ownerHandle.Dispose();
                        code = "ClientWatchUnavailable";
                        break;
                    }
                    bool authenticated;
                    try { authenticated = backend.Unlock(request.SecretSpan); }
                    catch
                    {
                        // The OS may have unlocked the volume before the backend lost its reply.
                        // Transfer the process handle even on an ambiguous outcome.
                        Watch(client.ProcessId, ownerHandle);
                        throw;
                    }
                    if (authenticated)
                    {
                        unlockFailures = 0;
                        Watch(client.ProcessId, ownerHandle);
                        status = backend.Status();
                        if (!Registered(status) || !status.Unlocked || !status.FullyEncrypted ||
                            !status.ProtectionOn || !status.ProtectorPresent)
                        {
                            // The requester gets no successful unlock result unless verification passes.
                            if (Registered(status) && status.Unlocked)
                                log.Write("rejected-unlock-lock", new { result = LockCode(backend.Lock()) ?? "ok" });
                            code = "NotProtected";
                        }
                        else
                        {
                            // Only a fully verified, successful unlock grants ownership.
                            // The watcher owns the handle; a signaled/closed handle refuses.
                            authenticatedOwner = client;
                            authenticatedOwnerHandle = ownerHandle;
                            var authority = new CefAuthenticatedGeneration(client, unlockOwner!);
                            authenticatedGeneration = authority;
                            if (!RefreshAuthenticatedOwner(status))
                            {
                                log.Write("rejected-unlock-lock", new { result = LockCode(backend.Lock()) ?? "ok" });
                                code = "NotAuthenticatedOwner";
                            }
                            else
                            {
                                object libraryGeneration = unlockOwner!;
                                libraryCommitCoordinator = new CefLibraryCommitCoordinator(serial,
                                    () => ReferenceEquals(authenticatedGeneration, authority) &&
                                        CandidateAuthorityCurrent(libraryGeneration));
                                libraryEnrollmentCoordinator = new CefLibraryEnrollmentCoordinator(
                                    () => ReferenceEquals(authenticatedGeneration, authority) &&
                                        CandidateAuthorityCurrent(libraryGeneration));
                                _ = MonitorAuthenticatedGenerationAsync(authority);
                            }
                        }
                    }
                    else
                    {
                        ownerHandle.Dispose();
                        unlockFailures++;
                        await Task.Delay(TimeSpan.FromMilliseconds(Math.Min(8000, 250 << Math.Min(unlockFailures, 5))));
                        code = "AccessDenied";
                    }
                    break;
                case BrokerCommand.Lock when !status.Attached:
                    code = "NotAttached"; break;
                case BrokerCommand.Lock when !status.Unlocked:
                    ClearAuthenticatedOwner();
                    unlockOwner = null;
                    break;
                case BrokerCommand.Lock:
                    code = LockCode(backend.Lock());
                    if (code is null)
                    {
                        status = backend.Status();
                        if (!Registered(status) || status.Unlocked) code = "LockRefused";
                        else { unlockOwner = null; ClearAuthenticatedOwner(); }
                    }
                    break;
                case BrokerCommand.Detach when status.Attached && status.Unlocked:
                    code = "MustBeLocked"; break;
                case BrokerCommand.Detach when status.Attached:
                    ClearAuthenticatedOwner();
                    unlockOwner = null;
                    backend.Detach();
                    status = backend.Status();
                    break;
                case BrokerCommand.Detach:
                    ClearAuthenticatedOwner();
                    unlockOwner = null;
                    break;
            }
            log.Write("command", new { client.ProcessId, command, result = code ?? "ok" });
            return code is null ? Protocol.Ok(status) : Protocol.Error(code);
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            ClearAuthenticatedOwner();
            log.Write("command", new { client.ProcessId, command, result = "BackendFailure", type = error.GetType().Name });
            return Protocol.Error("BackendFailure");
        }
    }

    // Dormant internal entry, not an unlock side effect or IPC command.
    // Only a future independently verified historical-freshness provider
    // may call it. No default-true freshness or fallback to an empty profile.
    private async Task<CefLibraryEnrollmentResult> EnrollRegisteredLibraryAsync(
        object expectedGeneration, Func<bool> independentlyFresh, CancellationToken cancellation)
    {
        ArgumentNullException.ThrowIfNull(independentlyFresh);
        try { await serial.WaitAsync(cancellation).ConfigureAwait(false); }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
        { return CefLibraryEnrollmentResult.Refused; }
        try
        {
            bool IdleOwner() => !config.Development && !diagnosticRelock.Pending &&
                !diagnosticSession.Occupied && pendingCefChild is null && completedPreflight is null &&
                unresolvedCefStops.Count == 0 && CandidateAuthorityCurrent(expectedGeneration);
            if (cancellation.IsCancellationRequested || !ReferenceEquals(unlockOwner, expectedGeneration) ||
                libraryEnrollmentCoordinator is not { } coordinator || !IdleOwner() ||
                authenticatedOwner is not { } owner || authenticatedOwnerHandle is not { } ownerHandle)
                return CefLibraryEnrollmentResult.Refused;

            var result = coordinator.EnrollUnderGate(() => IdleOwner() && independentlyFresh(), current =>
            {
                using var token = CefProcessTokenObserver.LaunchTokenLease.Acquire(ownerHandle, owner);
                bool Current()
                {
                    if (!current()) return false;
                    token.RequireCurrent();
                    return current();
                }
                using var profile = CefRegisteredProfileLease.OpenInstalled(config.VolumeId, config.VolumeGuid,
                    config.PipeName, backend.Status, Current);
                _ = profile.GetEnvironmentSnapshot(token);
                return profile.EnrollLibraryExplicitly(token, Current);
            }, cancellation);
            if (result == CefLibraryEnrollmentResult.RecoveryRequired &&
                ReferenceEquals(unlockOwner, expectedGeneration))
                ClearAuthenticatedOwner();
            return result;
        }
        catch
        {
            if (ReferenceEquals(unlockOwner, expectedGeneration)) ClearAuthenticatedOwner();
            throw;
        }
        finally { serial.Release(); }
    }

    // Broker-lifetime state, accessed only under serial.
    private readonly CefMigrationReviewOrchestration migrationReview = new();
    private readonly CefMigrationPendingProposal migrationProposal = new();

    // Dormant authenticated owner submission, not a commit or an approval.
    private async Task<bool> StageRegisteredMigrationProposalAsync(object expectedGeneration,
        Veil.Shared.CefMigrationWireRequest request, ReadOnlyMemory<byte> candidate,
        Func<bool> peerCurrent, CancellationToken cancellation)
    {
        ArgumentNullException.ThrowIfNull(peerCurrent);
        try
        {
            await serial.WaitAsync(cancellation).ConfigureAwait(false);
            try
            {
                bool Current() => !cancellation.IsCancellationRequested && !config.Development &&
                    !migrationReview.BlocksMigration && !diagnosticRelock.Pending && !diagnosticSession.Occupied &&
                    pendingCefChild is null && completedPreflight is null && unresolvedCefStops.Count == 0 &&
                    !CefMigrationReviewerLaunchScope.SessionOccupied &&
                    ReferenceEquals(unlockOwner, expectedGeneration) && CandidateAuthorityCurrent(expectedGeneration) &&
                    peerCurrent() && ReferenceEquals(unlockOwner, expectedGeneration) && !cancellation.IsCancellationRequested;
                if (!Current() || authenticatedOwner is not { } owner ||
                    authenticatedGeneration is not { } authority) return false;
                return migrationProposal.TryStage(expectedGeneration, owner, authority.MigrationApprovalGeneration,
                    request, candidate, bytes => Current() &&
                        Veil.Desktop.CefLibraryMigrationPayload.TryDecode(bytes, Veil.Shared.CefMigrationUrlPolicy.Allowed, out _) &&
                        Current() && authenticatedOwner == owner && ReferenceEquals(authenticatedGeneration, authority));
            }
            finally { serial.Release(); }
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return false; }
    }

    // Dormant orchestration: no IPC caller. Native profile and token leases
    // are synchronous, operation-local and reopened for final publication.
    private async Task<CefMigrationApprovalPublicationResult> ReviewAndPublishRegisteredMigrationAsync(
        object expectedGeneration, Veil.Shared.CefMigrationWireRequest request,
        CefMigrationAdministratorConnection administrator,
        CancellationToken cancellation)
    {
        ArgumentNullException.ThrowIfNull(administrator);
        ClientIdentity? owner = null;
        CefAuthenticatedGeneration? authority = null;
        Guid reviewGeneration = Guid.Empty;
        bool bound = false;
        CefMigrationPendingProposal.Claim? claim = null;
        bool AdministratorAuthorized() => bound && owner is not null &&
            administrator.Current(expectedGeneration, owner, reviewGeneration, request);
        bool Current() => !cancellation.IsCancellationRequested && !config.Development &&
            !migrationReview.PublicationUncertain && !diagnosticRelock.Pending && !diagnosticSession.Occupied &&
            !CefMigrationReviewerLaunchScope.SessionOccupied && pendingCefChild is null &&
            completedPreflight is null && unresolvedCefStops.Count == 0 &&
            ReferenceEquals(unlockOwner, expectedGeneration) && CandidateAuthorityCurrent(expectedGeneration) &&
            authenticatedOwner == owner && ReferenceEquals(authenticatedGeneration, authority) &&
            authority is not null && authority.MigrationApprovalGeneration == reviewGeneration &&
            claim is not null && migrationProposal.Current(claim) &&
            AdministratorAuthorized() && !cancellation.IsCancellationRequested;

        bool Export(byte[] owned, Action<byte[]> retainPackage)
        {
            if (!Current() || !request.MatchesPayload(owned) ||
                authenticatedOwner is not { } capturedOwner || authenticatedOwnerHandle is not { } ownerHandle)
                return false;
            using var token = CefProcessTokenObserver.LaunchTokenLease.Acquire(ownerHandle, capturedOwner);
            using var profile = CefRegisteredProfileLease.OpenInstalled(config.VolumeId, config.VolumeGuid,
                config.PipeName, backend.Status, Current);
            var package = profile.ExportMigrationReview(token, reviewGeneration, request, owned, Current, cancellation);
            if (package is null) return false;
            // Transfer the exact buffer before scope disposal can fail.
            retainPackage(package);
            return Current();
        }

        Task<CefMigrationReviewSignature?> Review(byte[] package, CancellationToken stop) =>
            administrator.RunReviewAsync(expectedGeneration, owner!, reviewGeneration, request,
                (authorizedAdministrator, administratorAuthorized) => RunRegisteredMigrationReviewAsync(
                    expectedGeneration, owner!, reviewGeneration, package, authorizedAdministrator, administratorAuthorized, stop));

        CefMigrationApprovalPublicationResult Publish(byte[] owned, byte[] package,
            CefMigrationReviewSignature proof, Action publicationStarted)
        {
            if (!Current() || !AdministratorAuthorized() || !Current() ||
                authenticatedOwnerHandle is not { } ownerHandle)
                return CefMigrationApprovalPublicationResult.Refused;
            using var token = CefProcessTokenObserver.LaunchTokenLease.Acquire(ownerHandle, owner!);
            using var profile = CefRegisteredProfileLease.OpenInstalled(config.VolumeId, config.VolumeGuid,
                config.PipeName, backend.Status, Current);
            publicationStarted();
            return profile.PublishReviewedMigration(token, reviewGeneration, request, owned, package,
                proof, Current, cancellation);
        }

        try
        {
            await serial.WaitAsync(cancellation).ConfigureAwait(false);
            try
            {
                if (cancellation.IsCancellationRequested || config.Development || migrationReview.BlocksMigration ||
                    !ReferenceEquals(unlockOwner, expectedGeneration) || !CandidateAuthorityCurrent(expectedGeneration) ||
                    authenticatedGeneration is not { } captured || authenticatedOwner is not { } capturedOwner)
                    return CefMigrationApprovalPublicationResult.Refused;
                authority = captured;
                owner = capturedOwner;
                reviewGeneration = captured.MigrationApprovalGeneration;
                if (!migrationProposal.Matches(expectedGeneration, capturedOwner, reviewGeneration, request))
                    return CefMigrationApprovalPublicationResult.Refused;
                bound = administrator.Begin(expectedGeneration, capturedOwner, reviewGeneration, request);
                if (!bound) return CefMigrationApprovalPublicationResult.Refused;
                claim = migrationProposal.TryClaim(expectedGeneration, capturedOwner, reviewGeneration, request);
                if (claim is null || !Current()) return CefMigrationApprovalPublicationResult.Refused;
            }
            finally { serial.Release(); }
            return await migrationReview.RunAsync(serial, claim!.Candidate, Export, Current, Review, Publish, cancellation)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
        { return CefMigrationApprovalPublicationResult.Refused; }
        finally
        {
            try { if (bound) administrator.Retire(); }
            finally
            {
                if (claim is not null)
                {
                    await serial.WaitAsync().ConfigureAwait(false);
                    try { migrationProposal.Complete(claim); }
                    finally { serial.Release(); }
                }
            }
        }
    }

    // Dormant administrator request server, not registered with the SCM
    // lifetime or the normal broker command handler. Retain one first
    // instance for its entire invocation and dispatch only one frame per peer.
    private async Task RunMigrationAdministratorRequestsAsync(CancellationToken stop)
    {
        if (config.Development || stop.IsCancellationRequested) return;
        using var pipe = CefRecoveryMaintenanceTransport.CreateAdministratorInstalled();
        while (!stop.IsCancellationRequested)
        {
            await pipe.WaitForConnectionAsync(stop).ConfigureAwait(false);
            try
            {
                await ServeMigrationAdministratorOnceAsync(pipe, stop).ConfigureAwait(false);
            }
            catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
                System.ComponentModel.Win32Exception or OperationCanceledException)
            {
                // No retry or reply to malformed or unauthenticated peers.
            }
            finally { pipe.Disconnect(); }
        }
    }

    private async Task ServeMigrationAdministratorOnceAsync(NamedPipeServerStream pipe, CancellationToken stop)
    {
        byte[] frame = await CefMigrationAdministratorTransport.ReadRequestAsync(pipe, stop).ConfigureAwait(false);
        var request = CefMigrationAdministratorRequest.Parse(frame);
        using var connection = CefMigrationAdministratorConnection.OpenInstalled(pipe, frame);
        CefMigrationApprovalPublicationResult result = CefMigrationApprovalPublicationResult.Refused;
        object? generation = null;
        await serial.WaitAsync(stop).ConfigureAwait(false);
        try
        {
            if (!stop.IsCancellationRequested && !config.Development &&
                unlockOwner is { } currentGeneration && CandidateAuthorityCurrent(currentGeneration))
                generation = currentGeneration;
        }
        finally { serial.Release(); }
        if (generation is not null)
        {
            // Once dispatch begins, an unexpected failure must not be
            // reported as safe refusal: a protected write may have occurred.
            try
            {
                result = await ReviewAndPublishRegisteredMigrationAsync(generation, request, connection, stop)
                    .ConfigureAwait(false);
            }
            catch (Exception error) when (error is not OutOfMemoryException)
            {
                result = CefMigrationApprovalPublicationResult.PublicationUncertain;
                await serial.WaitAsync().ConfigureAwait(false);
                try { migrationReview.MarkPublicationUncertain(); }
                finally { serial.Release(); }
            }
        }
        // Preserve exact result even if cancellation raced with publication.
        await CefMigrationAdministratorTransport.WriteReceiptAsync(pipe, request, result).ConfigureAwait(false);
        await CefRecoveryMaintenanceTransport.AwaitClientCloseAsync(pipe, stop).ConfigureAwait(false);
    }

    // Dormant trusted internal bridge only. The caller supplies the exact
    // detached proposal, independently authorized administrator and proposal
    // generation from retained review material, never a browser nomination.
    // No lock is held across interactive review or process drain.
    private async Task<CefMigrationReviewSignature?> RunRegisteredMigrationReviewAsync(
        object expectedGeneration, ClientIdentity expectedOwner, Guid reviewGeneration,
        ReadOnlyMemory<byte> package, SafeProcessHandle authorizedAdministrator,
        Func<bool> administratorAuthorized, CancellationToken cancellation)
    {
        ArgumentNullException.ThrowIfNull(administratorAuthorized);
        if (reviewGeneration == Guid.Empty ||
            package.Length is < CefMigrationReviewExport.HeaderSize or > CefMigrationReviewExport.MaximumBytes)
            return null;
        SafeProcessHandle? retained = null;
        bool UnderGateCurrent() => !cancellation.IsCancellationRequested && !config.Development &&
            !diagnosticRelock.Pending && !diagnosticSession.Occupied && pendingCefChild is null &&
            completedPreflight is null && unresolvedCefStops.Count == 0 &&
            ReferenceEquals(unlockOwner, expectedGeneration) && CandidateAuthorityCurrent(expectedGeneration) &&
            authenticatedOwner == expectedOwner && !cancellation.IsCancellationRequested;
        bool RetainedCurrent()
        {
            // This callback is also sampled off gate: never read mutable broker fields here.
            try
            {
                return !cancellation.IsCancellationRequested && retained is { IsInvalid: false, IsClosed: false } &&
                    Native.IsRunning(retained) && Native.ObserveProcess(retained) == expectedOwner;
            }
            catch (Exception error) when (error is not OutOfMemoryException) { return false; }
        }
        bool Admit()
        {
            if (!UnderGateCurrent() || authenticatedOwnerHandle is not { } ownerHandle) return false;
            retained = Native.OpenForWait(expectedOwner, ownerHandle);
            return RetainedCurrent() && UnderGateCurrent();
        }
        try
        {
            return await CefMigrationReviewerLaunchScope.RunSessionInstalledAsync(serial, expectedOwner,
                reviewGeneration, package, Admit, RetainedCurrent,
                () => UnderGateCurrent() && RetainedCurrent(), EnsureCefStopRetry,
                authorizedAdministrator, administratorAuthorized, cancellation).ConfigureAwait(false);
        }
        finally { retained?.Dispose(); }
    }

    // Dormant trusted coordinator. The caller owns suspended reviewer
    // creation custody, protected files and process handle until this
    // method returns; it must never nominate a process from IPC. Callbacks
    // are bounded synchronous custody checks/resume, not broker reentry.
    private async Task<CefLibraryRecoveryFinalizationResult> CoordinateRegisteredMigrationCompletionAsync(
        object expectedGeneration, SafeProcessHandle reviewerProcess, ClientIdentity reviewer,
        Func<bool> reviewerCurrent, Action resumeRetainedReviewer, CancellationToken stop,
        CefMigrationReviewSessionSlot<CefMigrationReviewerLaunchScope>.Ticket reviewerSession)
    {
        NamedPipeServerStream? reviewPipe = null;
        CefMigrationReviewPeerLease? peer = null;
        CefAuthenticatedGeneration? captured = null;
        ClientIdentity? capturedOwner = null;
        CefInstalledMigrationCompletionAuthorization? completion = null;
        CefMigrationCompletionHandoff.PendingReady? pending = null;
        Guid generation = Guid.Empty;
        bool prepared = false, executionEntered = false;
        var receipt = CefLibraryRecoveryFinalizationResult.Refused;
        bool Current() => !stop.IsCancellationRequested && !config.Development &&
            captured is not null && ReferenceEquals(authenticatedGeneration, captured) &&
            authenticatedOwner == capturedOwner && ReferenceEquals(unlockOwner, expectedGeneration) &&
            !diagnosticRelock.Pending && !diagnosticSession.Occupied && pendingCefChild is null &&
            completedPreflight is null && unresolvedCefStops.Count == 0 &&
            CefMigrationReviewerLaunchScope.CompletionSessionCurrent(reviewerSession) && CandidateAuthorityCurrent(expectedGeneration) &&
            CefMigrationReviewerLaunchScope.CompletionSessionCurrent(reviewerSession) &&
            ReferenceEquals(authenticatedGeneration, captured) && authenticatedOwner == capturedOwner;
        bool AdministratorCurrent()
        {
            if (!Current() || !reviewerCurrent() || peer is null || capturedOwner is not { } owner) return false;
            _ = peer.RequireCompletionAdministrator(owner, generation);
            return reviewerCurrent() && Current();
        }
        try
        {
            await serial.WaitAsync(stop).ConfigureAwait(false);
            try
            {
                if (authenticatedGeneration is not { } authority || authenticatedOwner is not { } owner ||
                    authenticatedOwnerHandle is not { } ownerHandle) return receipt;
                captured = authority;
                capturedOwner = owner;
                generation = authority.MigrationApprovalGeneration;
                if (generation == Guid.Empty || !Current() || !reviewerCurrent() || !Current()) return receipt;
                using var token = CefProcessTokenObserver.LaunchTokenLease.Acquire(ownerHandle, owner);
                bool TokenCurrent()
                {
                    if (!Current()) return false;
                    token.RequireCurrent();
                    return Current();
                }
                CefRegisteredProfileLease OpenProfile(Func<bool> retained) =>
                    CefRegisteredProfileLease.OpenInstalled(config.VolumeId, config.VolumeGuid,
                        config.PipeName, backend.Status, () => TokenCurrent() && retained());
                Guid store;
                using (var profile = OpenProfile(TokenCurrent))
                using (var registration = profile.OpenLibraryRegistration())
                    store = registration.ReadStore();
                if (store == Guid.Empty || !TokenCurrent() || !reviewerCurrent()) return receipt;
                reviewPipe = CefRecoveryMaintenanceTransport.CreateCompletionReviewInstalled();
                prepared = true;
                using (var connect = CancellationTokenSource.CreateLinkedTokenSource(stop))
                {
                    connect.CancelAfter(TimeSpan.FromSeconds(15));
                    if (!TokenCurrent() || !reviewerCurrent()) return receipt;
                    resumeRetainedReviewer();
                    await reviewPipe.WaitForConnectionAsync(connect.Token).ConfigureAwait(false);
                    peer = await CefMigrationReviewPeerLease.OpenInstalledAsync(reviewPipe, reviewerProcess, reviewer,
                        owner, generation, () => Current() && reviewerCurrent(), connect.Token).ConfigureAwait(false);
                }
                var administrator = peer.RequireCompletionAdministrator(owner, generation);
                if (!TokenCurrent() || !AdministratorCurrent()) return receipt;
                completion = CefInstalledMigrationCompletionAuthorization.BeginInstalled(store, owner, generation,
                    token, reviewerProcess, administrator, TokenCurrent, AdministratorCurrent, OpenProfile, stop);
                if (completion is null || !TokenCurrent() || !AdministratorCurrent()) return receipt;
                pending = await peer.SendCompletionInstalledAsync(owner, generation, store,
                    completion.CopyReviewPackage(), stop).ConfigureAwait(false);
                if (pending is null || !TokenCurrent() || !AdministratorCurrent()) return receipt;
            }
            finally { serial.Release(); }

            // No nested gate. The existing execution bridge revalidates
            // the exact owner, retained peer and fresh protected evidence
            // after reacquisition; no caller-supplied signature or store.
            executionEntered = true;
            receipt = await pending!.ExecuteOnceAsync((signed, signalReady) =>
                CompleteRegisteredMigrationAndReportAsync(expectedGeneration, generation, completion!,
                    signed.Request, signed.Signature, signed.PublicKey, reviewerProcess,
                    AdministratorCurrent, stop, reviewerSession, signalReady)).ConfigureAwait(false);
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            receipt = executionEntered ? CefLibraryRecoveryFinalizationResult.CompletionUncertain : CefLibraryRecoveryFinalizationResult.Refused;
        }
        finally
        {
            try
            {
                if (prepared)
                {
                    // Retire even on pre-execution refusal; do not revoke
                    // a replacement owner. Never reacquire under the gate.
                    await serial.WaitAsync().ConfigureAwait(false);
                    try
                    {
                        if (ReferenceEquals(authenticatedGeneration, captured) &&
                            authenticatedOwner == capturedOwner && ReferenceEquals(unlockOwner, expectedGeneration))
                            ClearAuthenticatedOwner();
                    }
                    finally { serial.Release(); }
                }
            }
            finally
            {
                try { peer?.Dispose(); }
                finally { reviewPipe?.Dispose(); }
            }
        }
        return receipt;
    }

    // Trusted internal bridge only. A signed completion authorization has
    // already been obtained independently. Never dispatch this from a
    // normal request, unlock, startup or SCM handler.
    private async Task<CefLibraryRecoveryFinalizationResult> CompleteRegisteredMigrationAndReportAsync(
        object expectedGeneration, Guid completionGeneration, CefInstalledMigrationCompletionAuthorization completion,
        ReadOnlyMemory<byte> reviewed, ReadOnlyMemory<byte> signature, ReadOnlyMemory<byte> publicKey,
        SafeProcessHandle administratorProcess, Func<bool> administratorCurrent, CancellationToken stop,
        CefMigrationReviewSessionSlot<CefMigrationReviewerLaunchScope>.Ticket reviewerSession,
        Func<CancellationToken, Task>? signalReady = null)
    {
        if (completionGeneration == Guid.Empty || reviewed.Length != CefMigrationCompletionAuthorization.Size ||
            signature.Length != CefMigrationSignedRecoveryDecision.SignatureSize ||
            publicKey.Length != CefMigrationSignedRecoveryDecision.PublicKeySize) return CefLibraryRecoveryFinalizationResult.Refused;
        byte[] exactRequest = reviewed.ToArray(), exactSignature = signature.ToArray(), exactKey = publicKey.ToArray();
        try { await serial.WaitAsync(stop).ConfigureAwait(false); }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { return CefLibraryRecoveryFinalizationResult.Refused; }
        bool admitted = false;
        try
        {
            bool IdleOwner() => !stop.IsCancellationRequested && !config.Development &&
                !diagnosticRelock.Pending && !diagnosticSession.Occupied && pendingCefChild is null &&
                completedPreflight is null && unresolvedCefStops.Count == 0 &&
                CefMigrationReviewerLaunchScope.CompletionSessionCurrent(reviewerSession) &&
                ReferenceEquals(unlockOwner, expectedGeneration) && CandidateAuthorityCurrent(expectedGeneration) &&
                CefMigrationReviewerLaunchScope.CompletionSessionCurrent(reviewerSession);
            if (!IdleOwner() || authenticatedGeneration is not { } authority ||
                authenticatedOwner is not { } owner || authenticatedOwnerHandle is not { } ownerHandle)
                return CefLibraryRecoveryFinalizationResult.Refused;
            bool Current() => ReferenceEquals(authenticatedGeneration, authority) && authenticatedOwner == owner &&
                IdleOwner() && ReferenceEquals(authenticatedGeneration, authority) && authenticatedOwner == owner;
            if (!Current() || !administratorCurrent() || !Current()) return CefLibraryRecoveryFinalizationResult.Refused;
            using var token = CefProcessTokenObserver.LaunchTokenLease.Acquire(ownerHandle, owner);
            bool TokenCurrent()
            {
                if (!Current()) return false;
                token.RequireCurrent();
                return Current();
            }
            CefRegisteredProfileLease OpenProfile(Func<bool> retained) =>
                CefRegisteredProfileLease.OpenInstalled(config.VolumeId, config.VolumeGuid,
                    config.PipeName, backend.Status, () => TokenCurrent() && retained());
            if (!TokenCurrent()) return CefLibraryRecoveryFinalizationResult.Refused;
            admitted = true;
            return await CefMigrationCompletionWorkflow.RunAsync(
                () => completion.CompleteInstalledExecution(owner, completionGeneration, exactRequest, exactSignature, exactKey,
                    token, administratorProcess, TokenCurrent, administratorCurrent, OpenProfile, stop),
                async () =>
                {
                    if (!TokenCurrent() || !completion.TryReserveResultListener(owner, completionGeneration, stop)) return;
                    using var pipe = CefRecoveryMaintenanceTransport.CreateResultInstalled();
                    using (var connect = CancellationTokenSource.CreateLinkedTokenSource(stop))
                    {
                        connect.CancelAfter(TimeSpan.FromSeconds(15));
                        // A trusted handoff may signal readiness only after creation of this exact pipe.
                        if (signalReady is not null)
                        {
                            if (!TokenCurrent() || !administratorCurrent()) return;
                            await signalReady(connect.Token).ConfigureAwait(false);
                            if (!TokenCurrent() || !administratorCurrent()) return;
                        }
                        await pipe.WaitForConnectionAsync(connect.Token).ConfigureAwait(false);
                    }
                    if (!TokenCurrent()) return;
                    await completion.ServeInstalledExecutionReportAsync(pipe, owner, completionGeneration, token,
                        TokenCurrent, OpenProfile, stop).ConfigureAwait(false);
                },
                () =>
                {
                    // No unlock between mutation and retirement. Even clean
                    // diagnostic observation cannot authorize same-owner use.
                    if (ReferenceEquals(unlockOwner, expectedGeneration)) ClearAuthenticatedOwner();
                }).ConfigureAwait(false);
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            return admitted ? CefLibraryRecoveryFinalizationResult.CompletionUncertain : CefLibraryRecoveryFinalizationResult.Refused;
        }
        finally { serial.Release(); }
    }

    // Operation-local read-only result listener. Only a trusted internal
    // caller retaining the completed attempt may invoke this. No normal
    // request, startup, SCM or unlock handler starts it.
    private async Task AcceptRegisteredMigrationResultOnceAsync(object expectedGeneration,
        Guid completionGeneration, CefInstalledMigrationCompletionAuthorization completion, CancellationToken stop)
    {
        NamedPipeServerStream? pipe = null;
        try
        {
            ClientIdentity owner;
            CefAuthenticatedGeneration authority;
            bool IdleOwner() => !stop.IsCancellationRequested && !config.Development &&
                !diagnosticRelock.Pending && !diagnosticSession.Occupied && pendingCefChild is null &&
                completedPreflight is null && unresolvedCefStops.Count == 0 &&
                !CefMigrationReviewerLaunchScope.SessionOccupied &&
                ReferenceEquals(unlockOwner, expectedGeneration) && CandidateAuthorityCurrent(expectedGeneration);
            await serial.WaitAsync(stop).ConfigureAwait(false);
            try
            {
                if (completionGeneration == Guid.Empty || !IdleOwner() ||
                    authenticatedOwner is not { } currentOwner ||
                    authenticatedGeneration is not { } currentAuthority ||
                    authenticatedOwnerHandle is null ||
                    !completion.TryReserveResultListener(currentOwner, completionGeneration, stop)) return;
                owner = currentOwner;
                authority = currentAuthority;
                pipe = CefRecoveryMaintenanceTransport.CreateResultInstalled();
            }
            finally { serial.Release(); }

            // Waiting for the administrator never blocks owner retirement.
            using (var connect = CancellationTokenSource.CreateLinkedTokenSource(stop))
            {
                connect.CancelAfter(TimeSpan.FromSeconds(15));
                await pipe.WaitForConnectionAsync(connect.Token).ConfigureAwait(false);
            }
            await serial.WaitAsync(stop).ConfigureAwait(false);
            try
            {
                bool Current() => ReferenceEquals(authenticatedGeneration, authority) &&
                    authenticatedOwner == owner && IdleOwner() &&
                    ReferenceEquals(authenticatedGeneration, authority) && authenticatedOwner == owner;
                if (!Current() || authenticatedOwnerHandle is not { } ownerHandle) return;
                using var token = CefProcessTokenObserver.LaunchTokenLease.Acquire(ownerHandle, owner);
                bool TokenCurrent()
                {
                    if (!Current()) return false;
                    token.RequireCurrent();
                    return Current();
                }
                if (!TokenCurrent()) return;
                // Keep serialization and the duplicated owner token through
                // the entire bounded exchange, including peer-close drain.
                await completion.ServeInstalledExecutionReportAsync(pipe, owner, completionGeneration, token,
                    TokenCurrent, retained => CefRegisteredProfileLease.OpenInstalled(config.VolumeId,
                        config.VolumeGuid, config.PipeName, backend.Status, () => TokenCurrent() && retained()), stop)
                    .ConfigureAwait(false);
            }
            finally { serial.Release(); }
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            // No retry, no mutation, no new authority on refused delivery.
        }
        finally { pipe?.Dispose(); }
    }

    // Dormant read-only bridge. Keep the exact owner generation serialized
    // through bounded response delivery. Neither authority nor store comes from the wire.
    private async Task<bool> ReadRegisteredMigrationBaselineAsync(
        object expectedGeneration,
        Func<Veil.Desktop.CefMigrationBaseline, Func<bool>, CancellationToken, Task<bool>> deliver,
        Func<bool> peerCurrent, CancellationToken cancellation)
    {
        ArgumentNullException.ThrowIfNull(peerCurrent);
        try { await serial.WaitAsync(cancellation).ConfigureAwait(false); }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { return false; }
        try
        {
            bool Current() => !cancellation.IsCancellationRequested && !config.Development &&
                !diagnosticRelock.Pending && !diagnosticSession.Occupied && pendingCefChild is null &&
                completedPreflight is null && unresolvedCefStops.Count == 0 &&
                ReferenceEquals(unlockOwner, expectedGeneration) && CandidateAuthorityCurrent(expectedGeneration) &&
                peerCurrent() && ReferenceEquals(unlockOwner, expectedGeneration) && !cancellation.IsCancellationRequested;
            if (!Current() || authenticatedOwner is not { } owner || authenticatedOwnerHandle is not { } ownerHandle)
                return false;
            using var token = CefProcessTokenObserver.LaunchTokenLease.Acquire(ownerHandle, owner);
            using var profile = CefRegisteredProfileLease.OpenInstalled(config.VolumeId, config.VolumeGuid,
                config.PipeName, backend.Status, Current);
            var baseline = profile.ReadMigrationBaseline(token, Current);
            token.RequireCurrent();
            if (baseline is null || !Current()) return false;
            bool DeliveryCurrent()
            {
                if (!Current()) return false;
                token.RequireCurrent();
                return Current();
            }
            return await deliver(baseline, DeliveryCurrent, cancellation).ConfigureAwait(false);
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            InvalidOperationException or ArgumentException or CryptographicException or OperationCanceledException or
            System.ComponentModel.Win32Exception or System.Security.SecurityException)
        {
            if (ReferenceEquals(unlockOwner, expectedGeneration)) ClearAuthenticatedOwner();
            return false;
        }
        finally { serial.Release(); }
    }

    // One operation-local endpoint, deliberately uncalled by the service
    // lifecycle, normal command dispatcher, startup or unlock. The Broker
    // owns the metadata URL policy and consumes an independent approval.
    private async Task AcceptRegisteredMigrationOnceAsync(CancellationToken stop)
    {
        if (config.Development || stop.IsCancellationRequested) return;
        using var pipe = CefMigrationLocalEndpoint.CreateInstalled(config.UserSid);
        using var connect = CancellationTokenSource.CreateLinkedTokenSource(stop);
        connect.CancelAfter(TimeSpan.FromSeconds(15));
        await pipe.WaitForConnectionAsync(connect.Token).ConfigureAwait(false);
        object generation;
        ClientIdentity owner;
        SafeProcessHandle retained;
        await serial.WaitAsync(stop).ConfigureAwait(false);
        try
        {
            if (unlockOwner is not { } currentGeneration || !CandidateAuthorityCurrent(currentGeneration) ||
                authenticatedOwner is not { } currentOwner || authenticatedOwnerHandle is not { } currentHandle)
                return;
            generation = currentGeneration;
            owner = currentOwner;
            retained = Native.OpenForWait(owner, currentHandle);
        }
        finally { serial.Release(); }
        using (retained)
        {
            if (retained.IsInvalid || !Native.IsRunning(retained)) return;
            using var peer = CefMigrationPeerLease.Open(pipe, owner, retained, generation);
            // Do not observe or mutate broker state outside serial. The
            // captured process is independently retained; the exact live
            // generation is rechecked under serial before each mutation.
            if (await peer.ReceiveAsync(generation, owner, retained,
                () => !stop.IsCancellationRequested,
                (request, payload, current, cancellation) =>
                    CommitRegisteredMigrationAsync(generation, request, payload, current, cancellation),
                stop).ConfigureAwait(false))
                await CefMigrationLocalEndpoint.AwaitClientCloseAsync(pipe, stop).ConfigureAwait(false);
        }
    }

    // Separate proposal submission endpoint; no startup caller and no commit.
    private async Task AcceptRegisteredMigrationProposalOnceAsync(CancellationToken stop)
    {
        if (config.Development || stop.IsCancellationRequested) return;
        using var pipe = CefMigrationLocalEndpoint.CreateProposalInstalled(config.UserSid);
        using var connect = CancellationTokenSource.CreateLinkedTokenSource(stop);
        connect.CancelAfter(TimeSpan.FromSeconds(15));
        await pipe.WaitForConnectionAsync(connect.Token).ConfigureAwait(false);
        object generation;
        ClientIdentity owner;
        SafeProcessHandle retained;
        await serial.WaitAsync(stop).ConfigureAwait(false);
        try
        {
            if (unlockOwner is not { } currentGeneration || !CandidateAuthorityCurrent(currentGeneration) ||
                authenticatedOwner is not { } currentOwner || authenticatedOwnerHandle is not { } currentHandle)
                return;
            generation = currentGeneration;
            owner = currentOwner;
            retained = Native.OpenForWait(owner, currentHandle);
        }
        finally { serial.Release(); }
        using (retained)
        {
            if (retained.IsInvalid || !Native.IsRunning(retained)) return;
            using var peer = CefMigrationPeerLease.Open(pipe, owner, retained, generation);
            // Do not observe or mutate broker state outside serial. The
            // captured process is independently retained; the exact live
            // generation is rechecked under serial before each mutation.
            if (await peer.ReceiveProposalAsync(generation, owner, retained,
                () => !stop.IsCancellationRequested,
                (request, payload, current, cancellation) =>
                    StageRegisteredMigrationProposalAsync(generation, request, payload, current, cancellation),
                stop).ConfigureAwait(false))
                await CefMigrationLocalEndpoint.AwaitClientCloseAsync(pipe, stop).ConfigureAwait(false);
        }
    }

    // Separate read-only endpoint, deliberately uncalled by service lifecycle.
    private async Task AcceptRegisteredMigrationBaselineOnceAsync(CancellationToken stop)
    {
        if (config.Development || stop.IsCancellationRequested) return;
        using var pipe = CefMigrationLocalEndpoint.CreateBaselineInstalled(config.UserSid);
        using var connect = CancellationTokenSource.CreateLinkedTokenSource(stop);
        connect.CancelAfter(TimeSpan.FromSeconds(15));
        await pipe.WaitForConnectionAsync(connect.Token).ConfigureAwait(false);
        object generation;
        ClientIdentity owner;
        SafeProcessHandle retained;
        await serial.WaitAsync(stop).ConfigureAwait(false);
        try
        {
            if (unlockOwner is not { } currentGeneration || !CandidateAuthorityCurrent(currentGeneration) ||
                authenticatedOwner is not { } currentOwner || authenticatedOwnerHandle is not { } currentHandle)
                return;
            generation = currentGeneration;
            owner = currentOwner;
            retained = Native.OpenForWait(owner, currentHandle);
        }
        finally { serial.Release(); }
        using (retained)
        {
            if (retained.IsInvalid || !Native.IsRunning(retained)) return;
            using var peer = CefMigrationPeerLease.Open(pipe, owner, retained, generation);
            // Do not observe or mutate broker state outside serial. The
            // captured process is independently retained; the exact live
            // generation is rechecked under serial before baseline read and delivery.
            if (await peer.RespondBaselineAsync(generation, owner, retained,
                () => !stop.IsCancellationRequested,
                (deliver, current, cancellation) =>
                    ReadRegisteredMigrationBaselineAsync(generation, deliver, current, cancellation),
                stop).ConfigureAwait(false))
                await CefMigrationLocalEndpoint.AwaitClientCloseAsync(pipe, stop).ConfigureAwait(false);
        }
    }

    // Private migration bridge. Only the dormant one-shot endpoint may call it.
    // Neither the expected owner generation nor the URL policy comes from the wire.
    private async Task<byte[]> CommitRegisteredMigrationAsync(object expectedGeneration,
        Veil.Shared.CefMigrationWireRequest request, ReadOnlyMemory<byte> payload,
        Func<bool> peerCurrent, CancellationToken cancellation)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(peerCurrent);
        var result = CefLibraryCommitResult.Refused;
        if (request.MatchesPayload(payload.Span) && peerCurrent())
        {
            try
            {
                result = await CommitRegisteredLibraryAsync(expectedGeneration, payload, cancellation,
                    request, Veil.Shared.CefMigrationUrlPolicy.Allowed, peerCurrent).ConfigureAwait(false);
            }
            catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
                InvalidOperationException or ArgumentException or CryptographicException or OperationCanceledException or
                System.ComponentModel.Win32Exception or System.Security.SecurityException)
            {
                result = CefLibraryCommitResult.RecoveryRequired;
            }
        }
        var reply = result switch
        {
            CefLibraryCommitResult.Refused => new Veil.Shared.CefMigrationWireReply(
                Veil.Shared.CefMigrationWireStatus.Refused, request.Generation),
            CefLibraryCommitResult.Committed => new Veil.Shared.CefMigrationWireReply(
                Veil.Shared.CefMigrationWireStatus.Committed, request.Generation + 1),
            CefLibraryCommitResult.CommittedRecoveryRequired => new Veil.Shared.CefMigrationWireReply(
                Veil.Shared.CefMigrationWireStatus.CommittedRecoveryRequired, request.Generation + 1),
            _ => new Veil.Shared.CefMigrationWireReply(Veil.Shared.CefMigrationWireStatus.RecoveryRequired, -1)
        };
        return reply.Encode(request);
    }

    // Private existing-store entry only; no startup, unlock or IPC caller.
    // Own the shared serial gate before opening any key or profile.
    private async Task<CefLibraryCommitResult> CommitRegisteredLibraryAsync(
        object expectedGeneration, ReadOnlyMemory<byte> payload, CancellationToken cancellation,
        Veil.Shared.CefMigrationWireRequest? migration = null, Func<string, bool>? allowedUrl = null,
        Func<bool>? peerCurrent = null)
    {
        if (migration is not null && (allowedUrl is null || peerCurrent is null || !migration.MatchesPayload(payload.Span)))
            return CefLibraryCommitResult.Refused;
        if (payload.Length is <= 0 or > CefLibraryGenerationChain.MaximumPayloadBytes ||
            cancellation.IsCancellationRequested) return CefLibraryCommitResult.Refused;
        byte[] owned = payload.ToArray();
        try
        {
            try { await serial.WaitAsync(cancellation).ConfigureAwait(false); }
            catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
            { return CefLibraryCommitResult.Refused; }
            try
            {
                bool IdleOwner() => !config.Development && !diagnosticRelock.Pending &&
                    !diagnosticSession.Occupied && pendingCefChild is null && completedPreflight is null &&
                    unresolvedCefStops.Count == 0 && CandidateAuthorityCurrent(expectedGeneration) &&
                    (migration is null || (!migrationReview.BlocksMigration && !migrationProposal.ClaimOccupied &&
                        peerCurrent!() && ReferenceEquals(unlockOwner, expectedGeneration)));
                if (cancellation.IsCancellationRequested || !ReferenceEquals(unlockOwner, expectedGeneration) ||
                    libraryCommitCoordinator is not { } coordinator || !IdleOwner() ||
                    authenticatedOwner is not { } owner || authenticatedOwnerHandle is not { } ownerHandle)
                    return CefLibraryCommitResult.Refused;

                var result = coordinator.CommitOwnedUnderGate(IdleOwner, current =>
                {
                    var receipt = CefLibraryCommitResult.RecoveryRequired;
                    try
                    {
                        using var token = CefProcessTokenObserver.LaunchTokenLease.Acquire(ownerHandle, owner);
                        // The candidate is bounded, copied and independently checked before
                        // consuming any approval. No request-supplied consent or policy.
                        CefMigrationApprovalLease? claimed = null;
                        if (migration is not null)
                        {
                            if (!current() || !migration.MatchesPayload(owned) ||
                                !Veil.Desktop.CefLibraryMigrationPayload.TryDecode(owned, allowedUrl!, out _))
                                return CefLibraryCommitResult.Refused;
                            if (authenticatedGeneration is not { } authority) return CefLibraryCommitResult.Refused;
                            try { claimed = CefMigrationApprovalLease.ClaimInstalled(migration, owner,
                                authority.MigrationApprovalGeneration, current); }
                            catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
                                InvalidOperationException or ArgumentException or OperationCanceledException or
                                System.ComponentModel.Win32Exception or System.Security.SecurityException)
                            { return CefLibraryCommitResult.Refused; }
                        }
                        using var approval = claimed;
                        bool Current()
                        {
                            if (!current()) return false;
                            token.RequireCurrent();
                            if (migration is not null)
                            {
                                if (approval is null) return false;
                                try { approval.RequireCurrent(); }
                                catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
                                    InvalidOperationException or ArgumentException or System.ComponentModel.Win32Exception or
                                    System.Security.SecurityException) { return false; }
                            }
                            return current();
                        }
                        using var profile = CefRegisteredProfileLease.OpenInstalled(config.VolumeId, config.VolumeGuid,
                            config.PipeName, backend.Status, Current);
                        if (migration is null)
                            receipt = profile.CommitLibrary(token, owned, Current);
                        else
                            receipt = profile.CommitMigration(token, migration, owned, allowedUrl!, Current);
                        return receipt;
                    }
                    catch when (receipt is CefLibraryCommitResult.Committed or CefLibraryCommitResult.CommittedRecoveryRequired)
                    {
                        return CefLibraryCommitResult.CommittedRecoveryRequired;
                    }
                }, cancellation);
                if ((result is CefLibraryCommitResult.RecoveryRequired or CefLibraryCommitResult.CommittedRecoveryRequired) &&
                    ReferenceEquals(unlockOwner, expectedGeneration))
                    ClearAuthenticatedOwner();
                return result;
            }
            catch
            {
                if (ReferenceEquals(unlockOwner, expectedGeneration)) ClearAuthenticatedOwner();
                throw;
            }
            finally { serial.Release(); }
        }
        finally { CryptographicOperations.ZeroMemory(owned); }
    }

    // Dormant explicit recovery entry. A future independently authorized
    // maintenance caller must supply fresh authority; no IPC/startup/unlock
    // handler calls this. Never reset the existing commit coordinator.
    private async Task<CefLibraryRecoveryFinalizationResult> FinalizeRegisteredLibraryRecoveryAsync(
        object expectedGeneration, Func<bool> independentlyAuthorized, CancellationToken cancellation)
    {
        ArgumentNullException.ThrowIfNull(independentlyAuthorized);
        try { await serial.WaitAsync(cancellation).ConfigureAwait(false); }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
        { return CefLibraryRecoveryFinalizationResult.Refused; }
        bool admitted = false;
        var receipt = CefLibraryRecoveryFinalizationResult.Refused;
        try
        {
            bool IdleOwner() => !cancellation.IsCancellationRequested && !config.Development &&
                !diagnosticRelock.Pending && !diagnosticSession.Occupied && pendingCefChild is null &&
                completedPreflight is null && unresolvedCefStops.Count == 0 &&
                ReferenceEquals(unlockOwner, expectedGeneration) && CandidateAuthorityCurrent(expectedGeneration);
            bool Authorized() => IdleOwner() && independentlyAuthorized() && IdleOwner();
            if (!Authorized() || authenticatedOwner is not { } owner ||
                authenticatedOwnerHandle is not { } ownerHandle)
                return receipt;
            admitted = true;
            using var token = CefProcessTokenObserver.LaunchTokenLease.Acquire(ownerHandle, owner);
            bool Current()
            {
                if (!Authorized()) return false;
                token.RequireCurrent();
                return Authorized();
            }
            using var profile = CefRegisteredProfileLease.OpenInstalled(config.VolumeId, config.VolumeGuid,
                config.PipeName, backend.Status, Current);
            receipt = profile.FinalizeLibraryRecovery(token, Current);
            return receipt;
        }
        catch when (receipt is CefLibraryRecoveryFinalizationResult.Finalized or
            CefLibraryRecoveryFinalizationResult.CompletionUncertain or CefLibraryRecoveryFinalizationResult.RecoveryRequired)
        {
            return receipt;
        }
        finally
        {
            try
            {
                // All admitted attempts require a new authenticated owner,
                // even an exact finalized receipt; no same-session append.
                if (admitted && ReferenceEquals(unlockOwner, expectedGeneration))
                    ClearAuthenticatedOwner();
            }
            finally { serial.Release(); }
        }
    }

    // Dormant read-only review export: a future separately authenticated
    // maintenance caller must deliver the detached bytes out of band.
    // No IPC or automatic caller, no file publication or journal mutation.
    private async Task<CefLibraryRecoveryReviewExport?> ExportRegisteredLibraryRecoveryReviewAsync(
        object expectedGeneration, Func<bool> independentlyAuthorized, CancellationToken cancellation)
    {
        ArgumentNullException.ThrowIfNull(independentlyAuthorized);
        try { await serial.WaitAsync(cancellation).ConfigureAwait(false); }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { return null; }
        bool admitted = false;
        try
        {
            bool IdleOwner() => !cancellation.IsCancellationRequested && !config.Development &&
                !diagnosticRelock.Pending && !diagnosticSession.Occupied && pendingCefChild is null &&
                completedPreflight is null && unresolvedCefStops.Count == 0 &&
                ReferenceEquals(unlockOwner, expectedGeneration) && CandidateAuthorityCurrent(expectedGeneration);
            bool Authorized() => IdleOwner() && independentlyAuthorized() && IdleOwner();
            if (!Authorized() || authenticatedOwner is not { } owner ||
                authenticatedOwnerHandle is not { } ownerHandle) return null;
            admitted = true;
            using var token = CefProcessTokenObserver.LaunchTokenLease.Acquire(ownerHandle, owner);
            bool Current()
            {
                if (!Authorized()) return false;
                token.RequireCurrent();
                return Authorized();
            }
            using var profile = CefRegisteredProfileLease.OpenInstalled(config.VolumeId, config.VolumeGuid,
                config.PipeName, backend.Status, Current);
            var record = profile.ExportLibraryRecoveryReview(token, Current);
            return Current() ? record : null;
        }
        finally
        {
            try
            {
                if (admitted && ReferenceEquals(unlockOwner, expectedGeneration))
                    ClearAuthenticatedOwner();
            }
            finally { serial.Release(); }
        }
    }

    // Only a separately authenticated maintenance transport may call this
    // dormant dispatcher. No normal request handler or startup caller.
    private async Task<(CefLibraryRecoveryReviewExport? Export, CefLibraryRecoveryFinalizationResult? Finalization)>
        DispatchRecoveryMaintenanceAsync(CefRecoveryMaintenanceConnection connection, CancellationToken cancellation)
    {
        ArgumentNullException.ThrowIfNull(connection);
        CefRecoveryMaintenanceAdmission? admission = null;
        try
        {
            try { await serial.WaitAsync(cancellation).ConfigureAwait(false); }
            catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { return (null, null); }
            object generation;
            ClientIdentity owner;
            var operation = connection.Operation;
            try
            {
                if (cancellation.IsCancellationRequested || config.Development ||
                    unlockOwner is not { } currentGeneration || authenticatedOwner is not { } currentOwner ||
                    !CandidateAuthorityCurrent(currentGeneration))
                    return (null, null);
                generation = currentGeneration;
                owner = currentOwner;
                admission = connection.Bind(generation, owner);
                if (!admission.Begin(operation, generation, owner)) return (null, null);
            }
            finally { serial.Release(); }
            // Do not recursively enter serial. Each operation reacquires it
            // and verifies the exact captured generation, live owner and
            // administrator before admission and throughout its transaction.
            bool Authorized() => admission.Current(operation, generation, owner) &&
                CefRecoveryMaintenanceLifetime.InstalledEnabled;
            return operation switch
            {
                CefRecoveryMaintenanceOperation.ExportReview =>
                    (await ExportRegisteredLibraryRecoveryReviewAsync(generation, Authorized, cancellation).ConfigureAwait(false), null),
                CefRecoveryMaintenanceOperation.Finalize =>
                    (null, await FinalizeRegisteredLibraryRecoveryAsync(generation, Authorized, cancellation).ConfigureAwait(false)),
                _ => (null, null)
            };
        }
        finally { admission?.Retire(); }
    }

    // Owned only by the SCM service host, never normal RunAsync.
    // Retain the first-instance name across connections; no re-create gap.
    internal async Task RunRecoveryMaintenanceAsync(CancellationToken stop)
    {
        stop.ThrowIfCancellationRequested();
        using var pipe = CefRecoveryMaintenanceTransport.CreateInstalled();
        while (!stop.IsCancellationRequested)
        {
            await pipe.WaitForConnectionAsync(stop).ConfigureAwait(false);
            try
            {
                stop.ThrowIfCancellationRequested();
                await ServeRecoveryMaintenanceOnceAsync(pipe, stop).ConfigureAwait(false);
            }
            catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
                System.ComponentModel.Win32Exception or OperationCanceledException)
            {
                // Refuse this connection; never replay its request.
                // Do not expose exception details to the peer.
            }
            finally
            {
                // If disconnect fails, the worker terminates, rather than
                // attempting to recreate a possibly occupied pipe name.
                pipe.Disconnect();
            }
        }
    }

    private async Task ServeRecoveryMaintenanceOnceAsync(NamedPipeServerStream pipe, CancellationToken stop)
    {
        byte[] request = await CefRecoveryMaintenanceTransport.ReadRequestAsync(pipe, stop).ConfigureAwait(false);
        using var connection = CefRecoveryMaintenanceConnection.Open(pipe, request);
        var operation = connection.Operation;
        CefRecoveryMaintenanceReply reply;
        try
        {
            var result = await DispatchRecoveryMaintenanceAsync(connection, stop).ConfigureAwait(false);
            reply = CefRecoveryMaintenanceReply.FromResult(operation, result.Export, result.Finalization);
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            // The dispatcher may have persisted a claim or journal before
            // throwing. Never advertise a safe retry after that boundary.
            reply = CefRecoveryMaintenanceReply.FromResult(operation, null,
                operation == CefRecoveryMaintenanceOperation.Finalize
                    ? CefLibraryRecoveryFinalizationResult.CompletionUncertain : null);
        }
        await CefRecoveryMaintenanceTransport.WriteReplyAsync(pipe, reply).ConfigureAwait(false);
        await CefRecoveryMaintenanceTransport.AwaitClientCloseAsync(pipe, stop).ConfigureAwait(false);
    }

    private static string? LockCode(LockResult result) => result switch
    {
        LockResult.Locked => null,
        LockResult.HandlesOpen => "HandlesOpen",
        _ => "LockRefused",
    };

    /// <summary>Locks the volume when the client that unlocked it exits without locking.</summary>
    // Prepared internal registration only; no request handler calls this.
    // Caller holds serial, owns the already assigned private pair and pins,
    // and must retain/stop them if registration refuses or throws.
    // Called only under serial by a future reviewed launch coordinator.
    // This preparation does not create a process or authorize IPC/startup.
    private CefBrokerLaunchPreparation PrepareDiagnosticLaunch(object expectedGeneration,
        ReadOnlySpan<byte> baselinePayload, ReadOnlySpan<byte> baselineSignature)
    {
        // Initial admission requires an empty slot. Once the probe owns
        // it, rechecks must allow that occupied slot but never a retired
        // generation or pending relock. All calls remain serialized.
        bool AuthorityCurrent() => !diagnosticRelock.Pending && !config.Development &&
            pendingCefChild is null && completedPreflight is null && unresolvedCefStops.Count == 0 &&
            CandidateAuthorityCurrent(expectedGeneration);
        if (diagnosticSession.Occupied || !AuthorityCurrent() || config.CefChildImage is not { } image ||
            config.CefChildSha256 is not { } digest ||
            authenticatedOwner is not { } owner ||
            authenticatedOwnerHandle is not { } ownerHandle)
            throw new UnauthorizedAccessException("CEF preparation unavailable.");
        return CefBrokerLaunchPreparation.Open(image, digest, owner, ownerHandle,
            AuthorityCurrent, baselinePayload, baselineSignature,
            config.VolumeId, config.VolumeGuid, config.PipeName, backend.Status);
    }

    // Terminal internal probe: create, verify and drain, NEVER resume.
    // Only the isolated diagnostic build calls it; all operations hold serial.
    private void RunDiagnosticCreationProbe(object expectedGeneration)
    {
        // Refuse stale or busy requests before acquiring any cleanup
        // obligation. Only an idle, currently authenticated generation
        // may enter this terminal probe; ordinary builds expose no command.
        if (config.Development || diagnosticRelock.Pending || diagnosticSession.Occupied ||
            pendingCefChild is not null || completedPreflight is not null ||
            unresolvedCefStops.Count != 0 || authenticatedGeneration is null ||
            !ReferenceEquals(unlockOwner, expectedGeneration))
            throw new UnauthorizedAccessException("CEF creation probe generation unavailable.");
        CefBrokerLaunchPreparation? preparation = null;
        CefBrokerOwnedJob? outer = null, inner = null;
        bool accepted = false;
        try
        {
            var (baselinePayload, baselineSignature) = CefSignedSystemModuleBaseline.ReadInstalledDiagnosticInputs();
            preparation = PrepareDiagnosticLaunch(expectedGeneration, baselinePayload, baselineSignature);
            outer = CefBrokerOwnedJob.CreateDisabledCandidate();
            inner = CefBrokerOwnedJob.CreateDisabledCandidate();
            var probe = new CefPreparedCreationLifetime(outer, inner, preparation,
                preparation.CreateDiagnosticCandidate);
            var outcome = diagnosticSession.RegisterAndActivate(expectedGeneration, probe, () =>
            {
                accepted = true; // The slot owns everything before creation.
                probe.Create();
            }, out var failure);
            if (outcome == CefDiagnosticActivationOutcome.Refused)
                throw new UnauthorizedAccessException("CEF creation probe slot unavailable.");
            if (failure is not null) throw new UnauthorizedAccessException("CEF creation probe refused.", failure);
            // Replace the occupied slot in place. The successor borrows
            // the probe's resource lifetime; the probe never releases on
            // successful handoff. Failure retains the original slot.
            if (!diagnosticSession.ReplacePrepared(expectedGeneration, probe,
                () => preparation.PrepareBoundSession(expectedGeneration, probe), out var handoffFailure))
                throw new UnauthorizedAccessException("CEF prepared session handoff refused.", handoffFailure);
            log.Write("cef-creation-probe", new { result = "BoundSuspendedVerified" });
        }
        finally
        {
            // Both pre-creation refusal and accepted creation are
            // terminal for this exact generation. A stale generation
            // must never retire or relock a newer owner's session.
            try
            {
                if (!accepted)
                {
                    // No native creation could have run before acceptance.
                    try { inner?.Dispose(); }
                    finally
                    {
                        try { outer?.Dispose(); }
                        finally { preparation?.Dispose(); }
                    }
                }
            }
            finally
            {
                // Accepted resources remain in the slot until drain proof.
                // On pre-creation refusal, attempt relock even if disposal
                // throws; the backend must still verify non-forced lock.
                if (diagnosticRelock.RequestIfCurrent(expectedGeneration, unlockOwner))
                {
                    try { ClearAuthenticatedOwner(); }
                    finally { EnsureCefStopRetry(); }
                }
            }
        }
    }

    private CefDiagnosticActivationOutcome TryRegisterDiagnosticSession(object expectedGeneration,
        ClientIdentity root, SafeProcessHandle rootHandle,
        CefBrokerOwnedJob brokerJob, CefBrokerOwnedJob peerJob,
        Veil.Desktop.CefRuntimeRegistrationLease registration,
        ReadOnlySpan<byte> baselinePayload, ReadOnlySpan<byte> baselineSignature,
        Veil.Desktop.CefContainedProcess preparedRoot, out bool ownershipTransferred)
    {
        ownershipTransferred = false;
        ArgumentNullException.ThrowIfNull(preparedRoot);
        if (diagnosticRelock.Pending || config.Development || config.CefChildImage is not { } image ||
            config.CefChildSha256 is not { } digest ||
            diagnosticSession.Occupied || pendingCefChild is not null ||
            completedPreflight is not null || unresolvedCefStops.Count != 0 ||
            !CandidateAuthorityCurrent(expectedGeneration) ||
            authenticatedOwner is not { } owner ||
            authenticatedOwnerHandle is not { } ownerHandle)
            return CefDiagnosticActivationOutcome.Refused;
        // The installed runtime lease pins the image throughout the session.
        // Independently verify the broker's signed image/digest before transfer.
        using var verified = CefPinnedImage.OpenVerified(root, rootHandle, image, new CefImageDigest(digest));
        registration.RequireCurrent();
        if (!string.Equals(registration.ImagePath, image, StringComparison.OrdinalIgnoreCase) ||
            !CandidateAuthorityCurrent(expectedGeneration))
            return CefDiagnosticActivationOutcome.Refused;
        // No caller-selected verifier or fallback to unverified System32.
        // Exact payload digest, signing key, approval authority and actual host
        // are obtained/checked against the protected installed trust state.
        var systemVerifier = CefSignedSystemModuleBaseline.VerifyInstalledTrust(baselinePayload, baselineSignature);
        systemVerifier.RequireBoundTrust();
        if (!CandidateAuthorityCurrent(expectedGeneration)) return CefDiagnosticActivationOutcome.Refused;
        var session = new CefBoundDiagnosticSession(owner, ownerHandle, expectedGeneration,
            registration, brokerJob, peerJob, root, rootHandle, () =>
            {
                if (!CandidateAuthorityCurrent(expectedGeneration))
                    throw new UnauthorizedAccessException("CEF diagnostic generation retired.");
                registration.RequireCurrent();
                return (expectedGeneration, registration, true);
            }, systemVerifier, preparedRoot);
        // Transfer before resume. The caller must NOT dispose any retained
        // resources after ownershipTransferred, even if cleanup throws.
        // Still disconnected: only a future reviewed internal launch path
        // may supply the original prepared process object.
        bool accepted = false;
        bool activated = false;
        try
        {
            var outcome = diagnosticSession.RegisterAndActivate(expectedGeneration, session, () =>
            {
                accepted = true;
                session.ActivatePreparedRoot();
            }, out var failure);
            activated = outcome == CefDiagnosticActivationOutcome.Activated;
            if (failure is not null)
                log.Write("cef-diagnostic-activation-refused", new { type = failure.GetType().Name });
            return outcome;
        }
        finally
        {
            ownershipTransferred = accepted;
            if (accepted && !activated)
            {
                // Latch even if the activation's context check already
                // retired the generation or cleanup previously failed.
                diagnosticRelock.Request(expectedGeneration);
                try { ClearAuthenticatedOwner(); }
                finally { EnsureCefStopRetry(); }
            }
        }
    }

    private void ClearAuthenticatedOwner()
    {
        // Retire authorization before stopping candidates: cleanup can fail.
        migrationProposal.Revoke();
        CefMigrationReviewerLaunchScope.RevokeSessionInstalled();
        // Keep unlockOwner for the independent crash-relock watcher.
        // Latch before cleanup: even immediate release cannot erase the
        // obligation to relock the volume after a diagnostic retirement.
        if (diagnosticSession.Occupied)
            diagnosticRelock.Request(unlockOwner);
        libraryEnrollmentCoordinator?.Revoke();
        libraryEnrollmentCoordinator = null;
        authenticatedGeneration?.Revoke();
        libraryCommitCoordinator?.Revoke();
        libraryCommitCoordinator = null;
        authenticatedGeneration = null;
        authenticatedOwner = null;
        authenticatedOwnerHandle = null;
        CefOwnerRevocationCleanup.Run(diagnosticSession.Retire, RevokePendingCefChild,
            RetryDiagnosticSession, () =>
            {
                try { RetryReviewSession(); }
                finally
                {
                    if (unresolvedCefStops.Count != 0 || diagnosticSession.CleanupPending || diagnosticRelock.Pending ||
                        CefMigrationReviewerLaunchScope.SessionOccupied)
                        EnsureCefStopRetry();
                }
            });
    }

    private void RevokePendingCefChild()
    {
        var pending = pendingCefChild;
        pendingCefChild = null;
        try
        {
            if (pending is not null)
            {
                try { StopPendingChild(pending); }
                finally { pending.Dispose(); }
            }
        }
        finally { RevokeCompletedPreflight(); }
    }

    private void RevokeCompletedPreflight()
    {
        var receipt = completedPreflight;
        completedPreflight = null;
        if (receipt is not null) StopOrRetain(new CandidateStop(receipt.Child, receipt.Job, receipt.Image, receipt.Runtime));
    }

    private void StopPendingChild(CefPendingChild pending)
    {
        var resource = pending.DetachRevokedProcess();
        var job = pending.DetachJob();
        if (resource is SafeProcessHandle child)
        {
            var pins = pending.DetachFilePins();
            StopOrRetain(new CandidateStop(child, job as CefBrokerOwnedJob, pins.Image, pins.Runtime));
        }
        else
        {
            try { job?.Dispose(); }
            finally { resource?.Dispose(); }
        }
    }

    private bool TryStopVerifiedChild(CandidateStop candidate)
    {
        // Job query/termination failure must not suppress the independent
        // process stop. Each action runs even if the other fails.
        bool drained = Attempt(() => candidate.Job is null || candidate.Job.TerminateAndDrain(2000), "job-drain");
        bool exited = Attempt(() => Native.TerminateCefChildAndWait(candidate.Child), "process-exit");
        bool empty = Attempt(() => candidate.Job is null || candidate.Job.HasNoActiveProcesses(), "job-accounting");
        return drained && exited && empty;

        bool Attempt(Func<bool> action, string step)
        {
            try { return action(); }
            catch (Exception error) when (error is not OutOfMemoryException)
            {
                log.Write("cef-child-stop", new { result = "ExitNotConfirmed", step, type = error.GetType().Name });
                return false;
            }
        }
    }

    // Owns the actual retained handle even on a failed stop. Never reopen
    // a PID, and never treat a failed termination as a successful admission.
    private void StopOrRetain(CandidateStop candidate)
    {
        if (ReleaseCandidate(candidate)) return;
        RetainForRetry(candidate);
    }

    private void RetainForRetry(CandidateStop candidate)
    {
        unresolvedCefStops.Add(candidate);
        log.Write("cef-child-stop", new { result = "ExitNotConfirmed" });
        EnsureCefStopRetry();
    }

    private void EnsureCefStopRetry()
    {
        if (cefStopRetryRunning) return;
        cefStopRetryRunning = true;
        _ = RetryCefStopsAsync();
    }

    private void RetryDiagnosticSession()
    {
        if (!diagnosticSession.CleanupPending) return;
        try
        {
            if (diagnosticSession.TryReleaseRetired(2000))
                log.Write("cef-diagnostic-stop", new { result = "Released" });
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            log.Write("cef-diagnostic-stop", new { result = "ReleaseUnconfirmed", type = error.GetType().Name });
        }
    }

    // Active reviewer cancellation is owned by its watcher. Do not wait
    // for an asynchronous review under the broker serial gate.
    private void RetryReviewSession()
    {
        if (!CefMigrationReviewerLaunchScope.SessionOccupied) return;
        try
        {
            if (CefMigrationReviewerLaunchScope.TryDrainPendingInstalled())
                log.Write("cef-reviewer-stop", new { result = "Released" });
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            log.Write("cef-reviewer-stop", new { result = "ReleaseUnconfirmed", type = error.GetType().Name });
        }
    }

    private bool ReleaseCandidate(CandidateStop candidate, bool exitAlreadyConfirmed = false)
    {
        try
        {
            return candidate.Lifetime.TryRelease(() => exitAlreadyConfirmed || TryStopVerifiedChild(candidate));
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            log.Write("cef-child-release", new { result = "ReleaseUnconfirmed", type = error.GetType().Name });
            return false;
        }
    }

    private void RetryUnresolvedCefStops()
    {
        RetryReviewSession();
        RetryDiagnosticSession();
        for (int i = unresolvedCefStops.Count - 1; i >= 0; --i)
        {
            var candidate = unresolvedCefStops[i];
            if (!ReleaseCandidate(candidate)) continue;
            unresolvedCefStops.RemoveAt(i);
            log.Write("cef-child-stop", new { result = "ExitConfirmedAfterRetry" });
        }
    }

    // All callers hold serial. Never lock a different volume or one with
    // unconfirmed CEF lifetimes. The backend lock is non-forced.
    private bool TryCompleteDiagnosticRelock()
    {
        if (!diagnosticRelock.Pending) return true;
        try
        {
            if (!diagnosticRelock.TryComplete(unlockOwner,
                authenticatedGeneration is null && !diagnosticSession.Occupied &&
                unresolvedCefStops.Count == 0 && pendingCefChild is null && completedPreflight is null &&
                 !CefMigrationReviewerLaunchScope.SessionOccupied,
                () =>
                {
                    var status = backend.Status();
                    bool Registered(BackendStatus state) => state.Attached &&
                        string.Equals(state.VolumeGuid, config.VolumeGuid, StringComparison.OrdinalIgnoreCase);
                    if (!Registered(status)) return false;
                    if (status.Unlocked && backend.Lock() != LockResult.Locked) return false;
                    status = backend.Status();
                    return Registered(status) && !status.Unlocked && status.ReadyToUnlock;
                }))
                return false;
            unlockOwner = null;
            log.Write("cef-diagnostic-relock", new { result = "LockedVerified" });
            return true;
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            log.Write("cef-diagnostic-relock", new { result = "LockUnconfirmed", type = error.GetType().Name });
            return false;
        }
    }

    private async Task RetryCefStopsAsync()
    {
        // Bounded automatic attempts. If the OS still refuses, keep the
        // object for explicit lock/cleanup retries until service exit.
        for (int attempt = 0; attempt < 30; attempt++)
        {
            await Task.Delay(TimeSpan.FromSeconds(2));
            await serial.WaitAsync();
            bool continueRetry = false;
            try
            {
                var failure = CefStopRetryPolicy.TryAttempt(RetryUnresolvedCefStops,
                    () => TryCompleteDiagnosticRelock());
                if (failure is not null)
                    log.Write("cef-stop-retry", new { result = "AttemptUnconfirmed", type = failure.GetType().Name });
                bool pending = unresolvedCefStops.Count != 0 || diagnosticSession.CleanupPending || diagnosticRelock.Pending ||
                    CefMigrationReviewerLaunchScope.SessionOccupied;
                continueRetry = CefStopRetryPolicy.ShouldContinue(attempt, 30, pending, failure);
                if (!continueRetry)
                {
                    if (unresolvedCefStops.Count != 0 || diagnosticSession.CleanupPending)
                        log.Write("cef-child-stop", new { result = "RetryExhausted" });
                    if (CefMigrationReviewerLaunchScope.SessionOccupied)
                        log.Write("cef-reviewer-stop", new { result = "RetryExhausted" });
                    if (diagnosticRelock.Pending)
                        log.Write("cef-diagnostic-relock", new { result = "RetryExhausted" });
                    if (failure is not null)
                        log.Write("cef-stop-retry", new { result = "RetryExhaustedUnconfirmed" });
                    return;
                }
            }
            finally
            {
                // Reset while still holding serial. A request must not
                // observe a finished worker as running or race a new worker.
                if (!continueRetry) cefStopRetryRunning = false;
                serial.Release();
            }
        }
    }

    // All callers hold serial. A failed observation invalidates the owner
    // even if no child was staged yet. Never revive the same unlock generation
    // merely because a later backend snapshot looks protected again.
    private bool RefreshAuthenticatedOwner(BackendStatus state)
    {
        if (authenticatedGeneration is not { } authority) return false;
        bool protectedVolume = state.Attached && state.Unlocked && state.FullyEncrypted &&
            state.ProtectionOn && state.ProtectorPresent &&
            string.Equals(state.VolumeGuid, config.VolumeGuid, StringComparison.OrdinalIgnoreCase);
        bool verified = false;
        try
        {
            verified = authenticatedOwner is { } expected &&
                authenticatedOwnerHandle is { } owner && Native.IsRunning(owner) &&
                Native.ObserveProcess(owner) == expected;
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            log.Write("cef-owner-observation-refused", new { type = error.GetType().Name });
        }
        if (authority.Observe(authenticatedOwner, unlockOwner, verified, protectedVolume))
            return true;
        ClearAuthenticatedOwner();
        return false;
    }

    private bool CandidateAuthorityCurrent(object generation)
    {
        if (!ReferenceEquals(unlockOwner, generation) || authenticatedGeneration is null)
            return false;
        try { return RefreshAuthenticatedOwner(backend.Status()); }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            ClearAuthenticatedOwner();
            throw;
        }
    }

    // Observe the owner even while no client commands or CEF candidates are
    // active. This is a periodic sample, not continuous protection evidence.
    private async Task MonitorAuthenticatedGenerationAsync(CefAuthenticatedGeneration expected)
    {
        while (true)
        {
            await Task.Delay(TimeSpan.FromSeconds(1));
            await serial.WaitAsync();
            try
            {
                if (!ReferenceEquals(authenticatedGeneration, expected)) return;
                migrationProposal.Expire();
                if (!RefreshAuthenticatedOwner(backend.Status())) return;
                // Only an already registered internal diagnostic session can
                // reach this path. Observation failure retires the owner and
                // the session through the existing catch/cleanup path.
                diagnosticSession.ObserveCurrent(unlockOwner, candidate =>
                {
                    if (candidate is not CefBoundDiagnosticSession session)
                        throw new UnauthorizedAccessException("CEF monitor cannot observe an unbound lifetime.");
                    _ = session.Observe();
                    if (!ReferenceEquals(authenticatedGeneration, expected))
                        throw new UnauthorizedAccessException("CEF monitor owner changed.");
                });
            }
            catch (Exception error) when (error is not OutOfMemoryException)
            {
                if (ReferenceEquals(authenticatedGeneration, expected))
                    ClearAuthenticatedOwner();
                log.Write("cef-owner-monitor-refused", new { type = error.GetType().Name });
                return;
            }
            finally { serial.Release(); }
        }
    }

    private async Task MonitorCompletedPreflightAsync(CompletedPreflight expected)
    {
        while (true)
        {
            await Task.Delay(TimeSpan.FromSeconds(1));
            await serial.WaitAsync();
            try
            {
                if (!ReferenceEquals(completedPreflight, expected)) return;
                if (!Expired(expected) && CandidateAuthorityCurrent(expected.Generation) &&
                    (Native.IsRunning(expected.Child)
                        ? expected.Job.ContainsVerifiedCandidate(Native.ObserveProcess(expected.Child), expected.Child)
                        : expected.Job.HasNoActiveProcesses())) continue;
                RevokeCompletedPreflight();
                return;
            }
            catch (Exception error) when (error is not OutOfMemoryException)
            {
                log.Write("cef-child-monitor", new { type = error.GetType().Name });
                if (ReferenceEquals(completedPreflight, expected)) RevokeCompletedPreflight();
                return;
            }
            finally { serial.Release(); }
        }
    }

    private async Task MonitorPendingCefChildAsync(CefPendingChild expected, object generation)
    {
        while (true)
        {
            await Task.Delay(TimeSpan.FromSeconds(1));
            await serial.WaitAsync();
            try
            {
                if (!ReferenceEquals(pendingCefChild, expected)) return;
                if (!expected.IsExpired && expected.ProcessResource is SafeProcessHandle child &&
                    Native.IsRunning(child) && expected.JobResource is CefBrokerOwnedJob job &&
                    job.ContainsVerifiedCandidate(Native.ObserveProcess(child), child) &&
                    CandidateAuthorityCurrent(generation)) continue;
                RevokePendingCefChild();
                return;
            }
            catch (Exception error) when (error is not OutOfMemoryException)
            {
                log.Write("cef-child-monitor", new { type = error.GetType().Name });
                if (ReferenceEquals(pendingCefChild, expected)) RevokePendingCefChild();
                return;
            }
            finally { serial.Release(); }
        }
    }

    private void Watch(int pid, SafeProcessHandle handle)
    {
        ClearAuthenticatedOwner();
        var ownership = new object();
        unlockOwner = ownership;
        _ = Task.Run(async () =>
        {
            using (handle)
            using (var exited = new ManualResetEvent(false) { SafeWaitHandle = new Microsoft.Win32.SafeHandles.SafeWaitHandle(handle.DangerousGetHandle(), false) })
                await Task.Run(() => exited.WaitOne());
            for (int attempt = 1; attempt <= 30; attempt++)
            {
                await serial.WaitAsync();
                try
                {
                    if (!ReferenceEquals(unlockOwner, ownership)) return;
                    ClearAuthenticatedOwner();
                    RetryUnresolvedCefStops();
                    if (diagnosticSession.Occupied)
                        throw new InvalidOperationException("CEF diagnostic lifetime remains unconfirmed; crash relock deferred.");
                    if (CefMigrationReviewerLaunchScope.SessionOccupied)
                        throw new InvalidOperationException("CEF reviewer lifetime remains unconfirmed; crash relock deferred.");
                    if (!TryCompleteDiagnosticRelock())
                        throw new InvalidOperationException("CEF diagnostic relock remains unconfirmed.");
                    if (!ReferenceEquals(unlockOwner, ownership)) return;
                    var status = backend.Status();
                    if (!status.Attached) { unlockOwner = null; return; }
                    if (!string.Equals(status.VolumeGuid, config.VolumeGuid, StringComparison.OrdinalIgnoreCase))
                        throw new InvalidOperationException("Unexpected volume during crash relock.");
                    if (!status.Unlocked) { unlockOwner = null; return; }
                    var result = backend.Lock();
                    string? code = LockCode(result);
                    if (result == LockResult.Locked)
                    {
                        status = backend.Status();
                        if (!status.Attached || (!status.Unlocked &&
                            string.Equals(status.VolumeGuid, config.VolumeGuid, StringComparison.OrdinalIgnoreCase)))
                        {
                            log.Write("client-exit-lock", new { pid, attempt, result = "ok" });
                            unlockOwner = null;
                            return;
                        }
                        code = "LockRefused";
                    }
                    log.Write("client-exit-lock", new { pid, attempt, result = code ?? "LockRefused" });
                }
                catch (Exception error) { log.Write("client-exit-lock", new { pid, attempt, result = "BackendFailure", type = error.GetType().Name }); }
                finally { serial.Release(); }
                await Task.Delay(TimeSpan.FromSeconds(2));
            }
        });
    }

    private static async Task Reply(NamedPipeServerStream pipe, byte[] response)
    {
        await pipe.WriteAsync(response);
        await pipe.WriteAsync("\n"u8.ToArray());
        await pipe.FlushAsync();
    }
}
