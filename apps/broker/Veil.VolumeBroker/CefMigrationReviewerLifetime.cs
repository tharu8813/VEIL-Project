// SPDX-License-Identifier: MPL-2.0
using Microsoft.Win32.SafeHandles;

namespace Veil.VolumeBroker;

// A query/synchronize-only duplicate of the actual trusted launch handle.
// No PID discovery, credentials, elevation, termination or process creation.
internal sealed class CefMigrationReviewerLifetime : IDisposable
{
    private readonly object gate = new();
    private readonly SafeProcessHandle process;
    private readonly ClientIdentity reviewer, owner;
    private readonly Guid generation;
    private readonly CefRuntimeTokenSnapshot token;
    private readonly CefRecoveryAdministratorObservation? administrator;
    private readonly Func<bool> ownerCurrent;
    private bool retired, disposed;

    private CefMigrationReviewerLifetime(SafeProcessHandle process, ClientIdentity reviewer,
        ClientIdentity owner, Guid generation, CefRuntimeTokenSnapshot token,
        CefRecoveryAdministratorObservation? administrator, Func<bool> ownerCurrent)
    {
        this.process = process; this.reviewer = reviewer; this.owner = owner;
        this.generation = generation; this.token = token; this.administrator = administrator;
        this.ownerCurrent = ownerCurrent;
    }

    internal static CefMigrationReviewerLifetime AcquireInstalled(SafeProcessHandle launched,
        ClientIdentity owner, Guid generation, Func<bool> ownerCurrent)
    {
        CefMigrationApprovalLease.RequireService();
        return Acquire(launched, owner, generation, ownerCurrent, installed: true);
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal static CefMigrationReviewerLifetime AcquireFixture(SafeProcessHandle launched,
        ClientIdentity owner, Guid generation, Func<bool> ownerCurrent) =>
        Acquire(launched, owner, generation, ownerCurrent, installed: false);
#endif

    private static CefMigrationReviewerLifetime Acquire(SafeProcessHandle launched, ClientIdentity owner,
        Guid generation, Func<bool> ownerCurrent, bool installed)
    {
        if (generation == Guid.Empty || !ownerCurrent())
            throw new UnauthorizedAccessException("Review owner unavailable.");
        var reviewer = Native.ObserveProcess(launched);
        if (reviewer.ProcessId == owner.ProcessId || reviewer.CreatedFileTime <= 0)
            throw new UnauthorizedAccessException("Independent review process required.");
        var retained = Native.OpenForWait(reviewer, launched);
        try
        {
            if (retained.IsInvalid || !Native.SameLiveProcess(launched, retained))
                throw new UnauthorizedAccessException("Reviewer launch handle unavailable.");
            var token = CefProcessTokenObserver.ObserveRuntimeToken(retained, reviewer);
            CefRecoveryAdministratorObservation? administrator = null;
            if (installed)
            {
                if (!string.Equals(reviewer.ImagePath, CefMigrationReviewPeerLease.InstalledReviewerPath,
                    StringComparison.OrdinalIgnoreCase))
                    throw new UnauthorizedAccessException("Unexpected reviewer image.");
                administrator = CefProcessTokenObserver.ObserveReviewAdministratorPrimary(retained, reviewer);
                CefRecoveryAdministratorPolicy.Require(administrator, owner);
                if (administrator.TokenId != token.TokenId || administrator.ModifiedId != token.ModifiedId ||
                    administrator.AuthenticationId != token.AuthenticationId)
                    throw new UnauthorizedAccessException("Reviewer launch token changed.");
            }
#if !VEIL_CEF_PROFILE_ACCESS_TEST
            else throw new UnauthorizedAccessException("Fixture unavailable.");
#endif
            var lease = new CefMigrationReviewerLifetime(retained, reviewer, owner, generation, token,
                administrator, ownerCurrent);
            if (!lease.Current(owner, generation)) throw new UnauthorizedAccessException("Reviewer launch authority changed.");
            return lease;
        }
        catch { retained.Dispose(); throw; }
    }

    internal ClientIdentity Reviewer => reviewer;
    // Borrowed handle remains owned by this scope. Never send its value over IPC.
    internal SafeProcessHandle ProcessHandle => process;

    internal bool Current(ClientIdentity expectedOwner, Guid expectedGeneration)
    {
        lock (gate)
        {
            if (retired || disposed) return false;
            try
            {
                if (owner != expectedOwner || generation != expectedGeneration || !ownerCurrent() ||
                    Native.ObserveProcess(process) != reviewer)
                    throw new UnauthorizedAccessException("Reviewer process or owner changed.");
                CefRuntimeTokenSnapshot.RequireSame(token, CefProcessTokenObserver.ObserveRuntimeToken(process, reviewer));
                if (administrator is not null)
                    CefRecoveryAdministratorPolicy.RequireSame(administrator,
                        CefProcessTokenObserver.ObserveReviewAdministratorPrimary(process, reviewer), owner);
                if (!ownerCurrent() || retired || disposed)
                    throw new UnauthorizedAccessException("Review authority changed.");
                return true;
            }
            catch (Exception error) when (error is not OutOfMemoryException)
            { retired = true; return false; }
        }
    }

    // Cancel blocked pipe waits/reads when the retained launch or owner is
    // lost. Caller joins this watcher before disposing any custody handles.
    internal async Task WatchAsync(CancellationTokenSource operation, CancellationToken stop)
    {
        try
        {
            while (!stop.IsCancellationRequested && !operation.IsCancellationRequested)
            {
                if (!Current(owner, generation))
                {
                    operation.Cancel();
                    return;
                }
                await Task.Delay(100, stop).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
    }

    public void Dispose()
    {
        lock (gate)
        {
            if (disposed) return;
            retired = disposed = true;
            process.Dispose();
        }
    }
}
