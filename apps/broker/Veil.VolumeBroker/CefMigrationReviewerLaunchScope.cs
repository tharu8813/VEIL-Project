// SPDX-License-Identifier: MPL-2.0
using System.IO.Pipes;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;
using Veil.Desktop;
using Veil.Shared;

namespace Veil.VolumeBroker;

#if VEIL_CEF_BROKER
// Dormant one-shot orchestration. The independently authorized administrator
// source must come from trusted custody, not the browser or a PID nomination.
// Caller retains this scope until cleanup is confirmed, including on refusal.
internal sealed class CefMigrationReviewerLaunchScope
{
    private readonly object gate = new();
    private readonly CefContainedProcess.CreationCustody custody = new();
    private CefContainedProcess? child;
    private ReviewerFiles? files;
    private bool attempted, running;

    internal bool CleanupPending
    {
        get { lock (gate) return running || child is not null || custody.HasRetainedProcess || files is not null; }
    }

    internal bool TryDrainAfterRun()
    {
        lock (gate)
        {
            if (running) return false;
            return Drain();
        }
    }

    private bool Drain()
    {
        try
        {
            // Rejected creations stay in escrow; transferred children stay
            // in this scope. Never lose handles on an unconfirmed drain.
            if (!custody.HasRetainedProcess && child is not null)
            {
                child.TerminateAndDrain(5000);
                child.Dispose();
                child = null;
            }
            else if (custody.HasRetainedProcess && !custody.TryDrainAndRelease(5000))
                return false;
            files?.Dispose();
            files = null;
            return true;
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        { return false; }
    }

    private async Task<CefMigrationReviewSignature?> RunInstalledAsync(ClientIdentity owner, Guid generation,
        ReadOnlyMemory<byte> package, Func<bool> ownerCurrent,
        SafeProcessHandle authorizedAdministrator, Func<bool> administratorAuthorized,
        CancellationToken cancellation)
    {
        lock (gate)
        {
            if (attempted) return null;
            attempted = running = true;
        }
        byte[]? owned = null;
        CefMigrationReviewSignature? signed = null;
        bool drained = false;
        try
        {
            if (package.Length is < CefMigrationReviewExport.HeaderSize or > CefMigrationReviewExport.MaximumBytes)
                return null;
            owned = package.ToArray();
            signed = await RunCoreAsync(owner, generation, owned, ownerCurrent, authorizedAdministrator,
                administratorAuthorized, cancellation).ConfigureAwait(false);
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            InvalidOperationException or ArgumentException or OperationCanceledException or CryptographicException or
            System.ComponentModel.Win32Exception or System.Security.SecurityException or TimeoutException)
        { signed = null; }
        finally
        {
            if (owned is not null) CryptographicOperations.ZeroMemory(owned);
            lock (gate)
            {
                try { drained = Drain(); }
                finally { running = false; }
            }
        }
        // A cleanup failure is a refusal, not an approval. The caller must
        // preserve this scope and retry cleanup before any subsequent launch.
        return drained && !cancellation.IsCancellationRequested ? signed : null;
    }

    private async Task<CefMigrationReviewSignature?> RunCoreAsync(ClientIdentity owner, Guid generation,
        byte[] owned, Func<bool> ownerCurrent, SafeProcessHandle authorizedAdministrator,
        Func<bool> administratorAuthorized, CancellationToken cancellation)
    {
        CefMigrationApprovalLease.RequireService();
        using var operation = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        operation.CancelAfter(TimeSpan.FromMinutes(2));
        bool OwnerCurrent() => !operation.IsCancellationRequested && ownerCurrent() &&
            !operation.IsCancellationRequested;
        if (!OwnerCurrent()) return null;
        _ = CefMigrationReviewExport.Read(owned, owner, generation, DateTimeOffset.UtcNow);
        bool Authorized() => OwnerCurrent() && administratorAuthorized() && OwnerCurrent();
        using var authority = CefProcessTokenObserver.ReviewAdministratorLaunchLease.AcquireInstalled(
            authorizedAdministrator, owner, generation, Authorized);
        files = ReviewerFiles.Open();
        bool BoundOwner()
        {
            if (!OwnerCurrent() || !authority.Current(owner, generation)) return false;
            files.RequireCurrent();
            return authority.Current(owner, generation) && OwnerCurrent();
        }
        using var pipe = CefRecoveryMaintenanceTransport.CreateReviewInstalled();
        using var connection = CancellationTokenSource.CreateLinkedTokenSource(operation.Token);
        connection.CancelAfter(TimeSpan.FromSeconds(15));
        if (!BoundOwner()) return null;
        connection.Token.ThrowIfCancellationRequested();
        authority.CreateSuspendedReviewer(custody, BoundOwner, connection.Token);
        SafeProcessHandle? launched = null;
        try
        {
            custody.VerifyRetainedRoot(root =>
            {
                var actual = Native.ObserveProcess(root);
                launched = Native.OpenForWait(actual, root);
                if (launched.IsInvalid || !Native.SameLiveProcess(root, launched) || !BoundOwner())
                    throw new UnauthorizedAccessException("Reviewer creation handle unavailable.");
            });
            child = custody.TakeVerified();
            using var lifetime = CefMigrationReviewerLifetime.AcquireInstalled(launched!, owner, generation, BoundOwner);
            bool Current() => lifetime.Current(owner, generation);
            using var stop = new CancellationTokenSource();
            Task watcher = lifetime.WatchAsync(operation, stop.Token);
            CefMigrationReviewSignature? signed = null;
            try
            {
                if (!Current()) return null;
                connection.Token.ThrowIfCancellationRequested();
                child.ResumeRetainedRoot(launched!);
                await pipe.WaitForConnectionAsync(connection.Token).ConfigureAwait(false);
                using var peer = await CefMigrationReviewPeerLease.OpenInstalledAsync(pipe, lifetime.ProcessHandle,
                    lifetime.Reviewer, owner, generation, Current, operation.Token).ConfigureAwait(false);
                signed = await peer.SendInstalledAsync(owner, generation, owned, operation.Token).ConfigureAwait(false);
            }
            finally
            {
                stop.Cancel();
                await watcher.ConfigureAwait(false);
            }
            if (signed is null || !Current() || !BoundOwner()) return null;
            // Permit the reviewer to exit only after the signed response
            // was verified while the exact reviewer was still live.
            using var completion = CancellationTokenSource.CreateLinkedTokenSource(operation.Token);
            completion.CancelAfter(TimeSpan.FromSeconds(5));
            await CefMigrationReviewCompletion.WriteAsync(CefMigrationPipeChannel.Open(pipe),
                BoundOwner, completion.Token).ConfigureAwait(false);
            if (!child.WaitForNaturalJobExit(5000) || child.ReadExitCode() != 0 || !BoundOwner())
                return null;
            return signed;
        }
        finally { launched?.Dispose(); }
    }


    // The fixed installed pipe is process-wide. Never allow a second scope
    // while an earlier child or its startup file pins may still be retained.
    private static readonly CefMigrationReviewSessionSlot<CefMigrationReviewerLaunchScope> sessions = new();

    private CefMigrationReviewerLaunchScope() { }

    internal static bool SessionOccupied => sessions.Occupied;

    // Only a live ticket from this process-wide slot can enter completion.
    // A foreign, stale, revoked or cleanup-only ticket is not authority.
    internal static bool CompletionSessionCurrent(CefMigrationReviewSessionSlot<CefMigrationReviewerLaunchScope>.Ticket ticket) =>
        sessions.Current(ticket);

    internal static void RevokeSessionInstalled() => sessions.Revoke();

    internal static async Task<CefMigrationReviewSignature?> RunSessionInstalledAsync(CefBrokerOperationGate serial,
        ClientIdentity owner, Guid generation, ReadOnlyMemory<byte> package,
        Func<bool> admissionCurrent, Func<bool> ownerCurrent, Func<bool> finalCurrent,
        Action cleanupPending, SafeProcessHandle authorizedAdministrator, Func<bool> administratorAuthorized,
        CancellationToken cancellation)
    {
        CefMigrationApprovalLease.RequireService();
        if (cancellation.IsCancellationRequested) return null;
        var scope = new CefMigrationReviewerLaunchScope();
        var ticket = await sessions.TryStartUnderGateAsync(serial, scope, admissionCurrent, cancellation).ConfigureAwait(false);
        if (ticket is null) return null;
        bool drained = false, accepted = false;
        CefMigrationReviewSignature? signature = null;
        bool Current() => sessions.Current(ticket) && ownerCurrent() && sessions.Current(ticket);
        try
        {
            signature = await scope.RunInstalledAsync(owner, generation, package, Current,
                authorizedAdministrator, administratorAuthorized, cancellation).ConfigureAwait(false);
            drained = !scope.CleanupPending;
        }
        finally
        {
            // Reenter only after the reviewer and its watcher have returned.
            // Cancellation must not prevent final custody accounting.
            await serial.WaitAsync().ConfigureAwait(false);
            try
            {
                bool current = false;
                try
                {
                    current = drained && !cancellation.IsCancellationRequested && finalCurrent() &&
                        !cancellation.IsCancellationRequested;
                }
                finally
                {
                    accepted = sessions.CompleteRun(ticket, drained) && current;
                    if (!drained) cleanupPending();
                }
            }
            finally { serial.Release(); }
        }
        return accepted && !cancellation.IsCancellationRequested ? signature : null;
    }

    // Explicit trusted broker retry only. No new credentials or launch, and
    // no previous signature can be recovered through cleanup.
    internal static bool TryDrainPendingInstalled()
    {
        CefMigrationApprovalLease.RequireService();
        if (!sessions.TryStartDrain(out var ticket)) return false;
        if (ticket is null) return true;
        bool drained = false;
        try
        {
            drained = ticket.Scope.TryDrainAfterRun() && !ticket.Scope.CleanupPending;
            return drained;
        }
        finally { sessions.Complete(ticket, drained); }
    }

    // Pin the fixed reviewer apphost, managed code and startup configuration
    // before launch. Existing-only; no arbitrary path or install mutation.
    private sealed class ReviewerFiles : IDisposable
    {
        private readonly List<(string Path, FileStream File)> files = [];
        private ReviewerFiles() { }

        internal static ReviewerFiles Open()
        {
            var result = new ReviewerFiles();
            try
            {
                string directory = Path.GetDirectoryName(CefMigrationReviewPeerLease.InstalledReviewerPath)!;
                foreach (string name in new[] { "Veil.MigrationReviewer.exe", "Veil.MigrationReviewer.dll",
                    "Veil.VolumeBroker.dll", "Veil.MigrationReviewer.deps.json", "Veil.MigrationReviewer.runtimeconfig.json" })
                {
                    string path = Path.Combine(directory, name);
                    AdminOnlyFile.RequireProtectedExecutable(path);
                    var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                    result.files.Add((path, file));
                    Native.RequireCanonicalSingleLinkImage(file.SafeFileHandle, path);
                }
                result.RequireCurrent();
                return result;
            }
            catch { result.Dispose(); throw; }
        }

        internal void RequireCurrent()
        {
            foreach (var (path, file) in files)
            {
                AdminOnlyFile.RequireProtectedExecutable(path);
                Native.RequireCanonicalSingleLinkImage(file.SafeFileHandle, path);
            }
        }

        public void Dispose()
        {
            foreach (var (_, file) in files) file.Dispose();
            files.Clear();
        }
    }
}

#endif
