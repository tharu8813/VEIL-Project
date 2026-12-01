// SPDX-License-Identifier: MPL-2.0
using System.IO.Pipes;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;
using Veil.Shared;

namespace Veil.VolumeBroker;

// Dormant one-shot orchestration. A trusted launch authority must provide
// the actual process handle from a separately authorized elevated reviewer
// launch. The administrator source and authorization must come from trusted
// custody; no credentials, PID nomination, elevation or shell fallback.
internal sealed class CefMigrationReviewerLaunchScope
{
    private int attempted;

    internal async Task<CefMigrationReviewSignature?> RunInstalledAsync(ClientIdentity owner, Guid generation,
        ReadOnlyMemory<byte> package, Func<bool> ownerCurrent,
        SafeProcessHandle authorizedAdministrator, Func<bool> administratorAuthorized,
        Func<SafeAccessTokenHandle, string, string, CancellationToken, SafeProcessHandle> launchAuthorizedReviewer,
        CancellationToken cancellation)
    {
        if (Interlocked.Exchange(ref attempted, 1) != 0 ||
            package.Length is < CefMigrationReviewExport.HeaderSize or > CefMigrationReviewExport.MaximumBytes)
            return null;
        byte[] owned = package.ToArray();
        try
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
            using var files = ReviewerFiles.Open();
            // Create first-instance pipe before launching; client connects once.
            using var pipe = CefRecoveryMaintenanceTransport.CreateReviewInstalled();
            using var connection = CancellationTokenSource.CreateLinkedTokenSource(operation.Token);
            connection.CancelAfter(TimeSpan.FromSeconds(15));
            if (!OwnerCurrent()) return null;
            files.RequireCurrent();
            connection.Token.ThrowIfCancellationRequested();
            // Trusted internal launcher owns separate-account authorization
            // and transfers the actual created process handle to this scope.
            using var launched = authority.Launch(
                CefMigrationReviewPeerLease.InstalledReviewerPath, "--review-migration", launchAuthorizedReviewer, connection.Token);
            connection.Token.ThrowIfCancellationRequested();
            bool BoundOwner()
            {
                if (!OwnerCurrent() || !authority.Current(owner, generation)) return false;
                files.RequireCurrent();
                return authority.Current(owner, generation) && OwnerCurrent();
            }
            using var lifetime = CefMigrationReviewerLifetime.AcquireInstalled(launched, owner, generation, BoundOwner);
            bool Current() => lifetime.Current(owner, generation);
            using var stop = new CancellationTokenSource();
            Task watcher = lifetime.WatchAsync(operation, stop.Token);
            CefMigrationReviewSignature? signed = null;
            try
            {
                if (!Current()) return null;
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
            return signed is not null && Current() && !operation.IsCancellationRequested ? signed : null;
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            InvalidOperationException or ArgumentException or OperationCanceledException or CryptographicException or
            System.ComponentModel.Win32Exception or System.Security.SecurityException)
        { return null; }
        finally { CryptographicOperations.ZeroMemory(owned); }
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
