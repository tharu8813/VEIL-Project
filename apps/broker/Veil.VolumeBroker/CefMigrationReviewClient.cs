// SPDX-License-Identifier: MPL-2.0
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using Veil.Shared;

namespace Veil.VolumeBroker;

// Dormant reviewer-side adapter. Owner identity and unlock generation must
// come from the authenticated SCM broker's context, never the command line.
internal sealed class CefMigrationReviewClient
{
    private int attempted;

    internal async Task<bool> ReceiveInstalledAsync(Func<bool> reviewerCurrent, Func<CefMigrationApprovalReview, CancellationToken, bool> review,
        CancellationToken cancellation)
    {
        if (Interlocked.Exchange(ref attempted, 1) != 0) return false;
        try
        {
            using var impersonated = WindowsIdentity.GetCurrent(true);
            using var identity = WindowsIdentity.GetCurrent();
            if (impersonated is not null || identity.IsSystem ||
                !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator) ||
                !OperatingSystem.IsWindows() || RuntimeInformation.OSArchitecture != Architecture.X64 ||
                RuntimeInformation.ProcessArchitecture != Architecture.X64 ||
                !string.Equals(Environment.ProcessPath, CefMigrationReviewPeerLease.InstalledReviewerPath,
                    StringComparison.OrdinalIgnoreCase) ||
                !reviewerCurrent()) return false;
            cancellation.ThrowIfCancellationRequested();
            using var pipe = CefRecoveryMaintenanceClient.ConnectReviewInstalled();
            using var server = CefRecoveryMaintenanceServerLease.Open(pipe);
            bool Current()
            {
                if (!reviewerCurrent()) return false;
                server.RequireCurrent();
                return reviewerCurrent();
            }
            return await ReceiveContextAsync(pipe, Current, async (context, channel, stop) =>
            {
                var owner = context.Owner;
                var generation = context.Generation;
                // The independently SCM-authenticated broker supplies these
                // fields. The later approval is checked against this context.
                using var trust = CefMigrationInstalledReviewTrust.OpenReviewer(owner, Current);
                Task<CefMigrationReviewSignature?> Sign(ReadOnlyMemory<byte> package, Func<bool> live, CancellationToken token) =>
                    Task.FromResult(CefMigrationReviewerKey.SignInstalled(package.Span, owner, generation,
                        trust.ReadTrustedDigest, live, material => review(material, token), token));
                if (!await new CefMigrationReviewExchange().ReceiveAsync(channel, owner, generation,
                    trust.ReadTrustedDigest, Current, Sign, stop).ConfigureAwait(false)) return false;
                // The broker must verify the response while this process is
                // still live. This marker acknowledges transport only.
                using var completion = CancellationTokenSource.CreateLinkedTokenSource(stop);
                completion.CancelAfter(TimeSpan.FromSeconds(5));
                return await CefMigrationReviewCompletion.ReadAsync(channel, Current,
                    completion.Token).ConfigureAwait(false);
            }, cancellation).ConfigureAwait(false);
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            InvalidOperationException or ArgumentException or OperationCanceledException or CryptographicException or
            System.ComponentModel.Win32Exception or System.Security.SecurityException)
        { return false; }
    }

    // Dormant completion client. Context is read from the independently
    // authenticated installed broker; expectedStore comes from retained
    // trusted context, never from an ordinary command or a nominated file.
    internal async Task<CefMigrationCompletionResultReport?> ReceiveCompletionInstalledAsync(Guid expectedStore,
        Func<bool> reviewerCurrent, Func<CefMigrationCompletionReview, CancellationToken, bool> review,
        CancellationToken cancellation)
    {
        if (Interlocked.Exchange(ref attempted, 1) != 0 || expectedStore == Guid.Empty) return null;
        try
        {
            using var impersonated = WindowsIdentity.GetCurrent(true);
            using var identity = WindowsIdentity.GetCurrent();
            if (impersonated is not null || identity.IsSystem ||
                !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator) ||
                !OperatingSystem.IsWindows() || RuntimeInformation.OSArchitecture != Architecture.X64 ||
                RuntimeInformation.ProcessArchitecture != Architecture.X64 ||
                !string.Equals(Environment.ProcessPath, CefMigrationReviewPeerLease.InstalledReviewerPath,
                    StringComparison.OrdinalIgnoreCase) || !reviewerCurrent()) return null;
            cancellation.ThrowIfCancellationRequested();
            using var pipe = CefRecoveryMaintenanceClient.ConnectCompletionReviewInstalled();
            using var server = CefRecoveryMaintenanceServerLease.Open(pipe);
            bool Current()
            {
                if (cancellation.IsCancellationRequested || !reviewerCurrent()) return false;
                server.RequireCurrent();
                return reviewerCurrent() && !cancellation.IsCancellationRequested;
            }
            var channel = CefMigrationPipeChannel.Open(pipe);
            byte[] hello = CefMigrationReviewPeerLease.Hello();
            CefMigrationReviewContext context;
            using (var admission = CancellationTokenSource.CreateLinkedTokenSource(cancellation))
            {
                admission.CancelAfter(TimeSpan.FromSeconds(15));
                if (!Current()) return null;
                await channel.WriteAsync(hello, admission.Token).ConfigureAwait(false);
                context = await CefMigrationReviewContextWire.ReadAsync(channel, hello, Current,
                    admission.Token).ConfigureAwait(false);
            }
            using var process = System.Diagnostics.Process.GetCurrentProcess();
            var reviewer = Native.ObserveProcess(process.SafeHandle);
            var administrator = CefProcessTokenObserver.ObserveReviewAdministratorPrimary(process.SafeHandle, reviewer);
            bool Bound()
            {
                if (!Current() || Native.ObserveProcess(process.SafeHandle) != reviewer) return false;
                CefRecoveryAdministratorPolicy.RequireSame(administrator,
                    CefProcessTokenObserver.ObserveReviewAdministratorPrimary(process.SafeHandle, reviewer), context.Owner);
                return Current();
            }
            byte[] Pin()
            {
                using var trust = CefLibraryAnchorRegistryReader.RecoveryReviewerTrustLease
                    .OpenMigrationRecoveryReviewerInstalled(context.Owner, administrator, Bound);
                return trust.ReadTrustedDigest();
            }
            CefInstalledMigrationCompletionClient? client = null;
            Task<CefMigrationRecoveryResumeSignature?> Sign(ReadOnlyMemory<byte> package, Func<bool> live, CancellationToken stop)
            {
                client = CefInstalledMigrationCompletionClient.SignForResultInstalled(package, context.Owner, expectedStore,
                    context.Generation, live, material => review(material, stop), stop);
                return Task.FromResult(client?.CopySigned());
            }
            if (!await new CefMigrationCompletionHandoff().ReceiveAsync(channel, expectedStore, context.Generation,
                Pin, Bound, Sign, cancellation).ConfigureAwait(false) || client is null || !Bound()) return null;
            // Only a correlated ready frame from the retained broker admits
            // the distinct result connection. Do not reconnect or retry.
            return await client.QueryOnceInstalledAsync(Bound, cancellation).ConfigureAwait(false);
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return null; }
    }

    private static async Task<bool> ReceiveContextAsync(NamedPipeClientStream pipe, Func<bool> current,
        Func<CefMigrationReviewContext, ICefMigrationMessageChannel, CancellationToken, Task<bool>> receive,
        CancellationToken cancellation)
    {
        using var operation = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        operation.CancelAfter(TimeSpan.FromMinutes(2));
        var channel = CefMigrationPipeChannel.Open(pipe);
        byte[] hello = CefMigrationReviewPeerLease.Hello();
        CefMigrationReviewContext context;
        using (var admission = CancellationTokenSource.CreateLinkedTokenSource(operation.Token))
        {
            admission.CancelAfter(TimeSpan.FromSeconds(15));
            if (!current()) return false;
            admission.Token.ThrowIfCancellationRequested();
            await channel.WriteAsync(hello, admission.Token).ConfigureAwait(false);
            context = await CefMigrationReviewContextWire.ReadAsync(channel, hello, current,
                admission.Token).ConfigureAwait(false);
        }
        if (!current()) return false;
        operation.Token.ThrowIfCancellationRequested();
        return await receive(context, channel, operation.Token).ConfigureAwait(false);
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal async Task<bool> ReceiveContextFixtureAsync(NamedPipeClientStream pipe, Func<bool> serverCurrent,
        Func<CefMigrationReviewContext, ICefMigrationMessageChannel, CancellationToken, Task<bool>> receive,
        CancellationToken cancellation)
    {
        if (Interlocked.Exchange(ref attempted, 1) != 0) return false;
        try { return await ReceiveContextAsync(pipe, serverCurrent, receive, cancellation).ConfigureAwait(false); }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            InvalidOperationException or ArgumentException or OperationCanceledException or CryptographicException)
        { return false; }
    }

#endif
}
