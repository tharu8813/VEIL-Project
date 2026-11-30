// SPDX-License-Identifier: MPL-2.0
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using Veil.Shared;

namespace Veil.VolumeBroker;

// Dormant reviewer-side adapter. Owner identity and unlock generation must
// come from trusted independent launch context, never from the review frame.
internal sealed class CefMigrationReviewClient
{
    private int attempted;

    internal async Task<bool> ReceiveInstalledAsync(Func<bool> reviewerCurrent, Func<CefMigrationApprovalReview, bool> review,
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
                        trust.ReadTrustedDigest, live, review, token));
                return await new CefMigrationReviewExchange().ReceiveAsync(channel, owner, generation,
                    trust.ReadTrustedDigest, Current, Sign, stop).ConfigureAwait(false);
            }, cancellation).ConfigureAwait(false);
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            InvalidOperationException or ArgumentException or OperationCanceledException or CryptographicException or
            System.ComponentModel.Win32Exception or System.Security.SecurityException)
        { return false; }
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

    internal Task<bool> ReceiveFixtureAsync(NamedPipeClientStream pipe, ClientIdentity owner, Guid generation,
        Func<byte[]> observePin, Func<bool> serverCurrent,
        Func<ReadOnlyMemory<byte>, Func<bool>, CancellationToken, Task<CefMigrationReviewSignature?>> review,
        CancellationToken cancellation) =>
        Interlocked.Exchange(ref attempted, 1) != 0 ? Task.FromResult(false) :
            ReceiveBoundAsync(pipe, owner, generation, observePin, serverCurrent, review, cancellation);
    private static async Task<bool> ReceiveBoundAsync(NamedPipeClientStream pipe, ClientIdentity owner, Guid generation,
        Func<byte[]> observePin, Func<bool> current,
        Func<ReadOnlyMemory<byte>, Func<bool>, CancellationToken, Task<CefMigrationReviewSignature?>> review,
        CancellationToken cancellation)
    {
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            timeout.CancelAfter(TimeSpan.FromMinutes(2));
            var channel = CefMigrationPipeChannel.Open(pipe);
            if (generation == Guid.Empty || !current()) return false;
            timeout.Token.ThrowIfCancellationRequested();
            // Authenticate the SCM service before sending even the hello.
            await channel.WriteAsync(CefMigrationReviewPeerLease.Hello(), timeout.Token).ConfigureAwait(false);
            if (!current()) return false;
            return await new CefMigrationReviewExchange().ReceiveAsync(channel, owner, generation,
                observePin, current, review, timeout.Token).ConfigureAwait(false);
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            InvalidOperationException or ArgumentException or OperationCanceledException or CryptographicException or
            System.ComponentModel.Win32Exception or System.Security.SecurityException)
        { return false; }
    }
#endif
}
