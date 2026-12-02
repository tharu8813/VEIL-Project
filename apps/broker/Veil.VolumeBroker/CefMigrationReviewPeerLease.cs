// SPDX-License-Identifier: MPL-2.0
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using Veil.Shared;

namespace Veil.VolumeBroker;

// No listener, process launch or reviewer discovery. The broker must supply
// a separately retained reviewer process and its exact identity from trusted
// launch custody. Neither the browser nor a pipe message chooses the peer.
internal sealed class CefMigrationReviewPeerLease : IDisposable
{
    private readonly NamedPipeServerStream pipe;
    private readonly SafeProcessHandle peer, expectedProcess;
    private readonly ClientIdentity reviewer, owner;
    private readonly Guid generation;
    private readonly byte[] hello;
    private readonly CefRuntimeTokenSnapshot token;
    private readonly CefRecoveryAdministratorObservation? administrator;
    private readonly FileStream? image;
    private readonly Func<bool> ownerCurrent;
    private int attempted, installedAttempted, retired, disposed;

    private CefMigrationReviewPeerLease(NamedPipeServerStream pipe, SafeProcessHandle peer,
        SafeProcessHandle expectedProcess, ClientIdentity reviewer, ClientIdentity owner, Guid generation,
        CefRuntimeTokenSnapshot token, CefRecoveryAdministratorObservation? administrator,
        FileStream? image, Func<bool> ownerCurrent, byte[] hello)
    {
        this.pipe = pipe; this.peer = peer; this.expectedProcess = expectedProcess;
        this.reviewer = reviewer; this.owner = owner; this.generation = generation;
        this.token = token; this.administrator = administrator; this.image = image;
        this.ownerCurrent = ownerCurrent;
        this.hello = hello.ToArray();
    }

    internal static string InstalledReviewerPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
        "VEIL", "Tools", "Veil.MigrationReviewer.exe");

    internal static byte[] Hello()
    {
        byte[] bytes = new byte[24];
        "VEILMRH1"u8.CopyTo(bytes);
        Guid.NewGuid().TryWriteBytes(bytes.AsSpan(8));
        return bytes;
    }

    internal static Task<CefMigrationReviewPeerLease> OpenInstalledAsync(NamedPipeServerStream pipe,
        SafeProcessHandle expectedProcess, ClientIdentity reviewer, ClientIdentity owner, Guid generation,
        Func<bool> ownerCurrent, CancellationToken cancellation)
    {
        using var impersonated = WindowsIdentity.GetCurrent(true);
        using var identity = WindowsIdentity.GetCurrent();
        string installed = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "VEIL", "Broker", "Veil.VolumeBroker.exe");
        if (!OperatingSystem.IsWindows() || RuntimeInformation.OSArchitecture != Architecture.X64 ||
            RuntimeInformation.ProcessArchitecture != Architecture.X64 || impersonated is not null ||
            !identity.IsSystem || !string.Equals(Environment.ProcessPath, installed, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(reviewer.ImagePath, InstalledReviewerPath, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("Installed independent review identity required.");
        return OpenCoreAsync(pipe, expectedProcess, reviewer, owner, generation, ownerCurrent, true, cancellation);
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal static Task<CefMigrationReviewPeerLease> OpenFixtureAsync(NamedPipeServerStream pipe,
        SafeProcessHandle expectedProcess, ClientIdentity reviewer, ClientIdentity owner, Guid generation,
        Func<bool> ownerCurrent, CancellationToken cancellation) =>
        OpenCoreAsync(pipe, expectedProcess, reviewer, owner, generation, ownerCurrent, false, cancellation);
#endif

    private static async Task<CefMigrationReviewPeerLease> OpenCoreAsync(NamedPipeServerStream pipe,
        SafeProcessHandle expectedProcess, ClientIdentity reviewer, ClientIdentity owner, Guid generation,
        Func<bool> ownerCurrent, bool installed, CancellationToken cancellation)
    {
        if (generation == Guid.Empty || !ownerCurrent() || pipe.ReadMode != PipeTransmissionMode.Message)
            throw new UnauthorizedAccessException("Review owner or message mode unavailable.");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        byte[] hello = new byte[25];
        int count = await pipe.ReadAsync(hello.AsMemory(), timeout.Token).ConfigureAwait(false);
        if (count != 24 || !pipe.IsMessageComplete || !hello.AsSpan(0, 8).SequenceEqual("VEILMRH1"u8) ||
            new Guid(hello.AsSpan(8, 16)) == Guid.Empty)
            throw new InvalidDataException("Invalid independent reviewer hello.");
        timeout.Token.ThrowIfCancellationRequested();
        var (actual, peer) = Native.Identify(pipe);
        FileStream? image = null;
        try
        {
            if (actual != reviewer || !Native.SameLiveProcess(peer, expectedProcess) || !ownerCurrent())
                throw new UnauthorizedAccessException("Independent reviewer process mismatch.");
            var token = CefProcessTokenObserver.ObserveRuntimeToken(peer, reviewer);
            CefRuntimeTokenSnapshot.RequireSame(token,
                CefProcessTokenObserver.ObserveRuntimeToken(expectedProcess, reviewer));
            if (token.Token.Restricted || token.Token.AppContainer)
                throw new UnauthorizedAccessException("Restricted reviewer token.");
            CefRecoveryAdministratorObservation? admin = null;
            if (installed)
            {
                admin = CefProcessTokenObserver.ObserveRecoveryAdministrator(pipe, peer, reviewer);
                CefRecoveryAdministratorPolicy.Require(admin, owner);
                AdminOnlyFile.RequireProtectedExecutable(InstalledReviewerPath);
                image = new FileStream(InstalledReviewerPath, FileMode.Open, FileAccess.Read, FileShare.Read);
                Native.RequireCanonicalSingleLinkImage(image.SafeFileHandle, InstalledReviewerPath);
            }
            else
            {
#if VEIL_CEF_PROFILE_ACCESS_TEST
                CefProcessTokenObserver.RequireMigrationPipeToken(pipe, peer, reviewer, token);
#else
                throw new UnauthorizedAccessException("Fixture reviewer unavailable.");
#endif
            }
            var result = new CefMigrationReviewPeerLease(pipe, peer, expectedProcess, reviewer, owner,
                generation, token, admin, image, ownerCurrent, hello[..count]);
            result.RequireMessage();
            timeout.Token.ThrowIfCancellationRequested();
            return result;
        }
        catch { image?.Dispose(); peer.Dispose(); throw; }
    }

    private void RequireCurrent()
    {
        if (Volatile.Read(ref disposed) != 0 || Volatile.Read(ref retired) != 0 || !ownerCurrent() ||
            !Native.MatchesPipeClient(pipe, peer, reviewer) || !Native.SameLiveProcess(peer, expectedProcess))
            throw new UnauthorizedAccessException("Independent reviewer lifetime changed.");
        CefRuntimeTokenSnapshot.RequireSame(token, CefProcessTokenObserver.ObserveRuntimeToken(peer, reviewer));
        CefRuntimeTokenSnapshot.RequireSame(token, CefProcessTokenObserver.ObserveRuntimeToken(expectedProcess, reviewer));
        if (image is not null)
        {
            AdminOnlyFile.RequireProtectedExecutable(InstalledReviewerPath);
            Native.RequireCanonicalSingleLinkImage(image.SafeFileHandle, InstalledReviewerPath);
        }
        if (!ownerCurrent() || !Native.MatchesPipeClient(pipe, peer, reviewer))
            throw new UnauthorizedAccessException("Independent review authority changed.");
    }

    // Impersonation is only valid after a complete message. Check the hello
    // before disclosure and the complete signed response before acceptance.
    private void RequireMessage()
    {
        RequireCurrent();
        if (administrator is not null)
            CefRecoveryAdministratorPolicy.RequireSame(administrator,
                CefProcessTokenObserver.ObserveRecoveryAdministrator(pipe, peer, reviewer), owner);
        else
        {
#if VEIL_CEF_PROFILE_ACCESS_TEST
            CefProcessTokenObserver.RequireMigrationPipeToken(pipe, peer, reviewer, token);
#else
            throw new UnauthorizedAccessException("Independent reviewer administrator unavailable.");
#endif
        }
        RequireCurrent();
    }

    private sealed class Channel(CefMigrationReviewPeerLease lease) : ICefMigrationMessageChannel
    {
        public bool IsMessageComplete => lease.pipe.IsMessageComplete;
        public async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellation)
        {
            lease.RequireCurrent();
            int count = await lease.pipe.ReadAsync(buffer, cancellation).ConfigureAwait(false);
            if (count > 0 && lease.pipe.IsMessageComplete) lease.RequireMessage();
            return count;
        }
        public ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellation)
        {
            lease.RequireMessage();
            return lease.pipe.WriteAsync(buffer, cancellation);
        }
    }

    // observePin and ownerCurrent must be thread-safe retained authorities;
    // never pass the thread-bound registry writer mutex across an await.
    internal async Task<CefMigrationReviewSignature?> SendInstalledAsync(ClientIdentity expectedOwner,
        Guid expectedGeneration, ReadOnlyMemory<byte> package, CancellationToken cancellation)
    {
        if (Interlocked.Exchange(ref installedAttempted, 1) != 0) return null;
        try
        {
            if (administrator is null || image is null || owner != expectedOwner || generation != expectedGeneration)
            {
                Interlocked.Exchange(ref retired, 1);
                return null;
            }
            bool Current() { RequireCurrent(); return !cancellation.IsCancellationRequested; }
            RequireMessage();
            using var trust = CefMigrationInstalledReviewTrust.OpenBroker(Current);
            return await SendAsync(expectedOwner, expectedGeneration, package, trust.ReadTrustedDigest, cancellation)
                .ConfigureAwait(false);
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            InvalidOperationException or ArgumentException or OperationCanceledException or CryptographicException or
            System.ComponentModel.Win32Exception or System.Security.SecurityException)
        { Interlocked.Exchange(ref retired, 1); return null; }
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal
#else
    private
#endif
    async Task<CefMigrationReviewSignature?> SendAsync(ClientIdentity expectedOwner, Guid expectedGeneration,
        ReadOnlyMemory<byte> package, Func<byte[]> observePin, CancellationToken cancellation)
    {
        if (Interlocked.Exchange(ref attempted, 1) != 0) return null;
        byte[]? owned = null;
        try
        {
            if (owner != expectedOwner || generation != expectedGeneration ||
                package.Length is < CefMigrationReviewExport.HeaderSize or > CefMigrationReviewExport.MaximumBytes)
                return null;
            owned = package.ToArray();
            bool Current() { RequireCurrent(); return true; }
            RequireMessage();
            var channel = new Channel(this);
            // Only the authenticated installed peer receives the owner
            // context, and only for an exact, currently valid proposal.
            _ = CefMigrationReviewExport.Read(owned, owner, generation, DateTimeOffset.UtcNow);
            byte[] initialPin = observePin().ToArray();
            if (initialPin.Length != 32 || initialPin.All(b => b == 0)) return null;
            byte[] Pinned()
            {
                if (!CryptographicOperations.FixedTimeEquals(initialPin, observePin()))
                    throw new UnauthorizedAccessException("Review trust changed during context delivery.");
                return initialPin.ToArray();
            }
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            timeout.CancelAfter(TimeSpan.FromSeconds(15));
            _ = Pinned();
            await CefMigrationReviewContextWire.WriteAsync(channel, hello, owner, generation, Current,
                timeout.Token).ConfigureAwait(false);
            _ = Pinned();
            return await new CefMigrationReviewExchange().SendAsync(channel,
                owned, owner, generation, Pinned, Current, cancellation).ConfigureAwait(false);
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            InvalidOperationException or ArgumentException or OperationCanceledException or CryptographicException or
            System.ComponentModel.Win32Exception or System.Security.SecurityException)
        { return null; }
        finally
        {
            if (owned is not null) CryptographicOperations.ZeroMemory(owned);
            Interlocked.Exchange(ref retired, 1);
        }
    }

    // After the authenticated hello, sample the retained administrator's
    // primary token without pipe impersonation inside an owner scope.
    internal CefRecoveryAdministratorObservation RequireCompletionAdministrator(ClientIdentity expectedOwner, Guid expectedGeneration)
    {
        if (administrator is null || image is null || owner != expectedOwner || generation != expectedGeneration)
            throw new UnauthorizedAccessException("Completion reviewer context mismatch.");
        RequireCurrent();
        CefRecoveryAdministratorPolicy.RequireSame(administrator,
            CefProcessTokenObserver.ObserveReviewAdministratorPrimary(peer, reviewer), owner);
        RequireCurrent();
        return administrator;
    }

    // Separate completion handoff on a retained independently authenticated
    // peer. Keep this lease alive through the readiness write and result
    // exchange; the caller must not retire the reviewer after signing.
    internal async Task<CefMigrationCompletionHandoff.PendingReady?> SendCompletionInstalledAsync(
        ClientIdentity expectedOwner, Guid expectedGeneration, Guid store, ReadOnlyMemory<byte> package,
        CancellationToken cancellation)
    {
        if (Interlocked.Exchange(ref installedAttempted, 1) != 0 ||
            Interlocked.Exchange(ref attempted, 1) != 0) return null;
        bool handedOff = false;
        try
        {
            if (administrator is null || image is null || owner != expectedOwner || generation != expectedGeneration ||
                package.Length != CefMigrationCompletionReview.Size) return null;
            bool Current() { RequireCurrent(); return !cancellation.IsCancellationRequested; }
            byte[] Pin()
            {
                using var trust = CefLibraryAnchorRegistryReader.RecoveryReviewerTrustLease.OpenMigrationRecoveryInstalled(Current);
                return trust.ReadTrustedDigest();
            }
            RequireMessage();
            byte[] owned = package.ToArray();
            var review = CefMigrationCompletionReview.Parse(owned);
            if (review.Store != store || review.Generation != generation || !review.Fresh(DateTimeOffset.UtcNow)) return null;
            byte[] initialPin = Pin();
            byte[] Pinned()
            {
                if (!CryptographicOperations.FixedTimeEquals(initialPin, Pin()))
                    throw new UnauthorizedAccessException("Completion reviewer trust changed.");
                return initialPin.ToArray();
            }
            var channel = new Channel(this);
            using (var admission = CancellationTokenSource.CreateLinkedTokenSource(cancellation))
            {
                admission.CancelAfter(TimeSpan.FromSeconds(15));
                _ = Pinned();
                await CefMigrationReviewContextWire.WriteAsync(channel, hello, owner, generation, Current,
                    admission.Token).ConfigureAwait(false);
            }
            var pending = await new CefMigrationCompletionHandoff().SendAsync(channel, owned, store, generation,
                Pinned, Current, cancellation).ConfigureAwait(false);
            handedOff = pending is not null;
            return pending;
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return null; }
        finally { if (!handedOff) Interlocked.Exchange(ref retired, 1); }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0) return;
        try { image?.Dispose(); }
        finally { peer.Dispose(); }
    }
}
