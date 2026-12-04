// SPDX-License-Identifier: MPL-2.0
using System.IO.Pipes;
using Microsoft.Win32.SafeHandles;
using Veil.Shared;

namespace Veil.VolumeBroker;

// Dormant adapter for a future dedicated administrator request transport.
// The transport must read exactly one complete message before OpenInstalled,
// retain the connected pipe, and never reuse the review-child endpoint.
internal sealed class CefMigrationAdministratorConnection : IDisposable
{
    private readonly NamedPipeServerStream pipe;
    private readonly SafeProcessHandle process;
    private readonly ClientIdentity identity;
    private readonly CefMigrationAdministratorAdmission admission;
    private int reviewStarted, disposed;

    private CefMigrationAdministratorConnection(NamedPipeServerStream pipe, SafeProcessHandle process,
        ClientIdentity identity, CefMigrationWireRequest request, CefRecoveryAdministratorObservation administrator)
    {
        this.pipe = pipe; this.process = process; this.identity = identity;
        admission = new(request, administrator, Observe);
    }

    internal static CefMigrationAdministratorConnection OpenInstalled(NamedPipeServerStream pipe, ReadOnlySpan<byte> frame)
    {
        CefMigrationApprovalLease.RequireService();
        ArgumentNullException.ThrowIfNull(pipe);
        if (!pipe.IsConnected || pipe.ReadMode != PipeTransmissionMode.Message || !pipe.IsMessageComplete)
            throw new UnauthorizedAccessException("Complete administrator message required.");
        var request = CefMigrationAdministratorRequest.Parse(frame);
        var (identity, process) = Native.Identify(pipe);
        try
        {
            var administrator = CefProcessTokenObserver.ObserveRecoveryAdministrator(pipe, process, identity);
            return new(pipe, process, identity, request, administrator);
        }
        catch { process.Dispose(); throw; }
    }

    private CefRecoveryAdministratorObservation Observe()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
        if (!Native.MatchesPipeClient(pipe, process, identity))
            throw new UnauthorizedAccessException("Administrator request peer changed.");
        // Never re-impersonate a pipe caller inside a protected owner scope.
        var result = CefProcessTokenObserver.ObserveReviewAdministratorPrimary(process, identity);
        if (!Native.MatchesPipeClient(pipe, process, identity))
            throw new UnauthorizedAccessException("Administrator request peer changed.");
        return result;
    }

    internal bool Begin(object generation, ClientIdentity owner, Guid approvalGeneration,
        CefMigrationWireRequest request) =>
        admission.Begin(generation, owner, approvalGeneration, request);

    internal bool Current(object generation, ClientIdentity owner, Guid approvalGeneration,
        CefMigrationWireRequest request) =>
        admission.Current(generation, owner, approvalGeneration, request);

    internal async Task<CefMigrationReviewSignature?> RunReviewAsync(object generation, ClientIdentity owner,
        Guid approvalGeneration, CefMigrationWireRequest request,
        Func<SafeProcessHandle, Func<bool>, Task<CefMigrationReviewSignature?>> run)
    {
        if (Interlocked.Exchange(ref reviewStarted, 1) != 0) return null;
        bool Authorized() => Current(generation, owner, approvalGeneration, request);
        if (!Authorized()) return null;
        var proof = await run(process, Authorized).ConfigureAwait(false);
        return Authorized() ? proof : null;
    }

    internal void Retire() => admission.Retire();

    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0) return;
        admission.Retire();
        process.Dispose();
    }
}
