// SPDX-License-Identifier: MPL-2.0
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Veil.Shared;

namespace Veil.VolumeBroker;

internal sealed record CefMigrationAdministratorExchangeResult(
    CefMigrationApprovalPublicationResult? Receipt, bool RequestAttempted)
{
    internal bool OutcomeUncertain => RequestAttempted &&
        (Receipt is null || Receipt == CefMigrationApprovalPublicationResult.PublicationUncertain);
}

// Dormant one-message transport. Only metadata travels here; the broker
// must obtain candidate bytes from independently retained owner custody.
internal static class CefMigrationAdministratorTransport
{
    internal static async Task<byte[]> ReadRequestAsync(NamedPipeServerStream pipe, CancellationToken cancellation)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        if (pipe.ReadMode != PipeTransmissionMode.Message)
            throw new InvalidDataException("Administrator message mode required.");
        byte[] frame = new byte[CefMigrationAdministratorRequest.Size + 1];
        int count = await pipe.ReadAsync(frame.AsMemory(), timeout.Token).ConfigureAwait(false);
        if (count != CefMigrationAdministratorRequest.Size || !pipe.IsMessageComplete)
            throw new InvalidDataException("Invalid administrator message boundary.");
        byte[] exact = frame[..count];
        _ = CefMigrationAdministratorRequest.Parse(exact);
        return exact;
    }

    internal static async Task WriteReceiptAsync(NamedPipeServerStream pipe, CefMigrationWireRequest request,
        CefMigrationApprovalPublicationResult result)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        byte[] frame = CefMigrationAdministratorReceipt.Encode(request, result);
        await pipe.WriteAsync(frame.AsMemory(), timeout.Token).ConfigureAwait(false);
        await pipe.FlushAsync(timeout.Token).ConfigureAwait(false);
    }

    // No entry point calls this installed adapter. Never automatically retry.
    internal static async Task<CefMigrationAdministratorExchangeResult> ExecuteInstalledAsync(
        CefMigrationWireRequest request, CancellationToken cancellation)
    {
        using var impersonated = WindowsIdentity.GetCurrent(true);
        using var identity = WindowsIdentity.GetCurrent();
        if (!OperatingSystem.IsWindows() || RuntimeInformation.OSArchitecture != Architecture.X64 ||
            RuntimeInformation.ProcessArchitecture != Architecture.X64 || impersonated is not null ||
            identity.IsSystem || !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            throw new UnauthorizedAccessException("Elevated administrator request required.");
        cancellation.ThrowIfCancellationRequested();
        using var pipe = CefRecoveryMaintenanceClient.ConnectAdministratorInstalled();
        using var server = CefRecoveryMaintenanceServerLease.Open(pipe);
        return await ExchangeAsync(pipe, request, server.RequireCurrent, cancellation).ConfigureAwait(false);
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal static Task<CefMigrationAdministratorExchangeResult> ExchangeFixtureAsync(
        NamedPipeClientStream pipe, CefMigrationWireRequest request, Action requireServer, CancellationToken cancellation) =>
        ExchangeAsync(pipe, request, requireServer, cancellation);
#endif

    private static async Task<CefMigrationAdministratorExchangeResult> ExchangeAsync(
        NamedPipeClientStream pipe, CefMigrationWireRequest request, Action requireServer, CancellationToken cancellation)
    {
        bool attempted = false;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            timeout.CancelAfter(TimeSpan.FromMinutes(5));
            if (pipe.ReadMode != PipeTransmissionMode.Message)
                throw new InvalidDataException("Administrator receipt message mode required.");
            byte[] frame = CefMigrationAdministratorRequest.Encode(request);
            requireServer();
            timeout.Token.ThrowIfCancellationRequested();
            attempted = true;
            await pipe.WriteAsync(frame.AsMemory(), timeout.Token).ConfigureAwait(false);
            await pipe.FlushAsync(timeout.Token).ConfigureAwait(false);
            byte[] buffer = new byte[CefMigrationAdministratorReceipt.Size + 1];
            int count = await pipe.ReadAsync(buffer.AsMemory(), timeout.Token).ConfigureAwait(false);
            if (!pipe.IsMessageComplete) throw new InvalidDataException("Incomplete administrator receipt.");
            var receipt = CefMigrationAdministratorReceipt.Parse(request, buffer.AsSpan(0, count));
            requireServer();
            return new(receipt, attempted);
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            return new(null, attempted);
        }
    }
}
