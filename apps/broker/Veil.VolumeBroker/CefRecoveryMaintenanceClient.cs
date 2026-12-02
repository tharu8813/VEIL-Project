// SPDX-License-Identifier: MPL-2.0
using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace Veil.VolumeBroker;

internal sealed record CefRecoveryMaintenanceClientResult(CefRecoveryMaintenanceReply? Reply, bool RequestAttempted);

internal static class CefRecoveryMaintenanceClient
{
    internal static async Task<CefRecoveryMaintenanceClientResult> ExecuteInstalledAsync(
        CefRecoveryMaintenanceOperation operation, CancellationToken cancellation)
    {
        using var impersonated = WindowsIdentity.GetCurrent(true);
        using var identity = WindowsIdentity.GetCurrent();
        if (impersonated is not null || identity.IsSystem ||
            !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator) ||
            !OperatingSystem.IsWindows() || RuntimeInformation.ProcessArchitecture != Architecture.X64)
            throw new UnauthorizedAccessException("Elevated maintenance administrator required.");
        if (!Enum.IsDefined(operation)) throw new InvalidDataException("Unknown maintenance operation.");
        cancellation.ThrowIfCancellationRequested();
        // Open exactly once. No WaitNamedPipe or reconnect/retry loop.
        using var pipe = Connect(CefRecoveryMaintenanceTransport.PipeName);
        using var server = CefRecoveryMaintenanceServerLease.Open(pipe);
        return await ExchangeAsync(pipe, operation, server.RequireCurrent, cancellation).ConfigureAwait(false);
    }

#if VEIL_CEF_RECOVERY_VM
    // Identity-only probe: no frame, no dispatch, no owner consumption.
    internal static int ProbeInstalledServer()
    {
        try
        {
            using var impersonated = WindowsIdentity.GetCurrent(true);
            using var identity = WindowsIdentity.GetCurrent();
            if (impersonated is not null || identity.IsSystem ||
                !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                return 2;
            using var pipe = Connect(CefRecoveryMaintenanceTransport.PipeName);
            using var server = CefRecoveryMaintenanceServerLease.Open(pipe);
            server.RequireCurrent();
            Console.WriteLine("Maintenance server identity observed; no request sent.");
            return 0;
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return 2; }
    }
#endif

    internal static async Task<CefMigrationCompletionResultReport?> QueryResultInstalledAsync(
        CefMigrationCompletionExecutionRecord expected, CancellationToken cancellation)
    {
        try
        {
            void RequireAdministrator()
            {
                using var impersonated = WindowsIdentity.GetCurrent(true);
                using var identity = WindowsIdentity.GetCurrent();
                if (impersonated is not null || identity.IsSystem ||
                    !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator) ||
                    !OperatingSystem.IsWindows() || RuntimeInformation.ProcessArchitecture != Architecture.X64)
                    throw new UnauthorizedAccessException("Elevated result reviewer required.");
            }
            RequireAdministrator();
            cancellation.ThrowIfCancellationRequested();
            using var pipe = Connect(CefRecoveryMaintenanceTransport.ResultPipeName);
            using var server = CefRecoveryMaintenanceServerLease.Open(pipe);
            return await ExchangeResultAsync(pipe, expected, () =>
            {
                RequireAdministrator();
                server.RequireCurrent();
            }, cancellation).ConfigureAwait(false);
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return null; }
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal static Task<CefMigrationCompletionResultReport?> ExchangeResultFixtureAsync(NamedPipeClientStream pipe,
        CefMigrationCompletionExecutionRecord expected, Action requireServer, CancellationToken cancellation) =>
        ExchangeResultAsync(pipe, expected, requireServer, cancellation);
#endif

    private static async Task<CefMigrationCompletionResultReport?> ExchangeResultAsync(NamedPipeClientStream pipe,
        CefMigrationCompletionExecutionRecord expected, Action requireServer, CancellationToken cancellation)
    {
        try
        {
            if (!pipe.IsConnected || pipe.ReadMode != PipeTransmissionMode.Message) return null;
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            timeout.CancelAfter(TimeSpan.FromMinutes(5));
            var query = CefMigrationCompletionResultQuery.Create(expected);
            requireServer();
            timeout.Token.ThrowIfCancellationRequested();
            await pipe.WriteAsync(query.CopyRecord().AsMemory(), timeout.Token).ConfigureAwait(false);
            await pipe.FlushAsync(timeout.Token).ConfigureAwait(false);
            byte[] buffer = new byte[CefMigrationCompletionResultReport.Size + 1];
            int count = await pipe.ReadAsync(buffer.AsMemory(), timeout.Token).ConfigureAwait(false);
            if (count != CefMigrationCompletionResultReport.Size || !pipe.IsMessageComplete) return null;
            var report = query.ParseResponse(buffer.AsSpan(0, count), expected);
            requireServer();
            timeout.Token.ThrowIfCancellationRequested();
            return report;
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return null; }
    }

    internal static NamedPipeClientStream ConnectAdministratorInstalled() =>
        Connect(CefRecoveryMaintenanceTransport.AdministratorPipeName);

    internal static NamedPipeClientStream ConnectCompletionReviewInstalled() =>
        Connect(CefRecoveryMaintenanceTransport.CompletionReviewPipeName);

    internal static NamedPipeClientStream ConnectReviewInstalled() =>
        Connect(CefRecoveryMaintenanceTransport.ReviewPipeName);

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal static NamedPipeClientStream ConnectAdministratorFixture(Guid fixture) =>
        Connect(CefRecoveryMaintenanceTransport.AdministratorFixtureName(fixture));

    internal static NamedPipeClientStream ConnectReviewFixture(Guid fixture) =>
        Connect(CefRecoveryMaintenanceTransport.ReviewFixtureName(fixture));
#endif

    private static NamedPipeClientStream Connect(string name)
    {
        // Exact data access, not GENERIC_WRITE (includes create-instance).
        // OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION.
        var handle = CreateFileW(@"\\.\pipe\" + name, 0x0012019b, 0, IntPtr.Zero, 3, 0x40120000, IntPtr.Zero);
        if (handle.IsInvalid)
        {
            int error = Marshal.GetLastWin32Error();
            handle.Dispose();
            throw new Win32Exception(error);
        }
        try
        {
            var pipe = new NamedPipeClientStream(PipeDirection.InOut, true, true, handle);
            try { pipe.ReadMode = PipeTransmissionMode.Message; return pipe; }
            catch { pipe.Dispose(); throw; }
        }
        catch { handle.Dispose(); throw; }
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal static Task<CefRecoveryMaintenanceClientResult> ExchangeFixtureAsync(NamedPipeClientStream pipe,
        CefRecoveryMaintenanceOperation operation, Action requireServer, CancellationToken cancellation) =>
        ExchangeAsync(pipe, operation, requireServer, cancellation);
#endif

    private static async Task<CefRecoveryMaintenanceClientResult> ExchangeAsync(NamedPipeClientStream pipe,
        CefRecoveryMaintenanceOperation operation, Action requireServer, CancellationToken cancellation)
    {
        bool attempted = false;
        try
        {
            if (!Enum.IsDefined(operation) || pipe.ReadMode != PipeTransmissionMode.Message)
                throw new InvalidDataException("Invalid maintenance exchange.");
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            timeout.CancelAfter(TimeSpan.FromMinutes(5));
            byte[] frame = new byte[CefRecoveryMaintenanceRequest.Size];
            "VEILMNT1"u8.CopyTo(frame);
            frame[8] = (byte)operation;
            requireServer();
            timeout.Token.ThrowIfCancellationRequested();
            attempted = true; // Write can reach the server even if it throws.
            await pipe.WriteAsync(frame.AsMemory(), timeout.Token).ConfigureAwait(false);
            await pipe.FlushAsync(timeout.Token).ConfigureAwait(false);
            byte[] buffer = new byte[CefRecoveryMaintenanceReply.MaximumSize + 1];
            int count = await pipe.ReadAsync(buffer.AsMemory(), timeout.Token).ConfigureAwait(false);
            if (!pipe.IsMessageComplete) throw new InvalidDataException("Incomplete maintenance response.");
            var reply = CefRecoveryMaintenanceReply.Parse(operation, buffer.AsSpan(0, count));
            requireServer();
            return new(reply, attempted);
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            // Missing/invalid response after send is never safe to retry.
            return new(null, attempted);
        }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafePipeHandle CreateFileW(string path, uint access, uint share, IntPtr security,
        uint disposition, uint flags, IntPtr template);
}
