// SPDX-License-Identifier: MPL-2.0
using System.ComponentModel;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using Veil.Shared;

namespace Veil.VolumeBroker;

// Dormant dedicated local endpoint. Never reuse the command or recovery
// maintenance pipe. Only the registered SID receives exact data access;
// FILE_CREATE_PIPE_INSTANCE (0x4) is deliberately absent.
internal static class CefMigrationLocalEndpoint
{
    internal const string PipeName = "VEIL.VolumeBroker.LibraryMigration.v1";
    internal const string BaselinePipeName = "VEIL.VolumeBroker.LibraryMigrationRead.v1";
    internal const string ProposalPipeName = "VEIL.VolumeBroker.LibraryMigrationProposal.v1";
    private const uint DataAccess = 0x0012019b;

#if !VEIL_CEF_MIGRATION_CLIENT
    internal static NamedPipeServerStream CreateInstalled(string registeredSid)
    {
        using var impersonated = WindowsIdentity.GetCurrent(true);
        using var identity = WindowsIdentity.GetCurrent();
        string installed = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "VEIL", "Broker", "Veil.VolumeBroker.exe");
        if (!OperatingSystem.IsWindows() || RuntimeInformation.ProcessArchitecture != Architecture.X64 ||
            impersonated is not null || !identity.IsSystem ||
            !string.Equals(Environment.ProcessPath, installed, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("Installed migration service identity required.");
        return Create(PipeName, registeredSid);
    }

    internal static NamedPipeServerStream CreateProposalInstalled(string registeredSid)
    {
        using var impersonated = WindowsIdentity.GetCurrent(true);
        using var identity = WindowsIdentity.GetCurrent();
        string installed = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "VEIL", "Broker", "Veil.VolumeBroker.exe");
        if (!OperatingSystem.IsWindows() || RuntimeInformation.ProcessArchitecture != Architecture.X64 ||
            impersonated is not null || !identity.IsSystem ||
            !string.Equals(Environment.ProcessPath, installed, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("Installed proposal service identity required.");
        return Create(ProposalPipeName, registeredSid);
    }

    internal static NamedPipeServerStream CreateBaselineInstalled(string registeredSid)
    {
        using var impersonated = WindowsIdentity.GetCurrent(true);
        using var identity = WindowsIdentity.GetCurrent();
        string installed = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "VEIL", "Broker", "Veil.VolumeBroker.exe");
        if (!OperatingSystem.IsWindows() || RuntimeInformation.ProcessArchitecture != Architecture.X64 ||
            impersonated is not null || !identity.IsSystem ||
            !string.Equals(Environment.ProcessPath, installed, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("Installed baseline service identity required.");
        return Create(BaselinePipeName, registeredSid);
    }

    private static NamedPipeServerStream Create(string name, string sid)
    {
        string descriptor = "D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;0x0012019b;;;" +
            new SecurityIdentifier(sid).Value + ")";
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(descriptor, 1, out var security, IntPtr.Zero))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            var attributes = new SecurityAttributes { Length = Marshal.SizeOf<SecurityAttributes>(), Descriptor = security };
            // Duplex | first instance | overlapped, message/read-message |
            // reject remote clients, exactly one instance.
            var handle = CreateNamedPipeW(@"\\.\pipe\" + name, 0x40080003, 0xE, 1, 65536, 65536, 0, ref attributes);
            if (handle.IsInvalid)
            {
                int error = Marshal.GetLastWin32Error();
                handle.Dispose();
                throw new Win32Exception(error);
            }
            try { return new NamedPipeServerStream(PipeDirection.InOut, true, false, handle); }
            catch { handle.Dispose(); throw; }
        }
        finally { LocalFree(security); }
    }

#endif

    private static NamedPipeClientStream Connect(string name)
    {
        // Exact data rights; overlapped and SECURITY_SQOS_PRESENT |
        // SECURITY_IMPERSONATION. One open, no retry or remote fallback.
        var handle = CreateFileW(@"\\.\pipe\" + name, DataAccess, 0, IntPtr.Zero, 3, 0x40120000, IntPtr.Zero);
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

    // Reuse the retained SCM/service process/image verification in both
    // assemblies. The desktop compilation excludes server creation.
    internal static async Task<CefMigrationExchangeResult> SendInstalledAsync(CefMigrationWireRequest request,
        ReadOnlyMemory<byte> payload, CancellationToken cancellation, Func<bool>? beforeSend = null)
    {
        CefMigrationExchangeResult? observed = null;
        bool entered = false;
        try
        {
            using var impersonated = WindowsIdentity.GetCurrent(true);
            using var identity = WindowsIdentity.GetCurrent();
            if (impersonated is not null || identity.IsSystem ||
                !OperatingSystem.IsWindows() || RuntimeInformation.ProcessArchitecture != Architecture.X64)
                throw new UnauthorizedAccessException("Interactive migration client required.");
            cancellation.ThrowIfCancellationRequested();
            using var pipe = Connect(PipeName);
            using var server = CefRecoveryMaintenanceServerLease.Open(pipe);
            entered = true;
            observed = await new CefMigrationMessageExchange().SendAsync(CefMigrationPipeChannel.Open(pipe),
                request, payload, () => { server.RequireCurrent(); return true; }, cancellation, beforeSend).ConfigureAwait(false);
            return observed;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidOperationException or
            ArgumentException or OperationCanceledException or Win32Exception or System.Security.SecurityException or
            System.Security.Cryptography.CryptographicException)
        {
            if (observed is not null) return observed; // preserve exact authenticated receipt through cleanup
            return new(null, entered);
        }
    }

    // Dormant client: no staging receipt is a commit receipt.
    internal static async Task<CefMigrationProposalExchangeResult> SendProposalInstalledAsync(CefMigrationWireRequest request,
        ReadOnlyMemory<byte> payload, CancellationToken cancellation, Func<bool>? beforeSend = null)
    {
        CefMigrationProposalExchangeResult? observed = null;
        bool entered = false;
        try
        {
            using var impersonated = WindowsIdentity.GetCurrent(true);
            using var identity = WindowsIdentity.GetCurrent();
            if (impersonated is not null || identity.IsSystem ||
                !OperatingSystem.IsWindows() || RuntimeInformation.ProcessArchitecture != Architecture.X64)
                throw new UnauthorizedAccessException("Interactive proposal client required.");
            cancellation.ThrowIfCancellationRequested();
            using var pipe = Connect(ProposalPipeName);
            using var server = CefRecoveryMaintenanceServerLease.Open(pipe);
            entered = true;
            observed = await new CefMigrationMessageExchange().SendProposalAsync(CefMigrationPipeChannel.Open(pipe),
                request, payload, () => { server.RequireCurrent(); return true; }, cancellation, beforeSend).ConfigureAwait(false);
            return observed;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidOperationException or
            ArgumentException or OperationCanceledException or Win32Exception or System.Security.SecurityException or
            System.Security.Cryptography.CryptographicException)
        { return observed ?? new(null, entered); }
    }

    // Caller must retain its independent, thread-safe desktop unlock session.
    internal static async Task<Veil.Desktop.CefMigrationBaseline?> ReadBaselineInstalledAsync(
        Func<bool> ownerCurrent, CancellationToken cancellation)
    {
        try
        {
            using var impersonated = WindowsIdentity.GetCurrent(true);
            using var identity = WindowsIdentity.GetCurrent();
            if (impersonated is not null || identity.IsSystem ||
                !OperatingSystem.IsWindows() || RuntimeInformation.ProcessArchitecture != Architecture.X64 ||
                !ownerCurrent()) return null;
            cancellation.ThrowIfCancellationRequested();
            using var pipe = Connect(BaselinePipeName);
            using var server = CefRecoveryMaintenanceServerLease.Open(pipe);
            bool Current()
            {
                if (!ownerCurrent()) return false;
                server.RequireCurrent();
                return ownerCurrent();
            }
            var baseline = await new Veil.Desktop.CefMigrationBaselineExchange().RequestAsync(
                CefMigrationPipeChannel.Open(pipe), Current, cancellation).ConfigureAwait(false);
            return !cancellation.IsCancellationRequested && Current() ? baseline : null;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidOperationException or
            ArgumentException or OperationCanceledException or Win32Exception or System.Security.SecurityException or
            System.Security.Cryptography.CryptographicException)
        { return null; }
    }

#if !VEIL_CEF_MIGRATION_CLIENT
    // Keep the connected server object alive while the client authenticates
    // the reply. Discard a second message, never dispatch it.
    internal static async Task AwaitClientCloseAsync(NamedPipeServerStream pipe, CancellationToken stop)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        byte[] ignored = new byte[1];
        try { _ = await pipe.ReadAsync(ignored.AsMemory(), timeout.Token).ConfigureAwait(false); }
        catch (Exception error) when (error is IOException or OperationCanceledException) { }
        finally { ignored[0] = 0; }
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    private static string FixtureName(Guid fixture) => fixture != Guid.Empty
        ? "VEIL.LibraryMigration.Fixture." + fixture.ToString("N")
        : throw new ArgumentException("Invalid migration fixture.");
    internal static NamedPipeServerStream CreateFixture(Guid fixture, string sid) => Create(FixtureName(fixture), sid);
    internal static NamedPipeClientStream ConnectFixture(Guid fixture) => Connect(FixtureName(fixture));
    internal static NamedPipeServerStream CreateBaselineFixture(Guid fixture, string sid) =>
        Create(FixtureName(fixture) + ".Read", sid);
    internal static NamedPipeClientStream ConnectBaselineFixture(Guid fixture) =>
        Connect(FixtureName(fixture) + ".Read");
#endif

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        internal int Length;
        internal IntPtr Descriptor;
        internal int Inherit;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string descriptor,
        uint revision, out IntPtr security, IntPtr size);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafePipeHandle CreateNamedPipeW(string name, uint access, uint mode,
        uint instances, uint output, uint input, uint timeout, ref SecurityAttributes security);
#endif

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafePipeHandle CreateFileW(string path, uint access, uint share, IntPtr security,
        uint disposition, uint flags, IntPtr template);
#if !VEIL_CEF_MIGRATION_CLIENT
    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);
#endif
}
