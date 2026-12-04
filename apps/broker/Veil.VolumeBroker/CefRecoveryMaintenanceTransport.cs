// SPDX-License-Identifier: MPL-2.0
using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace Veil.VolumeBroker;

// Separate local, single-instance message pipe. The normal registered-user
// pipe ACL and protocol are not reused. No listener is started here.
internal static class CefRecoveryMaintenanceTransport
{
    internal const string PipeName = "VEIL.VolumeBroker.RecoveryMaintenance.v1";
    internal const string ReviewPipeName = "VEIL.VolumeBroker.LibraryMigrationReview.v1";
    internal const string AdministratorPipeName = "VEIL.VolumeBroker.LibraryMigrationAdministrator.v1";
    internal const string CompletionReviewPipeName = "VEIL.VolumeBroker.LibraryMigrationCompletionReview.v1";
    internal const string ResultPipeName = "VEIL.VolumeBroker.LibraryMigrationResult.v1";
    // Administrator data access excludes FILE_CREATE_PIPE_INSTANCE (0x4).
    private const string Descriptor = "D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;0x0012019b;;;BA)";
    private const uint Duplex = 3, First = 0x00080000, Overlapped = 0x40000000;
    private const uint Message = 4, ReadMessage = 2, RejectRemote = 8;

    internal static NamedPipeServerStream CreateInstalled()
    {
        using var impersonated = WindowsIdentity.GetCurrent(true);
        using var identity = WindowsIdentity.GetCurrent();
        string installed = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "VEIL", "Broker", "Veil.VolumeBroker.exe");
        if (!OperatingSystem.IsWindows() || RuntimeInformation.ProcessArchitecture != Architecture.X64 ||
            impersonated is not null || !identity.IsSystem ||
            !string.Equals(Environment.ProcessPath, installed, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("Installed maintenance service identity required.");
        return Create(PipeName, Descriptor);
    }

    // Separate administrator-only endpoint; no normal owner SID grant.
    internal static NamedPipeServerStream CreateReviewInstalled()
    {
        using var impersonated = WindowsIdentity.GetCurrent(true);
        using var identity = WindowsIdentity.GetCurrent();
        string installed = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "VEIL", "Broker", "Veil.VolumeBroker.exe");
        if (!OperatingSystem.IsWindows() || RuntimeInformation.OSArchitecture != Architecture.X64 ||
            RuntimeInformation.ProcessArchitecture != Architecture.X64 || impersonated is not null ||
            !identity.IsSystem || !string.Equals(Environment.ProcessPath, installed, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("Installed review service identity required.");
        return Create(ReviewPipeName, Descriptor);
    }

    // Distinct request endpoint; never reuse the child reviewer endpoint.
    internal static NamedPipeServerStream CreateAdministratorInstalled()
    {
        using var impersonated = WindowsIdentity.GetCurrent(true);
        using var identity = WindowsIdentity.GetCurrent();
        string installed = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "VEIL", "Broker", "Veil.VolumeBroker.exe");
        if (!OperatingSystem.IsWindows() || RuntimeInformation.OSArchitecture != Architecture.X64 ||
            RuntimeInformation.ProcessArchitecture != Architecture.X64 || impersonated is not null ||
            !identity.IsSystem || !string.Equals(Environment.ProcessPath, installed, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("Installed administrator request service identity required.");
        return Create(AdministratorPipeName, Descriptor);
    }

    internal static NamedPipeServerStream CreateCompletionReviewInstalled()
    {
        CefMigrationApprovalLease.RequireService();
        return Create(CompletionReviewPipeName, Descriptor);
    }

    internal static NamedPipeServerStream CreateResultInstalled()
    {
        CefMigrationApprovalLease.RequireService();
        return Create(ResultPipeName, Descriptor);
    }

    internal static async Task<CefMigrationCompletionResultQuery> ReadResultQueryAsync(
        NamedPipeServerStream pipe, CancellationToken cancellation)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        if (!pipe.IsConnected || pipe.ReadMode != PipeTransmissionMode.Message)
            throw new InvalidDataException("Result query requires a connected message pipe.");
        byte[] buffer = new byte[CefMigrationCompletionResultQuery.Size + 1];
        int count = await pipe.ReadAsync(buffer.AsMemory(), timeout.Token).ConfigureAwait(false);
        if (count != CefMigrationCompletionResultQuery.Size || !pipe.IsMessageComplete)
            throw new InvalidDataException("Invalid result query boundary.");
        return CefMigrationCompletionResultQuery.Parse(buffer.AsSpan(0, count));
    }

    internal static async Task WriteResultReportAsync(NamedPipeServerStream pipe,
        CefMigrationCompletionResultReport report, CancellationToken cancellation)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        await pipe.WriteAsync(report.CopyRecord().AsMemory(), timeout.Token).ConfigureAwait(false);
        await pipe.FlushAsync(timeout.Token).ConfigureAwait(false);
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal static string AdministratorFixtureName(Guid fixture) => fixture != Guid.Empty
        ? "VEIL.LibraryMigrationAdministrator.Fixture." + fixture.ToString("N")
        : throw new ArgumentException("Invalid administrator fixture.");

    internal static NamedPipeServerStream CreateAdministratorFixture(Guid fixture)
    {
        using var identity = WindowsIdentity.GetCurrent();
        return Create(AdministratorFixtureName(fixture),
            Descriptor + "(A;;0x0012019b;;;" + identity.User!.Value + ")");
    }

    internal static string ReviewFixtureName(Guid fixture) => fixture != Guid.Empty
        ? "VEIL.LibraryMigrationReview.Fixture." + fixture.ToString("N")
        : throw new ArgumentException("Invalid review fixture.");

    internal static NamedPipeServerStream CreateReviewFixture(Guid fixture)
    {
        using var identity = WindowsIdentity.GetCurrent();
        return Create(ReviewFixtureName(fixture),
            Descriptor + "(A;;0x0012019b;;;" + identity.User!.Value + ")");
    }

    internal static NamedPipeServerStream CreateFixture(Guid fixture)
    {
        if (fixture == Guid.Empty) throw new ArgumentException("Invalid maintenance pipe fixture.");
        using var identity = WindowsIdentity.GetCurrent();
        string sid = identity.User!.Value;
        return Create("VEIL.RecoveryMaintenance.Fixture." + fixture.ToString("N"),
            Descriptor + "(A;;0x0012019b;;;" + sid + ")");
    }
#endif

    private static NamedPipeServerStream Create(string name, string descriptor)
    {
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(descriptor, 1, out var security, IntPtr.Zero))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            var attributes = new SecurityAttributes
            {
                Length = Marshal.SizeOf<SecurityAttributes>(), Descriptor = security
            };
            var handle = CreateNamedPipeW(@"\\.\pipe\" + name, Duplex | First | Overlapped,
                Message | ReadMessage | RejectRemote, 1, 4096, 4096, 0, ref attributes);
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

    internal static async Task<byte[]> ReadRequestAsync(NamedPipeServerStream pipe, CancellationToken cancellation)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        if (pipe.ReadMode != PipeTransmissionMode.Message)
            throw new InvalidDataException("Maintenance requires message mode.");
        byte[] frame = new byte[CefRecoveryMaintenanceRequest.Size + 1];
        int count = await pipe.ReadAsync(frame.AsMemory(), timeout.Token).ConfigureAwait(false);
        if (count != CefRecoveryMaintenanceRequest.Size || !pipe.IsMessageComplete)
            throw new InvalidDataException("Invalid maintenance message boundary.");
        byte[] exact = frame[..count];
        _ = CefRecoveryMaintenanceRequest.Parse(exact);
        return exact;
    }

    internal static async Task WriteReplyAsync(NamedPipeServerStream pipe, CefRecoveryMaintenanceReply reply)
    {
        // An exact receipt remains exact even after cancellation. Delivery
        // failure is not authorization to repeat a finalization.
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        byte[] bytes = reply.CopyRecord();
        await pipe.WriteAsync(bytes.AsMemory(), timeout.Token).ConfigureAwait(false);
        await pipe.FlushAsync(timeout.Token).ConfigureAwait(false);
    }

    // Keep the server object connected while the client verifies the
    // response's origin. A second message is discarded, never dispatched.
    internal static async Task AwaitClientCloseAsync(NamedPipeServerStream pipe, CancellationToken stop)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        byte[] ignored = new byte[1];
        try { _ = await pipe.ReadAsync(ignored.AsMemory(), timeout.Token).ConfigureAwait(false); }
        catch (Exception error) when (error is IOException or OperationCanceledException) { }
    }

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
    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);
}
