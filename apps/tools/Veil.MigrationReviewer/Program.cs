// SPDX-License-Identifier: MPL-2.0
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Veil.Shared;
using Veil.VolumeBroker;

namespace Veil.MigrationReviewer;

internal static class Program
{
    // Standalone, explicit invocation. No arguments identifying an owner,
    // paths, key, generation or approval; no service start or elevation.
    [STAThread]
    private static int Main(string[] args)
    {
        if (args is not ["--review-migration"] ||
            !OperatingSystem.IsWindows() || RuntimeInformation.OSArchitecture != Architecture.X64 ||
            RuntimeInformation.ProcessArchitecture != Architecture.X64 ||
            !string.Equals(Environment.ProcessPath, CefMigrationReviewPeerLease.InstalledReviewerPath,
                StringComparison.OrdinalIgnoreCase)) return 2;
        try
        {
            using var impersonated = WindowsIdentity.GetCurrent(true);
            using var identity = WindowsIdentity.GetCurrent();
            if (impersonated is not null || identity.IsSystem ||
                !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator) ||
                !Environment.UserInteractive) return 2;
            using var process = Process.GetCurrentProcess();
            var reviewer = Native.ObserveProcess(process.SafeHandle);
            var token = CefProcessTokenObserver.ObserveRuntimeToken(process.SafeHandle, reviewer);
            if (reviewer.SessionId <= 0 || token.Token.IntegrityRid != 0x3000 ||
                !token.Token.Elevated || token.Token.ElevationType is not (1 or 2) ||
                token.Token.Restricted || token.Token.AppContainer) return 2;

            string path = CefMigrationReviewPeerLease.InstalledReviewerPath;
            string directory = Path.GetDirectoryName(path)!;
            string app = Path.Combine(directory, "Veil.MigrationReviewer.dll");
            string library = Path.Combine(directory, "Veil.VolumeBroker.dll");
            if (!string.Equals(typeof(Program).Assembly.Location, app, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(typeof(CefMigrationReviewClient).Assembly.Location, library, StringComparison.OrdinalIgnoreCase))
                return 2;
            using var exePin = Open(path);
            using var appPin = Open(app);
            using var brokerPin = Open(library);
            using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(2));
            bool Current()
            {
                if (deadline.IsCancellationRequested || Native.ObserveProcess(process.SafeHandle) != reviewer) return false;
                CefRuntimeTokenSnapshot.RequireSame(token, CefProcessTokenObserver.ObserveRuntimeToken(process.SafeHandle, reviewer));
                Require(exePin, path);
                Require(appPin, app);
                Require(brokerPin, library);
                return !deadline.IsCancellationRequested;
            }
            if (!Current()) return 2;
            return new CefMigrationReviewClient().ReceiveInstalledAsync(Current,
                ReviewerDialog.Confirm, deadline.Token).GetAwaiter().GetResult() ? 0 : 2;
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            // No sensitive metadata, exception text, path or key logging.
            return 2;
        }
    }

    private static FileStream Open(string path)
    {
        AdminOnlyFile.RequireProtectedExecutable(path);
        var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        try { Require(file, path); return file; }
        catch { file.Dispose(); throw; }
    }

    private static void Require(FileStream file, string path)
    {
        AdminOnlyFile.RequireProtectedExecutable(path);
        Native.RequireCanonicalSingleLinkImage(file.SafeFileHandle, path);
    }
}
