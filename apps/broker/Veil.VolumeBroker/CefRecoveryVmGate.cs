// SPDX-License-Identifier: MPL-2.0
#if VEIL_CEF_RECOVERY_VM
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32;
using Veil.Shared;

namespace Veil.VolumeBroker;

// Lab containment, not administrator or recovery authorization. No
// production build contains this class. A VM candidate may still fail closed.
internal static class CefRecoveryVmGate
{
    private static int retired;
    internal const string MarkerName = "cef-recovery-vm-validation.sha256";

    internal static bool Current()
    {
        if (Volatile.Read(ref retired) != 0) return false;
        try
        {
            RequireEnvironment();
            using var impersonated = WindowsIdentity.GetCurrent(true);
            using var identity = WindowsIdentity.GetCurrent();
            if (impersonated is not null || !identity.IsSystem)
                throw new UnauthorizedAccessException("VM listener requires LocalSystem.");
            return Volatile.Read(ref retired) == 0;
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            Interlocked.Exchange(ref retired, 1);
            return false;
        }
    }

    internal static void RequireEnvironment()
    {
        if (!OperatingSystem.IsWindows() || RuntimeInformation.ProcessArchitecture != Architecture.X64)
            throw new UnauthorizedAccessException("Native Windows VM required.");
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var bios = machine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\BIOS", writable: false);
        if (bios?.GetValue("SystemProductName") is not string model || model != "VirtualBox")
            throw new UnauthorizedAccessException("VirtualBox guest required.");
        // Stricter than merely having no default route: disable every
        // non-loopback adapter, including host-only and virtual adapters.
        var adapters = NetworkInterface.GetAllNetworkInterfaces();
        if (adapters.Length == 0 || adapters.Any(adapter =>
            adapter.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
            adapter.OperationalStatus is not (OperationalStatus.Down or OperationalStatus.NotPresent)))
            throw new UnauthorizedAccessException("Offline VM network isolation required.");
        string directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "VEIL", "Broker");
        string exe = Path.Combine(directory, "Veil.VolumeBroker.exe");
        string dll = Path.Combine(directory, "Veil.VolumeBroker.dll");
        if (!string.Equals(Environment.ProcessPath, exe, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(typeof(CefRecoveryVmGate).Assembly.Location, dll, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("Fixed installed VM candidate required.");
        string marker = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "VEIL", MarkerName);
        AdminOnlyFile.RequireProtectedExecutable(exe);
        AdminOnlyFile.RequireProtectedExecutable(dll);
        AdminOnlyFile.RequireProtectedExecutable(marker);
        using var image = new FileStream(dll, FileMode.Open, FileAccess.Read, FileShare.Read);
        using var approval = new FileStream(marker, FileMode.Open, FileAccess.Read, FileShare.Read);
        Native.RequireCanonicalSingleLinkImage(image.SafeFileHandle, dll);
        Native.RequireCanonicalSingleLinkImage(approval.SafeFileHandle, marker);
        if (image.Length is <= 0 or > 16777216 || approval.Length != 32)
            throw new UnauthorizedAccessException("Invalid VM candidate binding.");
        byte[] expected = new byte[32];
        approval.ReadExactly(expected);
        if (approval.ReadByte() != -1 || !CryptographicOperations.FixedTimeEquals(expected, SHA256.HashData(image)))
            throw new UnauthorizedAccessException("VM candidate digest mismatch.");
        Native.RequireCanonicalSingleLinkImage(image.SafeFileHandle, dll);
        Native.RequireCanonicalSingleLinkImage(approval.SafeFileHandle, marker);
        AdminOnlyFile.RequireProtectedExecutable(marker);
        if (adapters.Any(adapter => adapter.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
            adapter.OperationalStatus is not (OperationalStatus.Down or OperationalStatus.NotPresent)))
            throw new UnauthorizedAccessException("VM network isolation changed.");
    }
}
#endif
