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
        RequireOffline();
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
        using var cryptography = machine.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography", writable: false);
        if (cryptography?.GetValue("MachineGuid") is not string machineGuid ||
            !Guid.TryParse(machineGuid, out Guid guest) || guest == Guid.Empty)
            throw new UnauthorizedAccessException("VM instance identity unavailable.");
        using var executable = new FileStream(exe, FileMode.Open, FileAccess.Read, FileShare.Read);
        using var image = new FileStream(dll, FileMode.Open, FileAccess.Read, FileShare.Read);
        using var approval = new FileStream(marker, FileMode.Open, FileAccess.Read, FileShare.Read);
        Native.RequireCanonicalSingleLinkImage(executable.SafeFileHandle, exe);
        Native.RequireCanonicalSingleLinkImage(image.SafeFileHandle, dll);
        Native.RequireCanonicalSingleLinkImage(approval.SafeFileHandle, marker);
        if (executable.Length is <= 0 or > 16777216 || image.Length is <= 0 or > 16777216 || approval.Length != 88)
            throw new UnauthorizedAccessException("Invalid VM candidate binding.");
        byte[] expected = new byte[88];
        approval.ReadExactly(expected);
        if (approval.ReadByte() != -1 || !expected.AsSpan(0, 8).SequenceEqual("VEILVMR1"u8) ||
            new Guid(expected.AsSpan(8, 16)) != guest ||
            !CryptographicOperations.FixedTimeEquals(expected.AsSpan(24, 32), SHA256.HashData(executable)) ||
            !CryptographicOperations.FixedTimeEquals(expected.AsSpan(56, 32), SHA256.HashData(image)))
            throw new UnauthorizedAccessException("VM candidate digest or instance mismatch.");
        Native.RequireCanonicalSingleLinkImage(executable.SafeFileHandle, exe);
        Native.RequireCanonicalSingleLinkImage(image.SafeFileHandle, dll);
        Native.RequireCanonicalSingleLinkImage(approval.SafeFileHandle, marker);
        AdminOnlyFile.RequireProtectedExecutable(marker);
        RequireOwnerPublication();
        RequireOffline();
    }

    // A broker-only identity trial is allowed before owner publication.
    // Once any owner publication remnant exists, require the completed
    // binding and exact installed registration/apphost before starting.
    private static void RequireOwnerPublication()
    {
        string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        string data = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "VEIL");
        string stage = Path.Combine(pf, "VEIL.recovery-vm-owner-staging");
        string original = Path.Combine(pf, "VEIL.recovery-vm-original-desktop");
        string journal = Path.Combine(data, "library-recovery-vm-owner-publication");
        bool staged = Exists(stage), retained = Exists(original), recorded = Exists(journal);
        if (!staged && !retained && !recorded) return;
        if (staged || !retained || !recorded)
            throw new UnauthorizedAccessException("Incomplete VM owner publication.");
        string binding = Path.Combine(journal, "03-binding.bin");
        string config = Path.Combine(data, "broker.json");
        string client = Path.Combine(pf, "VEIL", "Desktop", "Veil.Desktop.exe");
        foreach (string path in new[] { binding, config, client })
            AdminOnlyFile.RequireProtectedExecutable(path);
        using var record = new FileStream(binding, FileMode.Open, FileAccess.Read, FileShare.Read);
        using var registration = new FileStream(config, FileMode.Open, FileAccess.Read, FileShare.Read);
        using var apphost = new FileStream(client, FileMode.Open, FileAccess.Read, FileShare.Read);
        Native.RequireCanonicalSingleLinkImage(record.SafeFileHandle, binding);
        Native.RequireCanonicalSingleLinkImage(registration.SafeFileHandle, config);
        Native.RequireCanonicalSingleLinkImage(apphost.SafeFileHandle, client);
        if (record.Length != 72 || registration.Length is <= 0 or > 65536 || apphost.Length is <= 0 or > 67108864)
            throw new UnauthorizedAccessException("Invalid VM owner binding size.");
        byte[] bytes = new byte[72];
        record.ReadExactly(bytes);
        if (record.ReadByte() != -1 || !bytes.AsSpan(0, 8).SequenceEqual("VEILVMO1"u8) ||
            !CryptographicOperations.FixedTimeEquals(bytes.AsSpan(8, 32), SHA256.HashData(registration)) ||
            !CryptographicOperations.FixedTimeEquals(bytes.AsSpan(40, 32), SHA256.HashData(apphost)))
            throw new UnauthorizedAccessException("VM owner binding mismatch.");
        Native.RequireCanonicalSingleLinkImage(record.SafeFileHandle, binding);
        Native.RequireCanonicalSingleLinkImage(registration.SafeFileHandle, config);
        Native.RequireCanonicalSingleLinkImage(apphost.SafeFileHandle, client);
        if (Exists(stage) || !Exists(original) || !Exists(journal))
            throw new UnauthorizedAccessException("VM owner publication changed.");
    }

    private static bool Exists(string path)
    {
        try
        {
            var attributes = File.GetAttributes(path);
            if ((attributes & FileAttributes.ReparsePoint) != 0 ||
                (attributes & FileAttributes.Directory) == 0)
                throw new UnauthorizedAccessException("Unexpected VM publication path.");
            return true;
        }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
    }

    private static void RequireOffline()
    {
        var adapters = NetworkInterface.GetAllNetworkInterfaces();
        if (adapters.Length == 0 || adapters.Any(adapter =>
            adapter.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
            adapter.OperationalStatus is not (OperationalStatus.Down or OperationalStatus.NotPresent)))
            throw new UnauthorizedAccessException("Offline VM network isolation required.");
    }
}
#endif
