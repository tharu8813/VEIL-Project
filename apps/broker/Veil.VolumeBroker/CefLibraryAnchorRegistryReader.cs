// SPDX-License-Identifier: MPL-2.0
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Veil.VolumeBroker;

// Prospective read-only machine anchor source. No enrollment, deletion,
// IPC, fallback to HKCU or startup authority in this reader. The caller must
// obtain the expected store ID and protected root from trusted registration.
// Administrators/SYSTEM remain trusted; no hardware anti-rollback claim.
internal static partial class CefLibraryAnchorRegistryReader
{
    private const string Root = "VEIL.CefLibraryAnchors";
    private const string Value = "Anchor";
    private const int Read64 = 0x20119, OpenLink = 8;
    private const int FullAccess = 0x000f003f;
    private const string SystemSid = "S-1-5-18", AdminSid = "S-1-5-32-544";

    internal static void RequireDescriptor(byte[] descriptor) =>
        RequireDescriptorCore(descriptor, null);

    private static void RequireDescriptorCore(byte[] descriptor, string? fixtureSid)
    {
        var raw = new RawSecurityDescriptor(descriptor, 0);
        var allowed = new HashSet<string>(StringComparer.Ordinal) { SystemSid, AdminSid };
        if (fixtureSid is not null) allowed.Add(fixtureSid);
        if (raw.Owner is null || !allowed.Contains(raw.Owner.Value) ||
            !raw.ControlFlags.HasFlag(ControlFlags.DiscretionaryAclProtected) ||
            !raw.ControlFlags.HasFlag(ControlFlags.DiscretionaryAclPresent) ||
            raw.DiscretionaryAcl is not { } dacl || dacl.Count != allowed.Count)
            throw new UnauthorizedAccessException("Unexpected library anchor registry owner or DACL.");
        foreach (GenericAce ace in dacl)
        {
            if (ace is not CommonAce common || common.IsCallback ||
                common.AceQualifier != AceQualifier.AccessAllowed || common.AceFlags != AceFlags.None ||
                common.AccessMask != FullAccess || !allowed.Remove(common.SecurityIdentifier.Value))
                throw new UnauthorizedAccessException("Unexpected library anchor registry ACE.");
        }
        if (allowed.Count != 0)
            throw new UnauthorizedAccessException("Incomplete library anchor registry DACL.");
    }

    internal static CefLibraryAnchorState ReadStable(Guid store, ReadOnlySpan<byte> protectedRoot)
    {
        if (!OperatingSystem.IsWindows() || RuntimeInformation.OSArchitecture != Architecture.X64 ||
            RuntimeInformation.ProcessArchitecture != Architecture.X64)
            throw new PlatformNotSupportedException("Expected native Windows x64.");
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        return ReadStableCore(machine, Root, store, protectedRoot, null);
    }

    private static CefLibraryAnchorState ReadStableCore(RegistryKey hive, string rootName, Guid store,
        ReadOnlySpan<byte> protectedRoot, string? fixtureSid)
    {
        if (store == Guid.Empty || protectedRoot.Length is <= 0 or > 16384)
            throw new InvalidDataException("Invalid registered library anchor context.");
        var first = ReadOnce(hive, rootName, store, fixtureSid);
        first.RequireRoot(store, protectedRoot);
        var second = ReadOnce(hive, rootName, store, fixtureSid);
        second.RequireRoot(store, protectedRoot);
        if (!first.Matches(second))
            throw new UnauthorizedAccessException("Library anchor registry state changed.");
        return second;
    }

    private static CefLibraryAnchorState ReadOnce(RegistryKey hive, string rootName, Guid store, string? fixtureSid)
    {
        using var software = Open(hive, "SOFTWARE");
        RequireOrdinary(software);
        using var root = Open(software, rootName);
        RequireProtected(root, fixtureSid);
        if (root.ValueCount != 0)
            throw new InvalidDataException("Unexpected library anchor container values.");
        using var leaf = Open(root, store.ToString("N"));
        RequireProtected(leaf, fixtureSid);
        if (leaf.SubKeyCount != 0 || leaf.ValueCount != 1 ||
            !leaf.GetValueNames().SequenceEqual(new[] { Value }, StringComparer.Ordinal))
            throw new InvalidDataException("Unexpected library anchor leaf layout.");
        byte[] bytes = new byte[CefLibraryAnchorState.Size];
        uint size = (uint)bytes.Length;
        int error = RegQueryValueExW(leaf.Handle, Value, IntPtr.Zero, out uint type, bytes, ref size);
        if (error != 0 || type != 3 || size != bytes.Length)
            throw new InvalidDataException("Invalid library anchor registry record.");
        var result = CefLibraryAnchorState.Parse(bytes);
        RequireProtected(leaf, fixtureSid);
        RequireProtected(root, fixtureSid);
        RequireOrdinary(software);
        return result;
    }

    private static void RequireOrdinary(RegistryKey key)
    {
        if (key.GetValueNames().Any(n => string.Equals(n, "SymbolicLinkValue", StringComparison.OrdinalIgnoreCase)))
            throw new UnauthorizedAccessException("Library anchor registry link refused.");
    }

    private static void RequireProtected(RegistryKey key, string? fixtureSid)
    {
        RequireOrdinary(key);
        RequireDescriptorCore(key.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access)
            .GetSecurityDescriptorBinaryForm(), fixtureSid);
    }

    private static RegistryKey Open(RegistryKey parent, string name)
    {
        int error = RegOpenKeyExW(parent.Handle, name, OpenLink, Read64, out var handle);
        if (error != 0)
        {
            handle?.Dispose();
            throw new Win32Exception(error);
        }
        try { return RegistryKey.FromHandle(handle, RegistryView.Registry64); }
        catch { handle.Dispose(); throw; }
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    // Only the Windows test project can supply the disposable HKCU path
    // and runner SID. No alternate path or SID parameter on product entry.
    internal static CefLibraryAnchorState ReadFixture(Guid fixture, string fixtureSid, Guid store,
        ReadOnlySpan<byte> protectedRoot)
    {
        if (fixture == Guid.Empty || string.IsNullOrWhiteSpace(fixtureSid))
            throw new ArgumentException("Invalid fixture identity.");
        using var hive = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64);
        return ReadStableCore(hive, "VEIL.CefLibraryAnchor.AclFixture." + fixture.ToString("N"),
            store, protectedRoot, fixtureSid);
    }
#endif

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int RegOpenKeyExW(SafeRegistryHandle key, string name, int options,
        int access, out SafeRegistryHandle result);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int RegQueryValueExW(SafeRegistryHandle key, string name, IntPtr reserved,
        out uint type, [Out] byte[] bytes, ref uint size);
}
