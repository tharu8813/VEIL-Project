// SPDX-License-Identifier: MPL-2.0
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32;

namespace Veil.VolumeBroker;

// Disconnected existing-anchor writer. Never creates or resets an anchor.
// The caller must hold the broker's real publication authority and retain
// the durably published generation and bound root. This method authenticates
// the bytes but cannot attest to where they were read from.
internal static partial class CefLibraryAnchorRegistryReader
{
    internal enum WriteResult { Refused, FlushedAndObserved, RecoveryRequired }

    private static void RequireWriterIdentity()
    {
        using var impersonated = WindowsIdentity.GetCurrent(true);
        using var identity = WindowsIdentity.GetCurrent();
        if (impersonated is not null ||
            (!identity.IsSystem && !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)))
            throw new UnauthorizedAccessException("Library anchor writer authority unavailable.");
    }

    internal static WriteResult AdvanceExisting(CefLibraryAnchorState expected,
        ReadOnlySpan<byte> protectedRoot, CefLibraryKeyLease key, ReadOnlySpan<byte> publishedEnvelope,
        Func<bool> current)
    {
        ArgumentNullException.ThrowIfNull(current);
        if (!OperatingSystem.IsWindows() || RuntimeInformation.OSArchitecture != Architecture.X64 ||
            RuntimeInformation.ProcessArchitecture != Architecture.X64)
            throw new PlatformNotSupportedException("Expected native Windows x64.");
        RequireWriterIdentity();
        try
        {
            // Synchronous mutex ownership spans read, authenticate, write,
            // flush and fresh readback. Never hold it across await.
            using var writer = CefSystemBaselineWriterLock.AcquireLibraryAnchor();
            using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            return AdvanceCore(machine, Root, expected, protectedRoot, key, publishedEnvelope, () =>
            {
                RequireWriterIdentity();
                return current();
            }, null, false);
        }
        catch (Exception error) when (IsWriteFailure(error))
        {
            return WriteResult.RecoveryRequired;
        }
    }

    private static bool IsWriteFailure(Exception error) =>
        error is IOException or UnauthorizedAccessException or Win32Exception or
            InvalidDataException or InvalidOperationException or System.Security.SecurityException;

    private static WriteResult AdvanceCore(RegistryKey hive, string rootName, CefLibraryAnchorState expected,
        ReadOnlySpan<byte> protectedRoot, CefLibraryKeyLease key, ReadOnlySpan<byte> publishedEnvelope,
        Func<bool> current, string? fixtureSid, bool interruptAfterWrite)
    {
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentNullException.ThrowIfNull(key);
        try
        {
            if (!current()) return WriteResult.Refused;
            expected.RequireRoot(expected.StoreId, protectedRoot);
            if (!expected.Matches(ReadStableCore(hive, rootName, expected.StoreId, protectedRoot, fixtureSid)))
                return WriteResult.RecoveryRequired;
            var candidate = key.ProposeAnchor(expected, publishedEnvelope);
            using var software = Open(hive, "SOFTWARE");
            RequireOrdinary(software);
            using var root = Open(software, rootName);
            RequireProtected(root, fixtureSid);
            if (root.ValueCount != 0) return WriteResult.RecoveryRequired;
            // Existing leaf only; open link itself with minimal set-value
            // rights in addition to read/READ_CONTROL.
            int error = RegOpenKeyExW(root.Handle, expected.StoreId.ToString("N"), OpenLink, Read64 | 2, out var handle);
            if (error != 0)
            {
                handle?.Dispose();
                throw new Win32Exception(error);
            }
            using var leaf = RegistryKey.FromHandle(handle, RegistryView.Registry64);
            RequireProtected(leaf, fixtureSid);
            if (!current() || key.IsRevoked) return WriteResult.Refused;
            if (!expected.Matches(ReadStableCore(hive, rootName, expected.StoreId, protectedRoot, fixtureSid)))
                return WriteResult.RecoveryRequired;
            RequireProtected(root, fixtureSid);
            RequireProtected(leaf, fixtureSid);
            if (root.ValueCount != 0 || leaf.SubKeyCount != 0 || leaf.ValueCount != 1 ||
                !leaf.GetValueNames().SequenceEqual(new[] { Value }, StringComparer.Ordinal))
                return WriteResult.RecoveryRequired;
            byte[] retained = new byte[CefLibraryAnchorState.Size];
            uint size = (uint)retained.Length;
            error = RegQueryValueExW(leaf.Handle, Value, IntPtr.Zero, out uint type, retained, ref size);
            if (error != 0 || type != 3 || size != retained.Length ||
                !expected.Matches(CefLibraryAnchorState.Parse(retained)))
                return WriteResult.RecoveryRequired;
            if (key.IsRevoked) return WriteResult.Refused;
            // The broker gate must exclude authority revocation and competing
            // cooperative writers until this irreversible operation returns.
            leaf.SetValue(Value, candidate.CopyRecord(), RegistryValueKind.Binary);
            if (interruptAfterWrite) throw new IOException("Synthetic interruption after anchor write.");
            error = RegFlushKey(leaf.Handle);
            if (error != 0) throw new Win32Exception(error);
            var observed = ReadStableCore(hive, rootName, expected.StoreId, protectedRoot, fixtureSid);
            return CefLibraryAnchorTransition.Observe(expected, candidate, observed) ==
                CefLibraryAnchorOutcome.CandidateObserved ? WriteResult.FlushedAndObserved : WriteResult.RecoveryRequired;
        }
        catch (Exception error) when (IsWriteFailure(error))
        {
            // Never roll back, delete, regenerate or silently retry.
            return WriteResult.RecoveryRequired;
        }
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal static WriteResult AdvanceFixture(Guid fixture, string fixtureSid, CefLibraryAnchorState expected,
        ReadOnlySpan<byte> protectedRoot, CefLibraryKeyLease key, ReadOnlySpan<byte> publishedEnvelope,
        Func<bool> current, bool interruptAfterWrite = false)
    {
        if (fixture == Guid.Empty || string.IsNullOrWhiteSpace(fixtureSid))
            throw new ArgumentException("Invalid fixture identity.");
        using var hive = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64);
        return AdvanceCore(hive, "VEIL.CefLibraryAnchor.AclFixture." + fixture.ToString("N"),
            expected, protectedRoot, key, publishedEnvelope, current, fixtureSid, interruptAfterWrite);
    }
#endif

    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern int RegFlushKey(Microsoft.Win32.SafeHandles.SafeRegistryHandle key);
}
