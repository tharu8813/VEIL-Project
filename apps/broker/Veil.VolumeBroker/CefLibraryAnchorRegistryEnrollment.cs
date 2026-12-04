// SPDX-License-Identifier: MPL-2.0
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Veil.VolumeBroker;

// Explicit create-only enrollment, not startup repair. The trusted caller
// must independently establish a new registered store, retain the exact
// protected root and prove its generation namespace is empty. No caller
// currently supplies that evidence; no installed enrollment entry point.
internal static partial class CefLibraryAnchorRegistryReader
{
    private const string EnrollmentDescriptor = "O:BAG:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)";

    internal static WriteResult EnrollNew(Guid store, ReadOnlySpan<byte> protectedRoot,
        ReadOnlySpan<byte> independentlyExpectedDigest, Func<bool> freshAuthority)
    {
        ArgumentNullException.ThrowIfNull(freshAuthority);
        if (!OperatingSystem.IsWindows() || RuntimeInformation.OSArchitecture != Architecture.X64 ||
            RuntimeInformation.ProcessArchitecture != Architecture.X64)
            throw new PlatformNotSupportedException("Expected native Windows x64.");
        RequireWriterIdentity();
        try
        {
            using var writer = CefSystemBaselineWriterLock.AcquireLibraryAnchor();
            using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            return EnrollCore(machine, Root, store, protectedRoot, independentlyExpectedDigest, () =>
            {
                RequireWriterIdentity();
                bool fresh = freshAuthority();
                RequireWriterIdentity();
                return fresh;
            }, null, EnrollmentDescriptor, false, false, false);
        }
        catch (Exception error) when (IsWriteFailure(error)) { return WriteResult.RecoveryRequired; }
    }

    private static WriteResult EnrollCore(RegistryKey hive, string rootName, Guid store,
        ReadOnlySpan<byte> protectedRoot, ReadOnlySpan<byte> expectedDigest, Func<bool> freshAuthority,
        string? fixtureSid, string descriptor, bool interruptAfterCreate,
        bool interruptAfterWrite, bool interruptAfterFlush)
    {
        try
        {
            if (store == Guid.Empty || protectedRoot.Length is <= 0 or > 16384 ||
                expectedDigest.Length != 32 ||
                !CryptographicOperations.FixedTimeEquals(expectedDigest, SHA256.HashData(protectedRoot)) ||
                !freshAuthority())
                return WriteResult.Refused;
            var genesis = CefLibraryAnchorState.CreateGenesis(store, protectedRoot);
            using var software = Open(hive, "SOFTWARE");
            RequireOrdinary(software);
            // The container must already have been separately provisioned.
            // No creation of the container and no untrusted path input.
            int error = RegOpenKeyExW(software.Handle, rootName, OpenLink, Read64 | 4, out var rootHandle);
            if (error != 0)
            {
                rootHandle?.Dispose();
                throw new Win32Exception(error);
            }
            using var root = RegistryKey.FromHandle(rootHandle, RegistryView.Registry64);
            RequireProtected(root, fixtureSid);
            if (root.ValueCount != 0) return WriteResult.RecoveryRequired;
            string name = store.ToString("N");
            error = RegOpenKeyExW(root.Handle, name, OpenLink, Read64, out var existing);
            existing?.Dispose();
            if (error == 0) return WriteResult.RecoveryRequired;
            if (error != 2) throw new Win32Exception(error);
            if (!freshAuthority()) return WriteResult.Refused;
            RequireProtected(root, fixtureSid);
            // Check native disposition even after the absence check.
            using var leaf = CreateEnrollmentLeaf(root, name, descriptor);
            RequireProtected(leaf, fixtureSid);
            if (leaf.SubKeyCount != 0 || leaf.ValueCount != 0 || root.ValueCount != 0)
                return WriteResult.RecoveryRequired;
            if (interruptAfterCreate) throw new IOException("Synthetic enrollment interruption.");
            // After creation, loss of authority leaves partial enrollment,
            // never removes the key or permits implicit re-enrollment.
            if (!freshAuthority()) return WriteResult.RecoveryRequired;
            RequireProtected(root, fixtureSid);
            RequireProtected(leaf, fixtureSid);
            if (leaf.SubKeyCount != 0 || leaf.ValueCount != 0 || root.ValueCount != 0)
                return WriteResult.RecoveryRequired;
            genesis.RequireRoot(store, protectedRoot);
            leaf.SetValue(Value, genesis.CopyRecord(), RegistryValueKind.Binary);
            if (interruptAfterWrite) throw new IOException("Synthetic enrollment interruption after value write.");
            error = RegFlushKey(leaf.Handle);
            if (error != 0) throw new Win32Exception(error);
            if (interruptAfterFlush) throw new IOException("Synthetic enrollment interruption after flush.");
            return genesis.Matches(ReadStableCore(hive, rootName, store, protectedRoot, fixtureSid))
                ? WriteResult.FlushedAndObserved : WriteResult.RecoveryRequired;
        }
        catch (Exception error) when (IsWriteFailure(error))
        {
            return WriteResult.RecoveryRequired;
        }
    }

    // Presence probe only. An unexpected container or another store is
    // ambiguous, not evidence of absence. Native OPEN_LINK never follows
    // a leaf redirect, and only ERROR_FILE_NOT_FOUND is absence.
    internal static bool EnrollmentAnchorExists(Guid store)
    {
        RequireWriterIdentity();
        using var hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        return EnrollmentAnchorExistsCore(hive, Root, store, null);
    }

    private static bool EnrollmentAnchorExistsCore(RegistryKey hive, string rootName, Guid store, string? fixtureSid)
    {
        if (store == Guid.Empty) throw new InvalidDataException("Invalid enrollment store.");
        using var software = Open(hive, "SOFTWARE");
        RequireOrdinary(software);
        using var root = Open(software, rootName);
        RequireProtected(root, fixtureSid);
        string name = store.ToString("N");
        if (root.ValueCount != 0 || root.GetSubKeyNames().Any(child => child != name))
            throw new InvalidDataException("Unexpected enrollment anchor container.");
        int error = RegOpenKeyExW(root.Handle, name, OpenLink, Read64, out var leaf);
        leaf?.Dispose();
        if (error != 0 && error != 2) throw new Win32Exception(error);
        RequireProtected(root, fixtureSid);
        var names = root.GetSubKeyNames();
        if (root.ValueCount != 0 || (error == 2 ? names.Length != 0 :
            !names.SequenceEqual(new[] { name }, StringComparer.Ordinal)))
            throw new InvalidDataException("Enrollment anchor presence changed.");
        return error == 0;
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal static bool EnrollmentAnchorExistsFixture(Guid fixture, string sid, Guid store)
    {
        using var hive = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64);
        return EnrollmentAnchorExistsCore(hive, "VEIL.CefLibraryAnchor.AclFixture." + fixture.ToString("N"), store, sid);
    }
#endif

    private static RegistryKey CreateEnrollmentLeaf(RegistryKey parent, string name, string descriptor)
    {
        var raw = new RawSecurityDescriptor(descriptor);
        byte[] bytes = new byte[raw.BinaryLength];
        raw.GetBinaryForm(bytes, 0);
        IntPtr pointer = Marshal.AllocHGlobal(bytes.Length);
        try
        {
            Marshal.Copy(bytes, 0, pointer, bytes.Length);
            var attributes = new EnrollmentAttributes { Length = Marshal.SizeOf<EnrollmentAttributes>(), Descriptor = pointer };
            int error = RegCreateKeyExW(parent.Handle, name, 0, IntPtr.Zero, 0, Read64 | 2,
                ref attributes, out var handle, out uint disposition);
            if (error != 0 || disposition != 1)
            {
                handle?.Dispose();
                if (error != 0) throw new Win32Exception(error);
                throw new UnauthorizedAccessException("Existing anchor enrollment refused.");
            }
            try { return RegistryKey.FromHandle(handle, RegistryView.Registry64); }
            catch { handle.Dispose(); throw; }
        }
        finally { Marshal.FreeHGlobal(pointer); }
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal static WriteResult EnrollFixture(Guid fixture, string fixtureSid, Guid store,
        ReadOnlySpan<byte> protectedRoot, ReadOnlySpan<byte> expectedDigest, Func<bool> freshAuthority,
        bool interruptAfterCreate = false, bool interruptAfterWrite = false,
        bool interruptAfterFlush = false)
    {
        if (fixture == Guid.Empty || string.IsNullOrWhiteSpace(fixtureSid))
            throw new ArgumentException("Invalid fixture identity.");
        string descriptor = "O:" + fixtureSid + "D:P(A;;KA;;;SY)(A;;KA;;;BA)" +
            (fixtureSid is SystemSid or AdminSid ? "" : "(A;;KA;;;" + fixtureSid + ")");
        using var hive = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64);
        return EnrollCore(hive, "VEIL.CefLibraryAnchor.AclFixture." + fixture.ToString("N"),
            store, protectedRoot, expectedDigest, freshAuthority, fixtureSid, descriptor, interruptAfterCreate,
            interruptAfterWrite, interruptAfterFlush);
    }
#endif

    [StructLayout(LayoutKind.Sequential)]
    private struct EnrollmentAttributes { public int Length; public IntPtr Descriptor; public int Inherit; }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int RegCreateKeyExW(SafeRegistryHandle parent, string name, int reserved,
        IntPtr keyClass, int options, int access, ref EnrollmentAttributes attributes,
        out SafeRegistryHandle key, out uint disposition);
}
