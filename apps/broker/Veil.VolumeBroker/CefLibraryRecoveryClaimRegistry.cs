// SPDX-License-Identifier: MPL-2.0
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32;

namespace Veil.VolumeBroker;

internal static partial class CefLibraryAnchorRegistryReader
{
    // Dormant adapter: installer must separately provision this protected
    // container; neither opening nor claiming may create or reset it.
    internal sealed class RecoveryClaimLease : ICefLibraryRecoveryClaimStorage, IDisposable
    {
        private const string ClaimRoot = "VEIL.CefLibraryRecoveryClaims";
        private const string ClaimValue = "Claim";
        private readonly RegistryKey hive, software, root;
        private readonly string rootName, slot, descriptor;
        private readonly string? sid;
        private readonly Action identity;
        private readonly Func<bool> current;
        private readonly CefSystemBaselineWriterLock? writer;
        private readonly int thread = Environment.CurrentManagedThreadId;
        private readonly bool interruptAfterCreate, interruptAfterWrite;
        private RegistryKey? created;
        private bool disposed, retired, attempted;

        private RecoveryClaimLease(RegistryKey hive, RegistryKey software, RegistryKey root,
            string rootName, string slot, string descriptor, string? sid, Action identity,
            Func<bool> current, CefSystemBaselineWriterLock? writer, bool interruptAfterCreate, bool interruptAfterWrite)
        {
            this.hive = hive; this.software = software; this.root = root;
            this.rootName = rootName; this.slot = slot; this.descriptor = descriptor; this.sid = sid;
            this.identity = identity; this.current = current; this.writer = writer;
            this.interruptAfterCreate = interruptAfterCreate; this.interruptAfterWrite = interruptAfterWrite;
        }

        private static void RequireSystem()
        {
            using var impersonated = WindowsIdentity.GetCurrent(true);
            using var user = WindowsIdentity.GetCurrent();
            if (impersonated is not null || !user.IsSystem)
                throw new UnauthorizedAccessException("Recovery claim requires non-impersonated LocalSystem.");
        }

        internal static RecoveryClaimLease OpenInstalled(CefLibraryRecoveryEvidence evidence, Func<bool> current)
        {
            if (!OperatingSystem.IsWindows() || RuntimeInformation.OSArchitecture != Architecture.X64 ||
                RuntimeInformation.ProcessArchitecture != Architecture.X64)
                throw new PlatformNotSupportedException("Expected native Windows x64.");
            RequireSystem();
            var writer = CefSystemBaselineWriterLock.AcquireLibraryAnchor();
            try
            {
                return OpenCore(RegistryHive.LocalMachine, ClaimRoot, evidence, EnrollmentDescriptor,
                    null, RequireSystem, current, writer, false, false);
            }
            catch { writer.Dispose(); throw; }
        }

#if VEIL_CEF_PROFILE_ACCESS_TEST
        internal static RecoveryClaimLease OpenFixture(Guid fixture, string sid, CefLibraryRecoveryEvidence evidence,
            Func<bool> current, bool interruptAfterCreate = false, bool interruptAfterWrite = false)
        {
            if (fixture == Guid.Empty || string.IsNullOrWhiteSpace(sid)) throw new ArgumentException("Invalid fixture.");
            void Identity()
            {
                using var impersonated = WindowsIdentity.GetCurrent(true);
                using var user = WindowsIdentity.GetCurrent();
                if (impersonated is not null || user.User?.Value != sid)
                    throw new UnauthorizedAccessException("Invalid fixture identity.");
            }
            string descriptor = "O:" + sid + "D:P(A;;KA;;;SY)(A;;KA;;;BA)" +
                (sid is SystemSid or AdminSid ? "" : "(A;;KA;;;" + sid + ")");
            return OpenCore(RegistryHive.CurrentUser, "VEIL.CefLibraryClaim.AclFixture." + fixture.ToString("N"),
                evidence, descriptor, sid, Identity, current, null, interruptAfterCreate, interruptAfterWrite);
        }
#endif

        private static RecoveryClaimLease OpenCore(RegistryHive hiveKind, string rootName, CefLibraryRecoveryEvidence evidence,
            string descriptor, string? sid, Action identity, Func<bool> current,
            CefSystemBaselineWriterLock? writer, bool interruptAfterCreate, bool interruptAfterWrite)
        {
            ArgumentNullException.ThrowIfNull(current);
            string slot = CefLibraryRecoveryClaimRecord.Slot(evidence);
            identity();
            if (!current()) throw new UnauthorizedAccessException("Recovery claim authority unavailable.");
            var hive = RegistryKey.OpenBaseKey(hiveKind, RegistryView.Registry64);
            RegistryKey? software = null, root = null;
            try
            {
                software = Open(hive, "SOFTWARE");
                RequireOrdinary(software);
                int error = RegOpenKeyExW(software.Handle, rootName, OpenLink, Read64 | 4, out var handle);
                if (error != 0) { handle?.Dispose(); throw new Win32Exception(error); }
                try { root = RegistryKey.FromHandle(handle, RegistryView.Registry64); }
                catch { handle.Dispose(); throw; }
                var lease = new RecoveryClaimLease(hive, software, root, rootName, slot, descriptor, sid,
                    identity, current, writer, interruptAfterCreate, interruptAfterWrite);
                lease.RequireCurrent(slot);
                return lease;
            }
            catch { root?.Dispose(); software?.Dispose(); hive.Dispose(); throw; }
        }

        private void RequireCurrent(string name)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (thread != Environment.CurrentManagedThreadId || retired || name != slot)
                throw new UnauthorizedAccessException("Recovery claim custody unavailable.");
            identity();
            if (!current()) throw new UnauthorizedAccessException("Recovery claim authority changed.");
            identity();
            RequireOrdinary(software);
            RequireProtected(root, sid);
            if (root.ValueCount != 0) throw new InvalidDataException("Invalid recovery claim container.");
        }

        private bool Present(RegistryKey parent)
        {
            RequireProtected(parent, sid);
            if (parent.ValueCount != 0) throw new InvalidDataException("Unexpected claim container values.");
            int error = RegOpenKeyExW(parent.Handle, slot, OpenLink, Read64, out var handle);
            handle?.Dispose();
            if (error != 0 && error != 2) throw new Win32Exception(error);
            return error == 0;
        }

        public bool Exists(string name)
        {
            try
            {
                RequireCurrent(name);
                bool retained = Present(root);
                using var freshSoftware = Open(hive, "SOFTWARE");
                RequireOrdinary(freshSoftware);
                using var freshRoot = Open(freshSoftware, rootName);
                if (retained != Present(freshRoot) || retained != Present(root))
                    throw new InvalidDataException("Recovery claim presence changed.");
                RequireCurrent(name);
                return retained;
            }
            catch { retired = true; throw; }
        }

        private void RequireBinding(ReadOnlySpan<byte> bytes)
        {
            if (bytes.Length != CefLibraryRecoveryClaimRecord.Size || !bytes[..8].SequenceEqual("VEILRCU1"u8) ||
                new Guid(bytes.Slice(8, 16)).ToString("N") + "-" + Convert.ToHexString(bytes.Slice(24, 32)).ToLowerInvariant() != slot)
                throw new InvalidDataException("Recovery claim slot mismatch.");
        }

        private byte[] Read(RegistryKey leaf)
        {
            RequireProtected(leaf, sid);
            if (leaf.SubKeyCount != 0 || leaf.ValueCount != 1 ||
                !leaf.GetValueNames().SequenceEqual(new[] { ClaimValue }, StringComparer.Ordinal))
                throw new InvalidDataException("Partial or malformed recovery claim.");
            byte[] bytes = new byte[CefLibraryRecoveryClaimRecord.Size];
            uint size = (uint)bytes.Length;
            int error = RegQueryValueExW(leaf.Handle, ClaimValue, IntPtr.Zero, out uint type, bytes, ref size);
            if (error != 0 || type != 3 || size != bytes.Length) throw new InvalidDataException("Invalid recovery claim record.");
            RequireBinding(bytes);
            RequireProtected(leaf, sid);
            return bytes;
        }

        public byte[]? ReadRecord(string name)
        {
            try
            {
                RequireCurrent(name);
                if (!Exists(name)) return null;
                using var retained = Open(root, slot);
                using var freshSoftware = Open(hive, "SOFTWARE");
                RequireOrdinary(freshSoftware);
                using var freshRoot = Open(freshSoftware, rootName);
                RequireProtected(freshRoot, sid);
                if (freshRoot.ValueCount != 0) throw new InvalidDataException("Unexpected fresh claim container.");
                using var observed = Open(freshRoot, slot);
                byte[] bytes = Read(retained);
                if (!bytes.AsSpan().SequenceEqual(Read(observed)) ||
                    !bytes.AsSpan().SequenceEqual(Read(retained)) ||
                    (created is not null && !bytes.AsSpan().SequenceEqual(Read(created))))
                    throw new InvalidDataException("Recovery claim changed.");
                RequireCurrent(name);
                return bytes;
            }
            catch { retired = true; throw; }
        }

        public bool CreateNewFlushed(string name, ReadOnlySpan<byte> claim)
        {
            try
            {
                RequireCurrent(name);
                RequireBinding(claim);
                if (attempted || Exists(name)) return false;
                attempted = true;
                RequireCurrent(name);
                created = CreateEnrollmentLeaf(root, slot, descriptor);
                if (interruptAfterCreate) throw new IOException("Synthetic claim create interruption.");
                RequireCurrent(name);
                RequireProtected(created, sid);
                if (created.ValueCount != 0 || created.SubKeyCount != 0)
                    throw new InvalidDataException("Nonempty new recovery claim.");
                created.SetValue(ClaimValue, claim.ToArray(), RegistryValueKind.Binary);
                if (interruptAfterWrite) throw new IOException("Synthetic claim write interruption.");
                int error = RegFlushKey(created.Handle);
                if (error != 0) throw new Win32Exception(error);
                // Flush parent as well to retain the create-only tombstone.
                error = RegFlushKey(root.Handle);
                if (error != 0) throw new Win32Exception(error);
                return claim.SequenceEqual(ReadRecord(name));
            }
            catch { retired = true; throw; }
        }

        public void Dispose()
        {
            if (thread != Environment.CurrentManagedThreadId)
                throw new InvalidOperationException("Recovery claim lease is thread-bound.");
            if (disposed) return;
            disposed = retired = true;
            try { created?.Dispose(); }
            finally
            {
                try { root.Dispose(); }
                finally { try { software.Dispose(); } finally { try { hive.Dispose(); } finally { writer?.Dispose(); } } }
            }
        }
    }
}
