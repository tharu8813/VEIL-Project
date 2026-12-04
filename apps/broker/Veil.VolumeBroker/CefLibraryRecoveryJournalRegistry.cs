// SPDX-License-Identifier: MPL-2.0
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32;

namespace Veil.VolumeBroker;

internal static partial class CefLibraryAnchorRegistryReader
{
    // Disconnected existing-only journal adapter. The installed lease owns
    // the SAME machine-wide anchor writer mutex across the entire synchronous
    // operation. No IPC, automatic provisioning, reset or HKCU fallback.
    internal sealed class RecoveryJournalLease : ICefLibraryRecoveryJournalStorage, IDisposable
    {
        private const string JournalRoot = "VEIL.CefLibraryRecoveryJournals";
        private const string JournalValue = "Journal";
        private readonly RegistryKey hive, software, root, leaf;
        private readonly string rootName;
        private readonly Guid store;
        private readonly byte[] protectedRoot;
        private readonly string? fixtureSid;
        private readonly Func<bool> current;
        private readonly Action requireIdentity;
        private readonly Func<CefLibraryAnchorState> readAnchor;
        private readonly CefSystemBaselineWriterLock? writer;
        private readonly int thread = Environment.CurrentManagedThreadId;
        private bool disposed, retired;
        private readonly bool interruptAfterWrite, readOnly;

        private RecoveryJournalLease(RegistryKey hive, RegistryKey software, RegistryKey root,
            RegistryKey leaf, string rootName, Guid store, byte[] protectedRoot, string? fixtureSid,
            Func<bool> current, Action requireIdentity, Func<CefLibraryAnchorState> readAnchor,
            CefSystemBaselineWriterLock? writer, bool interruptAfterWrite, bool readOnly)
        {
            this.hive = hive; this.software = software; this.root = root; this.leaf = leaf;
            this.rootName = rootName; this.store = store; this.protectedRoot = protectedRoot;
            this.fixtureSid = fixtureSid; this.current = current; this.requireIdentity = requireIdentity;
            this.readAnchor = readAnchor; this.writer = writer; this.interruptAfterWrite = interruptAfterWrite; this.readOnly = readOnly;
        }

        private static void RequireSystem()
        {
            using var impersonated = WindowsIdentity.GetCurrent(true);
            using var identity = WindowsIdentity.GetCurrent();
            if (impersonated is not null || !identity.IsSystem)
                throw new UnauthorizedAccessException("Recovery journal requires non-impersonated LocalSystem.");
        }

        internal static RecoveryJournalLease OpenInstalled(Guid store, ReadOnlySpan<byte> protectedRoot,
            Func<bool> current, bool readOnly = false)
        {
            if (!OperatingSystem.IsWindows() || RuntimeInformation.OSArchitecture != Architecture.X64 ||
                RuntimeInformation.ProcessArchitecture != Architecture.X64)
                throw new PlatformNotSupportedException("Expected native Windows x64.");
            RequireSystem();
            byte[] blob = protectedRoot.ToArray();
            var writer = CefSystemBaselineWriterLock.AcquireLibraryAnchor();
            try
            {
                return OpenCore(RegistryHive.LocalMachine, JournalRoot, store, blob, null,
                    current, RequireSystem, () => ReadStable(store, blob), writer, false, readOnly);
            }
            catch { writer.Dispose(); throw; }
        }

#if VEIL_CEF_PROFILE_ACCESS_TEST
        internal static RecoveryJournalLease OpenFixture(Guid fixture, string sid, Guid store,
            ReadOnlySpan<byte> protectedRoot, Func<bool> current, bool interruptAfterWrite = false, bool readOnly = false)
        {
            if (fixture == Guid.Empty || string.IsNullOrWhiteSpace(sid))
                throw new ArgumentException("Invalid journal fixture.");
            void RequireFixtureIdentity()
            {
                using var impersonated = WindowsIdentity.GetCurrent(true);
                using var identity = WindowsIdentity.GetCurrent();
                if (impersonated is not null || identity.User?.Value != sid)
                    throw new UnauthorizedAccessException("Unexpected fixture identity.");
            }
            byte[] blob = protectedRoot.ToArray();
            return OpenCore(RegistryHive.CurrentUser, "VEIL.CefLibraryJournal.AclFixture." + fixture.ToString("N"),
                store, blob, sid, current, RequireFixtureIdentity,
                () => ReadFixture(fixture, sid, store, blob), null, interruptAfterWrite, readOnly);
        }
#endif

        private static RecoveryJournalLease OpenCore(RegistryHive hiveKind, string rootName, Guid store,
            byte[] protectedRoot, string? sid, Func<bool> current, Action requireIdentity,
            Func<CefLibraryAnchorState> readAnchor, CefSystemBaselineWriterLock? writer, bool interruptAfterWrite, bool readOnly)
        {
            ArgumentNullException.ThrowIfNull(current);
            if (store == Guid.Empty || protectedRoot.Length is <= 0 or > 16384)
                throw new InvalidDataException("Invalid journal identity.");
            requireIdentity();
            if (!current()) throw new UnauthorizedAccessException("Journal authority unavailable.");
            var hive = RegistryKey.OpenBaseKey(hiveKind, RegistryView.Registry64);
            RegistryKey? software = null, root = null, leaf = null;
            try
            {
                software = Open(hive, "SOFTWARE");
                RequireOrdinary(software);
                root = Open(software, rootName);
                RequireProtected(root, sid);
                int error = readOnly
                    ? RegOpenKeyExW(root.Handle, store.ToString("N"), OpenLink, Read64, out var handle)
                    : RegOpenKeyExW(root.Handle, store.ToString("N"), OpenLink, Read64 | 2, out handle);
                if (error != 0) { handle?.Dispose(); throw new Win32Exception(error); }
                try { leaf = RegistryKey.FromHandle(handle, RegistryView.Registry64); }
                catch { handle.Dispose(); throw; }
                var lease = new RecoveryJournalLease(hive, software, root, leaf, rootName, store,
                    protectedRoot, sid, current, requireIdentity, readAnchor, writer, interruptAfterWrite, readOnly);
                _ = lease.ReadRecord();
                return lease;
            }
            catch { leaf?.Dispose(); root?.Dispose(); software?.Dispose(); hive.Dispose(); throw; }
        }

        private void RequireThread()
        {
            if (thread != Environment.CurrentManagedThreadId)
                throw new InvalidOperationException("Journal lease is synchronous and thread-bound.");
        }

        private void RequireCurrent()
        {
            RequireThread();
            ObjectDisposedException.ThrowIf(disposed, this);
            if (retired) throw new UnauthorizedAccessException("Journal lease retired.");
            requireIdentity();
            if (!current()) throw new UnauthorizedAccessException("Journal authority changed.");
            RequireOrdinary(software);
            RequireProtected(root, fixtureSid);
            RequireProtected(leaf, fixtureSid);
            if (root.ValueCount != 0) throw new InvalidDataException("Unexpected journal container values.");
        }

        private CefLibraryRecoveryJournalRecord Read(RegistryKey key)
        {
            RequireProtected(key, fixtureSid);
            if (key.SubKeyCount != 0 || key.ValueCount != 1 ||
                !key.GetValueNames().SequenceEqual(new[] { JournalValue }, StringComparer.Ordinal))
                throw new InvalidDataException("Unexpected journal leaf layout.");
            byte[] bytes = new byte[CefLibraryRecoveryJournalRecord.Size];
            uint size = (uint)bytes.Length;
            int error = RegQueryValueExW(key.Handle, JournalValue, IntPtr.Zero, out uint type, bytes, ref size);
            if (error != 0 || type != 3 || size != bytes.Length)
                throw new InvalidDataException("Invalid journal registry value.");
            var record = CefLibraryRecoveryJournalRecord.Parse(bytes);
            record.Anchor.RequireRoot(store, protectedRoot);
            return record;
        }

        public byte[]? ReadRecord()
        {
            try
            {
                RequireCurrent();
                var retained = Read(leaf);
                using var freshSoftware = Open(hive, "SOFTWARE");
                RequireOrdinary(freshSoftware);
                using var freshRoot = Open(freshSoftware, rootName);
                RequireProtected(freshRoot, fixtureSid);
                if (freshRoot.ValueCount != 0) throw new InvalidDataException("Unexpected fresh journal container.");
                using var freshLeaf = Open(freshRoot, store.ToString("N"));
                if (!retained.Matches(Read(freshLeaf)) || !retained.Matches(Read(leaf)))
                    throw new InvalidDataException("Journal changed during observation.");
                RequireCurrent();
                return retained.CopyRecord();
            }
            catch { retired = true; throw; }
        }

        public bool ReplaceFlushed(ReadOnlySpan<byte> expected, ReadOnlySpan<byte> replacement)
        {
            try
            {
                RequireCurrent();
                if (readOnly) throw new UnauthorizedAccessException("Read-only recovery journal.");
                var before = CefLibraryRecoveryJournalRecord.Parse(expected);
                var after = CefLibraryRecoveryJournalRecord.Parse(replacement);
                before.Anchor.RequireRoot(store, protectedRoot);
                after.Anchor.RequireRoot(store, protectedRoot);
                bool valid = !before.Armed ? before.Arm().Matches(after) :
                    !after.Armed && before.Anchor.IsImmediateSuccessor(after.Anchor);
                if (!valid || !after.Anchor.Matches(readAnchor()) ||
                    !expected.SequenceEqual(ReadRecord()))
                { retired = true; return false; }
                RequireCurrent();
                if (!before.Matches(Read(leaf))) { retired = true; return false; }
                leaf.SetValue(JournalValue, after.CopyRecord(), RegistryValueKind.Binary);
                if (interruptAfterWrite) throw new IOException("Synthetic journal interruption.");
                int error = RegFlushKey(leaf.Handle);
                if (error != 0) throw new Win32Exception(error);
                if (!replacement.SequenceEqual(ReadRecord()) || !after.Anchor.Matches(readAnchor()))
                { retired = true; return false; }
                return true;
            }
            catch { retired = true; throw; }
        }

        public void Dispose()
        {
            RequireThread();
            if (disposed) return;
            disposed = true;
            try { leaf.Dispose(); }
            finally
            {
                try { root.Dispose(); }
                finally
                {
                    try { software.Dispose(); }
                    finally { try { hive.Dispose(); } finally { writer?.Dispose(); } }
                }
            }
        }
    }
}
