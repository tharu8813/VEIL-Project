// SPDX-License-Identifier: MPL-2.0
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32;

namespace Veil.VolumeBroker;

internal static partial class CefLibraryAnchorRegistryReader
{
    // Independently provisioned pin, never taken from the signed approval.
    // Read-only, existing-only; rotation and missing-pin repair are not
    // supported. Caller must retain this lease through the recovery attempt.
    internal sealed class RecoveryReviewerTrustLease : IDisposable
    {
        private const string TrustRoot = "VEIL.CefLibraryRecoveryTrust";
        private const string PinValue = "SpkiSha256";
        private readonly RegistryKey hive, software, root, leaf;
        private readonly string rootName;
        private readonly string? sid;
        private readonly Action identity;
        private readonly Func<bool> current;
        private readonly CefSystemBaselineWriterLock? writer;
        private readonly byte[] pin;
        private readonly int thread = Environment.CurrentManagedThreadId;
        private bool retired, disposed;

        private RecoveryReviewerTrustLease(RegistryKey hive, RegistryKey software, RegistryKey root,
            RegistryKey leaf, string rootName, string? sid, Action identity, Func<bool> current,
            CefSystemBaselineWriterLock? writer, byte[] pin)
        {
            this.hive = hive; this.software = software; this.root = root; this.leaf = leaf;
            this.rootName = rootName; this.sid = sid; this.identity = identity; this.current = current;
            this.writer = writer; this.pin = pin;
        }

        private static void RequireSystem()
        {
            using var impersonated = WindowsIdentity.GetCurrent(true);
            using var user = WindowsIdentity.GetCurrent();
            if (impersonated is not null || !user.IsSystem)
                throw new UnauthorizedAccessException("Reviewer trust requires non-impersonated LocalSystem.");
        }

        internal static RecoveryReviewerTrustLease OpenInstalled(Func<bool> current)
        {
            if (!OperatingSystem.IsWindows() || RuntimeInformation.OSArchitecture != Architecture.X64 ||
                RuntimeInformation.ProcessArchitecture != Architecture.X64)
                throw new PlatformNotSupportedException("Expected native Windows x64.");
            RequireSystem();
            var writer = CefSystemBaselineWriterLock.AcquireLibraryAnchor();
            try { return OpenCore(RegistryHive.LocalMachine, TrustRoot, null, RequireSystem, current, writer); }
            catch { writer.Dispose(); throw; }
        }

        // Separate migration trust namespace; recovery keys do not implicitly
        // authorize migration. No provisioning or fallback to recovery.
        internal static RecoveryReviewerTrustLease OpenMigrationInstalled(Func<bool> current)
        {
            if (!OperatingSystem.IsWindows() || RuntimeInformation.OSArchitecture != Architecture.X64 ||
                RuntimeInformation.ProcessArchitecture != Architecture.X64)
                throw new PlatformNotSupportedException("Expected native Windows x64.");
            RequireSystem();
            var writer = CefSystemBaselineWriterLock.AcquireLibraryAnchor();
            try { return OpenCore(RegistryHive.LocalMachine, "VEIL.CefLibraryMigrationTrust", null, RequireSystem, current, writer); }
            catch { writer.Dispose(); throw; }
        }

        // Recovery decisions are independently provisioned and cannot use
        // either the generic library recovery or ordinary migration trust.
        internal static RecoveryReviewerTrustLease OpenMigrationRecoveryInstalled(Func<bool> current)
        {
            if (!OperatingSystem.IsWindows() || RuntimeInformation.OSArchitecture != Architecture.X64 ||
                RuntimeInformation.ProcessArchitecture != Architecture.X64)
                throw new PlatformNotSupportedException("Expected native Windows x64.");
            RequireSystem();
            var writer = CefSystemBaselineWriterLock.AcquireLibraryAnchor();
            try { return OpenCore(RegistryHive.LocalMachine, "VEIL.CefLibraryMigrationRecoveryTrust", null, RequireSystem, current, writer); }
            catch { writer.Dispose(); throw; }
        }

        // Read the same pre-provisioned migration pin from the independent
        // elevated reviewer. Never grant ordinary owners registry access.
        // This lease is synchronous and must be disposed on its opening thread.
        internal static RecoveryReviewerTrustLease OpenMigrationReviewerInstalled(ClientIdentity owner, Func<bool> current)
        {
            void Identity()
            {
                using var impersonated = WindowsIdentity.GetCurrent(true);
                using var user = WindowsIdentity.GetCurrent();
                if (!OperatingSystem.IsWindows() || RuntimeInformation.OSArchitecture != Architecture.X64 ||
                    RuntimeInformation.ProcessArchitecture != Architecture.X64 || impersonated is not null ||
                    user.IsSystem || !string.Equals(Environment.ProcessPath, CefMigrationReviewPeerLease.InstalledReviewerPath,
                        StringComparison.OrdinalIgnoreCase))
                    throw new UnauthorizedAccessException("Installed migration reviewer required.");
                using var process = System.Diagnostics.Process.GetCurrentProcess();
                var identity = Native.ObserveProcess(process.SafeHandle);
                var token = CefProcessTokenObserver.ObserveRuntimeToken(process.SafeHandle, identity);
                CefRecoveryAdministratorPolicy.Require(new(identity, token.AuthenticationId, token.TokenId, token.ModifiedId,
                    token.Token.IntegrityRid, token.Token.Elevated, token.Token.ElevationType, token.Token.Restricted,
                    token.Token.AppContainer, new WindowsPrincipal(user).IsInRole(WindowsBuiltInRole.Administrator)), owner);
            }
            Identity();
            var writer = CefSystemBaselineWriterLock.AcquireLibraryAnchor();
            try { return OpenCore(RegistryHive.LocalMachine, "VEIL.CefLibraryMigrationTrust", null, Identity, current, writer); }
            catch { writer.Dispose(); throw; }
        }

        // Independent recovery signer must retain its own exact administrator
        // token observation. This does not grant generic migration key access.
        internal static RecoveryReviewerTrustLease OpenMigrationRecoveryReviewerInstalled(ClientIdentity owner,
            CefRecoveryAdministratorObservation expected, Func<bool> current)
        {
            void Identity()
            {
                using var impersonated = WindowsIdentity.GetCurrent(true);
                using var user = WindowsIdentity.GetCurrent();
                if (!OperatingSystem.IsWindows() || RuntimeInformation.OSArchitecture != Architecture.X64 ||
                    RuntimeInformation.ProcessArchitecture != Architecture.X64 || impersonated is not null ||
                    user.IsSystem || !string.Equals(Environment.ProcessPath, CefMigrationReviewPeerLease.InstalledReviewerPath,
                        StringComparison.OrdinalIgnoreCase))
                    throw new UnauthorizedAccessException("Installed migration recovery reviewer required.");
                using var process = System.Diagnostics.Process.GetCurrentProcess();
                CefRecoveryAdministratorPolicy.RequireSame(expected,
                    CefProcessTokenObserver.ObserveReviewAdministratorPrimary(process.SafeHandle, expected.Identity), owner);
            }
            Identity();
            var writer = CefSystemBaselineWriterLock.AcquireLibraryAnchor();
            try { return OpenCore(RegistryHive.LocalMachine, "VEIL.CefLibraryMigrationRecoveryTrust", null, Identity, current, writer); }
            catch { writer.Dispose(); throw; }
        }

#if VEIL_CEF_PROFILE_ACCESS_TEST
        internal static RecoveryReviewerTrustLease OpenFixture(Guid fixture, string sid, Func<bool> current)
        {
            if (fixture == Guid.Empty || string.IsNullOrWhiteSpace(sid)) throw new ArgumentException("Invalid fixture.");
            void Identity()
            {
                using var impersonated = WindowsIdentity.GetCurrent(true);
                using var user = WindowsIdentity.GetCurrent();
                if (impersonated is not null || user.User?.Value != sid)
                    throw new UnauthorizedAccessException("Invalid fixture identity.");
            }
            return OpenCore(RegistryHive.CurrentUser, "VEIL.CefLibraryReviewer.AclFixture." + fixture.ToString("N"),
                sid, Identity, current, null);
        }
#endif

        private static void RequireRoot(RegistryKey root, string? sid)
        {
            RequireProtected(root, sid);
            if (root.ValueCount != 0 || root.SubKeyCount != 1 ||
                !root.GetSubKeyNames().SequenceEqual(new[] { "Reviewer" }, StringComparer.Ordinal))
                throw new InvalidDataException("Unexpected reviewer trust container.");
        }

        private static byte[] ReadPin(RegistryKey leaf, string? sid)
        {
            RequireProtected(leaf, sid);
            if (leaf.SubKeyCount != 0 || leaf.ValueCount != 1 ||
                !leaf.GetValueNames().SequenceEqual(new[] { PinValue }, StringComparer.Ordinal))
                throw new InvalidDataException("Partial or malformed reviewer trust record.");
            byte[] bytes = new byte[32];
            uint size = 32;
            int error = RegQueryValueExW(leaf.Handle, PinValue, IntPtr.Zero, out uint type, bytes, ref size);
            if (error != 0 || type != 3 || size != 32 || bytes.All(b => b == 0))
                throw new InvalidDataException("Invalid reviewer trust pin.");
            RequireProtected(leaf, sid);
            return bytes;
        }

        private static RecoveryReviewerTrustLease OpenCore(RegistryHive hiveKind, string rootName,
            string? sid, Action identity, Func<bool> current, CefSystemBaselineWriterLock? writer)
        {
            ArgumentNullException.ThrowIfNull(current);
            identity();
            if (!current()) throw new UnauthorizedAccessException("Reviewer trust authority unavailable.");
            var hive = RegistryKey.OpenBaseKey(hiveKind, RegistryView.Registry64);
            RegistryKey? software = null, root = null, leaf = null;
            try
            {
                software = Open(hive, "SOFTWARE");
                RequireOrdinary(software);
                root = Open(software, rootName);
                RequireRoot(root, sid);
                leaf = Open(root, "Reviewer");
                var lease = new RecoveryReviewerTrustLease(hive, software, root, leaf, rootName,
                    sid, identity, current, writer, ReadPin(leaf, sid));
                _ = lease.ReadTrustedDigest();
                return lease;
            }
            catch { leaf?.Dispose(); root?.Dispose(); software?.Dispose(); hive.Dispose(); throw; }
        }

        internal byte[] ReadTrustedDigest()
        {
            try
            {
                ObjectDisposedException.ThrowIf(disposed, this);
                if (retired || thread != Environment.CurrentManagedThreadId)
                    throw new UnauthorizedAccessException("Reviewer trust lease retired.");
                identity();
                if (!current()) throw new UnauthorizedAccessException("Reviewer trust authority changed.");
                RequireOrdinary(software);
                RequireRoot(root, sid);
                using var freshSoftware = Open(hive, "SOFTWARE");
                RequireOrdinary(freshSoftware);
                using var freshRoot = Open(freshSoftware, rootName);
                RequireRoot(freshRoot, sid);
                using var freshLeaf = Open(freshRoot, "Reviewer");
                if (!CryptographicOperations.FixedTimeEquals(pin, ReadPin(leaf, sid)) ||
                    !CryptographicOperations.FixedTimeEquals(pin, ReadPin(freshLeaf, sid)) ||
                    !CryptographicOperations.FixedTimeEquals(pin, ReadPin(leaf, sid)))
                    throw new UnauthorizedAccessException("Reviewer trust pin changed.");
                RequireRoot(root, sid);
                RequireRoot(freshRoot, sid);
                if (!current()) throw new UnauthorizedAccessException("Reviewer trust authority changed.");
                identity();
                return pin.ToArray();
            }
            catch { retired = true; throw; }
        }

        public void Dispose()
        {
            if (thread != Environment.CurrentManagedThreadId)
                throw new InvalidOperationException("Reviewer trust lease is thread-bound.");
            if (disposed) return;
            disposed = retired = true;
            try { leaf.Dispose(); }
            finally
            {
                try { root.Dispose(); }
                finally { try { software.Dispose(); } finally { try { hive.Dispose(); } finally { writer?.Dispose(); } } }
            }
        }
    }
}
