// SPDX-License-Identifier: MPL-2.0
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32;

namespace Veil.VolumeBroker;

internal static partial class CefLibraryAnchorRegistryReader
{
    private const string RecoveryJournalContainer = "VEIL.CefLibraryRecoveryJournals";
    private const string RecoveryJournalValue = "Journal";

    // Explicit fresh enrollment only. Caller must retain the one-shot approval,
    // exact DPAPI root and empty generation namespace throughout this operation.
    // Existing anchor alone is NOT proof of freshness.
    internal static WriteResult EnrollRecoveryJournal(Guid store, ReadOnlySpan<byte> protectedRoot,
        ReadOnlySpan<byte> independentlyExpectedDigest, Func<bool> freshAuthority)
    {
        ArgumentNullException.ThrowIfNull(freshAuthority);
        if (!OperatingSystem.IsWindows() || RuntimeInformation.OSArchitecture != Architecture.X64 ||
            RuntimeInformation.ProcessArchitecture != Architecture.X64)
            throw new PlatformNotSupportedException("Expected native Windows x64.");
        void RequireSystem()
        {
            using var impersonated = WindowsIdentity.GetCurrent(true);
            using var identity = WindowsIdentity.GetCurrent();
            if (impersonated is not null || !identity.IsSystem)
                throw new UnauthorizedAccessException("Journal enrollment requires LocalSystem.");
        }
        RequireSystem();
        try
        {
            using var writer = CefSystemBaselineWriterLock.AcquireLibraryAnchor();
            using var hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            return EnrollJournalCore(hive, RecoveryJournalContainer, Root, store, protectedRoot,
                independentlyExpectedDigest, () =>
                {
                    RequireSystem();
                    bool fresh = freshAuthority();
                    RequireSystem();
                    return fresh;
                }, null, EnrollmentDescriptor, false, false);
        }
        catch (Exception error) when (IsWriteFailure(error)) { return WriteResult.RecoveryRequired; }
    }

    // Negative-only preflight: a missing container is not fresh evidence.
    internal static void RequireUnusedRecoveryJournal()
    {
        using var impersonated = WindowsIdentity.GetCurrent(true);
        using var identity = WindowsIdentity.GetCurrent();
        if (impersonated is not null || !identity.IsSystem)
            throw new UnauthorizedAccessException("Journal preflight requires LocalSystem.");
        using var hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        RequireEmptyJournalCore(hive, RecoveryJournalContainer, null);
    }

    private static void RequireEmptyJournalCore(RegistryKey hive, string name, string? sid)
    {
        using var software = Open(hive, "SOFTWARE");
        RequireOrdinary(software);
        using var root = Open(software, name);
        RequireProtected(root, sid);
        if (root.ValueCount != 0 || root.SubKeyCount != 0)
            throw new UnauthorizedAccessException("Existing journal evidence requires recovery.");
        RequireProtected(root, sid);
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal static void RequireUnusedRecoveryJournalFixture(Guid fixture, string sid)
    {
        if (fixture == Guid.Empty || string.IsNullOrWhiteSpace(sid))
            throw new ArgumentException("Invalid journal fixture.");
        using var hive = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64);
        RequireEmptyJournalCore(hive, "VEIL.CefLibraryJournal.AclFixture." + fixture.ToString("N"), sid);
    }
#endif

    private static WriteResult EnrollJournalCore(RegistryKey hive, string journalRoot, string anchorRoot,
        Guid store, ReadOnlySpan<byte> protectedRoot, ReadOnlySpan<byte> expectedDigest,
        Func<bool> freshAuthority, string? fixtureSid, string descriptor,
        bool interruptAfterCreate, bool interruptAfterWrite)
    {
        try
        {
            if (store == Guid.Empty || protectedRoot.Length is <= 0 or > 16384 ||
                expectedDigest.Length != 32 ||
                !CryptographicOperations.FixedTimeEquals(expectedDigest, SHA256.HashData(protectedRoot)) ||
                !freshAuthority())
                return WriteResult.Refused;
            var genesis = CefLibraryAnchorState.CreateGenesis(store, protectedRoot);
            var clean = CefLibraryRecoveryJournalRecord.CleanGenesis(genesis);
            if (!genesis.Matches(ReadStableCore(hive, anchorRoot, store, protectedRoot, fixtureSid)))
                return WriteResult.RecoveryRequired;

            using var software = Open(hive, "SOFTWARE");
            RequireOrdinary(software);
            int error = RegOpenKeyExW(software.Handle, journalRoot, OpenLink, Read64 | 4, out var handle);
            if (error != 0) { handle?.Dispose(); throw new Win32Exception(error); }
            using var root = RegistryKey.FromHandle(handle, RegistryView.Registry64);
            RequireProtected(root, fixtureSid);
            if (root.ValueCount != 0 || root.SubKeyCount != 0)
                return WriteResult.RecoveryRequired;
            string name = store.ToString("N");
            if (!freshAuthority()) return WriteResult.Refused;
            if (!genesis.Matches(ReadStableCore(hive, anchorRoot, store, protectedRoot, fixtureSid)))
                return WriteResult.RecoveryRequired;
            RequireProtected(root, fixtureSid);
            if (root.ValueCount != 0 || root.SubKeyCount != 0)
                return WriteResult.RecoveryRequired;

            // Native create disposition rejects an existing leaf. Never
            // delete partial evidence even if authorization or flush fails.
            using var leaf = CreateEnrollmentLeaf(root, name, descriptor);
            if (interruptAfterCreate) throw new IOException("Synthetic journal create interruption.");
            RequireProtected(leaf, fixtureSid);
            if (!freshAuthority() ||
                !genesis.Matches(ReadStableCore(hive, anchorRoot, store, protectedRoot, fixtureSid)))
                return WriteResult.RecoveryRequired;
            RequireProtected(root, fixtureSid);
            RequireProtected(leaf, fixtureSid);
            if (root.ValueCount != 0 || !root.GetSubKeyNames().SequenceEqual(new[] { name }, StringComparer.Ordinal) ||
                leaf.ValueCount != 0 || leaf.SubKeyCount != 0)
                return WriteResult.RecoveryRequired;
            leaf.SetValue(RecoveryJournalValue, clean.CopyRecord(), RegistryValueKind.Binary);
            if (interruptAfterWrite) throw new IOException("Synthetic journal write interruption.");
            error = RegFlushKey(leaf.Handle);
            if (error != 0) throw new Win32Exception(error);
            using var freshSoftware = Open(hive, "SOFTWARE");
            RequireOrdinary(freshSoftware);
            using var freshRoot = Open(freshSoftware, journalRoot);
            RequireProtected(freshRoot, fixtureSid);
            if (freshRoot.ValueCount != 0 ||
                !freshRoot.GetSubKeyNames().SequenceEqual(new[] { name }, StringComparer.Ordinal))
                return WriteResult.RecoveryRequired;
            using var observed = Open(freshRoot, name);
            if (!clean.Matches(ReadEnrollmentJournal(observed, fixtureSid)) ||
                !clean.Matches(ReadEnrollmentJournal(leaf, fixtureSid)) ||
                !genesis.Matches(ReadStableCore(hive, anchorRoot, store, protectedRoot, fixtureSid)))
                return WriteResult.RecoveryRequired;
            RequireProtected(root, fixtureSid);
            return WriteResult.FlushedAndObserved;
        }
        catch (Exception error) when (IsWriteFailure(error)) { return WriteResult.RecoveryRequired; }
    }

    private static CefLibraryRecoveryJournalRecord ReadEnrollmentJournal(RegistryKey key, string? sid)
    {
        RequireProtected(key, sid);
        if (key.SubKeyCount != 0 || key.ValueCount != 1 ||
            !key.GetValueNames().SequenceEqual(new[] { RecoveryJournalValue }, StringComparer.Ordinal))
            throw new InvalidDataException("Invalid enrolled journal layout.");
        byte[] bytes = new byte[CefLibraryRecoveryJournalRecord.Size];
        uint size = (uint)bytes.Length;
        int error = RegQueryValueExW(key.Handle, RecoveryJournalValue, IntPtr.Zero, out uint type, bytes, ref size);
        if (error != 0 || type != 3 || size != bytes.Length)
            throw new InvalidDataException("Invalid enrolled journal record.");
        return CefLibraryRecoveryJournalRecord.Parse(bytes);
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal static WriteResult EnrollRecoveryJournalFixture(Guid fixture, string sid, Guid store,
        ReadOnlySpan<byte> protectedRoot, ReadOnlySpan<byte> expectedDigest, Func<bool> freshAuthority,
        bool interruptAfterCreate = false, bool interruptAfterWrite = false)
    {
        if (fixture == Guid.Empty || string.IsNullOrWhiteSpace(sid))
            throw new ArgumentException("Invalid journal fixture.");
        string descriptor = "O:" + sid + "D:P(A;;KA;;;SY)(A;;KA;;;BA)" +
            (sid is SystemSid or AdminSid ? "" : "(A;;KA;;;" + sid + ")");
        using var hive = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64);
        return EnrollJournalCore(hive, "VEIL.CefLibraryJournal.AclFixture." + fixture.ToString("N"),
            "VEIL.CefLibraryAnchor.AclFixture." + fixture.ToString("N"), store, protectedRoot,
            expectedDigest, freshAuthority, sid, descriptor, interruptAfterCreate, interruptAfterWrite);
    }
#endif
}
