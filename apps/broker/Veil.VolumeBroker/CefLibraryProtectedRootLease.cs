// SPDX-License-Identifier: MPL-2.0
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Veil.VolumeBroker;

// Existing root only. No provisioning, plaintext fallback or installed
// writer. Store identity must come from independently trusted registration.
internal sealed partial class CefLibraryProtectedRootLease : IDisposable
{
    private const string SystemSid = "S-1-5-18", AdminSid = "S-1-5-32-544";
    private const int FullAccess = 0x1f01ff, MaximumBlobBytes = 16384;
    private readonly List<(string Path, SafeFileHandle Handle, bool Strict)> directories;
    private readonly string filePath;
    private readonly FileStream file;
    private readonly SecurityIdentifier? fixtureSid;
    private readonly Func<bool> current;
    private readonly Action requireIdentity;
    private readonly Func<byte[], CefLibraryAnchorState> readAnchor;
    private readonly Guid store;
    private byte[] blob = [];
    private CefLibraryKeyLease? key;
    private bool retired, disposed;

    private CefLibraryProtectedRootLease(List<(string Path, SafeFileHandle Handle, bool Strict)> directories,
        string filePath, FileStream file, SecurityIdentifier? fixtureSid, Func<bool> current,
        Action requireIdentity, Func<byte[], CefLibraryAnchorState> readAnchor, Guid store)
    {
        this.directories = directories;
        this.filePath = filePath;
        this.file = file;
        this.fixtureSid = fixtureSid;
        this.current = current;
        this.requireIdentity = requireIdentity;
        this.readAnchor = readAnchor;
        this.store = store;
    }

    private static void RequireServiceIdentity()
    {
        using var impersonated = WindowsIdentity.GetCurrent(true);
        using var identity = WindowsIdentity.GetCurrent();
        string expected = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "VEIL", "Broker", "Veil.VolumeBroker.exe");
        if (impersonated is not null || !identity.IsSystem ||
            !string.Equals(Environment.ProcessPath, expected, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("Installed library root service identity unavailable.");
    }

    internal static CefLibraryProtectedRootLease OpenInstalled(Guid store, Func<bool> current)
    {
        RequireServiceIdentity();
        string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "VEIL", "library-roots", store.ToString("N"));
        return OpenCore(root, store, current, RequireServiceIdentity, null,
            bytes => CefLibraryAnchorRegistryReader.ReadStable(store, bytes), strictParent: true);
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal static CefLibraryProtectedRootLease OpenFixture(string root, Guid store,
        SecurityIdentifier sid, Func<bool> current, Func<byte[], CefLibraryAnchorState> readAnchor)
    {
        void RequireFixtureIdentity()
        {
            using var impersonated = WindowsIdentity.GetCurrent(true);
            using var identity = WindowsIdentity.GetCurrent();
            if (impersonated is not null || !sid.Equals(identity.User))
                throw new UnauthorizedAccessException("Fixture root identity unavailable.");
        }
        return OpenCore(root, store, current, RequireFixtureIdentity, sid, readAnchor, strictParent: false);
    }
#endif

    private static CefLibraryProtectedRootLease OpenCore(string root, Guid store, Func<bool> current,
        Action requireIdentity, SecurityIdentifier? fixtureSid, Func<byte[], CefLibraryAnchorState> readAnchor,
        bool strictParent)
    {
        ArgumentNullException.ThrowIfNull(current);
        ArgumentNullException.ThrowIfNull(readAnchor);
        if (!OperatingSystem.IsWindows() || RuntimeInformation.ProcessArchitecture != Architecture.X64 ||
            RuntimeInformation.OSArchitecture != Architecture.X64 || store == Guid.Empty ||
            !Path.IsPathFullyQualified(root) || root.StartsWith(@"\\", StringComparison.Ordinal) ||
            !string.Equals(root, Path.TrimEndingDirectorySeparator(Path.GetFullPath(root)), StringComparison.Ordinal) ||
            string.Equals(root, Path.GetPathRoot(root), StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("Invalid library root registration.");
        requireIdentity();
        if (!current()) throw new UnauthorizedAccessException("Library root authority unavailable.");
        requireIdentity();
        var ancestors = new Stack<string>();
        for (string? path = root; path is not null && !string.Equals(path, Path.GetPathRoot(path), StringComparison.OrdinalIgnoreCase);
            path = Path.GetDirectoryName(path))
        {
            if (ancestors.Count >= 64) throw new UnauthorizedAccessException("Library root depth exceeds bound.");
            ancestors.Push(path);
        }
        var pins = new List<(string Path, SafeFileHandle Handle, bool Strict)>();
        FileStream? file = null;
        CefLibraryProtectedRootLease? lease = null;
        try
        {
            foreach (string path in ancestors)
            {
                // Read attributes and READ_CONTROL for protected leaf directories.
                bool strict = path == root || (strictParent && path == Path.GetDirectoryName(root));
                var handle = CreateFileW(path, strict ? 0x20080u : 0x80u, FileShare.ReadWrite, IntPtr.Zero,
                    FileMode.Open, 0x02000000 | 0x00200000, IntPtr.Zero);
                pins.Add((path, handle, strict));
                if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
                RequireDirectory(handle, path);
                if (strict) RequireDescriptor(ReadDescriptor(handle), fixtureSid);
            }
            string filePath = Path.Combine(root, "root.dpapi");
            var source = CreateFileW(filePath, 0x80000000, FileShare.Read, IntPtr.Zero,
                FileMode.Open, 0x00200000, IntPtr.Zero);
            try
            {
                if (source.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
                Native.RequireCanonicalSingleLinkImage(source, filePath);
                RequireDescriptor(ReadDescriptor(source), fixtureSid);
                file = new FileStream(source, FileAccess.Read);
            }
            catch { source.Dispose(); throw; }
            lease = new CefLibraryProtectedRootLease(pins, filePath, file, fixtureSid,
                current, requireIdentity, readAnchor, store);
            lease.RequireCurrent();
            long length = file.Length;
            if (length is <= 0 or > MaximumBlobBytes) throw new InvalidDataException("Invalid library root blob length.");
            lease.blob = new byte[(int)length];
            file.ReadExactly(lease.blob);
            if (file.ReadByte() != -1) throw new InvalidDataException("Unexpected library root suffix.");
            // Bind to independently stored anchor BEFORE asking DPAPI to decrypt.
            var before = lease.ReadBoundAnchor();
            byte[] plaintext = Unprotect(store, lease.blob);
            try
            {
                lease.RequireCurrent();
                if (!before.Matches(lease.ReadBoundAnchor()))
                    throw new UnauthorizedAccessException("Library root anchor changed during open.");
                lease.key = CefLibraryKeyLease.Open(store, plaintext, () => { lease.RequireCurrent(); return true; });
            }
            finally { CryptographicOperations.ZeroMemory(plaintext); }
            return lease;
        }
        catch
        {
            if (lease is not null) lease.Dispose();
            else
            {
                try { file?.Dispose(); }
                finally { for (int i = pins.Count - 1; i >= 0; i--) pins[i].Handle.Dispose(); }
            }
            throw;
        }
    }

    private void RequireCurrent()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (retired) throw new UnauthorizedAccessException("Library root lease retired.");
        try
        {
            requireIdentity();
            if (!current()) throw new UnauthorizedAccessException("Library root authority lost.");
            requireIdentity();
            foreach (var (path, handle, strict) in directories)
            {
                RequireDirectory(handle, path);
                if (strict) RequireDescriptor(ReadDescriptor(handle), fixtureSid);
            }
            Native.RequireCanonicalSingleLinkImage(file.SafeFileHandle, filePath);
            RequireDescriptor(ReadDescriptor(file.SafeFileHandle), fixtureSid);
            if (!current()) throw new UnauthorizedAccessException("Library root authority changed.");
            requireIdentity();
        }
        catch { retired = true; throw; }
    }

    private CefLibraryAnchorState ReadBoundAnchor()
    {
        RequireCurrent();
        var anchor = readAnchor(blob);
        anchor.RequireRoot(store, blob);
        RequireCurrent();
        return anchor;
    }

    internal CefLibraryAnchorState ReadAnchor()
    {
        try { return ReadBoundAnchor(); }
        catch { retired = true; key?.Revoke(); throw; }
    }

    // The lease owns this derived key; caller may not outlive or replace it.
    internal CefLibraryKeyLease Key
    {
        get
        {
            try { RequireCurrent(); return key ?? throw new InvalidOperationException("Library root not opened."); }
            catch { retired = true; key?.Revoke(); throw; }
        }
    }

    // Dormant read-only evidence bridge. Caller must retain registered
    // profile, verified access token and external serialized owner authority.
    internal CefLibraryRecoveryEvidence? InspectRecoveryEvidenceInstalled(CefProtectedProfileLease profile,
        SafeAccessTokenHandle access, Func<bool> transactionCurrent, CefMigrationBoundClaim? claim = null)
    {
        RequireServiceIdentity();
        return InspectRecoveryEvidenceBound(profile, access, transactionCurrent,
            check => CefLibraryAnchorRegistryReader.RecoveryJournalLease.OpenInstalled(store, blob, check, readOnly: true), claim);
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal CefLibraryRecoveryEvidence? InspectRecoveryEvidenceFixture(CefProtectedProfileLease profile,
        SafeAccessTokenHandle access, Func<bool> transactionCurrent, Guid fixture, string sid)
    {
        if (fixtureSid?.Value != sid) throw new UnauthorizedAccessException("Fixture root identity mismatch.");
        return InspectRecoveryEvidenceBound(profile, access, transactionCurrent,
            check => CefLibraryAnchorRegistryReader.RecoveryJournalLease.OpenFixture(fixture, sid, store, blob, check, readOnly: true));
    }
#endif

    private CefLibraryRecoveryEvidence? InspectRecoveryEvidenceBound(CefProtectedProfileLease profile,
        SafeAccessTokenHandle access, Func<bool> transactionCurrent,
        Func<Func<bool>, CefLibraryAnchorRegistryReader.RecoveryJournalLease> openJournal,
        CefMigrationBoundClaim? claim = null)
    {
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentNullException.ThrowIfNull(transactionCurrent);
        try
        {
            bool Current()
            {
                if (!transactionCurrent()) return false;
                RequireCurrent();
                return transactionCurrent();
            }
            if (!Current()) throw new UnauthorizedAccessException("Recovery authority unavailable.");
            using var journal = openJournal(Current);
            var observed = ReadAnchor();
            using var inspection = profile.InspectLibraryRecoveryEvidence(observed);
            inspection.RequireUserAccess(access);
            return claim is null
                ? inspection.InspectEvidence(Key, store, blob, ReadAnchor, journal.ReadRecord, Current)
                : inspection.InspectMatchedMigration(claim, Key, store, blob, ReadAnchor, journal.ReadRecord, Current);
        }
        finally
        {
            // No key or evidence read lifetime survives the review snapshot.
            retired = true;
            key?.Revoke();
        }
    }


    // Completion prediction uses the same exclusive snapshot and read-only
    // journal mutex as recovery evidence export. No mutation authority.
    internal CefMigrationTransactionMatch.CompletionPlan? InspectMigrationCompletionInstalled(CefProtectedProfileLease profile,
        SafeAccessTokenHandle access, Func<bool> transactionCurrent, CefMigrationBoundClaim claim)
    {
        RequireServiceIdentity();
        return InspectMigrationCompletionBound(profile, access, transactionCurrent, claim,
            check => CefLibraryAnchorRegistryReader.RecoveryJournalLease.OpenInstalled(store, blob, check, readOnly: true));
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal CefMigrationTransactionMatch.CompletionPlan? InspectMigrationCompletionFixture(CefProtectedProfileLease profile,
        SafeAccessTokenHandle access, Func<bool> transactionCurrent, CefMigrationBoundClaim claim, Guid fixture, string sid)
    {
        if (fixtureSid?.Value != sid) throw new UnauthorizedAccessException("Fixture root identity mismatch.");
        return InspectMigrationCompletionBound(profile, access, transactionCurrent, claim,
            check => CefLibraryAnchorRegistryReader.RecoveryJournalLease.OpenFixture(fixture, sid, store, blob, check, readOnly: true));
    }
#endif

    private CefMigrationTransactionMatch.CompletionPlan? InspectMigrationCompletionBound(CefProtectedProfileLease profile,
        SafeAccessTokenHandle access, Func<bool> transactionCurrent, CefMigrationBoundClaim claim,
        Func<Func<bool>, CefLibraryAnchorRegistryReader.RecoveryJournalLease> openJournal)
    {
        try
        {
            bool Current()
            {
                if (!transactionCurrent()) return false;
                RequireCurrent();
                return transactionCurrent();
            }
            if (!Current()) return null;
            using var journal = openJournal(Current);
            using var inspection = profile.InspectLibraryRecoveryEvidence(ReadAnchor());
            inspection.RequireUserAccess(access);
            var result = inspection.InspectMigrationCompletion(claim, Key, store, blob, ReadAnchor, journal.ReadRecord, Current);
            return Current() ? result : null;
        }
        finally { retired = true; key?.Revoke(); }
    }

    internal CefMigrationCompletionRestartObservation? InspectMigrationRestartInstalled(CefProtectedProfileLease profile,
        SafeAccessTokenHandle access, Func<bool> transactionCurrent, CefMigrationBoundClaim claim, CefMigrationTransactionMatch.CompletionPlan reviewed)
    {
        RequireServiceIdentity();
        return InspectMigrationRestartBound(profile, access, transactionCurrent, claim, reviewed,
            check => CefLibraryAnchorRegistryReader.RecoveryJournalLease.OpenInstalled(store, blob, check, readOnly: true));
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal CefMigrationCompletionRestartObservation? InspectMigrationRestartFixture(CefProtectedProfileLease profile,
        SafeAccessTokenHandle access, Func<bool> transactionCurrent, CefMigrationBoundClaim claim, CefMigrationTransactionMatch.CompletionPlan reviewed, Guid fixture, string sid)
    {
        if (fixtureSid?.Value != sid) throw new UnauthorizedAccessException("Fixture root identity mismatch.");
        return InspectMigrationRestartBound(profile, access, transactionCurrent, claim, reviewed,
            check => CefLibraryAnchorRegistryReader.RecoveryJournalLease.OpenFixture(fixture, sid, store, blob, check, readOnly: true));
    }
#endif

    private CefMigrationCompletionRestartObservation? InspectMigrationRestartBound(CefProtectedProfileLease profile,
        SafeAccessTokenHandle access, Func<bool> transactionCurrent, CefMigrationBoundClaim claim, CefMigrationTransactionMatch.CompletionPlan reviewed,
        Func<Func<bool>, CefLibraryAnchorRegistryReader.RecoveryJournalLease> openJournal)
    {
        try
        {
            bool Current()
            {
                if (!transactionCurrent()) return false;
                RequireCurrent();
                return transactionCurrent();
            }
            if (!Current()) return null;
            using var journal = openJournal(Current);
            using var inspection = profile.InspectLibraryRecoveryEvidence(ReadAnchor());
            inspection.RequireUserAccess(access);
            var result = inspection.InspectMigrationRestart(claim, Key, store, blob, ReadAnchor, journal.ReadRecord, reviewed, Current);
            return Current() ? result : null;
        }
        finally { retired = true; key?.Revoke(); }
    }

    // Clean authenticated snapshot only. The read-only journal lease
    // holds the same cross-process exclusion as the mutation path.
    internal Veil.Desktop.CefMigrationBaseline ReadMigrationBaselineInstalled(CefProtectedProfileLease profile,
        SafeAccessTokenHandle access, Func<bool> transactionCurrent)
    {
        RequireServiceIdentity();
        return ReadMigrationBaselineBound(profile, access, transactionCurrent,
            check => CefLibraryAnchorRegistryReader.RecoveryJournalLease.OpenInstalled(store, blob, check, readOnly: true));
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal Veil.Desktop.CefMigrationBaseline ReadMigrationBaselineFixture(CefProtectedProfileLease profile,
        SafeAccessTokenHandle access, Func<bool> transactionCurrent, Guid fixture, string sid)
    {
        if (fixtureSid?.Value != sid) throw new UnauthorizedAccessException("Fixture root identity mismatch.");
        return ReadMigrationBaselineBound(profile, access, transactionCurrent,
            check => CefLibraryAnchorRegistryReader.RecoveryJournalLease.OpenFixture(fixture, sid, store, blob, check, readOnly: true));
    }
#endif

    private Veil.Desktop.CefMigrationBaseline ReadMigrationBaselineBound(CefProtectedProfileLease profile,
        SafeAccessTokenHandle access, Func<bool> transactionCurrent,
        Func<Func<bool>, CefLibraryAnchorRegistryReader.RecoveryJournalLease> openJournal)
    {
        try
        {
            bool Current()
            {
                if (!transactionCurrent()) return false;
                RequireCurrent();
                return transactionCurrent();
            }
            if (!Current()) throw new UnauthorizedAccessException("Migration baseline authority unavailable.");
            using var journal = openJournal(Current);
            using var inspection = profile.InspectLibraryRecovery(ReadAnchor());
            inspection.RequireUserAccess(access);
            return inspection.ReadMigrationBaseline(Key, blob, ReadAnchor, journal.ReadRecord, Current);
        }
        finally { retired = true; key?.Revoke(); }
    }

    // Read-only joint scope. Keep journal exclusion and the same generation
    // inspection alive while the legacy file and owner token are retained.
    // This deliberately cannot publish or mutate an approval.
    internal T WithMigrationObservationsInstalled<T>(CefProtectedProfileLease profile,
        SafeAccessTokenHandle access, Func<bool> transactionCurrent,
        Func<Func<CefMigrationObservedPair>, T> inspect)
    {
        RequireServiceIdentity();
        return WithMigrationObservationsBound(profile, access, transactionCurrent, inspect,
            check => CefLibraryAnchorRegistryReader.RecoveryJournalLease.OpenInstalled(store, blob, check, readOnly: true));
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal T WithMigrationObservationsFixture<T>(CefProtectedProfileLease profile,
        SafeAccessTokenHandle access, Func<bool> transactionCurrent,
        Func<Func<CefMigrationObservedPair>, T> inspect, Guid fixture, string sid)
    {
        if (fixtureSid?.Value != sid) throw new UnauthorizedAccessException("Fixture root identity mismatch.");
        return WithMigrationObservationsBound(profile, access, transactionCurrent, inspect,
            check => CefLibraryAnchorRegistryReader.RecoveryJournalLease.OpenFixture(fixture, sid, store, blob, check, readOnly: true));
    }
#endif

    private T WithMigrationObservationsBound<T>(CefProtectedProfileLease profile,
        SafeAccessTokenHandle access, Func<bool> transactionCurrent, Func<Func<CefMigrationObservedPair>, T> inspect,
        Func<Func<bool>, CefLibraryAnchorRegistryReader.RecoveryJournalLease> openJournal)
    {
        try
        {
            bool Current()
            {
                if (!transactionCurrent()) return false;
                RequireCurrent();
                return transactionCurrent();
            }
            if (!Current()) throw new UnauthorizedAccessException("Joint migration authority unavailable.");
            using var journal = openJournal(Current);
            using var inspection = profile.InspectLibraryRecovery(ReadAnchor());
            return profile.WithLegacyMigrationSource(access, Current, source =>
            {
                Veil.Desktop.CefMigrationBaseline ReadBaseline()
                {
                    inspection.RequireUserAccess(access);
                    return inspection.ReadMigrationBaseline(Key, blob, ReadAnchor, journal.ReadRecord, Current);
                }
                return CefMigrationJointObservation.Run(ReadBaseline, source, Current, inspect);
            });
        }
        finally { retired = true; key?.Revoke(); }
    }

    // Explicit existing-store finalization only. All leases are nested
    // under the same synchronous journal writer mutex; no startup caller.
    internal CefLibraryRecoveryFinalizationResult FinalizeRecoveryInstalled(CefProtectedProfileLease profile,
        SafeAccessTokenHandle access, ReadOnlyMemory<byte> registration, Func<bool> transactionCurrent)
    {
        RequireServiceIdentity();
        return FinalizeRecoveryBound(profile, access, registration, transactionCurrent,
            check => CefLibraryAnchorRegistryReader.RecoveryJournalLease.OpenInstalled(store, blob, check),
            check => CefLibraryAnchorRegistryReader.RecoveryReviewerTrustLease.OpenInstalled(check),
            (evidence, trust, check) => CefLibraryRecoveryPackageLease.OpenInstalled(evidence, trust, check),
            (evidence, check) => CefLibraryAnchorRegistryReader.RecoveryClaimLease.OpenInstalled(evidence, check));
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal CefLibraryRecoveryFinalizationResult FinalizeRecoveryFixture(CefProtectedProfileLease profile,
        SafeAccessTokenHandle access, ReadOnlyMemory<byte> registration, Func<bool> transactionCurrent,
        Guid fixture, SecurityIdentifier sid, string packageDirectory)
    {
        if (fixtureSid?.Value != sid.Value) throw new UnauthorizedAccessException("Fixture root identity mismatch.");
        return FinalizeRecoveryBound(profile, access, registration, transactionCurrent,
            check => CefLibraryAnchorRegistryReader.RecoveryJournalLease.OpenFixture(fixture, sid.Value, store, blob, check),
            check => CefLibraryAnchorRegistryReader.RecoveryReviewerTrustLease.OpenFixture(fixture, sid.Value, check),
            (evidence, trust, check) => CefLibraryRecoveryPackageLease.OpenFixture(packageDirectory, evidence, sid, check, trust.ReadTrustedDigest),
            (evidence, check) => CefLibraryAnchorRegistryReader.RecoveryClaimLease.OpenFixture(fixture, sid.Value, evidence, check));
    }
#endif

    private CefLibraryRecoveryFinalizationResult FinalizeRecoveryBound(CefProtectedProfileLease profile,
        SafeAccessTokenHandle access, ReadOnlyMemory<byte> registration, Func<bool> transactionCurrent,
        Func<Func<bool>, CefLibraryAnchorRegistryReader.RecoveryJournalLease> openJournal,
        Func<Func<bool>, CefLibraryAnchorRegistryReader.RecoveryReviewerTrustLease> openTrust,
        Func<CefLibraryRecoveryEvidence, CefLibraryAnchorRegistryReader.RecoveryReviewerTrustLease, Func<bool>, CefLibraryRecoveryPackageLease> openPackage,
        Func<CefLibraryRecoveryEvidence, Func<bool>, CefLibraryAnchorRegistryReader.RecoveryClaimLease> openClaims)
    {
        var receipt = CefLibraryRecoveryFinalizationResult.Refused;
        try
        {
            bool Current()
            {
                if (!transactionCurrent()) return false;
                RequireCurrent();
                return transactionCurrent();
            }
            if (!Current() || registration.Length is <= 0 or > 16384) return receipt;
            using var journal = openJournal(Current);
            using var inspection = profile.InspectLibraryRecoveryEvidence(ReadAnchor());
            inspection.RequireUserAccess(access);
            receipt = inspection.FinalizeEvidence(Key, store, blob, ReadAnchor, journal, (reviewed, storage, check) =>
            {
                using var trust = openTrust(check);
                using var package = openPackage(reviewed, trust, check);
                using var claims = openClaims(reviewed, check);
                receipt = new CefLibraryRecoveryFinalization().Run(Key, store, blob, registration.Span,
                    storage, journal, package, claims, check);
                return receipt;
            }, Current);
            return receipt;
        }
        catch when (receipt is CefLibraryRecoveryFinalizationResult.Finalized or
            CefLibraryRecoveryFinalizationResult.CompletionUncertain or CefLibraryRecoveryFinalizationResult.RecoveryRequired)
        {
            // Preserve the irreversible outcome across disposal exceptions.
            return receipt;
        }
        finally { retired = true; key?.Revoke(); }
    }


    // Only this dormant installed route opens the writer for a fresh
    // migration completion session; no historical classifier can call it.
    internal CefLibraryRecoveryFinalizationResult CompleteMigrationInstalled(CefProtectedProfileLease profile,
        SafeAccessTokenHandle access, ReadOnlyMemory<byte> registration, CefMigrationCompletionAuthorization session,
        ClientIdentity owner, Guid generation, CefMigrationRecoveryResumeIntent intent,
        CefMigrationRecoveryConsumedRecord original, ReadOnlyMemory<byte> request, ReadOnlyMemory<byte> signature,
        ReadOnlyMemory<byte> publicKey, CefMigrationApproval approval, CefMigrationBoundClaim claim,
        Func<byte[]> observePin, Func<bool> transactionCurrent)
    {
        RequireServiceIdentity();
        return CompleteMigrationBound(profile, access, registration, session, owner, generation, intent, original,
            request, signature, publicKey, approval, claim, observePin, transactionCurrent,
            check => CefLibraryAnchorRegistryReader.RecoveryJournalLease.OpenInstalled(store, blob, check),
            CefMigrationCompletionExecutionFile.Persist,
            (check, inspect) => CefMigrationCompletionExecutionFile.InspectExecutionInstalled(check, inspect) ==
                CefMigrationRecoveryReconciliationResult.MatchedHistoricalSignature);
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal CefLibraryRecoveryFinalizationResult CompleteMigrationFixture(CefProtectedProfileLease profile,
        SafeAccessTokenHandle access, ReadOnlyMemory<byte> registration, CefMigrationCompletionAuthorization session,
        ClientIdentity owner, Guid generation, CefMigrationRecoveryResumeIntent intent,
        CefMigrationRecoveryConsumedRecord original, ReadOnlyMemory<byte> request, ReadOnlyMemory<byte> signature,
        ReadOnlyMemory<byte> publicKey, CefMigrationApproval approval, CefMigrationBoundClaim claim,
        Func<byte[]> observePin, Func<bool> transactionCurrent, Guid fixture, SecurityIdentifier sid, string markerDirectory)
    {
        if (fixtureSid?.Value != sid.Value) throw new UnauthorizedAccessException("Fixture root identity mismatch.");
        return CompleteMigrationBound(profile, access, registration, session, owner, generation, intent, original,
            request, signature, publicKey, approval, claim, observePin, transactionCurrent,
            check => CefLibraryAnchorRegistryReader.RecoveryJournalLease.OpenFixture(fixture, sid.Value, store, blob, check),
            (record, check) => CefMigrationCompletionExecutionFile.PersistFixture(markerDirectory, record, check, sid),
            (check, inspect) => CefMigrationCompletionExecutionFile.InspectExecutionFixture(markerDirectory, check, inspect, sid) ==
                CefMigrationRecoveryReconciliationResult.MatchedHistoricalSignature);
    }
#endif

    private CefLibraryRecoveryFinalizationResult CompleteMigrationBound(CefProtectedProfileLease profile,
        SafeAccessTokenHandle access, ReadOnlyMemory<byte> registration, CefMigrationCompletionAuthorization session,
        ClientIdentity owner, Guid generation, CefMigrationRecoveryResumeIntent intent,
        CefMigrationRecoveryConsumedRecord original, ReadOnlyMemory<byte> request, ReadOnlyMemory<byte> signature,
        ReadOnlyMemory<byte> publicKey, CefMigrationApproval approval, CefMigrationBoundClaim claim,
        Func<byte[]> observePin, Func<bool> transactionCurrent,
        Func<Func<bool>, CefLibraryAnchorRegistryReader.RecoveryJournalLease> openJournal,
        Func<CefMigrationCompletionExecutionRecord, Func<bool>, CefMigrationRecoveryConsumptionResult> persist,
        Func<Func<bool>, Func<CefMigrationCompletionExecutionRecord, Func<bool>, bool>, bool> inspectMarker)
    {
        var receipt = CefLibraryRecoveryFinalizationResult.Refused;
        try
        {
            bool Current()
            {
                if (!transactionCurrent() || !session.IsLive(owner, generation)) return false;
                RequireCurrent();
                return transactionCurrent() && session.IsLive(owner, generation);
            }
            if (!Current() || claim.Request.StoreId != store || registration.Length is <= 0 or > 16384) return receipt;
            using var journal = openJournal(Current);
            using var inspection = profile.InspectLibraryRecoveryEvidence(ReadAnchor());
            inspection.RequireUserAccess(access);
            receipt = inspection.FinalizeEvidence(Key, store, blob, ReadAnchor, journal, (reviewed, storage, check) =>
            {
                receipt = new CefMigrationJournalCompletion().Run(session, owner, generation, intent, original,
                    request, signature, publicKey, approval, claim, Key, store, blob, registration.Span, storage, journal,
                    persist, inspect => inspectMarker(check, inspect), observePin, check, retainedNativeMarkerCustody: true);
                return receipt;
            }, Current);
            return receipt;
        }
        catch when (receipt is CefLibraryRecoveryFinalizationResult.Finalized or
            CefLibraryRecoveryFinalizationResult.CompletionUncertain or CefLibraryRecoveryFinalizationResult.RecoveryRequired)
        {
            return receipt == CefLibraryRecoveryFinalizationResult.Finalized
                ? CefLibraryRecoveryFinalizationResult.CompletionUncertain : receipt;
        }
        finally { retired = true; key?.Revoke(); }
    }

    // One synchronous operation under the external broker gate. The
    // caller must retain verified user/registered profile custody and a
    // stage-safe authority callback (no general tree walk during writes).
    internal CefLibraryCommitResult CommitInstalled(CefProtectedProfileLease.LibraryAppendAccess access,
        ReadOnlySpan<byte> payload, Func<bool> transactionCurrent) =>
        CommitInstalledCore(access, payload, transactionCurrent, null, null);

    // Dormant migration entry shares the single installed writer acquisition.
    internal CefLibraryCommitResult CommitMigrationInstalled(CefProtectedProfileLease.LibraryAppendAccess access,
        Veil.Shared.CefMigrationWireRequest request, ReadOnlySpan<byte> payload,
        Func<string, bool> allowedUrl, Func<bool> transactionCurrent)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(allowedUrl);
        return CommitInstalledCore(access, payload, transactionCurrent, request, allowedUrl);
    }

    private CefLibraryCommitResult CommitInstalledCore(CefProtectedProfileLease.LibraryAppendAccess access,
        ReadOnlySpan<byte> payload, Func<bool> transactionCurrent,
        Veil.Shared.CefMigrationWireRequest? migration, Func<string, bool>? allowedUrl)
    {
        RequireServiceIdentity();
        return CommitBound(access, payload, transactionCurrent,
            (expected, published, check) => CefLibraryAnchorRegistryReader.AdvanceExisting(expected, blob,
                Key, published, check) == CefLibraryAnchorRegistryReader.WriteResult.FlushedAndObserved,
            check => CefLibraryAnchorRegistryReader.RecoveryJournalLease.OpenInstalled(store, blob, check),
            migration, allowedUrl);
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal CefLibraryCommitResult CommitFixture(CefProtectedProfileLease.LibraryAppendAccess access,
        ReadOnlySpan<byte> payload, Func<bool> transactionCurrent, Guid fixture, string sid,
        bool withJournal = false, bool interruptJournalAfterWrite = false)
    {
        if (fixtureSid?.Value != sid) throw new UnauthorizedAccessException("Fixture root identity mismatch.");
        return CommitBound(access, payload, transactionCurrent,
            (expected, published, check) => CefLibraryAnchorRegistryReader.AdvanceFixture(fixture, sid, expected,
                blob, Key, published, check) == CefLibraryAnchorRegistryReader.WriteResult.FlushedAndObserved,
            withJournal ? check => CefLibraryAnchorRegistryReader.RecoveryJournalLease.OpenFixture(
                fixture, sid, store, blob, check, interruptJournalAfterWrite) : null);
    }
    internal CefLibraryCommitResult CommitMigrationFixture(CefProtectedProfileLease.LibraryAppendAccess access,
        Veil.Shared.CefMigrationWireRequest request, ReadOnlySpan<byte> payload,
        Func<string, bool> allowedUrl, Func<bool> transactionCurrent, Guid fixture, string sid,
        bool interruptJournalAfterWrite = false)
    {
        if (fixtureSid?.Value != sid) throw new UnauthorizedAccessException("Fixture root identity mismatch.");
        return CommitBound(access, payload, transactionCurrent,
            (expected, published, check) => CefLibraryAnchorRegistryReader.AdvanceFixture(fixture, sid, expected,
                blob, Key, published, check) == CefLibraryAnchorRegistryReader.WriteResult.FlushedAndObserved,
            check => CefLibraryAnchorRegistryReader.RecoveryJournalLease.OpenFixture(
                fixture, sid, store, blob, check, interruptJournalAfterWrite), request, allowedUrl);
    }

#endif

    private delegate bool AdvanceBoundAnchor(CefLibraryAnchorState expected, ReadOnlySpan<byte> published,
        Func<bool> current);

    private CefLibraryCommitResult CommitBound(CefProtectedProfileLease.LibraryAppendAccess access,
        ReadOnlySpan<byte> payload, Func<bool> transactionCurrent, AdvanceBoundAnchor advance,
        Func<Func<bool>, CefLibraryAnchorRegistryReader.RecoveryJournalLease>? openJournal,
        Veil.Shared.CefMigrationWireRequest? migration = null, Func<string, bool>? allowedUrl = null)
    {
        ArgumentNullException.ThrowIfNull(access);
        ArgumentNullException.ThrowIfNull(transactionCurrent);
        var receipt = CefLibraryCommitResult.RecoveryRequired;
        try
        {
            bool Current()
            {
                if (!transactionCurrent()) return false;
                RequireCurrent();
                return access.RequireCurrent() && transactionCurrent();
            }
            if (!Current()) return CefLibraryCommitResult.Refused;
#if VEIL_CEF_PROFILE_ACCESS_TEST
            if (openJournal is null)
            {
                if (migration is not null) throw new InvalidOperationException("Migration requires a journal.");
                var fixtureExpected = ReadAnchor();
                using var fixtureStorage = new BoundCommitStorage(this, access, fixtureExpected, Current, advance);
                return new CefLibraryCommitTransaction().Commit(Key, fixtureExpected, blob, payload, fixtureStorage, Current);
            }
#endif
            // The journal lease retains the machine writer mutex through
            // stage creation, publication, anchor advance and final readback.
            if (openJournal is null) throw new InvalidOperationException("Journal is required.");
            using var journal = openJournal(Current);
            var expected = ReadAnchor();
            using var storage = new BoundCommitStorage(this, access, expected, Current, advance);
            if (migration is not null)
            {
                if (allowedUrl is null) throw new InvalidOperationException("Missing broker migration URL policy.");
                receipt = CefMigrationOwnedCommit.CommitBound(migration, payload, Key, expected, blob,
                    storage, journal, allowedUrl, Current);
                if (receipt is CefLibraryCommitResult.RecoveryRequired or CefLibraryCommitResult.CommittedRecoveryRequired)
                {
                    retired = true;
                    key?.Revoke();
                }
                return receipt;
            }
            receipt = new CefLibraryJournalCommit().Run(Key, expected, blob, payload, storage, journal, Current) switch
            {
                CefLibraryJournalCommitResult.Refused => CefLibraryCommitResult.Refused,
                CefLibraryJournalCommitResult.Committed => CefLibraryCommitResult.Committed,
                CefLibraryJournalCommitResult.CommittedRecoveryRequired => CefLibraryCommitResult.CommittedRecoveryRequired,
                _ => CefLibraryCommitResult.RecoveryRequired
            };
            return receipt;
        }
        catch
        {
            retired = true;
            key?.Revoke();
            // A disposal failure after an exact commit is not a retry permit.
            if (receipt is CefLibraryCommitResult.Committed or CefLibraryCommitResult.CommittedRecoveryRequired)
                return CefLibraryCommitResult.CommittedRecoveryRequired;
            throw;
        }
    }

    private sealed class BoundCommitStorage(CefLibraryProtectedRootLease owner,
        CefProtectedProfileLease.LibraryAppendAccess access, CefLibraryAnchorState expected,
        Func<bool> current, AdvanceBoundAnchor advance) : ICefLibraryCommitStorage, IDisposable
    {
        private CefProtectedDirectoryLease.LibraryStage? stage;
        private int phase;
        private bool disposed;

        private string[] Observe()
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (!current()) throw new UnauthorizedAccessException("Bound commit authority lost.");
            return access.Observe(expected.Generation, phase);
        }

        public CefLibraryAnchorState ReadAnchor()
        {
            _ = Observe();
            return owner.ReadAnchor();
        }

        public IEnumerable<string> ReadNames() => Observe();

        public byte[]? ReadOwnedGeneration(int generation)
        {
            _ = Observe();
            if (generation >= 1 && generation <= expected.Generation)
                return access.ReadPrefix(generation);
            if (phase == 2 && generation == expected.Generation + 1 && stage is not null)
                return stage.ReadPublished(generation);
            throw new InvalidDataException("Unretained bound commit generation.");
        }

        public void StageNew(int generation, ReadOnlySpan<byte> encoded)
        {
            if (phase != 0 || stage is not null || generation != expected.Generation + 1)
                throw new InvalidOperationException("Unexpected bound commit stage.");
            _ = Observe();
            stage = access.CreateStage(generation, encoded, current);
            phase = 1;
            _ = Observe();
        }

        public void PublishNew(int generation)
        {
            if (phase != 1 || stage is null || generation != expected.Generation + 1)
                throw new InvalidOperationException("Unexpected bound commit publication.");
            _ = Observe();
            stage.Publish();
            phase = 2;
            _ = Observe();
        }

        public bool AdvanceAnchor(CefLibraryAnchorState original, ReadOnlySpan<byte> published)
        {
            if (phase != 2 || stage is null || !expected.Matches(original))
                throw new InvalidOperationException("Unexpected bound commit anchor.");
            _ = Observe();
            // Keep the actual published handle through flush and exact
            // registry readback. Never trust bytes from an external path.
            return advance(original, published, () => { _ = Observe(); return current(); });
        }

        public void Dispose()
        {
            if (disposed) return;
            disposed = true;
            stage?.Dispose();
        }
    }

    private static byte[] Unprotect(Guid store, byte[] protectedRoot)
    {
        byte[] entropy = new byte[16 + "VEIL-CEF-ROOT-DPAPI-v1"u8.Length];
        if (!store.TryWriteBytes(entropy.AsSpan(0, 16))) throw new InvalidOperationException("Invalid store identity.");
        "VEIL-CEF-ROOT-DPAPI-v1"u8.CopyTo(entropy.AsSpan(16));
        GCHandle input = default, optional = default;
        DataBlob output = default;
        try
        {
            input = GCHandle.Alloc(protectedRoot, GCHandleType.Pinned);
            optional = GCHandle.Alloc(entropy, GCHandleType.Pinned);
            var data = new DataBlob { Size = protectedRoot.Length, Data = input.AddrOfPinnedObject() };
            var context = new DataBlob { Size = entropy.Length, Data = optional.AddrOfPinnedObject() };
            if (!CryptUnprotectData(ref data, IntPtr.Zero, ref context, IntPtr.Zero, IntPtr.Zero, 1, out output))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Library DPAPI unprotect refused.");
            if (output.Data == IntPtr.Zero || output.Size != CefLibraryGenerationChain.TagSize)
                throw new InvalidDataException("Invalid library DPAPI plaintext length.");
            byte[] result = new byte[output.Size];
            Marshal.Copy(output.Data, result, 0, result.Length);
            return result;
        }
        finally
        {
            if (output.Data != IntPtr.Zero)
            {
                for (int i = 0; i < output.Size; i++) Marshal.WriteByte(output.Data, i, 0);
                _ = LocalFree(output.Data);
            }
            if (optional.IsAllocated) optional.Free();
            if (input.IsAllocated) input.Free();
            CryptographicOperations.ZeroMemory(entropy);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob { public int Size; public IntPtr Data; }

    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(ref DataBlob data, IntPtr description,
        ref DataBlob entropy, IntPtr reserved, IntPtr prompt, int flags, out DataBlob output);

    public void Dispose()
    {
        if (disposed) return;
        disposed = retired = true;
        try { key?.Dispose(); }
        finally
        {
            CryptographicOperations.ZeroMemory(blob);
            try { file.Dispose(); }
            finally { for (int i = directories.Count - 1; i >= 0; i--) directories[i].Handle.Dispose(); }
        }
    }

    private static void RequireDescriptor(byte[] descriptor, SecurityIdentifier? fixtureSid = null)
    {
        var raw = new RawSecurityDescriptor(descriptor, 0);
        var allowed = new HashSet<string>(StringComparer.Ordinal) { SystemSid, AdminSid };
        if (fixtureSid is not null) allowed.Add(fixtureSid.Value);
        if (raw.Owner is null || !allowed.Contains(raw.Owner.Value) ||
            !raw.ControlFlags.HasFlag(ControlFlags.DiscretionaryAclProtected) ||
            !raw.ControlFlags.HasFlag(ControlFlags.DiscretionaryAclPresent) ||
            raw.DiscretionaryAcl is not { } dacl || dacl.Count != allowed.Count)
            throw new UnauthorizedAccessException("Unexpected library root owner or DACL.");
        foreach (GenericAce ace in dacl)
        {
            if (ace is not CommonAce common || common.IsCallback ||
                common.AceQualifier != AceQualifier.AccessAllowed ||
                common.AceFlags != AceFlags.None || common.AccessMask != FullAccess ||
                !allowed.Remove(common.SecurityIdentifier.Value))
                throw new UnauthorizedAccessException("Unexpected library root ACE.");
        }
        if (allowed.Count != 0)
            throw new UnauthorizedAccessException("Incomplete library root DACL.");
    }

    private static void RequireDirectory(SafeFileHandle handle, string path)
    {
        var resolved = new StringBuilder(32768);
        uint length = GetFinalPathNameByHandleW(handle, resolved, (uint)resolved.Capacity, 0);
        if (length == 0 || length >= resolved.Capacity ||
            !string.Equals(resolved.ToString(), @"\\?\" + path, StringComparison.OrdinalIgnoreCase) ||
            !GetFileInformationByHandle(handle, out var info) ||
            (info.Attributes & (uint)FileAttributes.Directory) == 0 ||
            (info.Attributes & (uint)FileAttributes.ReparsePoint) != 0)
            throw new UnauthorizedAccessException("Library root directory identity invalid.");
    }

    private static byte[] ReadDescriptor(SafeFileHandle handle)
    {
        IntPtr descriptor = IntPtr.Zero;
        try
        {
            uint error = GetSecurityInfo(handle, 1, 5, out _, out _, out _, out _, out descriptor);
            if (error != 0) throw new Win32Exception((int)error);
            uint size = GetSecurityDescriptorLength(descriptor);
            if (size is 0 or > 65536) throw new UnauthorizedAccessException("Library root descriptor unavailable.");
            byte[] bytes = new byte[(int)size];
            Marshal.Copy(descriptor, bytes, 0, bytes.Length);
            return bytes;
        }
        finally { if (descriptor != IntPtr.Zero) _ = LocalFree(descriptor); }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileInformation
    {
        public uint Attributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME Creation, Access, Write;
        public uint VolumeSerial, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string path, uint access, FileShare share,
        IntPtr security, FileMode mode, uint flags, IntPtr template);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle, StringBuilder path, uint length, uint flags);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FileInformation info);
    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern uint GetSecurityInfo(SafeFileHandle handle, uint type, uint information,
        out IntPtr owner, out IntPtr group, out IntPtr dacl, out IntPtr sacl, out IntPtr descriptor);
    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern uint GetSecurityDescriptorLength(IntPtr descriptor);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern IntPtr LocalFree(IntPtr memory);
}
