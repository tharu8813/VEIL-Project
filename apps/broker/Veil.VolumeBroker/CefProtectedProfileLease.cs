// SPDX-License-Identifier: MPL-2.0
using Veil.Desktop;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace Veil.VolumeBroker;

// Disconnected, read-only protected profile preparation. All existing
// non-root ancestors and fixed CEF directories are retained together.
// The caller must independently authenticate the registered profile path,
// Windows system directory and generation. No browser launch authority.
internal sealed class CefProtectedProfileLease : IDisposable
{
    private readonly CefProfileLayout layout;
    private readonly IReadOnlyDictionary<string, string?> environment;
    private readonly string volume;
    private readonly Func<BackendStatus> readStatus;
    private readonly Func<bool> authorityCurrent;
    private readonly List<CefProtectedDirectoryLease> directories;
    private readonly CefProtectedDirectoryLease.RegularFilePin? log;
    private CefProtectedDirectoryLease.ExclusiveProfileLock? profileLock;
    private CefProtectedDirectoryLease? provisionedLibrary;
    private bool retired;
    private bool disposed;

    private CefProtectedProfileLease(CefProfileLayout layout,
        IReadOnlyDictionary<string, string?> environment, string volume,
        Func<BackendStatus> readStatus, Func<bool> authorityCurrent,
        List<CefProtectedDirectoryLease> directories, CefProtectedDirectoryLease.RegularFilePin? log)
    {
        this.layout = layout;
        this.environment = environment;
        this.volume = volume;
        this.readStatus = readStatus;
        this.authorityCurrent = authorityCurrent;
        this.directories = directories;
        this.log = log;
    }

    internal static CefProtectedProfileLease Open(string registeredProductRoot,
        string registeredVolume, string windowsDirectory, Func<BackendStatus> readStatus,
        Func<bool> authorityCurrent) =>
        OpenCore(registeredProductRoot, registeredVolume, windowsDirectory, readStatus, authorityCurrent, false);

    // Installed broker path: own the existing lock before inspecting any
    // CEF descendants. Never release/reopen a desktop lock or accept a
    // busy lock as evidence of ownership. This is not launch authority.
    internal static CefProtectedProfileLease OpenExclusive(string registeredProductRoot,
        string registeredVolume, string windowsDirectory, Func<BackendStatus> readStatus,
        Func<bool> authorityCurrent) =>
        OpenCore(registeredProductRoot, registeredVolume, windowsDirectory, readStatus, authorityCurrent, true);

    private static CefProtectedProfileLease OpenCore(string registeredProductRoot,
        string registeredVolume, string windowsDirectory, Func<BackendStatus> readStatus,
        Func<bool> authorityCurrent, bool acquireExclusive)
    {
        ArgumentNullException.ThrowIfNull(readStatus);
        ArgumentNullException.ThrowIfNull(authorityCurrent);
        RequireAuthority(registeredVolume, readStatus, authorityCurrent);
        var environment = CefChildEnvironmentPlan.BuildBrokerProtected(registeredProductRoot, windowsDirectory);
        var layout = new CefProfileLayout(registeredProductRoot);
        // Retain every non-root ancestor in root-to-leaf order. Each
        // handle independently checks the volume GUID and full DOS path.
        // Mounted directories, network paths and reparse targets cannot
        // substitute for the registered local drive.
        var ancestors = new Stack<string>();
        for (string? path = layout.ProductRoot; path is not null &&
            !string.Equals(path, Path.GetPathRoot(path), StringComparison.OrdinalIgnoreCase);
            path = Path.GetDirectoryName(path))
        {
            if (ancestors.Count >= 64)
                throw new UnauthorizedAccessException("CEF profile path depth exceeds bound.");
            ancestors.Push(path);
        }
        var pins = new List<CefProtectedDirectoryLease>(ancestors.Count + 4);
        CefProtectedDirectoryLease.RegularFilePin? log = null;
        CefProtectedDirectoryLease.ExclusiveProfileLock? exclusive = null;
        try
        {
            foreach (string path in ancestors)
            {
                RequireAuthority(registeredVolume, readStatus, authorityCurrent);
                pins.Add(CefProtectedDirectoryLease.Open(path, registeredVolume, readStatus));
            }
            if (acquireExclusive)
            {
                RequireAuthority(registeredVolume, readStatus, authorityCurrent);
                exclusive = CefProtectedDirectoryLease.OpenExclusiveProfileLock(
                    layout.ProductRoot, registeredVolume, readStatus);
                RequireAuthority(registeredVolume, readStatus, authorityCurrent);
            }
            foreach (string path in layout.Directories)
            {
                RequireAuthority(registeredVolume, readStatus, authorityCurrent);
                pins.Add(CefProtectedDirectoryLease.Open(path, registeredVolume, readStatus));
            }
            if (LogExists(layout.LogFile))
                log = CefProtectedDirectoryLease.OpenRegularFile(layout.LogFile, registeredVolume, readStatus);
            var lease = new CefProtectedProfileLease(layout, environment, registeredVolume,
                readStatus, authorityCurrent, pins, log);
            lease.profileLock = exclusive;
            lease.RequireCurrent();
            return lease;
        }
        catch
        {
            // No process can have been created from a failed open.
            // Keep ownership until the partially acquired pins are closed.
            try { log?.Dispose(); }
            finally
            {
                try
                {
                    for (int i = pins.Count - 1; i >= 0; --i) pins[i].Dispose();
                }
                finally { exclusive?.Dispose(); }
            }
            throw;
        }
    }

    private static void RequireAuthority(string volume, Func<BackendStatus> readStatus,
        Func<bool> authorityCurrent)
    {
        if (!authorityCurrent())
            throw new UnauthorizedAccessException("CEF profile generation unavailable.");
        CefProtectedDirectoryLease.RequireRegisteredProtection(volume, readStatus());
        if (!authorityCurrent())
            throw new UnauthorizedAccessException("CEF profile generation changed.");
    }

    private static bool LogExists(string path)
    {
        try { _ = File.GetAttributes(path); return true; }
        catch (FileNotFoundException) { return false; }
    }

    private void RequireLog()
    {
        if (log is not null)
            log.RequireCurrent(readStatus);
        else if (LogExists(layout.LogFile))
            throw new UnauthorizedAccessException("CEF log appeared after preparation.");
    }

    // Bounded snapshot of the existing CEF subtree, not continuous
    // filesystem monitoring. Keep the current ancestor chain open during
    // traversal; never follow an unverified directory or skip hidden files.
    private void InspectExistingTree(bool appendOwnsGenerations = false)
    {
        int visited = 0;
        var options = new EnumerationOptions
        {
            AttributesToSkip = 0,
            IgnoreInaccessible = false,
            RecurseSubdirectories = false,
            ReturnSpecialDirectories = false,
        };

        void Inspect(string path, int depth)
        {
            if (depth > 64)
                throw new UnauthorizedAccessException("CEF subtree depth exceeds bound.");
            using var directory = CefProtectedDirectoryLease.Open(path, volume, readStatus);
            foreach (string entry in Directory.EnumerateFileSystemEntries(path, "*", options))
            {
                if (++visited > 100000)
                    throw new UnauthorizedAccessException("CEF subtree entry count exceeds bound.");
                if (!authorityCurrent())
                    throw new UnauthorizedAccessException("CEF profile generation changed.");
                var attributes = File.GetAttributes(entry);
                if ((attributes & FileAttributes.ReparsePoint) != 0)
                    throw new UnauthorizedAccessException("CEF subtree contains redirected entry.");
                if ((attributes & FileAttributes.Directory) != 0)
                {
                    // Only the exact generation namespace is independently
                    // inspected by the retained append snapshot and stage.
                    if (!appendOwnsGenerations || !string.Equals(entry, layout.LibraryGenerationRoot, StringComparison.Ordinal))
                        Inspect(entry, depth + 1);
                }
                else
                {
                    using var file = CefProtectedDirectoryLease.OpenRegularFile(entry, volume, readStatus);
                }
            }
            directory.RequireCurrent(readStatus);
        }

        Inspect(layout.EngineRoot, 0);
    }

    // One-shot lock acquisition only after validating all existing profile
    // directories. Existing desktop ownership is a refusal, not a takeover.
    // The future caller must arrange an authenticated handoff before this
    // can succeed. No lock file is created by the broker.
    internal void AcquireExclusiveLock()
    {
        RequireCurrent();
        if (profileLock is not null)
            throw new UnauthorizedAccessException("CEF profile lock already acquired.");
        try
        {
            profileLock = CefProtectedDirectoryLease.OpenExclusiveProfileLock(
                layout.ProductRoot, volume, readStatus);
            RequireCurrent();
        }
        catch
        {
            retired = true;
            throw;
        }
    }

    internal void RequireCurrent()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (retired)
            throw new UnauthorizedAccessException("CEF profile lifetime retired.");
        try
        {
            RequireAuthority(volume, readStatus, authorityCurrent);
            foreach (var directory in directories) directory.RequireCurrent(readStatus);
            provisionedLibrary?.RequireCurrent(readStatus);
            profileLock?.RequireCurrent(readStatus);
            RequireLog();
            InspectExistingTree();
            RequireLog();
            profileLock?.RequireCurrent(readStatus);
            RequireAuthority(volume, readStatus, authorityCurrent);
        }
        catch
        {
            retired = true;
            throw;
        }
    }

    // Caller retains the registered profile and owner-token scope. The
    // observer is only valid synchronously while the exclusive lock is held.
    internal T WithLegacyMigrationSource<T>(SafeAccessTokenHandle access, Func<bool> fresh,
        Func<Func<Veil.Desktop.CefLibraryProjection>, T> inspect)
    {
        if (profileLock is null) throw new UnauthorizedAccessException("Exclusive legacy profile required.");
        bool Current()
        {
            if (!fresh()) return false;
            RequireCurrent();
            return fresh();
        }
        if (!Current()) throw new UnauthorizedAccessException("Legacy source unavailable.");
        using var source = CefLegacyMigrationSource.Open(layout.ProductRoot, volume, readStatus, access, Current);
        var result = inspect(source.Observe);
        _ = source.Observe();
        return result;
    }

    // Negative-only preflight. No historical-freshness inference from
    // absence. An existing empty directory is also evidence, not reusable.
    internal void RequireUnprovisionedLibraryForEnrollment()
    {
        try
        {
            RequireCurrent();
            if (profileLock is null || provisionedLibrary is not null ||
                Directory.EnumerateFileSystemEntries(layout.EngineRoot).Any(path =>
                    string.Equals(path, layout.LibraryFile, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(path, layout.LibraryStageFile, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(path, layout.LibraryGenerationRoot, StringComparison.OrdinalIgnoreCase)))
                throw new UnauthorizedAccessException("Existing library namespace requires recovery.");
            RequireCurrent();
        }
        catch { retired = true; throw; }
    }

    // Explicit provisioning only. This callback must represent independent
    // approval custody, not absence of files. The broker does not call this
    // path until that custody can span provisioning and enrollment.
    internal void ProvisionLibraryGenerationRoot(SafeAccessTokenHandle access, Func<bool> approved)
    {
        ArgumentNullException.ThrowIfNull(approved);
        CefProtectedDirectoryLease? created = null;
        try
        {
            RequireCurrent();
            if (profileLock is null || provisionedLibrary is not null || !approved())
                throw new UnauthorizedAccessException("Explicit library provisioning unavailable.");
            RequireUserAccess(access);
            void RequireNoLegacy()
            {
                if (Directory.EnumerateFileSystemEntries(layout.EngineRoot).Any(path =>
                    string.Equals(path, layout.LibraryFile, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(path, layout.LibraryStageFile, StringComparison.OrdinalIgnoreCase)))
                    throw new UnauthorizedAccessException("Existing legacy library evidence requires recovery.");
            }
            RequireNoLegacy();
            RequireCurrent();
            if (!approved()) throw new UnauthorizedAccessException("Provisioning approval lost.");
            // Only the native relative create and user-access probe are
            // impersonated. Backend and approval checks remain outside.
            created = WindowsIdentity.RunImpersonated(access,
                () => directories[^4].CreateLibraryGenerationChild());
            created.RequireCurrent(readStatus);
            RequireNoLegacy();
            RequireCurrent();
            if (!approved() || Directory.EnumerateFileSystemEntries(layout.LibraryGenerationRoot).Any())
                throw new UnauthorizedAccessException("New library namespace is not authorized and empty.");
            provisionedLibrary = created;
            created = null;
            RequireEmptyLibraryForEnrollment();
            if (!approved()) throw new UnauthorizedAccessException("Provisioning approval changed.");
        }
        catch { retired = true; throw; }
        finally { created?.Dispose(); }
    }

    // Read-only preflight for a future explicit enrollment. Require the
    // namespace to already exist, pin it and check both legacy fixed names.
    // This does not prove historical freshness or grant a write permit.
    internal void RequireEmptyLibraryForEnrollment()
    {
        try
        {
            RequireCurrent();
            if (profileLock is null)
                throw new UnauthorizedAccessException("CEF exclusive profile ownership required.");
            using var generations = CefProtectedDirectoryLease.Open(layout.LibraryGenerationRoot, volume, readStatus);
            void CheckEmpty()
            {
                generations.RequireCurrent(readStatus);
                if (Directory.EnumerateFileSystemEntries(layout.EngineRoot).Any(path =>
                    string.Equals(path, layout.LibraryFile, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(path, layout.LibraryStageFile, StringComparison.OrdinalIgnoreCase)) ||
                    Directory.EnumerateFileSystemEntries(layout.LibraryGenerationRoot).Any())
                    throw new UnauthorizedAccessException("Existing CEF library evidence requires recovery.");
                generations.RequireCurrent(readStatus);
            }
            CheckEmpty();
            RequireCurrent();
            CheckEmpty();
            RequireCurrent();
        }
        catch { retired = true; throw; }
    }

    // Read-only inspection of two EXISTING fixed files. The caller must
    // retain this profile and its exclusive lock; no path comes from IPC.
    // These no-delete-sharing pins are intentionally incompatible with
    // replacement. Never drop them and treat an old inspection as a permit.
    internal LibraryFileInspection InspectLibraryFiles()
    {
        RequireCurrent();
        if (profileLock is null)
            throw new UnauthorizedAccessException("CEF exclusive profile ownership required.");
        CefProtectedDirectoryLease.RegularFilePin? committed = null;
        CefProtectedDirectoryLease.RegularFilePin? staged = null;
        try
        {
            committed = CefProtectedDirectoryLease.OpenRegularFile(layout.LibraryFile, volume, readStatus);
            staged = CefProtectedDirectoryLease.OpenRegularFile(layout.LibraryStageFile, volume, readStatus);
            var inspection = new LibraryFileInspection(this, committed, staged);
            inspection.RequireCurrent();
            return inspection;
        }
        catch
        {
            retired = true;
            try { staged?.Dispose(); }
            finally { committed?.Dispose(); }
            throw;
        }
    }

    internal sealed class LibraryFileInspection : IDisposable
    {
        private readonly CefProtectedProfileLease owner;
        private readonly CefProtectedDirectoryLease.RegularFilePin committed;
        private readonly CefProtectedDirectoryLease.RegularFilePin staged;
        private bool disposed;

        internal LibraryFileInspection(CefProtectedProfileLease owner,
            CefProtectedDirectoryLease.RegularFilePin committed,
            CefProtectedDirectoryLease.RegularFilePin staged)
        {
            this.owner = owner;
            this.committed = committed;
            this.staged = staged;
        }

        internal void RequireCurrent()
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            try
            {
                owner.RequireCurrent();
                if (owner.profileLock is null)
                    throw new UnauthorizedAccessException("CEF exclusive profile ownership required.");
                committed.RequireCurrent(owner.readStatus);
                staged.RequireCurrent(owner.readStatus);
                owner.RequireCurrent();
            }
            catch
            {
                owner.retired = true;
                throw;
            }
        }

        // Access observation only. No user handle escapes the impersonation
        // scope and no broker status call occurs inside it.
        internal void RequireUserAccess(SafeAccessTokenHandle access)
        {
            ArgumentNullException.ThrowIfNull(access);
            RequireCurrent();
            try
            {
                if (access.IsInvalid || access.IsClosed)
                    throw new UnauthorizedAccessException("CEF library access token unavailable.");
                WindowsIdentity.RunImpersonated(access, () =>
                {
                    // The final four retained directories are EngineRoot,
                    // Cache, Scratch and Logs in CefProfileLayout order.
                    owner.directories[^4].RequireLibraryDirectoryAccess();
                    committed.RequireLibraryDataAccess(staged: false);
                    staged.RequireLibraryDataAccess(staged: true);
                });
                RequireCurrent();
            }
            catch
            {
                owner.retired = true;
                throw;
            }
        }

        public void Dispose()
        {
            if (disposed) return;
            disposed = true;
            try { staged.Dispose(); }
            finally { committed.Dispose(); }
        }
    }

    // Fixed generation namespace, existing directory only. The owner must
    // outlive inspection; no client path, creation or product writer.
    internal LibraryRecoveryInspection InspectLibraryRecovery(CefLibraryAnchorState anchor)
    {
        RequireCurrent();
        if (profileLock is null)
            throw new UnauthorizedAccessException("CEF exclusive profile ownership required.");
        CefProtectedDirectoryLease.LibraryRecoverySnapshot? snapshot = null;
        try
        {
            snapshot = CefProtectedDirectoryLease.LibraryRecoverySnapshot.Open(
                layout.LibraryGenerationRoot, volume, readStatus, authorityCurrent, anchor);
            var inspection = new LibraryRecoveryInspection(this, snapshot, anchor);
            inspection.RequireCurrent();
            return inspection;
        }
        catch
        {
            retired = true;
            snapshot?.Dispose();
            throw;
        }
    }

    // Separate evidence lifetime: pin even a partial pending stage. No
    // append or repair permission is conveyed by this read-only inspection.
    internal LibraryRecoveryInspection InspectLibraryRecoveryEvidence(CefLibraryAnchorState anchor)
    {
        RequireCurrent();
        if (profileLock is null) throw new UnauthorizedAccessException("Exclusive profile required.");
        CefProtectedDirectoryLease.LibraryRecoverySnapshot? snapshot = null;
        try
        {
            snapshot = CefProtectedDirectoryLease.LibraryRecoverySnapshot.Open(
                layout.LibraryGenerationRoot, volume, readStatus, authorityCurrent, anchor, retainPending: true);
            var inspection = new LibraryRecoveryInspection(this, snapshot, anchor);
            inspection.RequireCurrent();
            return inspection;
        }
        catch { retired = true; snapshot?.Dispose(); throw; }
    }

    internal sealed class LibraryRecoveryInspection : IDisposable
    {
        private readonly CefProtectedProfileLease owner;
        private readonly CefProtectedDirectoryLease.LibraryRecoverySnapshot snapshot;
        private readonly CefLibraryAnchorState anchor;
        private bool disposed, accessVerified;

        internal LibraryRecoveryInspection(CefProtectedProfileLease owner,
            CefProtectedDirectoryLease.LibraryRecoverySnapshot snapshot, CefLibraryAnchorState anchor)
        {
            this.owner = owner;
            this.snapshot = snapshot;
            this.anchor = anchor;
        }

        internal void RequireCurrent()
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            try
            {
                owner.RequireCurrent();
                if (owner.profileLock is null)
                    throw new UnauthorizedAccessException("CEF exclusive profile ownership required.");
                snapshot.RequireSnapshotCurrent();
                owner.RequireCurrent();
            }
            catch { owner.retired = true; throw; }
        }

        internal void RequireUserAccess(SafeAccessTokenHandle access)
        {
            accessVerified = false;
            try
            {
                ArgumentNullException.ThrowIfNull(access);
                RequireCurrent();
                if (access.IsInvalid || access.IsClosed)
                    throw new UnauthorizedAccessException("CEF recovery access token unavailable.");
                // Check all existing profile ancestors and fixed directories
                // using the existing policy before the narrower read probe.
                owner.RequireUserAccess(access);
                WindowsIdentity.RunImpersonated(access, () => snapshot.RequireUserReadAccess());
                RequireCurrent();
                accessVerified = true;
            }
            catch { owner.retired = true; throw; }
        }

        // One observation per access check; caller must serialize the
        // registration/token lifetime and independently supply the anchor/root.
        internal CefLibraryRecoveryObservation Inspect(CefLibraryKeyLease key, ReadOnlySpan<byte> protectedRoot)
        {
            ArgumentNullException.ThrowIfNull(key);
            try
            {
                RequireCurrent();
                if (!accessVerified)
                    throw new UnauthorizedAccessException("CEF recovery user access not verified.");
                accessVerified = false;
                var result = snapshot.Inspect(key, anchor, protectedRoot);
                RequireCurrent();
                return result;
            }
            catch
            {
                accessVerified = false;
                owner.retired = true;
                key.Revoke();
                throw;
            }
        }

        // One verified read-only snapshot; do not grant append access.
        internal Veil.Desktop.CefMigrationBaseline ReadMigrationBaseline(CefLibraryKeyLease key,
            ReadOnlySpan<byte> protectedRoot, Func<CefLibraryAnchorState> readAnchor,
            Func<byte[]?> readJournal, Func<bool> current)
        {
            try
            {
                RequireCurrent();
                if (!accessVerified) throw new UnauthorizedAccessException("Migration baseline user access not verified.");
                accessVerified = false;
                bool Current()
                {
                    if (!current()) return false;
                    RequireCurrent();
                    return current();
                }
                return CefMigrationBaselineReader.Read(key, anchor, protectedRoot,
                    new EvidenceStorage(snapshot, readAnchor, readJournal), Current);
            }
            catch { accessVerified = false; owner.retired = true; key.Revoke(); throw; }
        }

        internal CefLibraryRecoveryEvidence? InspectEvidence(CefLibraryKeyLease key, Guid store,
            ReadOnlySpan<byte> protectedRoot, Func<CefLibraryAnchorState> readAnchor,
            Func<byte[]?> readJournal, Func<bool> current)
        {
            try
            {
                RequireCurrent();
                if (!accessVerified) throw new UnauthorizedAccessException("Recovery evidence user access not verified.");
                accessVerified = false;
                var result = CefLibraryRecoveryInspector.Inspect(key, store, protectedRoot,
                    new EvidenceStorage(snapshot, readAnchor, readJournal), () =>
                    {
                        if (!current()) return false;
                        RequireCurrent();
                        return current();
                    });
                if (result is null) owner.retired = true;
                else RequireCurrent();
                return result;
            }
            catch { accessVerified = false; owner.retired = true; key.Revoke(); throw; }
        }

        // Reuse the retained read-only snapshot and protected journal.
        internal CefLibraryRecoveryEvidence? InspectMatchedMigration(CefMigrationBoundClaim claim,
            CefLibraryKeyLease key, Guid store, ReadOnlySpan<byte> protectedRoot,
            Func<CefLibraryAnchorState> readAnchor, Func<byte[]?> readJournal, Func<bool> current)
        {
            try
            {
                RequireCurrent();
                if (!accessVerified) throw new UnauthorizedAccessException("Migration recovery user access not verified.");
                accessVerified = false;
                bool Current()
                {
                    if (!current()) return false;
                    RequireCurrent();
                    return current();
                }
                var result = CefMigrationTransactionMatch.Inspect(claim, key, store, protectedRoot,
                    new EvidenceStorage(snapshot, readAnchor, readJournal), Current);
                if (result is null) owner.retired = true;
                else RequireCurrent();
                return result;
            }
            catch { accessVerified = false; owner.retired = true; key.Revoke(); throw; }
        }

        internal CefMigrationTransactionMatch.CompletionPlan? InspectMigrationCompletion(CefMigrationBoundClaim claim,
            CefLibraryKeyLease key, Guid store, ReadOnlySpan<byte> protectedRoot,
            Func<CefLibraryAnchorState> readAnchor, Func<byte[]?> readJournal, Func<bool> current)
        {
            try
            {
                RequireCurrent();
                if (!accessVerified) throw new UnauthorizedAccessException("Migration recovery user access not verified.");
                accessVerified = false;
                bool Current()
                {
                    if (!current()) return false;
                    RequireCurrent();
                    return current();
                }
                var result = CefMigrationTransactionMatch.PlanCompletion(claim, key, store, protectedRoot,
                    new EvidenceStorage(snapshot, readAnchor, readJournal), Current);
                if (result is null) owner.retired = true;
                else
                {
                    RequireCurrent();
                    if (!Current()) { owner.retired = true; key.Revoke(); return null; }
                }
                return result;
            }
            catch { accessVerified = false; owner.retired = true; key.Revoke(); throw; }
        }

        internal CefMigrationCompletionRestartObservation? InspectMigrationRestart(CefMigrationBoundClaim claim,
            CefLibraryKeyLease key, Guid store, ReadOnlySpan<byte> protectedRoot,
            Func<CefLibraryAnchorState> readAnchor, Func<byte[]?> readJournal, CefMigrationTransactionMatch.CompletionPlan reviewed, Func<bool> current)
        {
            try
            {
                RequireCurrent();
                if (!accessVerified) throw new UnauthorizedAccessException("Migration recovery user access not verified.");
                accessVerified = false;
                bool Current()
                {
                    if (!current()) return false;
                    RequireCurrent();
                    return current();
                }
                var result = CefMigrationTransactionMatch.ObserveRestart(claim, key, store, protectedRoot,
                    new EvidenceStorage(snapshot, readAnchor, readJournal), reviewed, Current);
                if (result is null) owner.retired = true;
                else
                {
                    RequireCurrent();
                    if (!Current()) { owner.retired = true; key.Revoke(); return null; }
                }
                return result;
            }
            catch { accessVerified = false; owner.retired = true; key.Revoke(); throw; }
        }

        // One verified read-only generation snapshot for the entire
        // recovery operation. No stage or append access is granted.
        internal CefLibraryRecoveryFinalizationResult FinalizeEvidence(CefLibraryKeyLease key, Guid store,
            ReadOnlySpan<byte> protectedRoot,
            Func<CefLibraryAnchorState> readAnchor, ICefLibraryRecoveryJournalStorage journal,
            Func<CefLibraryRecoveryEvidence, ICefLibraryRecoveryEvidenceStorage, Func<bool>, CefLibraryRecoveryFinalizationResult> run,
            Func<bool> current)
        {
            ArgumentNullException.ThrowIfNull(key);
            try
            {
                RequireCurrent();
                if (!accessVerified) throw new UnauthorizedAccessException("Recovery evidence user access not verified.");
                accessVerified = false;
                bool Current()
                {
                    if (!current()) return false;
                    RequireCurrent();
                    return current();
                }
                var storage = new EvidenceStorage(snapshot, readAnchor, journal.ReadRecord);
                var reviewed = CefLibraryRecoveryInspector.Inspect(key, store, protectedRoot, storage, Current);
                if (reviewed?.Disposition != CefLibraryRecoveryDisposition.ArmedAnchored)
                    return CefLibraryRecoveryFinalizationResult.Refused;
                return run(reviewed, storage, Current);
            }
            finally { accessVerified = false; owner.retired = true; key.Revoke(); }
        }

        private sealed class EvidenceStorage(CefProtectedDirectoryLease.LibraryRecoverySnapshot snapshot,
            Func<CefLibraryAnchorState> readAnchor, Func<byte[]?> readJournal) : ICefLibraryRecoveryEvidenceStorage
        {
            public CefLibraryAnchorState ReadAnchor() => readAnchor();
            public byte[]? ReadJournal() => readJournal();
            public IEnumerable<string> ReadNames() => snapshot.ReadEvidenceNames();
            public byte[]? ReadOwnedEntry(string name) => snapshot.ReadEvidenceEntry(name);
        }

        public void Dispose()
        {
            if (disposed) return;
            disposed = true;
            accessVerified = false;
            snapshot.Dispose();
        }
    }

    // Append lifetime; caller retains the verified token, exclusive profile
    // and authenticated snapshot until the synchronous transaction returns.
    internal LibraryAppendAccess AuthorizeLibraryAppend(
        SafeAccessTokenHandle access, CefLibraryAnchorState anchor)
    {
        CefProtectedDirectoryLease.LibraryRecoverySnapshot? snapshot = null;
        try
        {
            RequireUserAccess(access);
            if (Directory.EnumerateFileSystemEntries(layout.EngineRoot).Any(path =>
                string.Equals(path, layout.LibraryFile, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(path, layout.LibraryStageFile, StringComparison.OrdinalIgnoreCase)))
                throw new UnauthorizedAccessException("Existing legacy library evidence requires recovery.");
            snapshot = CefProtectedDirectoryLease.LibraryRecoverySnapshot.Open(
                layout.LibraryGenerationRoot, volume, readStatus, authorityCurrent, anchor);
            var append = new LibraryAppendAccess(this, snapshot, access);
            append.RequireCurrent();
            return append;
        }
        catch
        {
            retired = true;
            snapshot?.Dispose();
            throw;
        }
    }

    internal sealed class LibraryAppendAccess : IDisposable
    {
        private readonly CefProtectedProfileLease owner;
        private readonly CefProtectedDirectoryLease.LibraryRecoverySnapshot snapshot;
        private readonly SafeAccessTokenHandle access;
        private bool disposed;

        internal LibraryAppendAccess(CefProtectedProfileLease owner,
            CefProtectedDirectoryLease.LibraryRecoverySnapshot snapshot, SafeAccessTokenHandle access)
        {
            this.owner = owner;
            this.snapshot = snapshot;
            this.access = access;
        }

        internal string Root => owner.layout.LibraryGenerationRoot;

        internal string[] Observe(int generation, int phase)
        {
            RequireCurrent();
            return snapshot.ObserveAppend(generation, phase);
        }

        internal byte[]? ReadPrefix(int generation)
        {
            RequireCurrent();
            return snapshot.ReadAppendPrefix(generation);
        }

        // During mutation, do not reopen the exclusive staged file through
        // the general tree walker. The transaction separately checks the
        // exact generation namespace and the original stage handle.
        private void RequireOwner()
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            ObjectDisposedException.ThrowIf(owner.disposed, owner);
            if (owner.retired || owner.profileLock is null || access.IsClosed || access.IsInvalid)
                throw new UnauthorizedAccessException("Append lifetime unavailable.");
            RequireAuthority(owner.volume, owner.readStatus, owner.authorityCurrent);
            foreach (var directory in owner.directories) directory.RequireCurrent(owner.readStatus);
            owner.profileLock.RequireCurrent(owner.readStatus);
            owner.RequireLog();
            if (Directory.EnumerateFileSystemEntries(owner.layout.EngineRoot).Any(path =>
                string.Equals(path, owner.layout.LibraryFile, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(path, owner.layout.LibraryStageFile, StringComparison.OrdinalIgnoreCase)))
                throw new UnauthorizedAccessException("Legacy evidence appeared during append.");
            owner.InspectExistingTree(appendOwnsGenerations: true);
            owner.RequireLog();
            owner.profileLock.RequireCurrent(owner.readStatus);
            RequireAuthority(owner.volume, owner.readStatus, owner.authorityCurrent);
        }

        internal bool RequireCurrent()
        {
            try
            {
                RequireOwner();
                WindowsIdentity.RunImpersonated(access, () => snapshot.RequireUserAppendAccess());
                RequireOwner();
                return true;
            }
            catch { owner.retired = true; throw; }
        }

        internal CefProtectedDirectoryLease.LibraryStage CreateStage(int generation, ReadOnlySpan<byte> encoded,
            Func<bool> transactionCurrent)
        {
            RequireCurrent();
            return CefProtectedDirectoryLease.LibraryStage.Create(Root, owner.volume,
                owner.readStatus, () => transactionCurrent() && RequireCurrent(), generation, encoded, access);
        }

        public void Dispose()
        {
            if (disposed) return;
            disposed = true;
            snapshot.Dispose();
        }
    }

    // Read-only snapshot, not a permit. No native creation path consumes
    // this plan yet; the future caller must retain this lease through drain.
    internal IReadOnlyDictionary<string, string?> VerifiedEnvironment()
    {
        RequireCurrent();
        return environment;
    }

    // Installed preparation must not accidentally expose a launch
    // environment from a mere read-only profile inspection. Only the
    // broker's own retained exclusive lock qualifies, not a busy-file
    // observation or a desktop claim. Still not permission to resume.
    internal IReadOnlyDictionary<string, string?> VerifiedExclusiveEnvironment()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (profileLock is null)
            throw new UnauthorizedAccessException("CEF exclusive profile ownership required.");
        return VerifiedEnvironment();
    }

    // Only fixed OPEN_EXISTING operations are impersonated. Backend and
    // generation checks remain outside the user scope. This is a snapshot,
    // not proof of descendant ACLs or future sandbox access.
    internal void RequireUserAccess(SafeAccessTokenHandle access)
    {
        ArgumentNullException.ThrowIfNull(access);
        RequireCurrent();
        if (profileLock is null)
            throw new UnauthorizedAccessException("CEF exclusive profile ownership required.");
        try
        {
            if (access.IsInvalid || access.IsClosed)
                throw new UnauthorizedAccessException("CEF profile access token unavailable.");
            WindowsIdentity.RunImpersonated(access, () =>
            {
                int writableStart = directories.Count - 5; // product root + four fixed directories
                for (int i = 0; i < directories.Count; ++i)
                    directories[i].RequireUserAccess(i >= writableStart);
                log?.RequireUserAccess();
            });
            RequireCurrent();
        }
        catch
        {
            retired = true;
            throw;
        }
    }

    public void Dispose()
    {
        if (disposed) return;
        retired = disposed = true;
        // Retain the exclusive lock until other profile pins have been
        // closed. No new owner should acquire it during normal disposal.
        try { log?.Dispose(); }
        finally
        {
            try
            {
                try { provisionedLibrary?.Dispose(); }
                finally { for (int i = directories.Count - 1; i >= 0; --i) directories[i].Dispose(); }
            }
            finally { profileLock?.Dispose(); }
        }
    }
}
