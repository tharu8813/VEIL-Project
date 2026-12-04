// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using System.Security.Principal;
using System.Security.AccessControl;
using Microsoft.Win32.SafeHandles;
using Veil.Desktop;
using Microsoft.Win32;
using Veil.VolumeBroker;

// Disposable, cooperative Windows experiment only. Retained stage handles
// do not establish production ancestor custody or power-loss durability.
internal static class CefLibraryCommitWindowsFixture
{
    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    internal sealed class Storage(string directory, Guid fixture, string sid, Guid store,
        byte[] blob, CefLibraryKeyLease key, string fault, string volume, BackendStatus syntheticStatus,
        CefProtectedProfileLease.LibraryAppendAccess? profileAccess = null, Action<string>? checkpoint = null) : ICefLibraryCommitStorage, IDisposable
    {
        internal bool Current = true;
        internal int AnchorCalls;
        internal bool CurrentForCommit() => Current && (profileAccess?.RequireCurrent() ?? true);
        private CefProtectedDirectoryLease.LibraryStage? stage;
        private int stageGeneration;
        private CefProtectedDirectoryLease.LibraryRecoverySnapshot? prefix;
        private int baseGeneration, phase;
        public void Dispose()
        {
            try { stage?.Dispose(); }
            finally { stage = null; prefix?.Dispose(); prefix = null; }
        }
        internal void RetainPrefix(CefLibraryAnchorState expected)
        {
            if (prefix is not null || stage is not null) throw new InvalidOperationException("Prefix already retained.");
            if (profileAccess is not null && !string.Equals(directory, profileAccess.Root, StringComparison.Ordinal))
                throw new UnauthorizedAccessException("Append fixture root mismatch.");
            baseGeneration = expected.Generation;
            prefix = CefProtectedDirectoryLease.LibraryRecoverySnapshot.Open(directory, volume,
                () => syntheticStatus, () => Current, expected);
        }
        private string[] ObservePrefix() => (prefix ?? throw new InvalidOperationException("Missing retained prefix."))
            .ObserveAppend(baseGeneration, phase);
        private void VerifyPrefixSharing()
        {
            for (int i = 1; i <= baseGeneration; i++)
            {
                string path = Name(i);
                Reject(() => { using var denied = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite); },
                    "Retained prefix permitted competing write.");
                Reject(() => File.Delete(path), "Retained prefix permitted delete.");
            }
        }
        private string Name(int generation, bool stage = false) =>
            Path.Combine(directory, CefLibraryGenerationCatalog.Name(generation, stage));

        public CefLibraryAnchorState ReadAnchor() =>
            CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid, store, blob);

        public IEnumerable<string> ReadNames() =>
            prefix is null ? Directory.EnumerateFileSystemEntries(directory).Select(path => Path.GetFileName(path)!) : ObservePrefix();

        public byte[]? ReadOwnedGeneration(int generation)
        {
            if (prefix is not null)
            {
                _ = ObservePrefix();
                if (generation <= baseGeneration) return prefix.ReadAppendPrefix(generation);
                if (stage is not null && generation == stageGeneration && phase == 2) return stage.ReadPublished(generation);
                throw new InvalidDataException("Unretained append generation.");
            }
            if (stage is not null && generation == stageGeneration) return stage.ReadPublished(generation);
            using var file = new FileStream(Name(generation), FileMode.Open, FileAccess.Read, FileShare.Read);
            if (file.Length is <= 0 or > CefLibraryGenerationEnvelope.MaximumEncodedBytes)
                throw new InvalidDataException("Unexpected fixture generation size.");
            byte[] bytes = new byte[(int)file.Length];
            try
            {
                file.ReadExactly(bytes);
                if (file.ReadByte() != -1) throw new InvalidDataException("Unexpected fixture generation suffix.");
                return bytes;
            }
            catch { CryptographicOperations.ZeroMemory(bytes); throw; }
        }

        public void StageNew(int generation, ReadOnlySpan<byte> encoded)
        {
            if (stage is not null || generation != baseGeneration + 1 || phase != 0) throw new InvalidOperationException("Stage already retained or unexpected.");
            _ = ObservePrefix();
            VerifyPrefixSharing();
            stage = profileAccess is null
                ? CefProtectedDirectoryLease.LibraryStage.Create(directory, volume,
                    () => syntheticStatus, () => Current, generation, encoded)
                : profileAccess.CreateStage(generation, encoded, () => Current);
            stageGeneration = generation;
            phase = 1;
            _ = ObservePrefix();
            VerifyPrefixSharing();
            Reject(() => { using var denied = new FileStream(Name(generation, true), FileMode.Open, FileAccess.Write, FileShare.ReadWrite); },
                "Retained stage permitted competing write.");
            checkpoint?.Invoke("stage");
            if (fault == "stage") throw new IOException("Synthetic stage interruption.");
            if (fault == "revoke") Current = false;
        }

        public void PublishNew(int generation)
        {
            if (stage is null || generation != stageGeneration) throw new InvalidOperationException("Missing retained stage.");
            _ = ObservePrefix();
            VerifyPrefixSharing();
            stage.Publish();
            phase = 2;
            _ = ObservePrefix();
            VerifyPrefixSharing();
            checkpoint?.Invoke("publish");
            if (fault == "publish") throw new IOException("Synthetic publication interruption.");
            if (fault == "prefix-change")
                File.WriteAllText(Name(generation + 1, true), "unexpected next stage");
        }

        public bool AdvanceAnchor(CefLibraryAnchorState expected, ReadOnlySpan<byte> published)
        {
            _ = ObservePrefix();
            VerifyPrefixSharing();
            AnchorCalls++;
            if (stage is null || expected.Generation + 1 != stageGeneration) throw new InvalidOperationException("Missing retained publication.");
            // The original source handle remains held through the registry write.
            Reject(() => File.Delete(Name(stageGeneration)), "Retained publication permitted delete before anchor write.");
            if (fault == "anchor-refuse") return false;
            bool advanced = CefLibraryAnchorRegistryReader.AdvanceFixture(fixture, sid, expected, blob,
                key, published, () => { _ = ObservePrefix(); return Current && (profileAccess?.RequireCurrent() ?? true); }, interruptAfterWrite: fault == "anchor-write") ==
                CefLibraryAnchorRegistryReader.WriteResult.FlushedAndObserved;
            if (advanced) checkpoint?.Invoke("anchor");
            return advanced;
        }
    }

    private static void Reject(Action action, string message)
    {
        bool rejected = false;
        try { action(); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException or System.ComponentModel.Win32Exception) { rejected = true; }
        Check(rejected, message);
    }

    private static void RunProfile(string volume, BackendStatus status, SafeAccessTokenHandle userAccess,
        RegistryKey software, string descriptor, string sid)
    {
        var fixture = Guid.NewGuid();
        var store = Guid.NewGuid();
        string containerName = "VEIL.CefLibraryAnchor.AclFixture." + fixture.ToString("N");
        string root = Directory.CreateTempSubdirectory("veil-cef-profile-append-").FullName;
        var layout = new CefProfileLayout(root);
        string windows = Path.Combine(Path.GetPathRoot(root)!, "veil-synthetic-system-" + Guid.NewGuid().ToString("N"));
        byte[] rootKey = RandomNumberGenerator.GetBytes(32);
        byte[] blob = "synthetic-profile-append-root"u8.ToArray();
        try
        {
            foreach (string path in layout.Directories) Directory.CreateDirectory(path);
            Directory.CreateDirectory(layout.LibraryGenerationRoot);
            File.WriteAllText(Path.Combine(root, "profile.lock"), "synthetic");
            using var container = CefLibraryAnchorAclFixture.CreateNew(software, containerName, descriptor);
            try
            {
                Check(CefLibraryAnchorRegistryReader.EnrollFixture(fixture, sid, store, blob,
                    SHA256.HashData(blob), () => true) == CefLibraryAnchorRegistryReader.WriteResult.FlushedAndObserved,
                    "Profile append enrollment failed.");
                var genesis = CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid, store, blob);
                var directory = new DirectoryInfo(layout.LibraryGenerationRoot);
                var acl = directory.GetAccessControl(AccessControlSections.Access);
                var deny = new FileSystemAccessRule(new SecurityIdentifier(sid), FileSystemRights.CreateFiles, AccessControlType.Deny);
                acl.AddAccessRule(deny);
                using (var denied = CefProtectedProfileLease.OpenExclusive(root, volume, windows, () => status, () => true))
                {
                    try
                    {
                        directory.SetAccessControl(acl);
                        Reject(() => denied.AuthorizeLibraryAppend(userAccess, genesis), "Profile append accepted denied create access.");
                    }
                    finally
                    {
                        var liveAcl = directory.GetAccessControl(AccessControlSections.Access);
                        liveAcl.RemoveAccessRuleSpecific(deny);
                        directory.SetAccessControl(liveAcl);
                    }
                    Reject(() => denied.AuthorizeLibraryAppend(userAccess, genesis), "Denied profile append lifetime revived.");
                }
                Check(!Directory.EnumerateFileSystemEntries(layout.LibraryGenerationRoot).Any() &&
                    CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid, store, blob).Matches(genesis),
                    "Denied profile append changed storage or anchor.");
                var coordinator = new CefLibraryCommitCoordinator(new CefBrokerOperationGate());
                using (var key = CefLibraryKeyLease.Open(store, rootKey, () => true))
                {
                    var receipt = coordinator.CommitAsync(key, () => true, current =>
                    {
                        using var profile = CefProtectedProfileLease.OpenExclusive(root, volume, windows, () => status, current);
                        using var access = profile.AuthorizeLibraryAppend(userAccess, genesis);
                        using var storage = new Storage(access.Root, fixture, sid, store, blob, key, "", volume, status, access);
                        storage.RetainPrefix(genesis);
                        return new CefLibraryCommitTransaction().Commit(key, genesis, blob, "profile append"u8,
                            storage, () => current() && storage.CurrentForCommit());
                    }).GetAwaiter().GetResult();
                    Check(receipt == CefLibraryCommitResult.Committed, "User-authorized profile append failed.");
                }
                var observed = CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid, store, blob);
                using (var profile = CefProtectedProfileLease.OpenExclusive(root, volume, windows, () => status, () => true))
                using (var inspection = profile.InspectLibraryRecovery(observed))
                using (var key = CefLibraryKeyLease.Open(store, rootKey, () => true))
                {
                    inspection.RequireUserAccess(userAccess);
                    Check(observed.Generation == 1 && !inspection.Inspect(key, blob).RecoveryRequired,
                        "Profile append did not authenticate on independent reopen.");
                }
            }
            finally
            {
                using var leaf = container.OpenSubKey(store.ToString("N"));
                if (leaf is not null)
                {
                    leaf.Dispose();
                    CefLibraryAnchorAclFixture.DeleteKnownLeaf(container, store.ToString("N"));
                }
                container.Dispose();
                CefLibraryAnchorAclFixture.DeleteKnownLeaf(software, containerName);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rootKey);
            File.Delete(Path.Combine(layout.LibraryGenerationRoot, CefLibraryGenerationCatalog.Name(1, true)));
            File.Delete(Path.Combine(layout.LibraryGenerationRoot, CefLibraryGenerationCatalog.Name(1)));
            Directory.Delete(layout.LibraryGenerationRoot);
            foreach (string path in layout.Directories.Reverse()) Directory.Delete(path);
            File.Delete(Path.Combine(root, "profile.lock"));
            Directory.Delete(root, recursive: false);
        }
        Console.WriteLine("PASS: profile-bound user-authorized append and denied creation");
    }

    internal static void Run(string volume, BackendStatus syntheticStatus)
    {
        using var identity = WindowsIdentity.GetCurrent();
        string sid = identity.User!.Value;
        string descriptor = "O:" + sid + "D:P(A;;KA;;;SY)(A;;KA;;;BA)" +
            (sid is "S-1-5-18" or "S-1-5-32-544" ? "" : "(A;;KA;;;" + sid + ")");
        using var hive = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64);
        using var software = hive.OpenSubKey("SOFTWARE", writable: true)!;
        foreach (string fault in new[] { "", "stage", "revoke", "publish", "anchor-refuse", "anchor-write" })
        {
            var fixture = Guid.NewGuid();
            var store = Guid.NewGuid();
            string containerName = "VEIL.CefLibraryAnchor.AclFixture." + fixture.ToString("N");
            string directory = Directory.CreateTempSubdirectory("veil-cef-commit-").FullName;
            byte[] rootKey = RandomNumberGenerator.GetBytes(32);
            byte[] blob = "synthetic-windows-commit-root"u8.ToArray();
            try
            {
                using var container = CefLibraryAnchorAclFixture.CreateNew(software, containerName, descriptor);
                try
                {
                    Check(CefLibraryAnchorRegistryReader.EnrollFixture(fixture, sid, store, blob,
                        SHA256.HashData(blob), () => true) == CefLibraryAnchorRegistryReader.WriteResult.FlushedAndObserved,
                        "Windows commit enrollment failed.");
                    var genesis = CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid, store, blob);
                    using var key = CefLibraryKeyLease.Open(store, rootKey, () => true);
                    using var storage = new Storage(directory, fixture, sid, store, blob, key, fault, volume, syntheticStatus);
                    storage.RetainPrefix(genesis);
                    var result = new CefLibraryCommitTransaction().Commit(key, genesis, blob,
                        "first fixture payload"u8, storage, () => storage.Current);
                    storage.Dispose(); // release only after commit or refusal, before independent reopen
                    Check(result == (fault == "" ? CefLibraryCommitResult.Committed : CefLibraryCommitResult.RecoveryRequired),
                        "Unexpected Windows commit outcome: " + fault);
                    Check(key.IsRevoked == (fault != ""), "Windows commit key retirement mismatch: " + fault);
                    Check(storage.AnchorCalls == (fault is "" or "anchor-refuse" or "anchor-write" ? 1 : 0),
                        "Unexpected Windows anchor call: " + fault);
                    bool stageExpected = fault is "stage" or "revoke";
                    Check(File.Exists(Path.Combine(directory, CefLibraryGenerationCatalog.Name(1, true))) == stageExpected &&
                        File.Exists(Path.Combine(directory, CefLibraryGenerationCatalog.Name(1))) != stageExpected,
                        "Windows commit did not preserve interruption evidence: " + fault);

                    // Independent reopen uses a new key lease and freshly read registry anchor.
                    // It observes current state only, not reboot/power-loss durability.
                    using var reopened = CefLibraryKeyLease.Open(store, rootKey, () => true);
                    var observed = CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid, store, blob);
                    CefLibraryRecoveryObservation recovery;
                    using (var snapshot = CefProtectedDirectoryLease.LibraryRecoverySnapshot.Open(directory, volume,
                        () => syntheticStatus, () => true, observed))
                    {
                        if (!stageExpected)
                        {
                            string finalPath = Path.Combine(directory, CefLibraryGenerationCatalog.Name(1));
                            Reject(() => { using var deniedWrite = new FileStream(finalPath, FileMode.Open, FileAccess.Write, FileShare.ReadWrite); },
                                "Retained generation permitted competing write.");
                            Reject(() => File.Delete(finalPath), "Retained generation permitted delete.");
                            recovery = snapshot.Inspect(reopened, observed, blob);
                        }
                        else
                        {
                            // Pending stage must not be opened by the snapshot.
                            using var busyStage = new FileStream(Path.Combine(directory, CefLibraryGenerationCatalog.Name(1, true)),
                                FileMode.Open, FileAccess.ReadWrite, FileShare.None);
                            recovery = snapshot.Inspect(reopened, observed, blob);
                        }
                    }
                    Check(observed.Generation == (fault is "" or "anchor-write" ? 1 : 0),
                        "Unexpected reopened Windows anchor: " + fault);
                    Check(recovery.RecoveryRequired == (fault is "stage" or "revoke" or "publish" or "anchor-refuse"),
                        "Unexpected reopened Windows recovery state: " + fault);
                    Check(recovery.PendingGeneration == (stageExpected ? 1 : (int?)null),
                        "Pending Windows stage observation mismatch: " + fault);
                    if (fault == "")
                    {
                        using var nextStorage = new Storage(directory, fixture, sid, store, blob, reopened, "", volume, syntheticStatus);
                        nextStorage.RetainPrefix(observed);
                        Check(new CefLibraryCommitTransaction().Commit(reopened, observed, blob,
                            "second fixture payload"u8, nextStorage, () => nextStorage.Current) == CefLibraryCommitResult.Committed,
                            "Second Windows generation append failed.");
                        nextStorage.Dispose();
                        var second = nextStorage.ReadAnchor();
                        Check(second.Generation == 2 &&
                            !reopened.InspectRecovery(second, blob, nextStorage.ReadNames(), nextStorage.ReadOwnedGeneration).RecoveryRequired,
                            "Reopened Windows chain did not authenticate.");
                        bool snapshotCurrent = true;
                        using var stable = CefProtectedDirectoryLease.LibraryRecoverySnapshot.Open(directory, volume,
                            () => syntheticStatus, () => snapshotCurrent, second);
                        Check(!stable.Inspect(reopened, second, blob).RecoveryRequired, "Retained two-generation snapshot failed.");
                        string unexpected = Path.Combine(directory, CefLibraryGenerationCatalog.Name(3, true));
                        try
                        {
                            File.WriteAllText(unexpected, "synthetic namespace change");
                            Reject(() => stable.Inspect(reopened, second, blob), "Changed namespace accepted.");
                            Check(reopened.IsRevoked, "Namespace change did not revoke key.");
                        }
                        finally { File.Delete(unexpected); }
                        using var freshKey = CefLibraryKeyLease.Open(store, rootKey, () => true);
                        Reject(() => stable.Inspect(freshKey, second, blob), "Retired snapshot revived.");
                        using var newKey = CefLibraryKeyLease.Open(store, rootKey, () => true);
                        using var revocable = CefProtectedDirectoryLease.LibraryRecoverySnapshot.Open(directory, volume,
                            () => syntheticStatus, () => snapshotCurrent, second);
                        snapshotCurrent = false;
                        Reject(() => revocable.Inspect(newKey, second, blob), "Revoked snapshot accepted.");
                        snapshotCurrent = true;
                        Check(newKey.IsRevoked, "Snapshot authority loss did not retire key.");
                        // Release read-only snapshots before the next test transaction.
                        revocable.Dispose(); stable.Dispose();
                        using var interruptedKey = CefLibraryKeyLease.Open(store, rootKey, () => true);
                        using var changed = new Storage(directory, fixture, sid, store, blob, interruptedKey,
                            "prefix-change", volume, syntheticStatus);
                        changed.RetainPrefix(second);
                        Check(new CefLibraryCommitTransaction().Commit(interruptedKey, second, blob,
                            "third fixture payload"u8, changed, () => changed.Current) == CefLibraryCommitResult.RecoveryRequired,
                            "Unexpected append namespace did not require recovery.");
                        changed.Dispose();
                        Check(interruptedKey.IsRevoked && changed.AnchorCalls == 0 && changed.ReadAnchor().Matches(second) &&
                            File.Exists(Path.Combine(directory, CefLibraryGenerationCatalog.Name(3))) &&
                            File.Exists(Path.Combine(directory, CefLibraryGenerationCatalog.Name(4, true))),
                            "Namespace failure advanced anchor or lost append evidence.");
                    }
                    // Even a consistent readback after interrupted anchor write is
                    // not permission to retry or automatically recover.
                }
                finally
                {
                    using var leaf = container.OpenSubKey(store.ToString("N"));
                    if (leaf is not null)
                    {
                        leaf.Dispose();
                        CefLibraryAnchorAclFixture.DeleteKnownLeaf(container, store.ToString("N"));
                    }
                    container.Dispose();
                    CefLibraryAnchorAclFixture.DeleteKnownLeaf(software, containerName);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(rootKey);
                // Delete only fixed names in the unique disposable fixture.
                foreach (int generation in new[] { 1, 2, 3, 4 })
                {
                    File.Delete(Path.Combine(directory, CefLibraryGenerationCatalog.Name(generation, true)));
                    File.Delete(Path.Combine(directory, CefLibraryGenerationCatalog.Name(generation)));
                }
                Directory.Delete(directory, recursive: false);
            }
        }
        Console.WriteLine("PASS: disposable Windows file and registry commit interruption/reopen matrix");
        RunProfile(volume, syntheticStatus, identity.AccessToken, software, descriptor, sid);
    }
}
