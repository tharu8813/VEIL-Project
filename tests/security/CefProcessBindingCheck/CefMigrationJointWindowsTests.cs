// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using System.Security.Principal;
using Veil.Desktop;
using Veil.VolumeBroker;

// Real source and generation handles; synthetic volume and journal state.
// This is not the installed root/registry/profile admission path.
internal static class CefMigrationJointWindowsTests
{
    private sealed class Storage(CefProtectedDirectoryLease.LibraryRecoverySnapshot snapshot,
        CefLibraryAnchorState anchor, Func<byte[]> journal) : ICefLibraryRecoveryEvidenceStorage
    {
        public CefLibraryAnchorState ReadAnchor() => anchor;
        public byte[]? ReadJournal() => journal();
        public IEnumerable<string> ReadNames() => snapshot.ReadEvidenceNames();
        public byte[]? ReadOwnedEntry(string name) => snapshot.ReadEvidenceEntry(name);
    }

    private static void Check(bool ok, string message)
    {
        if (!ok) throw new InvalidOperationException(message);
    }

    internal static void Run(string volume, BackendStatus status)
    {
        using var identity = WindowsIdentity.GetCurrent();
        foreach (string mode in new[] { "valid", "source-pending", "destination-pending", "journal-armed" })
        {
            string directory = Directory.CreateTempSubdirectory("veil-joint-migration-").FullName;
            string path = Path.Combine(directory, "browser-state.json");
            string generations = Path.Combine(directory, "generations");
            byte[] root = RandomNumberGenerator.GetBytes(32);
            byte[] blob = "joint-native-fixture"u8.ToArray();
            Guid store = Guid.NewGuid();
            var anchor = CefLibraryAnchorState.CreateGenesis(store, blob);
            var clean = CefLibraryRecoveryJournalRecord.CleanGenesis(anchor);
            byte[] journal = clean.CopyRecord();
            try
            {
                Directory.CreateDirectory(generations);
                File.WriteAllText(path, """{"Bookmarks":[],"History":[{"Title":"visit","Url":"https://example.invalid/","Visited":"2026-01-01T09:00:00+09:00"}]}""");
                byte[] original = File.ReadAllBytes(path);
                using (var key = CefLibraryKeyLease.Open(store, root, () => true))
                using (var source = CefLegacyMigrationSource.Open(directory, volume, () => status, identity.AccessToken, () => true))
                using (var snapshot = CefProtectedDirectoryLease.LibraryRecoverySnapshot.Open(generations, volume,
                    () => status, () => true, anchor))
                {
                    var storage = new Storage(snapshot, anchor, () => journal);
                    CefMigrationBaseline ReadBaseline()
                    {
                        WindowsIdentity.RunImpersonated(identity.AccessToken, snapshot.RequireUserReadAccess);
                        return CefMigrationBaselineReader.Read(key, anchor, blob, storage, () => true);
                    }
                    bool completed = false, reviewed = false;
                    try
                    {
                        completed = CefMigrationJointObservation.Run(ReadBaseline, source.Observe, () => true, observe =>
                        {
                            var pair = observe();
                            reviewed = true;
                            Check(pair.Baseline.StoreId == store && pair.Source.History.Single().Title == "visit",
                                "Joint native observation mismatch.");
                            if (mode == "source-pending") File.WriteAllBytes(path + ".new", [1]);
                            if (mode == "destination-pending") File.WriteAllBytes(Path.Combine(generations,
                                CefLibraryGenerationCatalog.Name(1, true)), [1]);
                            if (mode == "journal-armed") journal = clean.Arm().CopyRecord();
                            return true;
                        });
                    }
                    catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
                        System.ComponentModel.Win32Exception or InvalidOperationException) { }
                    Check(reviewed && completed == (mode == "valid"), "Native joint outcome: " + mode);
                }
                Check(File.ReadAllBytes(path).SequenceEqual(original), "Joint observation changed legacy source.");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(root);
                Directory.Delete(directory, recursive: true);
            }
        }
        Console.WriteLine("PASS: joint retained source and generation observation (4 scenarios)");
    }
}
