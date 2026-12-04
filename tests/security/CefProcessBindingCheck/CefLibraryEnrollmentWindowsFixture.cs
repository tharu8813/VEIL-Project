// SPDX-License-Identifier: MPL-2.0
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32;
using Veil.VolumeBroker;

// Disposable Windows experiment: pre-created private directories and HKCU
// container, no actual installed service, machine enrollment or repair.
internal static class CefLibraryEnrollmentWindowsFixture
{
    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private sealed class Storage(string root, string generations, RegistryKey container,
        Guid fixture, SecurityIdentifier sid, Guid store, string fileSddl, string fault)
        : ICefLibraryEnrollmentStorage, IDisposable
    {
        private FileStream? retained;
        internal bool Current = true;
        internal int CreateCalls, AnchorCalls;
        private string RootPath => Path.Combine(root, "root.dpapi");

        public CefLibraryEnrollmentPresence Observe()
        {
            string[] names = Directory.EnumerateFileSystemEntries(root)
                .Select(path => Path.GetFileName(path)!).Take(2).ToArray();
            if (names.Any(name => name != "root.dpapi") || names.Length > 1)
                throw new InvalidDataException("Unexpected fixture root namespace.");
            using var leaf = container.OpenSubKey(store.ToString("N"));
            return new(names.Length == 1, leaf is not null,
                Directory.EnumerateFileSystemEntries(generations).Any());
        }

        public byte[] CreateProtectedRoot(Guid expected)
        {
            if (expected != store) throw new InvalidDataException("Fixture store mismatch.");
            CreateCalls++;
            return CefLibraryRootProtectionFixture.Create(store, () => Current);
        }

        public void CreateRootNew(ReadOnlySpan<byte> protectedRoot)
        {
            if (retained is not null) throw new InvalidOperationException("Root already retained.");
            var security = new FileSecurity();
            security.SetSecurityDescriptorSddlForm(fileSddl, AccessControlSections.Owner | AccessControlSections.Access);
            // ACL at CREATE_NEW, not a later path-based permission update.
            retained = new FileInfo(RootPath).Create(FileMode.CreateNew, FileSystemRights.FullControl,
                FileShare.Read, 4096, FileOptions.None, security);
            Native.RequireCanonicalSingleLinkImage(retained.SafeFileHandle, RootPath);
            retained.Write(protectedRoot);
            retained.Flush(flushToDisk: true);
            if (fault == "root-write") throw new IOException("Synthetic root write interruption.");
            if (fault == "revoke-root") Current = false;
        }

        public byte[] ReadOwnedRoot()
        {
            var file = retained ?? throw new InvalidOperationException("Root not retained.");
            Native.RequireCanonicalSingleLinkImage(file.SafeFileHandle, RootPath);
            if (file.Length is <= 0 or > 16384) throw new InvalidDataException("Invalid fixture root length.");
            var result = new byte[(int)file.Length];
            try
            {
                file.Position = 0;
                file.ReadExactly(result);
                if (file.ReadByte() != -1) throw new InvalidDataException("Unexpected root suffix.");
                Native.RequireCanonicalSingleLinkImage(file.SafeFileHandle, RootPath);
                if (fault == "tamper-read") result[0] ^= 1;
                return result;
            }
            catch { CryptographicOperations.ZeroMemory(result); throw; }
        }

        public bool EnrollAnchor(Guid expected, ReadOnlySpan<byte> protectedRoot, ReadOnlySpan<byte> digest, Func<bool> fresh)
        {
            AnchorCalls++;
            if (expected != store || !fresh()) return false;
            return CefLibraryAnchorRegistryReader.EnrollFixture(fixture, sid.Value, store, protectedRoot,
                digest, fresh, interruptAfterCreate: fault == "anchor-create",
                interruptAfterWrite: fault == "anchor-write", interruptAfterFlush: fault == "anchor-flush") ==
                CefLibraryAnchorRegistryReader.WriteResult.FlushedAndObserved;
        }

        public CefLibraryAnchorState ReadAnchor(Guid expected, ReadOnlySpan<byte> protectedRoot)
        {
            if (expected != store) throw new InvalidDataException("Fixture store mismatch.");
            return CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid.Value, store, protectedRoot);
        }

        public void Dispose() { retained?.Dispose(); retained = null; }
    }

    internal static void Run()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var sid = identity.User!;
        string extra = sid.Value is "S-1-5-18" or "S-1-5-32-544" ? "" : "(A;;FA;;;" + sid.Value + ")";
        string fileSddl = "O:" + sid.Value + "D:P(A;;FA;;;SY)(A;;FA;;;BA)" + extra;
        string registrySddl = "O:" + sid.Value + "D:P(A;;KA;;;SY)(A;;KA;;;BA)" +
            (extra.Length == 0 ? "" : "(A;;KA;;;" + sid.Value + ")");
        using var hive = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64);
        using var software = hive.OpenSubKey("SOFTWARE", writable: true)!;
        foreach (string fault in new[] { "", "denied", "existing-root", "existing-anchor", "existing-generation",
            "root-write", "revoke-root", "tamper-read", "anchor-create", "anchor-write", "anchor-flush",
            "shared", "shared-denied", "shared-existing", "shared-anchor", "shared-revoke" })
        {
            var fixture = Guid.NewGuid();
            var store = Guid.NewGuid();
            string name = "VEIL.CefLibraryAnchor.AclFixture." + fixture.ToString("N");
            string temp = Directory.CreateTempSubdirectory("veil-cef-enroll-").FullName;
            string root = Path.Combine(temp, "root");
            string generations = Path.Combine(temp, "generations");
            string rootPath = Path.Combine(root, "root.dpapi");
            string generationPath = Path.Combine(generations, CefLibraryGenerationCatalog.Name(1));
            try
            {
                var rootDirectory = Directory.CreateDirectory(root);
                var security = new DirectorySecurity();
                security.SetSecurityDescriptorSddlForm(fileSddl, AccessControlSections.Owner | AccessControlSections.Access);
                rootDirectory.SetAccessControl(security);
                Directory.CreateDirectory(generations);
                using var container = CefLibraryAnchorAclFixture.CreateNew(software, name, registrySddl);
                try
                {
                    byte[] sentinel = "existing enrollment evidence"u8.ToArray();
                    if (fault.StartsWith("shared", StringComparison.Ordinal))
                    {
                        if (fault == "shared-existing") File.WriteAllBytes(rootPath, sentinel);
                        if (fault == "shared-anchor")
                            Check(CefLibraryAnchorRegistryReader.EnrollFixture(fixture, sid.Value, store, sentinel,
                                SHA256.HashData(sentinel), () => true) == CefLibraryAnchorRegistryReader.WriteResult.FlushedAndObserved,
                                "Cannot seed shared adapter anchor.");
                        bool Fresh() => fault != "shared-denied" &&
                            (fault != "shared-revoke" || !File.Exists(rootPath));
                        var receipt = CefLibraryProtectedRootLease.EnrollRootFixture(root, store, fixture, sid, Fresh);
                        Check(receipt == (fault == "shared" ? CefLibraryEnrollmentResult.Enrolled :
                            fault == "shared-denied" ? CefLibraryEnrollmentResult.Refused : CefLibraryEnrollmentResult.RecoveryRequired),
                            "Shared enrollment adapter receipt mismatch: " + fault);
                        Check(File.Exists(rootPath) == (fault is "shared" or "shared-existing" or "shared-revoke") &&
                            CefLibraryAnchorRegistryReader.EnrollmentAnchorExistsFixture(fixture, sid.Value, store) ==
                            (fault is "shared" or "shared-anchor"), "Shared enrollment evidence mismatch: " + fault);
                        if (fault == "shared-existing")
                            Check(File.ReadAllBytes(rootPath).SequenceEqual(sentinel), "Shared enrollment overwrote root.");
                        if (fault == "shared-anchor")
                            Check(CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid.Value, store, sentinel).Matches(
                                CefLibraryAnchorState.CreateGenesis(store, sentinel)), "Shared enrollment overwrote anchor.");
                        if (fault != "shared-denied")
                        {
                            byte[]? originalRoot = File.Exists(rootPath) ? File.ReadAllBytes(rootPath) : null;
                            Check(CefLibraryProtectedRootLease.EnrollRootFixture(root, store, fixture, sid, () => true) ==
                                CefLibraryEnrollmentResult.RecoveryRequired, "Shared enrollment allowed retry.");
                            if (originalRoot is not null)
                                Check(File.ReadAllBytes(rootPath).SequenceEqual(originalRoot), "Shared retry altered root.");
                        }
                        if (fault == "shared")
                        {
                            using var reopened = CefLibraryProtectedRootLease.OpenFixture(root, store, sid, () => true,
                                bytes => CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid.Value, store, bytes));
                            Check(reopened.ReadAnchor().Generation == 0 &&
                                reopened.Key.Encode(1, new byte[32], "shared enrollment"u8).Length > 0,
                                "Shared enrollment failed independent DPAPI reopen.");
                        }
                        continue;
                    }
                    if (fault == "existing-root") File.WriteAllBytes(rootPath, sentinel);
                    if (fault == "existing-generation") File.WriteAllBytes(generationPath, sentinel);
                    if (fault == "existing-anchor")
                        Check(CefLibraryAnchorRegistryReader.EnrollFixture(fixture, sid.Value, store, sentinel,
                            SHA256.HashData(sentinel), () => true) == CefLibraryAnchorRegistryReader.WriteResult.FlushedAndObserved,
                            "Cannot seed existing anchor.");
                    using var storage = new Storage(root, generations, container, fixture, sid, store, fileSddl, fault);
                    storage.Current = fault != "denied";
                    var transaction = new CefLibraryEnrollmentTransaction();
                    var result = transaction.Enroll(store, storage, () => storage.Current);
                    var expected = fault == "" ? CefLibraryEnrollmentResult.Enrolled :
                        fault == "denied" ? CefLibraryEnrollmentResult.Refused : CefLibraryEnrollmentResult.RecoveryRequired;
                    Check(result == expected, "Unexpected enrollment receipt: " + fault);
                    bool existing = fault.StartsWith("existing-", StringComparison.Ordinal);
                    Check(storage.CreateCalls == (existing || fault == "denied" ? 0 : 1),
                        "Existing or denied enrollment generated a replacement root: " + fault);
                    Check(storage.AnchorCalls == (fault is "" or "anchor-create" or "anchor-write" or "anchor-flush" ? 1 : 0),
                        "Unsafe enrollment anchor call: " + fault);
                    storage.Dispose();
                    var presence = storage.Observe();
                    Check(presence.Root == (fault is not ("denied" or "existing-anchor" or "existing-generation")) &&
                        presence.Anchor == (fault is "" or "existing-anchor" or "anchor-create" or "anchor-write" or "anchor-flush") &&
                        presence.Generations == (fault == "existing-generation"), "Enrollment evidence lost: " + fault);
                    if (fault == "existing-root") Check(File.ReadAllBytes(rootPath).SequenceEqual(sentinel), "Existing root overwritten.");
                    if (fault == "existing-generation") Check(File.ReadAllBytes(generationPath).SequenceEqual(sentinel), "Existing generation overwritten.");
                    if (fault == "existing-anchor") Check(storage.ReadAnchor(store, sentinel).Matches(
                        CefLibraryAnchorState.CreateGenesis(store, sentinel)), "Existing anchor overwritten.");
                    byte[]? before = presence.Root ? File.ReadAllBytes(rootPath) : null;
                    storage.Current = true;
                    Check(transaction.Enroll(store, storage, () => true) == CefLibraryEnrollmentResult.Refused,
                        "Same enrollment transaction retried.");
                    if (fault != "denied")
                    {
                        int calls = storage.CreateCalls;
                        Check(new CefLibraryEnrollmentTransaction().Enroll(store, storage, () => true) ==
                            CefLibraryEnrollmentResult.RecoveryRequired && storage.CreateCalls == calls,
                            "Existing enrollment evidence permitted replacement root.");
                    }
                    if (before is not null)
                        Check(File.ReadAllBytes(rootPath).SequenceEqual(before), "Enrollment retry changed root evidence.");
                    if (fault is "" or "anchor-write" or "anchor-flush")
                    {
                        using var bound = CefLibraryProtectedRootLease.OpenFixture(root, store, sid, () => true,
                            bytes => CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid.Value, store, bytes));
                        Check(bound.ReadAnchor().Generation == 0 &&
                            bound.Key.Encode(1, new byte[32], "synthetic enrolled key"u8).Length > 0,
                            "Independently reopened enrollment failed.");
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
                    CefLibraryAnchorAclFixture.DeleteKnownLeaf(software, name);
                }
            }
            finally
            {
                File.Delete(rootPath);
                File.Delete(generationPath);
                Directory.Delete(root);
                Directory.Delete(generations);
                Directory.Delete(temp);
            }
        }
        Console.WriteLine("PASS: explicit DPAPI enrollment and partial cross-store evidence preservation");
    }
}
