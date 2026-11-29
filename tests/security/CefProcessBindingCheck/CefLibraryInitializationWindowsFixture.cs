// SPDX-License-Identifier: MPL-2.0
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32;
using Veil.Desktop;
using Veil.VolumeBroker;

// Real Windows handles, user-scope DPAPI and disposable HKCU registry.
// Synthetic protection and review authority; no installed service or HKLM.
internal static class CefLibraryInitializationWindowsFixture
{
    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    internal static void Run(string volume, BackendStatus status, string windows)
    {
        using var identity = WindowsIdentity.GetCurrent();
        var sid = identity.User!;
        string extra = sid.Value is "S-1-5-18" or "S-1-5-32-544" ? "" : "(A;;FA;;;" + sid.Value + ")";
        string fileSddl = "O:" + sid.Value + "D:P(A;;FA;;;SY)(A;;FA;;;BA)" + extra;
        string registrySddl = "O:" + sid.Value + "D:P(A;;KA;;;SY)(A;;KA;;;BA)" +
            (extra.Length == 0 ? "" : "(A;;KA;;;" + sid.Value + ")");
        using var hive = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64);
        using var software = hive.OpenSubKey("SOFTWARE", writable: true)!;
        foreach (string fault in new[] { "success", "denied", "legacy", "existing-directory",
            "existing-root", "existing-anchor", "partial-claim", "after-claim",
            "after-provision", "after-root" })
        {
            Guid fixture = Guid.NewGuid(), store = Guid.NewGuid();
            string name = "VEIL.CefLibraryAnchor.AclFixture." + fixture.ToString("N");
            string temp = Directory.CreateTempSubdirectory("veil-init-").FullName;
            string root = Path.Combine(temp, "root"), approvalDir = Path.Combine(temp, "approval");
            string product = Path.Combine(temp, "profile");
            var layout = new CefProfileLayout(product);
            string rootPath = Path.Combine(root, "root.dpapi");
            string claimPath = Path.Combine(approvalDir, "library-enrollment.claim");
            byte[] registration = ("synthetic registration " + store.ToString("N")).Select(c => (byte)c).ToArray();
            byte[] approvalBytes = new byte[CefLibraryEnrollmentApproval.Size];
            "VEILNEW1"u8.CopyTo(approvalBytes);
            Check(store.TryWriteBytes(approvalBytes.AsSpan(8, 16)), "Fixture store encoding failed.");
            SHA256.HashData(registration, approvalBytes.AsSpan(24, 32));
            SHA256.HashData("synthetic historical review"u8, approvalBytes.AsSpan(56, 32));
            byte[] sentinel = "existing initialization evidence"u8.ToArray();
            try
            {
                var rootDirectory = Directory.CreateDirectory(root);
                var acl = new DirectorySecurity();
                acl.SetSecurityDescriptorSddlForm(fileSddl, AccessControlSections.Owner | AccessControlSections.Access);
                rootDirectory.SetAccessControl(acl);
                Directory.CreateDirectory(approvalDir);
                foreach (string dir in layout.Directories) Directory.CreateDirectory(dir);
                File.WriteAllBytes(Path.Combine(product, "profile.lock"), []);
                void WritePrivate(string path, byte[] bytes)
                {
                    var security = new FileSecurity();
                    security.SetSecurityDescriptorSddlForm(fileSddl, AccessControlSections.Owner | AccessControlSections.Access);
                    using var stream = new FileInfo(path).Create(FileMode.CreateNew, FileSystemRights.FullControl,
                        FileShare.None, 4096, FileOptions.None, security);
                    stream.Write(bytes);
                    stream.Flush(true);
                }
                WritePrivate(Path.Combine(approvalDir, "library-enrollment.approval"), approvalBytes);
                using var container = CefLibraryAnchorAclFixture.CreateNew(software, name, registrySddl);
                try
                {
                    if (fault == "legacy") File.WriteAllBytes(layout.LibraryFile, sentinel);
                    if (fault == "existing-directory") Directory.CreateDirectory(layout.LibraryGenerationRoot);
                    if (fault == "existing-root") WritePrivate(rootPath, sentinel);
                    if (fault == "partial-claim") WritePrivate(claimPath, []);
                    if (fault == "existing-anchor")
                        Check(CefLibraryAnchorRegistryReader.EnrollFixture(fixture, sid.Value, store, sentinel,
                            SHA256.HashData(sentinel), () => true) == CefLibraryAnchorRegistryReader.WriteResult.FlushedAndObserved,
                            "Cannot seed fixture anchor.");

                    bool live = fault != "denied";
                    int provisions = 0, enrollments = 0;
                    CefLibraryEnrollmentResult Attempt(bool inject)
                    {
                        using var profile = CefProtectedProfileLease.OpenExclusive(product, volume, windows,
                            () => status, () => true);
                        bool Fresh() => live;
                        void Preflight()
                        {
                            profile.RequireUnprovisionedLibraryForEnrollment();
                            if (Directory.EnumerateFileSystemEntries(root).Any() ||
                                CefLibraryAnchorRegistryReader.EnrollmentAnchorExistsFixture(fixture, sid.Value, store))
                                throw new UnauthorizedAccessException("Existing root or anchor.");
                        }
                        return new CefLibraryInitializationTransaction().Run(Fresh, Preflight,
                            current => CefLibraryEnrollmentApprovalLease.ClaimFixture(approvalDir, store, registration, current, sid),
                            approval =>
                            {
                                approval.RequireCurrent();
                                if (inject && fault == "after-claim") live = false;
                            }, approved =>
                            {
                                Check(approved(), "Provisioning without retained claim.");
                                provisions++;
                                profile.ProvisionLibraryGenerationRoot(identity.AccessToken, approved);
                                if (inject && fault == "after-provision") live = false;
                            }, profile.RequireEmptyLibraryForEnrollment, ready =>
                            {
                                enrollments++;
                                return CefLibraryProtectedRootLease.EnrollRootFixture(root, store, fixture, sid,
                                    () => ready() && (!inject || fault != "after-root" || !File.Exists(rootPath)));
                            });
                    }
                    var result = Attempt(true);
                    Check(result == (fault == "success" ? CefLibraryEnrollmentResult.Enrolled :
                        fault == "denied" ? CefLibraryEnrollmentResult.Refused : CefLibraryEnrollmentResult.RecoveryRequired),
                        "Integrated Windows receipt mismatch: " + fault);
                    bool claim = fault is "success" or "partial-claim" or "after-claim" or "after-provision" or "after-root";
                    bool generations = fault is "success" or "existing-directory" or "after-provision" or "after-root";
                    bool rootPresent = fault is "success" or "existing-root" or "after-root";
                    bool anchor = fault is "success" or "existing-anchor";
                    Check(File.Exists(claimPath) == claim && Directory.Exists(layout.LibraryGenerationRoot) == generations &&
                        File.Exists(rootPath) == rootPresent &&
                        CefLibraryAnchorRegistryReader.EnrollmentAnchorExistsFixture(fixture, sid.Value, store) == anchor,
                        "Integrated Windows evidence mismatch: " + fault);
                    Check(provisions == (fault is "success" or "after-provision" or "after-root" ? 1 : 0) &&
                        enrollments == (fault is "success" or "after-root" ? 1 : 0),
                        "Unexpected integrated mutation: " + fault);
                    if (fault == "legacy") Check(File.ReadAllBytes(layout.LibraryFile).SequenceEqual(sentinel), "Legacy evidence overwritten.");
                    if (fault == "existing-root") Check(File.ReadAllBytes(rootPath).SequenceEqual(sentinel), "Root evidence overwritten.");
                    if (fault == "existing-anchor") Check(CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid.Value, store, sentinel)
                        .Matches(CefLibraryAnchorState.CreateGenesis(store, sentinel)), "Anchor evidence overwritten.");
                    if (claim) Check(File.ReadAllBytes(claimPath).SequenceEqual(fault == "partial-claim" ?
                        Array.Empty<byte>() : CefLibraryEnrollmentApproval.Claim(approvalBytes)), "Incorrect durable claim.");
                    byte[]? beforeRoot = rootPresent ? File.ReadAllBytes(rootPath) : null;
                    byte[]? beforeClaim = claim ? File.ReadAllBytes(claimPath) : null;
                    if (fault != "denied")
                    {
                        live = true;
                        int priorProvisions = provisions, priorEnrollments = enrollments;
                        Check(Attempt(false) == CefLibraryEnrollmentResult.RecoveryRequired &&
                            provisions == priorProvisions && enrollments == priorEnrollments,
                            "Fresh Windows lifetime reused consumed approval or evidence.");
                        if (beforeRoot is not null) Check(File.ReadAllBytes(rootPath).SequenceEqual(beforeRoot), "Retry changed root.");
                        if (beforeClaim is not null) Check(File.ReadAllBytes(claimPath).SequenceEqual(beforeClaim), "Retry changed claim.");
                    }
                    if (fault == "success")
                    {
                        using var profile = CefProtectedProfileLease.OpenExclusive(product, volume, windows,
                            () => status, () => true);
                        using var bound = CefLibraryProtectedRootLease.OpenFixture(root, store, sid, () => true,
                            bytes => CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid.Value, store, bytes));
                        var genesis = bound.ReadAnchor();
                        Check(genesis.Generation == 0, "Reopened enrollment was not genesis.");
                        using var inspection = profile.InspectLibraryRecovery(genesis);
                        inspection.RequireUserAccess(identity.AccessToken);
                        Check(!inspection.Inspect(bound.Key, beforeRoot!).RecoveryRequired &&
                            bound.Key.Encode(1, new byte[32], "integrated enrollment"u8).Length > 0,
                            "Independent Windows recovery of enrolled empty library failed.");
                        inspection.Dispose();
                        for (int generation = 1; generation <= 2; generation++)
                        {
                            using var append = profile.AuthorizeLibraryAppend(identity.AccessToken, bound.ReadAnchor());
                            Check(bound.CommitFixture(append, "bound Windows payload"u8, () => true, fixture, sid.Value) ==
                                CefLibraryCommitResult.Committed, "Bound commit failed: " + generation);
                            Check(bound.ReadAnchor().Generation == generation, "Bound commit anchor did not advance.");
                        }
                        using var reopened = CefLibraryProtectedRootLease.OpenFixture(root, store, sid, () => true,
                            bytes => CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid.Value, store, bytes));
                        var last = reopened.ReadAnchor();
                        using var finalInspection = profile.InspectLibraryRecovery(last);
                        finalInspection.RequireUserAccess(identity.AccessToken);
                        Check(last.Generation == 2 && !finalInspection.Inspect(reopened.Key, beforeRoot!).RecoveryRequired,
                            "Bound commit failed independent Windows chain recovery.");
                        Check(File.ReadAllBytes(rootPath).SequenceEqual(beforeRoot!) &&
                            File.ReadAllBytes(claimPath).SequenceEqual(beforeClaim!), "Bound commit changed enrollment evidence.");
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
            finally { Directory.Delete(temp, recursive: true); }
        }
        Console.WriteLine("PASS: integrated Windows approval, relative directory, DPAPI genesis and independent reopen");
    }
}
