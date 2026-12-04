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
            "after-provision", "after-root", "journal-success", "journal-migration-completion", "journal-existing",
            "journal-missing", "journal-after-create", "journal-after-write" })
        {
            Guid fixture = Guid.NewGuid(), store = Guid.NewGuid();
            string name = "VEIL.CefLibraryAnchor.AclFixture." + fixture.ToString("N");
            string journalName = "VEIL.CefLibraryJournal.AclFixture." + fixture.ToString("N");
            bool withJournal = fault.StartsWith("journal-", StringComparison.Ordinal);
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
            byte[] enrollmentReview = new byte[CefLibraryEnrollmentApproval.ReviewSize];
            "VEILREV1"u8.CopyTo(enrollmentReview);
            approvalBytes.AsSpan(8, 48).CopyTo(enrollmentReview.AsSpan(8, 48));
            SHA256.HashData("synthetic detached image"u8, enrollmentReview.AsSpan(56, 32));
            SHA256.HashData("synthetic historical review"u8, enrollmentReview.AsSpan(88, 32));
            SHA256.HashData(enrollmentReview, approvalBytes.AsSpan(56, 32));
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
                WritePrivate(Path.Combine(approvalDir, "library-enrollment.review"), enrollmentReview);
                WritePrivate(Path.Combine(approvalDir, "library-enrollment.approval"), approvalBytes);
                using var container = CefLibraryAnchorAclFixture.CreateNew(software, name, registrySddl);
                using var journalContainer = withJournal && fault != "journal-missing" ?
                    CefLibraryAnchorAclFixture.CreateNew(software, journalName, registrySddl) : null;
                try
                {
                    if (fault == "journal-existing")
                    {
                        using var occupied = CefLibraryAnchorAclFixture.CreateNew(journalContainer!, store.ToString("N"), registrySddl);
                        occupied.SetValue("Journal", sentinel, RegistryValueKind.Binary);
                        occupied.Flush();
                    }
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
                            if (withJournal)
                                CefLibraryAnchorRegistryReader.RequireUnusedRecoveryJournalFixture(fixture, sid.Value);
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
                                    () => ready() && (!inject || fault != "after-root" || !File.Exists(rootPath)), withJournal,
                                    inject && fault == "journal-after-create", inject && fault == "journal-after-write");
                            });
                    }
                    var result = Attempt(true);
                    Check(result == (fault is "success" or "journal-success" or "journal-migration-completion" ? CefLibraryEnrollmentResult.Enrolled :
                        fault == "denied" ? CefLibraryEnrollmentResult.Refused : CefLibraryEnrollmentResult.RecoveryRequired),
                        "Integrated Windows receipt mismatch: " + fault);
                    bool journalMutation = fault is "journal-success" or "journal-migration-completion" or "journal-after-create" or "journal-after-write";
                    bool claim = journalMutation || fault is "success" or "partial-claim" or "after-claim" or "after-provision" or "after-root";
                    bool generations = journalMutation || fault is "success" or "existing-directory" or "after-provision" or "after-root";
                    bool rootPresent = journalMutation || fault is "success" or "existing-root" or "after-root";
                    bool anchor = journalMutation || fault is "success" or "existing-anchor";
                    Check(File.Exists(claimPath) == claim && Directory.Exists(layout.LibraryGenerationRoot) == generations &&
                        File.Exists(rootPath) == rootPresent &&
                        CefLibraryAnchorRegistryReader.EnrollmentAnchorExistsFixture(fixture, sid.Value, store) == anchor,
                        "Integrated Windows evidence mismatch: " + fault);
                    Check(provisions == (journalMutation || fault is "success" or "after-provision" or "after-root" ? 1 : 0) &&
                        enrollments == (journalMutation || fault is "success" or "after-root" ? 1 : 0),
                        "Unexpected integrated mutation: " + fault);
                    if (fault == "legacy") Check(File.ReadAllBytes(layout.LibraryFile).SequenceEqual(sentinel), "Legacy evidence overwritten.");
                    if (fault == "existing-root") Check(File.ReadAllBytes(rootPath).SequenceEqual(sentinel), "Root evidence overwritten.");
                    if (fault == "existing-anchor") Check(CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid.Value, store, sentinel)
                        .Matches(CefLibraryAnchorState.CreateGenesis(store, sentinel)), "Anchor evidence overwritten.");
                    if (claim) Check(File.ReadAllBytes(claimPath).SequenceEqual(fault == "partial-claim" ?
                        Array.Empty<byte>() : CefLibraryEnrollmentApproval.Claim(approvalBytes)), "Incorrect durable claim.");
                    byte[]? beforeRoot = rootPresent ? File.ReadAllBytes(rootPath) : null;
                    byte[]? beforeClaim = claim ? File.ReadAllBytes(claimPath) : null;
                    bool journalPresent = journalMutation || fault == "journal-existing";
                    byte[]? beforeJournal = null;
                    if (journalContainer is not null)
                    {
                        Check(journalContainer.SubKeyCount == (journalPresent ? 1 : 0), "Integrated journal presence mismatch.");
                        using var leaf = journalContainer.OpenSubKey(store.ToString("N"));
                        beforeJournal = leaf?.GetValue("Journal") as byte[];
                        if (fault == "journal-existing") Check(beforeJournal!.SequenceEqual(sentinel), "Prior journal overwritten.");
                        if (fault == "journal-after-create") Check(leaf is not null && leaf.ValueCount == 0, "Partial journal erased or repaired.");
                        if (fault is "journal-success" or "journal-migration-completion" or "journal-after-write")
                        {
                            var expected = CefLibraryRecoveryJournalRecord.CleanGenesis(CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid.Value, store, beforeRoot!));
                            Check(expected.Matches(CefLibraryRecoveryJournalRecord.Parse(beforeJournal!)), "Integrated journal genesis mismatch.");
                        }
                    }
                    if (fault != "denied")
                    {
                        live = true;
                        int priorProvisions = provisions, priorEnrollments = enrollments;
                        Check(Attempt(false) == CefLibraryEnrollmentResult.RecoveryRequired &&
                            provisions == priorProvisions && enrollments == priorEnrollments,
                            "Fresh Windows lifetime reused consumed approval or evidence.");
                        if (beforeRoot is not null) Check(File.ReadAllBytes(rootPath).SequenceEqual(beforeRoot), "Retry changed root.");
                        if (beforeClaim is not null) Check(File.ReadAllBytes(claimPath).SequenceEqual(beforeClaim), "Retry changed claim.");
                        if (journalContainer is not null)
                        {
                            using var leaf = journalContainer.OpenSubKey(store.ToString("N"));
                            var after = leaf?.GetValue("Journal") as byte[];
                            Check((leaf is not null) == journalPresent && (beforeJournal is null ? after is null : after is not null && beforeJournal.SequenceEqual(after)), "Retry changed journal evidence.");
                        }
                    }
                    if (fault is "journal-success" or "journal-migration-completion")
                    {
                        using var journal = CefLibraryAnchorRegistryReader.RecoveryJournalLease.OpenFixture(fixture, sid.Value, store, beforeRoot!, () => true);
                        var observed = CefLibraryRecoveryJournalRecord.Parse(journal.ReadRecord()!);
                        Check(!observed.Armed && observed.Anchor.Generation == 0 && observed.Anchor.Matches(CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid.Value, store, beforeRoot!)), "Independent journal reopen failed.");
                        journal.Dispose();
                        using var profile = CefProtectedProfileLease.OpenExclusive(product, volume, windows,
                            () => status, () => true);
                        using (var reviewRoot = CefLibraryProtectedRootLease.OpenFixture(root, store, sid, () => true,
                            bytes => CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid.Value, store, bytes)))
                        {
                            var evidence = reviewRoot.InspectRecoveryEvidenceFixture(profile, identity.AccessToken,
                                () => true, fixture, sid.Value);
                            Check(evidence?.Disposition == CefLibraryRecoveryDisposition.Clean &&
                                evidence.Store == store, "Bound profile recovery evidence mismatch.");
                            bool retired = false;
                            try { _ = reviewRoot.Key; }
                            catch (UnauthorizedAccessException) { retired = true; }
                            Check(retired, "Recovery evidence root lifetime remained usable.");
                        }
                        using (var baselineRoot = CefLibraryProtectedRootLease.OpenFixture(root, store, sid, () => true,
                            bytes => CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid.Value, store, bytes)))
                        {
                            var baseline = baselineRoot.ReadMigrationBaselineFixture(profile, identity.AccessToken,
                                () => true, fixture, sid.Value);
                            Check(baseline.StoreId == store && baseline.Binding.Generation == 0 &&
                                baseline.Binding.Snapshot.Revision == 0 && baseline.Binding.Snapshot.Data.Bookmarks.Count == 0,
                                "Authenticated baseline genesis mismatch.");
                        }
                        bool Allowed(string url) => Uri.TryCreate(url, UriKind.Absolute, out var uri) &&
                            uri.Scheme == "https" && uri.Host == "example.invalid" && uri.UserInfo.Length == 0;
                        var fixtureTime = new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.FromHours(9));
                        var entries = Enumerable.Range(1, 3).Select(i =>
                            new PageEntry("Fixture " + i, "https://example.invalid/" + i, fixtureTime.AddMinutes(i))).ToArray();
                        byte[] Candidate(int generation, bool destructive = false) =>
                            CefLibraryMigrationPayload.Encode(new((ulong)generation,
                                new(destructive ? [entries[1]] : entries.Take(generation).ToArray(), [], [])), Allowed);
                        CefLibraryCommitResult Migrate(CefLibraryProtectedRootLease bound, int generation,
                            bool destructive = false, bool interrupt = false)
                        {
                            var anchor = bound.ReadAnchor();
                            var payload = Candidate(generation, destructive);
                            try
                            {
                                var request = Veil.Shared.CefMigrationWireRequest.Create(Guid.NewGuid(), store,
                                    anchor.Generation, (ulong)anchor.Generation, anchor.CopyRecord(), payload);
                                using var append = profile.AuthorizeLibraryAppend(identity.AccessToken, anchor);
                                return bound.CommitMigrationFixture(append, request, payload, Allowed, () => true,
                                    fixture, sid.Value, interruptJournalAfterWrite: interrupt);
                            }
                            finally { CryptographicOperations.ZeroMemory(payload); }
                        }
                        using (var bound = CefLibraryProtectedRootLease.OpenFixture(root, store, sid, () => true,
                            bytes => CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid.Value, store, bytes)))
                        {
                            for (int generation = 1; generation <= 2; generation++)
                            {
                                if (generation == 2)
                                {
                                    var prior = bound.ReadAnchor();
                                    Check(Migrate(bound, generation, destructive: true) == CefLibraryCommitResult.Refused &&
                                        prior.Matches(bound.ReadAnchor()) &&
                                        Directory.GetFileSystemEntries(layout.LibraryGenerationRoot).Length == 1,
                                        "Bound migration accepted destructive append.");
                                }
                                Check(Migrate(bound, generation) == CefLibraryCommitResult.Committed,
                                    "Journal bound migration commit failed.");
                                using var clean = CefLibraryAnchorRegistryReader.RecoveryJournalLease.OpenFixture(fixture,
                                    sid.Value, store, beforeRoot!, () => true);
                                var record = CefLibraryRecoveryJournalRecord.Parse(clean.ReadRecord()!);
                                Check(!record.Armed && record.Anchor.Generation == generation &&
                                    record.Anchor.Matches(bound.ReadAnchor()), "Journal successor mismatch.");
                            }
                            // Independent authenticated readback of the actual fixture generations.
                            var lastAnchor = bound.ReadAnchor();
                            using (var readAccess = profile.AuthorizeLibraryAppend(identity.AccessToken, lastAnchor))
                            {
                                byte[]? read = bound.Key.ReadAnchoredPayload(lastAnchor, beforeRoot!,
                                    readAccess.Observe(lastAnchor.Generation, 0), readAccess.ReadPrefix);
                                try
                                {
                                    Check(read is not null && CefLibraryMigrationPayload.TryDecode(read, Allowed, out var decoded) &&
                                        decoded is not null && decoded.Revision == 2 &&
                                        decoded.Data.Bookmarks.SequenceEqual(entries.Take(2)) &&
                                        lastAnchor.Matches(bound.ReadAnchor()) && readAccess.RequireCurrent(),
                                        "Bound migration authenticated readback mismatch.");
                                }
                                finally { if (read is not null) CryptographicOperations.ZeroMemory(read); }
                            }
                            using (var baselineRoot = CefLibraryProtectedRootLease.OpenFixture(root, store, sid, () => true,
                                bytes => CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid.Value, store, bytes)))
                            {
                                var baseline = baselineRoot.ReadMigrationBaselineFixture(profile, identity.AccessToken,
                                    () => true, fixture, sid.Value);
                                Check(baseline.Binding.Generation == 2 && baseline.Binding.Snapshot.Revision == 2 &&
                                    baseline.CopyAnchor().SequenceEqual(lastAnchor.CopyRecord()) &&
                                    baseline.Binding.Snapshot.Data.Bookmarks.SequenceEqual(entries.Take(2)),
                                    "Authenticated baseline committed snapshot mismatch.");
                            }
                            Check(Migrate(bound, 3, interrupt: true) == CefLibraryCommitResult.RecoveryRequired,
                                "Journal interruption did not require recovery.");
                        }
                        using var reopened = CefLibraryProtectedRootLease.OpenFixture(root, store, sid, () => true,
                            bytes => CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid.Value, store, bytes));
                        var last = reopened.ReadAnchor();
                        using (var interruptedJournal = CefLibraryAnchorRegistryReader.RecoveryJournalLease.OpenFixture(fixture,
                            sid.Value, store, beforeRoot!, () => true))
                        {
                            var armed = CefLibraryRecoveryJournalRecord.Parse(interruptedJournal.ReadRecord()!);
                            Check(armed.Armed && armed.Anchor.Matches(last) && last.Generation == 2, "Interrupted bound journal evidence lost.");
                        }
                        Check(Migrate(reopened, 3) == CefLibraryCommitResult.RecoveryRequired,
                            "Fresh bound migration bypassed journal quarantine.");
                        Check(Directory.GetFileSystemEntries(layout.LibraryGenerationRoot).Length == 2,
                            "Quarantined bound commit modified generation namespace.");
                        reopened.Dispose();
                        profile.Dispose();
                        using (var baselineProfile = CefProtectedProfileLease.OpenExclusive(product, volume, windows,
                            () => status, () => true))
                        using (var baselineRoot = CefLibraryProtectedRootLease.OpenFixture(root, store, sid, () => true,
                            bytes => CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid.Value, store, bytes)))
                        {
                            bool refused = false;
                            try { _ = baselineRoot.ReadMigrationBaselineFixture(baselineProfile, identity.AccessToken,
                                () => true, fixture, sid.Value); }
                            catch (InvalidDataException) { refused = true; }
                            Check(refused, "Armed journal exposed a migration baseline.");
                        }
                        using (var refusedProfile = CefProtectedProfileLease.OpenExclusive(product, volume, windows,
                            () => status, () => true))
                        using (var refusedRoot = CefLibraryProtectedRootLease.OpenFixture(root, store, sid, () => true,
                            bytes => CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid.Value, store, bytes)))
                        {
                            Check(refusedRoot.FinalizeRecoveryFixture(refusedProfile, identity.AccessToken, registration,
                                () => true, fixture, sid, approvalDir) == CefLibraryRecoveryFinalizationResult.Refused,
                                "Unanchored bound recovery did not refuse.");
                        }
                        var completionPayload = Candidate(3);
                        var completionRequest = Veil.Shared.CefMigrationWireRequest.Create(Guid.NewGuid(), store,
                            last.Generation, (ulong)last.Generation, last.CopyRecord(), completionPayload);
                        var completionOwner = new ClientIdentity(101, 1, "S-1-5-21-1-2-3-1001", @"C:\fixture\owner.exe", 123);
                        var completionApproval = CefMigrationApproval.Create(Guid.NewGuid(), completionRequest, completionOwner,
                            Guid.NewGuid(), DateTimeOffset.UtcNow.AddMinutes(-1));
                        var completionClaim = CefMigrationBoundClaim.Create(completionApproval, completionRequest);
                        using (var pendingProfile = CefProtectedProfileLease.OpenExclusive(product, volume, windows,
                            () => status, () => true))
                        using (var pendingRoot = CefLibraryProtectedRootLease.OpenFixture(root, store, sid, () => true,
                            bytes => CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid.Value, store, bytes)))
                            Check(pendingRoot.InspectMigrationCompletionFixture(pendingProfile, identity.AccessToken,
                                () => true, completionClaim, fixture, sid.Value) is null, "Unanchored completion plan admitted.");
                        // Fixture-only unjournaled commit models a crash AFTER
                        // the anchored successor, leaving the already armed
                        // journal intact. Production never uses this bypass.
                        using (var seedProfile = CefProtectedProfileLease.OpenExclusive(product, volume, windows,
                            () => status, () => true))
                        using (var seedRoot = CefLibraryProtectedRootLease.OpenFixture(root, store, sid, () => true,
                            bytes => CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid.Value, store, bytes)))
                        using (var append = seedProfile.AuthorizeLibraryAppend(identity.AccessToken, seedRoot.ReadAnchor()))
                            Check(seedRoot.CommitFixture(append, completionPayload, () => true, fixture, sid.Value) ==
                                CefLibraryCommitResult.Committed, "Cannot seed anchored recovery fixture.");
                        var anchored = CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid.Value, store, beforeRoot!);
                        CefLibraryRecoveryEvidence reviewed;
                        using (var inspectProfile = CefProtectedProfileLease.OpenExclusive(product, volume, windows,
                            () => status, () => true))
                        using (var inspectRoot = CefLibraryProtectedRootLease.OpenFixture(root, store, sid, () => true,
                            bytes => CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid.Value, store, bytes)))
                            reviewed = inspectRoot.InspectRecoveryEvidenceFixture(inspectProfile, identity.AccessToken,
                                () => true, fixture, sid.Value) ?? throw new InvalidOperationException("Missing bound review evidence.");
                        Check(anchored.Generation == 3 && reviewed.Disposition == CefLibraryRecoveryDisposition.ArmedAnchored,
                            "Bound recovery review did not observe anchored successor.");
                        CefMigrationTransactionMatch.CompletionPlan? nativeCompletionPlan = null;
                        foreach (string mode in new[] { "completion-valid", "completion-revoked", "completion-wrong-claim" })
                        {
                            var fixtureCompletionClaim = completionClaim;
                            if (mode == "completion-wrong-claim")
                            {
                                var wrongRequest = Veil.Shared.CefMigrationWireRequest.Create(Guid.NewGuid(), store,
                                    last.Generation, (ulong)last.Generation, last.CopyRecord(), Candidate(3, destructive: true));
                                var wrongApproval = CefMigrationApproval.Create(Guid.NewGuid(), wrongRequest, completionOwner,
                                    Guid.NewGuid(), DateTimeOffset.UtcNow.AddMinutes(-1));
                                fixtureCompletionClaim = CefMigrationBoundClaim.Create(wrongApproval, wrongRequest);
                            }
                            using var completionProfile = CefProtectedProfileLease.OpenExclusive(product, volume, windows,
                                () => status, () => true);
                            using var completionRoot = CefLibraryProtectedRootLease.OpenFixture(root, store, sid, () => true,
                                bytes => CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid.Value, store, bytes));
                            var before = Directory.EnumerateFiles(layout.LibraryGenerationRoot).ToDictionary(p => p, File.ReadAllBytes);
                            var plan = completionRoot.InspectMigrationCompletionFixture(completionProfile, identity.AccessToken,
                                () => mode != "completion-revoked", fixtureCompletionClaim, fixture, sid.Value);
                            Check((plan is not null) == (mode == "completion-valid"), "Protected completion projection: " + mode);
                            if (plan is not null)
                            {
                                nativeCompletionPlan = plan;
                                Check(plan.ArmedFingerprint.SequenceEqual(reviewed.CopyFingerprint()) &&
                                    plan.Anchor.SequenceEqual(anchored.CopyRecord()), "Protected completion plan binding mismatch.");
                            }
                            bool retired = false;
                            try { _ = completionRoot.Key; }
                            catch (UnauthorizedAccessException) { retired = true; }
                            Check(retired, "Completion root lifetime remained usable.");
                            Check(before.All(pair => File.ReadAllBytes(pair.Key).SequenceEqual(pair.Value)),
                                "Completion observation mutated generation files.");
                        }
                        CryptographicOperations.ZeroMemory(completionPayload);

                        if (fault == "journal-migration-completion")
                        {
                            var exactPlan = nativeCompletionPlan ?? throw new InvalidOperationException("Native completion plan missing.");
                            var matched = CefMigrationMatchedRecoveryEvidence.Create(
                                CefMigrationRecoveryEvidence.Create(CefMigrationRecoveryDisposition.BoundClaimed,
                                    completionApproval.CopyRecord(), completionClaim.CopyRecord()),
                                CefLibraryRecoveryReviewExport.Create(reviewed, registration));
                            var completionObservation = new CefMigrationCompletionObservation(matched, exactPlan);
                            using var migrationSigner = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                            byte[] migrationKey = migrationSigner.ExportSubjectPublicKeyInfo(), migrationPin = SHA256.HashData(migrationKey);
                            byte[] SignMigration(byte[] message) => migrationSigner.SignData(message, HashAlgorithmName.SHA256,
                                DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                            Guid migrationGeneration = Guid.NewGuid();
                            var oldRequest = CefMigrationRecoveryReviewRequest.Create(matched, RandomNumberGenerator.GetBytes(32),
                                DateTimeOffset.UtcNow.AddMinutes(-10));
                            byte[] oldDecision = oldRequest.CreateDecision();
                            var oldProof = CefMigrationRecoveryConsumedRecord.Create(oldRequest.CopyRecord(), oldDecision,
                                SignMigration(CefMigrationSignedRecoveryDecision.SigningMessage(oldDecision)), migrationKey);
                            var resume = CefMigrationRecoveryResumeSession.Begin(completionOwner, migrationGeneration, store,
                                () => oldProof, () => migrationPin, () => true) ?? throw new InvalidOperationException("Native resumption missing.");
                            var intent = CefMigrationRecoveryResumeIntent.Create(resume.CopyReviewPackage(),
                                SignMigration(CefMigrationRecoveryResumeSession.SigningMessage(resume.CopyRequest())), migrationKey);
                            string markerDirectory = Path.Combine(temp, "completion-marker");
                            var markerAcl = new DirectorySecurity();
                            markerAcl.SetSecurityDescriptorSddlForm("O:" + sid.Value + "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" +
                                (extra.Length == 0 ? "" : "(A;OICI;FA;;;" + sid.Value + ")"));
                            Directory.CreateDirectory(markerDirectory).SetAccessControl(markerAcl);
                            Check(CefMigrationRecoveryConsumptionFile.WriteFixture(markerDirectory, oldProof, () => true, sid) ==
                                CefMigrationRecoveryConsumptionResult.Consumed &&
                                CefMigrationRecoveryResumeIntentFile.PersistFixture(markerDirectory, intent, () => true, sid) ==
                                CefMigrationRecoveryConsumptionResult.Consumed, "Native historical records unavailable.");
                            var immutable = Directory.EnumerateFiles(layout.LibraryGenerationRoot).ToDictionary(p => p, File.ReadAllBytes);
                            foreach (bool invalidSignature in new[] { true, false })
                            {
                                var elapsed = System.Diagnostics.Stopwatch.StartNew();
                                var session = CefMigrationCompletionAuthorization.Begin(completionOwner, migrationGeneration, store,
                                    intent, oldProof, () => completionObservation, () => migrationPin, () => true)
                                    ?? throw new InvalidOperationException("Native completion session missing.");
                                byte[] freshRequest = session.CopyRequest();
                                byte[] freshSignature = SignMigration(CefMigrationCompletionAuthorization.SigningMessage(freshRequest));
                                if (invalidSignature) freshSignature[0] ^= 1;
                                var receipt = CefLibraryRecoveryFinalizationResult.Refused;
                                var retained = CefMigrationRecoveryResumeIntentFile.InspectIntentFixture(markerDirectory, () => true,
                                    (retainedIntent, intentCurrent) => CefMigrationRecoveryConsumptionFile.InspectFixture(markerDirectory,
                                        intentCurrent, (retainedProof, bothCurrent) =>
                                        {
                                            using var executionProfile = CefProtectedProfileLease.OpenExclusive(product, volume, windows,
                                                () => status, bothCurrent);
                                            using var executionRoot = CefLibraryProtectedRootLease.OpenFixture(root, store, sid, bothCurrent,
                                                bytes => CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid.Value, store, bytes));
                                            receipt = executionRoot.CompleteMigrationFixture(executionProfile, identity.AccessToken, registration,
                                                session, completionOwner, migrationGeneration, retainedIntent, retainedProof,
                                                freshRequest, freshSignature, migrationKey, completionApproval, completionClaim,
                                                () => migrationPin, bothCurrent, fixture, sid, markerDirectory);
                                            return bothCurrent();
                                        }, sid) == CefMigrationRecoveryReconciliationResult.MatchedHistoricalSignature, sid);
                                Console.WriteLine($"DIAGNOSTIC: native migration completion invalidSignature={invalidSignature}, receipt={receipt}, retained={retained}, elapsedMs={elapsed.ElapsedMilliseconds}, live={session.IsLive(completionOwner, migrationGeneration)}");
                                Check(retained == CefMigrationRecoveryReconciliationResult.MatchedHistoricalSignature &&
                                    receipt == (invalidSignature ? CefLibraryRecoveryFinalizationResult.Refused :
                                        CefLibraryRecoveryFinalizationResult.Finalized), "Native migration journal completion receipt: " + receipt +
                                        "; invalidSignature=" + invalidSignature + "; retained=" + retained + "; elapsedMs=" + elapsed.ElapsedMilliseconds +
                                        "; live=" + session.IsLive(completionOwner, migrationGeneration));
                                Check(File.Exists(Path.Combine(markerDirectory, CefMigrationCompletionExecutionFile.Name)) == !invalidSignature,
                                    "Native migration marker ordering failed.");
                                using var observedJournal = CefLibraryAnchorRegistryReader.RecoveryJournalLease.OpenFixture(
                                    fixture, sid.Value, store, beforeRoot!, () => true, readOnly: true);
                                Check(observedJournal.ReadRecord()!.SequenceEqual(invalidSignature ? exactPlan.BeforeJournal : exactPlan.AfterJournal),
                                    "Native migration journal exact transition mismatch.");
                            }
                            Check(immutable.Count == Directory.GetFiles(layout.LibraryGenerationRoot).Length &&
                                immutable.All(pair => File.ReadAllBytes(pair.Key).SequenceEqual(pair.Value)) &&
                                anchored.Matches(CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid.Value, store, beforeRoot!)),
                                "Native migration execution modified immutable evidence.");
                        }
                        else
                        {
                        string trustName = "VEIL.CefLibraryReviewer.AclFixture." + fixture.ToString("N");
                        string recoveryClaimName = "VEIL.CefLibraryClaim.AclFixture." + fixture.ToString("N");
                        try
                        {
                            using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                            byte[] spki = signer.ExportSubjectPublicKeyInfo(), pin = SHA256.HashData(spki);
                            using var trustRoot = CefLibraryAnchorAclFixture.CreateNew(software, trustName, registrySddl);
                            using var reviewer = CefLibraryAnchorAclFixture.CreateNew(trustRoot, "Reviewer", registrySddl);
                            reviewer.SetValue("SpkiSha256", pin, RegistryValueKind.Binary);
                            reviewer.Flush();
                            using var claims = CefLibraryAnchorAclFixture.CreateNew(software, recoveryClaimName, registrySddl);
                            var exported = CefLibraryRecoveryReviewExport.Parse(
                                CefLibraryRecoveryReviewExport.Create(reviewed, registration).CopyRecord());
                            byte[] reviewDigest = SHA256.HashData("synthetic bound review"u8);
                            byte[] signedApproval = exported.BuildUnsignedApproval(reviewDigest);
                            Check(exported.EligibleForReview && signedApproval.SequenceEqual(
                                CefLibraryRecoveryApprovalPackage.ReviewRecord(reviewed, registration, reviewDigest)),
                                "Bound review export did not match recovery approval.");
                            byte[] signature = signer.SignData(CefLibrarySignedRecoveryReview.SigningMessage(signedApproval),
                                HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                            byte[] package = CefLibraryRecoveryApprovalPackage.Assemble(signedApproval, signature, spki,
                                pin, registration, reviewed).CopyRecord();
                            WritePrivate(Path.Combine(approvalDir, CefLibraryRecoveryPackageLease.FileName(reviewed)), package);
                            var prior = Directory.EnumerateFiles(layout.LibraryGenerationRoot)
                                .ToDictionary(path => path, File.ReadAllBytes);
                            using (var recoveryProfile = CefProtectedProfileLease.OpenExclusive(product, volume, windows,
                                () => status, () => true))
                            using (var recoveryRoot = CefLibraryProtectedRootLease.OpenFixture(root, store, sid, () => true,
                                bytes => CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid.Value, store, bytes)))
                            {
                                Check(recoveryRoot.FinalizeRecoveryFixture(recoveryProfile, identity.AccessToken, registration,
                                    () => true, fixture, sid, approvalDir) == CefLibraryRecoveryFinalizationResult.Finalized,
                                    "Bound signed recovery failed.");
                                bool retired = false;
                                try { _ = recoveryRoot.Key; }
                                catch (UnauthorizedAccessException) { retired = true; }
                                Check(retired, "Bound recovery key remained usable.");
                            }
                            using var finalJournal = CefLibraryAnchorRegistryReader.RecoveryJournalLease.OpenFixture(
                                fixture, sid.Value, store, beforeRoot!, () => true);
                            var completed = CefLibraryRecoveryJournalRecord.Parse(finalJournal.ReadRecord()!);
                            Check(!completed.Armed && completed.Anchor.Matches(anchored) &&
                                anchored.Matches(CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid.Value, store, beforeRoot!)) &&
                                prior.Count == Directory.GetFiles(layout.LibraryGenerationRoot).Length &&
                                prior.All(pair => File.ReadAllBytes(pair.Key).SequenceEqual(pair.Value)),
                                "Bound recovery modified immutable evidence.");
                        }
                        finally
                        {
                            software.DeleteSubKeyTree(recoveryClaimName, throwOnMissingSubKey: false);
                            software.DeleteSubKeyTree(trustName, throwOnMissingSubKey: false);
                        }
                        }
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
                    if (journalContainer is not null)
                    {
                        using var journalLeaf = journalContainer.OpenSubKey(store.ToString("N"));
                        if (journalLeaf is not null)
                        {
                            journalLeaf.Dispose();
                            CefLibraryAnchorAclFixture.DeleteKnownLeaf(journalContainer, store.ToString("N"));
                        }
                        journalContainer.Dispose();
                        CefLibraryAnchorAclFixture.DeleteKnownLeaf(software, journalName);
                    }
                }
            }
            finally { Directory.Delete(temp, recursive: true); }
        }
        Console.WriteLine("PASS: integrated Windows approval, relative directory, DPAPI genesis and independent reopen");
    }
}
