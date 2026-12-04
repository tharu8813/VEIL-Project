// SPDX-License-Identifier: MPL-2.0
using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32;
using Veil.VolumeBroker;

// Real child termination, retained native stage and flushed HKCU records.
// Synthetic protection status and test-local mutex, NOT installed BitLocker.
internal static class CefLibraryJournalCrashFixture
{
    private static string Root(Guid fixture) =>
        Path.Combine(Path.GetTempPath(), "veil-journal-crash-" + fixture.ToString("N"));
    private static string AnchorName(Guid fixture) => "VEIL.CefLibraryAnchor.AclFixture." + fixture.ToString("N");
    private static string JournalName(Guid fixture) => "VEIL.CefLibraryJournal.AclFixture." + fixture.ToString("N");

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private sealed class JournalProbe(CefLibraryAnchorRegistryReader.RecoveryJournalLease inner,
        Action<string> checkpoint) : ICefLibraryRecoveryJournalStorage
    {
        internal int Writes;
        public byte[]? ReadRecord() => inner.ReadRecord();
        public bool ReplaceFlushed(ReadOnlySpan<byte> expected, ReadOnlySpan<byte> replacement)
        {
            Writes++;
            if (!inner.ReplaceFlushed(expected, replacement)) return false;
            checkpoint(CefLibraryRecoveryJournalRecord.Parse(replacement).Armed ? "arm" : "clean");
            return true;
        }
    }

    internal static int Child(Guid fixture, Guid store, string volume, string mode)
    {
        if (fixture == Guid.Empty || store == Guid.Empty ||
            mode is not ("arm" or "stage" or "publish" or "anchor" or "clean" or "refuse" or "append"))
            throw new ArgumentException("Invalid journal crash fixture.");
        using var identity = WindowsIdentity.GetCurrent();
        string sid = identity.User!.Value;
        using var writer = CefLibraryAnchorWriterFixture.Open(fixture);
        using var ownership = writer.TryEnter(5000) ?? throw new IOException("Journal fixture writer busy.");
        string root = Root(fixture);
        byte[] blob = File.ReadAllBytes(Path.Combine(root, "root.dpapi"));
        using var key = CefLibraryRootProtectionFixture.Open(store, blob, () => true);
        using var journal = CefLibraryAnchorRegistryReader.RecoveryJournalLease.OpenFixture(
            fixture, sid, store, blob, () => true);
        var anchor = CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid, store, blob);
        void Checkpoint(string point)
        {
            if (mode != point) return;
            Console.WriteLine("checkpoint:" + point);
            Console.Out.Flush();
            // Parent must kill the process, never unwind the retained handles.
            Thread.Sleep(Timeout.Infinite);
            throw new InvalidOperationException("Crash checkpoint resumed.");
        }
        var probe = new JournalProbe(journal, Checkpoint);
        var status = new BackendStatus(true, volume, true, true, true, true);
        using var storage = new CefLibraryCommitWindowsFixture.Storage(Path.Combine(root, "generations"),
            fixture, sid, store, blob, key, "", volume, status, checkpoint: Checkpoint);
        // On a quarantined reopen, journal admission must reject before the
        // possibly inconsistent stage/prefix is inspected or mutated.
        if (mode != "refuse") storage.RetainPrefix(anchor);
        var result = new CefLibraryJournalCommit().Run(key, anchor, blob, "crash fixture payload"u8,
            storage, probe, () => storage.CurrentForCommit());
        if (mode == "refuse")
            Check(result == CefLibraryJournalCommitResult.RecoveryRequired && probe.Writes == 0 &&
                storage.AnchorCalls == 0 && key.IsRevoked, "Fresh process bypassed durable quarantine.");
        else if (mode == "append")
            Check(result == CefLibraryJournalCommitResult.Committed && probe.Writes == 2,
                "Fresh process failed clean successor append.");
        else throw new InvalidOperationException("Requested crash checkpoint not reached: " + mode);
        Console.WriteLine("result:" + result);
        return 0;
    }

    private static Process Start(Guid fixture, Guid store, string volume, string mode) =>
        Process.Start(new ProcessStartInfo
        {
            FileName = Environment.ProcessPath!,
            ArgumentList = { "--journal-crash-fixture", fixture.ToString("N"), store.ToString("N"), volume, mode },
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true
        }) ?? throw new InvalidOperationException("Cannot launch journal crash fixture.");

    private static void Stop(Process child)
    {
        if (!child.HasExited) child.Kill();
        Check(child.WaitForExit(10000), "Fixture child did not terminate.");
    }

    private static string? Line(Process child) =>
        child.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(20)).GetAwaiter().GetResult();

    private static Dictionary<string, byte[]> Snapshot(string directory) =>
        Directory.EnumerateFileSystemEntries(directory).ToDictionary(path => Path.GetFileName(path)!,
            File.ReadAllBytes, StringComparer.Ordinal);

    private sealed class EvidenceStorage(CefProtectedDirectoryLease.LibraryRecoverySnapshot snapshot,
        Func<CefLibraryAnchorState> anchor, Func<byte[]?> journal) : ICefLibraryRecoveryEvidenceStorage
    {
        public CefLibraryAnchorState ReadAnchor() => anchor();
        public byte[]? ReadJournal() => journal();
        public IEnumerable<string> ReadNames() => snapshot.ReadEvidenceNames();
        public byte[]? ReadOwnedEntry(string name) => snapshot.ReadEvidenceEntry(name);
    }

    // Complete only the anchor checkpoint after the fresh child has first
    // demonstrated quarantine. Use real retained native file and registry
    // leases with a synthetic independent signer, not installed authority.
    private static void FinalizeAnchored(Guid fixture, Guid store, string volume, string root,
        string generations, byte[] blob, CefLibraryAnchorState anchor,
        RegistryKey software, string sid, string descriptor, WindowsIdentity identity,
        Dictionary<string, byte[]> before)
    {
        string trustName = "VEIL.CefLibraryReviewer.AclFixture." + fixture.ToString("N");
        string claimName = "VEIL.CefLibraryClaim.AclFixture." + fixture.ToString("N");
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] spki = signer.ExportSubjectPublicKeyInfo(), pin = SHA256.HashData(spki);
        byte[] registration = "synthetic crash recovery registration"u8.ToArray();
        try
        {
            using var trustRoot = CefLibraryAnchorAclFixture.CreateNew(software, trustName, descriptor);
            using var reviewer = CefLibraryAnchorAclFixture.CreateNew(trustRoot, "Reviewer", descriptor);
            reviewer.SetValue("SpkiSha256", pin, RegistryValueKind.Binary);
            reviewer.Flush();
            using var claimRoot = CefLibraryAnchorAclFixture.CreateNew(software, claimName, descriptor);
            using (var writer = CefLibraryAnchorWriterFixture.Create(fixture))
            using (var ownership = writer.TryEnter() ?? throw new IOException("Recovery writer busy."))
            using (var key = CefLibraryRootProtectionFixture.Open(store, blob, () => true))
            using (var journal = CefLibraryAnchorRegistryReader.RecoveryJournalLease.OpenFixture(
                fixture, sid, store, blob, () => true))
            using (var snapshot = CefProtectedDirectoryLease.LibraryRecoverySnapshot.Open(generations, volume,
                () => new BackendStatus(true, volume, true, true, true, true), () => true, anchor, retainPending: true))
            {
                WindowsIdentity.RunImpersonated(identity.AccessToken, snapshot.RequireUserReadAccess);
                bool Current() { snapshot.RequireSnapshotCurrent(); return true; }
                var storage = new EvidenceStorage(snapshot,
                    () => CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid, store, blob), journal.ReadRecord);
                var reviewed = CefLibraryRecoveryInspector.Inspect(key, store, blob, storage, Current)!;
                Check(reviewed.Disposition == CefLibraryRecoveryDisposition.ArmedAnchored, "Crash finalization requires anchored evidence.");
                byte[] approval = CefLibraryRecoveryApprovalPackage.ReviewRecord(reviewed, registration, SHA256.HashData("synthetic independent review"u8));
                byte[] signature = signer.SignData(CefLibrarySignedRecoveryReview.SigningMessage(approval),
                    HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                byte[] bytes = CefLibraryRecoveryApprovalPackage.Assemble(approval, signature, spki, pin,
                    registration, reviewed).CopyRecord();
                string path = Path.Combine(root, CefLibraryRecoveryPackageLease.FileName(reviewed));
                var security = new System.Security.AccessControl.FileSecurity();
                security.SetSecurityDescriptorSddlForm("O:" + sid + "D:P(A;;FA;;;SY)(A;;FA;;;BA)" +
                    (sid is "S-1-5-18" or "S-1-5-32-544" ? "" : "(A;;FA;;;" + sid + ")"));
                using (var file = new FileInfo(path).Create(FileMode.CreateNew,
                    System.Security.AccessControl.FileSystemRights.FullControl, FileShare.Read, 4096, FileOptions.None, security))
                { file.Write(bytes); file.Flush(true); }
                using var trust = CefLibraryAnchorRegistryReader.RecoveryReviewerTrustLease.OpenFixture(fixture, sid, Current);
                using var package = CefLibraryRecoveryPackageLease.OpenFixture(root, reviewed, identity.User!, Current, trust.ReadTrustedDigest);
                using var claims = CefLibraryAnchorRegistryReader.RecoveryClaimLease.OpenFixture(fixture, sid, reviewed, Current);
                Check(new CefLibraryRecoveryFinalization().Run(key, store, blob, registration, storage,
                    journal, package, claims, Current) == CefLibraryRecoveryFinalizationResult.Finalized && key.IsRevoked,
                    "Signed native crash finalization failed.");
                string slot = CefLibraryRecoveryClaimRecord.Slot(reviewed);
                Check(CefLibraryRecoveryClaimRecord.Create(reviewed, approval, pin).AsSpan().SequenceEqual(claims.ReadRecord(slot)),
                    "Native finalization claim receipt missing.");
                Check(!CefLibraryRecoveryJournalRecord.Parse(journal.ReadRecord()!).Armed &&
                    anchor.Matches(CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid, store, blob)),
                    "Native finalization changed anchor or left armed journal.");
            }
            var unchanged = Snapshot(generations);
            Check(unchanged.Count == before.Count && before.All(pair => unchanged.TryGetValue(pair.Key, out var bytes) &&
                pair.Value.SequenceEqual(bytes)), "Native finalization modified generation bytes.");
            using (var writer = CefLibraryAnchorWriterFixture.Create(fixture))
            using (var fresh = Start(fixture, store, volume, "append"))
            {
                try
                {
                    Check(Line(fresh) == "result:Committed" && fresh.WaitForExit(10000) && fresh.ExitCode == 0,
                        "Fresh child could not append after signed finalization.");
                }
                finally { Stop(fresh); }
            }
            var successor = CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid, store, blob);
            var after = Snapshot(generations);
            Check(anchor.IsImmediateSuccessor(successor) && after.Count == before.Count + 1 &&
                before.All(pair => after.TryGetValue(pair.Key, out var bytes) && pair.Value.SequenceEqual(bytes)),
                "Post-recovery append changed prior generation evidence.");
        }
        finally
        {
            software.DeleteSubKeyTree(claimName, throwOnMissingSubKey: false);
            software.DeleteSubKeyTree(trustName, throwOnMissingSubKey: false);
        }
    }

    internal static void Run(string volume)
    {
        using var identity = WindowsIdentity.GetCurrent();
        string sid = identity.User!.Value;
        string descriptor = "O:" + sid + "D:P(A;;KA;;;SY)(A;;KA;;;BA)" +
            (sid is "S-1-5-18" or "S-1-5-32-544" ? "" : "(A;;KA;;;" + sid + ")");
        using var hive = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64);
        using var software = hive.OpenSubKey("SOFTWARE", writable: true)!;
        foreach (string point in new[] { "arm", "stage", "publish", "anchor", "clean" })
        {
            Guid fixture = Guid.NewGuid(), store = Guid.NewGuid();
            string root = Root(fixture), generations = Path.Combine(root, "generations");
            Directory.CreateDirectory(generations);
            try
            {
                byte[] blob = CefLibraryRootProtectionFixture.Create(store, () => true);
                using (var file = new FileStream(Path.Combine(root, "root.dpapi"), FileMode.CreateNew,
                    FileAccess.Write, FileShare.None))
                {
                    file.Write(blob);
                    file.Flush(true);
                }
                using var anchorRoot = CefLibraryAnchorAclFixture.CreateNew(software, AnchorName(fixture), descriptor);
                using var journalRoot = CefLibraryAnchorAclFixture.CreateNew(software, JournalName(fixture), descriptor);
                byte[] digest = SHA256.HashData(blob);
                Check(CefLibraryAnchorRegistryReader.EnrollFixture(fixture, sid, store, blob, digest,
                    () => true) == CefLibraryAnchorRegistryReader.WriteResult.FlushedAndObserved, "Crash fixture anchor enrollment failed.");
                Check(CefLibraryAnchorRegistryReader.EnrollRecoveryJournalFixture(fixture, sid, store, blob, digest,
                    () => true) == CefLibraryAnchorRegistryReader.WriteResult.FlushedAndObserved, "Crash fixture journal enrollment failed.");
                var genesis = CefLibraryAnchorState.CreateGenesis(store, blob);

                // Keep the parent mutex handle alive until abandonment is
                // observed; a later process must rely on persistent evidence.
                using (var writer = CefLibraryAnchorWriterFixture.Create(fixture))
                {
                    using var child = Start(fixture, store, volume, point);
                    try
                    {
                        Check(Line(child) == "checkpoint:" + point, "Child did not reach flushed checkpoint: " + point);
                        using var contender = writer.TryEnter();
                        Check(contender is null, "Competing writer entered live crash checkpoint.");
                        child.Kill();
                        Check(child.WaitForExit(10000) && child.ExitCode != 0, "Crash child exited normally.");
                        bool abandoned = false;
                        try { using var unexpected = writer.TryEnter(5000); }
                        catch (IOException) { abandoned = true; }
                        Check(abandoned, "Forced termination did not surface mutex abandonment.");
                    }
                    finally { Stop(child); }
                }

                var anchor = CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid, store, blob);
                byte[] journalBytes;
                using (var journal = CefLibraryAnchorRegistryReader.RecoveryJournalLease.OpenFixture(
                    fixture, sid, store, blob, () => true))
                    journalBytes = journal.ReadRecord()!;
                var observed = CefLibraryRecoveryJournalRecord.Parse(journalBytes);
                bool clean = point == "clean";
                Check(anchor.Generation == (point is "anchor" or "clean" ? 1 : 0), "Crash anchor generation mismatch.");
                Check(observed.Armed == !clean && observed.Anchor.Matches(clean ? anchor : genesis),
                    "Crash journal evidence mismatch: " + point);
                using (var evidenceWriter = CefLibraryAnchorWriterFixture.Create(fixture))
                using (var ownership = evidenceWriter.TryEnter() ?? throw new IOException("Evidence writer busy."))
                using (var readKey = CefLibraryRootProtectionFixture.Open(store, blob, () => true))
                using (var readJournal = CefLibraryAnchorRegistryReader.RecoveryJournalLease.OpenFixture(
                    fixture, sid, store, blob, () => true, readOnly: true))
                using (var snapshot = CefProtectedDirectoryLease.LibraryRecoverySnapshot.Open(generations, volume,
                    () => new BackendStatus(true, volume, true, true, true, true), () => true, anchor, retainPending: true))
                {
                    WindowsIdentity.RunImpersonated(identity.AccessToken, snapshot.RequireUserReadAccess);
                    var evidence = CefLibraryRecoveryInspector.Inspect(readKey, store, blob,
                        new EvidenceStorage(snapshot,
                            () => CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid, store, blob),
                            readJournal.ReadRecord), () => { snapshot.RequireSnapshotCurrent(); return true; });
                    var expected = point switch
                    {
                        "arm" => CefLibraryRecoveryDisposition.ArmedUnchanged,
                        "stage" => CefLibraryRecoveryDisposition.ArmedStage,
                        "publish" => CefLibraryRecoveryDisposition.ArmedPublished,
                        "anchor" => CefLibraryRecoveryDisposition.ArmedAnchored,
                        _ => CefLibraryRecoveryDisposition.Clean
                    };
                    Check(evidence?.Disposition == expected, "Native crash evidence classification mismatch: " + point);
                    foreach (string name in snapshot.ReadEvidenceNames())
                    {
                        bool denied = false;
                        try { using var competing = new FileStream(Path.Combine(generations, name), FileMode.Open, FileAccess.Write, FileShare.ReadWrite); }
                        catch (IOException) { denied = true; }
                        catch (UnauthorizedAccessException) { denied = true; }
                        Check(denied, "Recovery evidence permitted competing write.");
                    }
                    bool writeRefused = false;
                    try { readJournal.ReplaceFlushed(journalBytes, journalBytes); }
                    catch (UnauthorizedAccessException) { writeRefused = true; }
                    Check(writeRefused, "Read-only journal accepted write.");
                }
                var before = Snapshot(generations);
                string expectedName = CefLibraryGenerationCatalog.Name(1, point == "stage");
                Check(point == "arm" ? before.Count == 0 : before.Count == 1 && before.ContainsKey(expectedName),
                    "Crash generation namespace mismatch: " + point);
                if (point != "arm")
                {
                    using var key = CefLibraryRootProtectionFixture.Open(store, blob, () => true);
                    var decoded = key.Decode(1, genesis.CopyAnchor().Tag, before[expectedName]);
                    Check(decoded.Payload.AsSpan().SequenceEqual("crash fixture payload"u8), "Crash envelope authentication failed.");
                    if (point is "anchor" or "clean")
                        Check(anchor.Matches(key.ProposeAnchor(genesis, before[expectedName])), "Crash anchor receipt mismatch.");
                }

                // New mutex object and new process: no in-memory quarantine
                // or abandoned mutex state can substitute for journal bytes.
                using (var freshWriter = CefLibraryAnchorWriterFixture.Create(fixture))
                using (var fresh = Start(fixture, store, volume, clean ? "append" : "refuse"))
                {
                    try
                    {
                        Check(Line(fresh) == (clean ? "result:Committed" : "result:RecoveryRequired"),
                            "Fresh process admission mismatch: " + point);
                        Check(fresh.WaitForExit(10000) && fresh.ExitCode == 0, "Fresh process failed.");
                    }
                    finally { Stop(fresh); }
                }
                var after = Snapshot(generations);
                var finalAnchor = CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid, store, blob);
                using var finalJournal = CefLibraryAnchorRegistryReader.RecoveryJournalLease.OpenFixture(
                    fixture, sid, store, blob, () => true);
                byte[] finalBytes = finalJournal.ReadRecord()!;
                Check(before.All(pair => after.TryGetValue(pair.Key, out var bytes) && pair.Value.SequenceEqual(bytes)),
                    "Fresh process modified existing generation evidence.");
                if (!clean)
                    Check(after.Count == before.Count && anchor.Matches(finalAnchor) && journalBytes.SequenceEqual(finalBytes),
                        "Fresh process changed quarantined persistent evidence.");
                else
                {
                    var record = CefLibraryRecoveryJournalRecord.Parse(finalBytes);
                    Check(after.Count == 2 && finalAnchor.Generation == 2 && !record.Armed && record.Anchor.Matches(finalAnchor),
                        "Clean restart did not advance exactly one generation.");
                    using var key = CefLibraryRootProtectionFixture.Open(store, blob, () => true);
                    Check(!key.InspectRecovery(finalAnchor, blob, after.Keys,
                        generation => after[CefLibraryGenerationCatalog.Name(generation)].ToArray()).RecoveryRequired,
                        "Clean restart chain failed independent authentication.");
                }
                finalJournal.Dispose();
                if (point == "anchor")
                    FinalizeAnchored(fixture, store, volume, root, generations, blob, anchor,
                        software, sid, descriptor, identity, before);
                Check(File.ReadAllBytes(Path.Combine(root, "root.dpapi")).SequenceEqual(blob), "Crash changed protected root.");
            }
            finally
            {
                software.DeleteSubKeyTree(JournalName(fixture), throwOnMissingSubKey: false);
                software.DeleteSubKeyTree(AnchorName(fixture), throwOnMissingSubKey: false);
                Directory.Delete(root, recursive: true);
            }
        }
        Console.WriteLine("PASS: killed journal writer, abandoned mutex, persistent evidence and fresh process admission");
    }
}
