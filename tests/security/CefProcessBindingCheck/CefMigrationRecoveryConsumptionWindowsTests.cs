// SPDX-License-Identifier: MPL-2.0
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Veil.Shared;
using Veil.VolumeBroker;

internal static class CefMigrationRecoveryConsumptionWindowsTests
{
    private static void Check(bool ok, string message)
    {
        if (!ok) throw new InvalidOperationException(message);
    }

    internal static void Run()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var sid = identity.User ?? throw new InvalidOperationException("Fixture SID missing.");
        Guid store = Guid.NewGuid(), generation = Guid.NewGuid();
        var owner = new ClientIdentity(101, 1, sid.Value, @"C:\fixture\owner.exe", 123);
        var wire = CefMigrationWireRequest.Create(Guid.NewGuid(), store, 0, 0, new byte[92], [1, 2]);
        var approval = CefMigrationApproval.Create(Guid.NewGuid(), wire, owner, generation, DateTimeOffset.UtcNow.AddMinutes(-1));
        var migration = CefMigrationRecoveryEvidence.Create(CefMigrationRecoveryDisposition.BoundClaimed,
            approval.CopyRecord(), CefMigrationBoundClaim.Create(approval, wire).CopyRecord());
        var library = CefLibraryRecoveryReviewExport.Create(new CefLibraryRecoveryEvidence(store,
            CefLibraryRecoveryDisposition.ArmedAnchored, Enumerable.Repeat((byte)7, 32).ToArray()), [1]);
        var matched = CefMigrationMatchedRecoveryEvidence.Create(migration, library);
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = CefMigrationRecoveryReviewRequest.Create(matched, RandomNumberGenerator.GetBytes(32), DateTimeOffset.UtcNow.AddMinutes(1));
        byte[] decision = request.CreateDecision();
        byte[] signed = signer.SignData(CefMigrationSignedRecoveryDecision.SigningMessage(decision),
            HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        var proof = CefMigrationRecoveryConsumedRecord.Create(request.CopyRecord(), decision, signed, signer.ExportSubjectPublicKeyInfo());
        var refused = CefMigrationRecoveryConsumptionResult.Refused;
        var uncertain = CefMigrationRecoveryConsumptionResult.ConsumptionUncertain;
        foreach (string mode in new[] { "success", "partial", "unknown", "directory", "revoked-before", "revoked-create", "unprotected" })
        {
            string directory = Directory.CreateTempSubdirectory("veil-recovery-consumption-").FullName;
            string path = Path.Combine(directory, CefMigrationRecoveryConsumptionFile.Name);
            string extra = sid.Value is "S-1-5-18" or "S-1-5-32-544" ? "" : "(A;OICI;FA;;;" + sid.Value + ")";
            var security = new DirectorySecurity();
            security.SetSecurityDescriptorSddlForm("O:" + sid.Value + "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" + extra +
                (mode == "unprotected" ? "(A;OICI;FA;;;BU)" : ""));
            new DirectoryInfo(directory).SetAccessControl(security);
            try
            {
                if (mode == "partial") File.WriteAllBytes(path, [17]);
                if (mode == "unknown") File.WriteAllBytes(Path.Combine(directory, "migration-recovery-unknown"), [19]);
                if (mode == "directory") Directory.CreateDirectory(path);
                bool Current() => mode != "revoked-before" && (mode != "revoked-create" || !File.Exists(path));
                var result = CefMigrationRecoveryConsumptionFile.WriteFixture(directory, proof, Current, sid);
                var expected = mode switch
                {
                    "success" => CefMigrationRecoveryConsumptionResult.Consumed,
                    "partial" or "unknown" or "directory" or "revoked-create" => uncertain,
                    _ => refused
                };
                Check(result == expected, "Recovery consumption file: " + mode + " " + result);
                if (mode == "success") Check(File.ReadAllBytes(path).SequenceEqual(proof.CopyRecord()), "Exact proof not persisted.");
                if (mode == "partial") Check(File.ReadAllBytes(path).SequenceEqual(new byte[] { 17 }), "Partial proof overwritten.");
                if (mode == "revoked-create") Check(File.Exists(path) && new FileInfo(path).Length == 0, "Interrupted creation lost.");
                if (mode == "unknown") Check(File.ReadAllBytes(Path.Combine(directory, "migration-recovery-unknown")).SequenceEqual(new byte[] { 19 }), "Unknown proof changed.");
                if (expected != refused)
                {
                    Check(CefMigrationRecoveryConsumptionFile.WriteFixture(directory, proof, () => true, sid) == uncertain,
                        "Restart admitted existing recovery consumption evidence.");
                }
                else Check(!File.Exists(path), "Refused write created proof.");
            }
            finally { Directory.Delete(directory, true); }
        }
        Console.WriteLine("PASS: protected recovery consumption and restart quarantine (7 scenarios)");
        foreach (string mode in new[] { "empty", "matched", "partial-read", "unknown-read", "directory-read",
            "revoked-read", "changed-inventory", "callback-false", "callback-throw", "bad-acl-read", "corrupt-read" })
        {
            string directory = Directory.CreateTempSubdirectory("veil-recovery-reconcile-").FullName;
            string path = Path.Combine(directory, CefMigrationRecoveryConsumptionFile.Name);
            string extra = sid.Value is "S-1-5-18" or "S-1-5-32-544" ? "" : "(A;OICI;FA;;;" + sid.Value + ")";
            var security = new DirectorySecurity();
            security.SetSecurityDescriptorSddlForm("O:" + sid.Value + "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" + extra);
            new DirectoryInfo(directory).SetAccessControl(security);
            try
            {
                if (mode == "partial-read") File.WriteAllBytes(path, [17]);
                else if (mode == "unknown-read") File.WriteAllBytes(Path.Combine(directory, "migration-recovery-unknown"), [19]);
                else if (mode == "directory-read") Directory.CreateDirectory(path);
                else if (mode == "bad-acl-read") File.WriteAllBytes(path, proof.CopyRecord());
                else if (mode == "corrupt-read")
                {
                    var fs = new FileSecurity();
                    string fileExtra = sid.Value is "S-1-5-18" or "S-1-5-32-544" ? "" : "(A;;FA;;;" + sid.Value + ")";
                    fs.SetSecurityDescriptorSddlForm("O:" + sid.Value + "D:P(A;;FA;;;SY)(A;;FA;;;BA)" + fileExtra);
                    byte[] corrupted = proof.CopyRecord(); corrupted[0] ^= 1;
                    using var file = new FileInfo(path).Create(FileMode.CreateNew, FileSystemRights.FullControl,
                        FileShare.None, 4096, FileOptions.None, fs);
                    file.Write(corrupted);
                    file.Flush(true);
                }
                else if (mode != "empty")
                    Check(CefMigrationRecoveryConsumptionFile.WriteFixture(directory, proof, () => true, sid) ==
                        CefMigrationRecoveryConsumptionResult.Consumed, "Fixture consumption unavailable.");

                bool live = true;
                int callbacks = 0;
                Func<bool>? escaped = null;
                var before = Directory.EnumerateFiles(directory).ToDictionary(p => p, p => File.ReadAllBytes(p));
                bool Inspect(CefMigrationRecoveryConsumedRecord observed, Func<bool> retained)
                {
                    callbacks++;
                    escaped = retained;
                    Check(retained() && observed.CopyRecord().SequenceEqual(proof.CopyRecord()), "Retained proof mismatch.");
                    bool denied = false;
                    try { using var write = new FileStream(path, FileMode.Open, FileAccess.Write); }
                    catch (IOException) { denied = true; }
                    Check(denied, "Recovery consumption handle not retained.");
                    if (mode == "changed-inventory") File.WriteAllBytes(Path.Combine(directory, "migration-recovery-new"), [1]);
                    if (mode == "revoked-read") live = false;
                    if (mode == "callback-throw") throw new IOException("Fixture inspection failure.");
                    return mode != "callback-false";
                }
                var result = CefMigrationRecoveryConsumptionFile.InspectFixture(directory, () => live, Inspect, sid);
                var expected = mode switch
                {
                    "matched" => CefMigrationRecoveryReconciliationResult.MatchedHistoricalSignature,
                    "empty" => CefMigrationRecoveryReconciliationResult.Empty,
                    _ => CefMigrationRecoveryReconciliationResult.Unresolved
                };
                Check(result == expected, "Recovery inspection: " + mode + " " + result);
                Check(callbacks == (mode is "matched" or "revoked-read" or "changed-inventory" or "callback-false" or "callback-throw" ? 1 : 0),
                    "Unexpected recovery inspection callback.");
                if (escaped is not null) Check(!escaped(), "Recovery inspection guard escaped.");
                Check(before.All(pair => File.ReadAllBytes(pair.Key).SequenceEqual(pair.Value)),
                    "Recovery inspection modified original evidence.");
            }
            finally { Directory.Delete(directory, true); }
        }
        Console.WriteLine("PASS: retained read-only recovery consumption inspection (11 scenarios)");

        byte[] key = signer.ExportSubjectPublicKeyInfo(), pin = SHA256.HashData(key);
        var session = CefMigrationRecoveryResumeSession.Begin(owner, generation, store, () => proof, () => pin, () => true)
            ?? throw new InvalidOperationException("Fixture resumption session missing.");
        var response = new CefMigrationRecoveryResumeSigner().Sign(session.CopyReviewPackage(), store, generation,
            signer, () => pin, () => true, _ => true)
            ?? throw new InvalidOperationException("Fixture resumption signature missing.");
        var intent = CefMigrationRecoveryResumeIntent.Create(session.CopyReviewPackage(), response.Signature, response.PublicKey);
        foreach (string mode in new[] { "intent-success", "intent-partial", "intent-unknown", "intent-directory",
            "intent-revoked-create", "intent-refused", "intent-orphan" })
        {
            string directory = Directory.CreateTempSubdirectory("veil-resumption-intent-").FullName;
            string path = Path.Combine(directory, CefMigrationRecoveryResumeIntentFile.Name);
            string original = Path.Combine(directory, CefMigrationRecoveryConsumptionFile.Name);
            string extra = sid.Value is "S-1-5-18" or "S-1-5-32-544" ? "" : "(A;OICI;FA;;;" + sid.Value + ")";
            var security = new DirectorySecurity();
            security.SetSecurityDescriptorSddlForm("O:" + sid.Value + "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" + extra);
            new DirectoryInfo(directory).SetAccessControl(security);
            try
            {
                if (mode != "intent-orphan")
                    Check(CefMigrationRecoveryConsumptionFile.WriteFixture(directory, proof, () => true, sid) ==
                        CefMigrationRecoveryConsumptionResult.Consumed, "Historical fixture missing.");
                if (mode == "intent-partial") File.WriteAllBytes(path, [17]);
                if (mode == "intent-unknown") File.WriteAllBytes(Path.Combine(directory, "migration-resumption-unknown"), [19]);
                if (mode == "intent-directory") Directory.CreateDirectory(path);
                if (mode == "intent-orphan") File.WriteAllBytes(path, [23]);
                bool Current() => mode != "intent-refused" && (mode != "intent-revoked-create" || !File.Exists(path));
                var result = CefMigrationRecoveryResumeIntentFile.PersistFixture(directory, intent, Current, sid);
                var expected = mode == "intent-success" ? CefMigrationRecoveryConsumptionResult.Consumed :
                    mode == "intent-refused" ? refused : uncertain;
                Check(result == expected, "Resumption intent file: " + mode + " " + result);
                if (mode == "intent-success") Check(File.ReadAllBytes(path).SequenceEqual(intent.CopyRecord()), "Intent readback mismatch.");
                if (mode == "intent-partial") Check(File.ReadAllBytes(path).SequenceEqual(new byte[] { 17 }), "Partial intent overwritten.");
                if (mode == "intent-revoked-create") Check(File.Exists(path) && new FileInfo(path).Length == 0, "Interrupted intent lost.");
                if (mode == "intent-unknown") Check(File.ReadAllBytes(Path.Combine(directory, "migration-resumption-unknown")).SequenceEqual(new byte[] { 19 }), "Unknown intent changed.");
                if (mode == "intent-orphan")
                {
                    Check(CefMigrationRecoveryConsumptionFile.InspectFixture(directory, () => true, (_, _) => true, sid) ==
                        CefMigrationRecoveryReconciliationResult.Unresolved, "Orphan intent escaped quarantine.");
                    Check(CefMigrationRecoveryConsumptionFile.WriteFixture(directory, proof, () => true, sid) == uncertain,
                        "Orphan intent admitted new consumption.");
                }
                else
                {
                    Check(File.ReadAllBytes(original).SequenceEqual(proof.CopyRecord()), "Original proof modified.");
                    Check(CefMigrationRecoveryConsumptionFile.InspectFixture(directory, () => true, (observed, guard) =>
                        guard() && observed.CopyRecord().SequenceEqual(proof.CopyRecord()), sid) ==
                        CefMigrationRecoveryReconciliationResult.MatchedHistoricalSignature, "Intent hid original proof.");
                }
                if (expected != refused)
                    Check(CefMigrationRecoveryResumeIntentFile.PersistFixture(directory, intent, () => true, sid) == uncertain,
                        "Restart admitted existing resumption intent.");
                else Check(!File.Exists(path), "Refused intent was created.");
            }
            finally { Directory.Delete(directory, true); }
        }
        Console.WriteLine("PASS: protected resumption intent and orphan quarantine (7 scenarios)");

        foreach (string mode in new[] { "intent-read-empty", "intent-read-matched", "intent-read-partial",
            "intent-read-unknown", "intent-read-directory", "intent-read-revoked", "intent-read-inventory",
            "intent-read-callback-throw", "intent-read-orphan" })
        {
            string directory = Directory.CreateTempSubdirectory("veil-resumption-inspect-").FullName;
            string path = Path.Combine(directory, CefMigrationRecoveryResumeIntentFile.Name);
            string extra = sid.Value is "S-1-5-18" or "S-1-5-32-544" ? "" : "(A;OICI;FA;;;" + sid.Value + ")";
            var security = new DirectorySecurity();
            security.SetSecurityDescriptorSddlForm("O:" + sid.Value + "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" + extra);
            new DirectoryInfo(directory).SetAccessControl(security);
            try
            {
                if (mode != "intent-read-orphan")
                    Check(CefMigrationRecoveryConsumptionFile.WriteFixture(directory, proof, () => true, sid) ==
                        CefMigrationRecoveryConsumptionResult.Consumed, "Original evidence fixture missing.");
                if (mode == "intent-read-partial") File.WriteAllBytes(path, [17]);
                else if (mode == "intent-read-unknown") File.WriteAllBytes(Path.Combine(directory, "migration-resumption-unknown"), [19]);
                else if (mode == "intent-read-directory") Directory.CreateDirectory(path);
                else if (mode != "intent-read-empty")
                    Check(CefMigrationRecoveryResumeIntentFile.PersistFixture(directory, intent, () => true, sid) ==
                        CefMigrationRecoveryConsumptionResult.Consumed, "Intent fixture missing.");
                var before = Directory.EnumerateFiles(directory).ToDictionary(p => p, p => File.ReadAllBytes(p));
                bool live = true;
                Func<bool>? escaped = null;
                bool Inspect(CefMigrationRecoveryResumeIntent observed, Func<bool> retained)
                {
                    escaped = retained;
                    Check(retained() && observed.CopyRecord().SequenceEqual(intent.CopyRecord()), "Retained intent mismatch.");
                    bool denied = false;
                    try { using var write = new FileStream(path, FileMode.Open, FileAccess.Write); }
                    catch (IOException) { denied = true; }
                    Check(denied, "Intent handle not retained.");
                    if (mode == "intent-read-revoked") live = false;
                    if (mode == "intent-read-inventory") File.WriteAllBytes(Path.Combine(directory, "migration-resumption-new"), [1]);
                    if (mode == "intent-read-callback-throw") throw new IOException("Fixture inspection failure.");
                    return CefMigrationRecoveryConsumptionFile.InspectFixture(directory, retained, (old, both) =>
                        CefMigrationRecoveryReconciliation.MatchesHistoricalIntent(observed, old, store,
                            () => matched, () => pin, both), sid) ==
                        CefMigrationRecoveryReconciliationResult.MatchedHistoricalSignature;
                }
                var result = CefMigrationRecoveryResumeIntentFile.InspectIntentFixture(directory, () => live, Inspect, sid);
                var expected = mode switch
                {
                    "intent-read-matched" => CefMigrationRecoveryReconciliationResult.MatchedHistoricalSignature,
                    "intent-read-empty" => CefMigrationRecoveryReconciliationResult.Empty,
                    _ => CefMigrationRecoveryReconciliationResult.Unresolved
                };
                Check(result == expected, "Intent inspection: " + mode + " " + result);
                Check(escaped is null || !escaped(), "Intent inspection guard escaped.");
                Check(before.All(pair => File.ReadAllBytes(pair.Key).SequenceEqual(pair.Value)), "Intent inspection modified evidence.");
            }
            finally { Directory.Delete(directory, true); }
        }
        Console.WriteLine("PASS: protected resumption intent inspection (9 scenarios)");

        // Structural fixture only; live evidence verification is exercised
        // separately by the portable transaction match tests.
        var genesis = CefLibraryAnchorState.CreateGenesis(store, [1]);
        var successor = genesis.Next(1, genesis.CopyAnchor().Tag, RandomNumberGenerator.GetBytes(32));
        var armedJournal = CefLibraryRecoveryJournalRecord.CleanGenesis(genesis).Arm();
        var completionPlan = new CefMigrationTransactionMatch.CompletionPlan(store,
            Enumerable.Repeat((byte)7, 32).ToArray(), Enumerable.Repeat((byte)8, 32).ToArray(),
            successor.CopyRecord(), armedJournal.CopyRecord(), armedJournal.Complete(successor).CopyRecord());
        var completionObservation = new CefMigrationCompletionObservation(matched, completionPlan);
        var completionSession = CefMigrationCompletionAuthorization.Begin(owner, generation, store, intent, proof,
            () => completionObservation, () => pin, () => true)
            ?? throw new InvalidOperationException("Fixture execution challenge missing.");
        var completionResponse = new CefMigrationCompletionSigner().Sign(completionSession.CopyReviewPackage(),
            store, generation, signer, () => pin, () => true, _ => true)
            ?? throw new InvalidOperationException("Fixture execution signature missing.");
        var execution = CefMigrationCompletionExecutionRecord.Create(completionSession.CopyReviewPackage(),
            completionResponse.Signature, completionResponse.PublicKey);
        foreach (string mode in new[] { "execution-success", "execution-partial", "execution-unknown",
            "execution-directory", "execution-revoked-create", "execution-refused", "execution-orphan" })
        {
            string directory = Directory.CreateTempSubdirectory("veil-completion-execution-").FullName;
            string path = Path.Combine(directory, CefMigrationCompletionExecutionFile.Name);
            string extra = sid.Value is "S-1-5-18" or "S-1-5-32-544" ? "" : "(A;OICI;FA;;;" + sid.Value + ")";
            var security = new DirectorySecurity();
            security.SetSecurityDescriptorSddlForm("O:" + sid.Value + "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" + extra);
            new DirectoryInfo(directory).SetAccessControl(security);
            try
            {
                if (mode != "execution-orphan")
                {
                    Check(CefMigrationRecoveryConsumptionFile.WriteFixture(directory, proof, () => true, sid) ==
                        CefMigrationRecoveryConsumptionResult.Consumed, "Execution original fixture missing.");
                    Check(CefMigrationRecoveryResumeIntentFile.PersistFixture(directory, intent, () => true, sid) ==
                        CefMigrationRecoveryConsumptionResult.Consumed, "Execution intent fixture missing.");
                }
                if (mode is "execution-partial" or "execution-orphan") File.WriteAllBytes(path, [17]);
                if (mode == "execution-unknown") File.WriteAllBytes(Path.Combine(directory, "migration-finalization-unknown"), [19]);
                if (mode == "execution-directory") Directory.CreateDirectory(path);
                bool Current() => mode != "execution-refused" && (mode != "execution-revoked-create" || !File.Exists(path));
                var before = Directory.EnumerateFiles(directory).ToDictionary(p => p, File.ReadAllBytes);
                var result = CefMigrationCompletionExecutionFile.PersistFixture(directory, execution, Current, sid);
                var expected = mode == "execution-success" ? CefMigrationRecoveryConsumptionResult.Consumed :
                    mode == "execution-refused" ? refused : uncertain;
                Check(result == expected, "Protected execution marker: " + mode);
                Check(before.All(pair => File.ReadAllBytes(pair.Key).SequenceEqual(pair.Value)), "Prior execution evidence modified.");
                if (mode == "execution-success")
                {
                    Check(File.ReadAllBytes(path).SequenceEqual(execution.CopyRecord()), "Execution record readback mismatch.");
                    Func<bool>? escaped = null;
                    Check(CefMigrationCompletionExecutionFile.InspectExecutionFixture(directory, () => true, (record, guard) =>
                    {
                        escaped = guard;
                        bool denied = false;
                        try { using var write = new FileStream(path, FileMode.Open, FileAccess.Write); }
                        catch (IOException) { denied = true; }
                        return denied && guard() && record.CopyRecord().SequenceEqual(execution.CopyRecord());
                    }, sid) == CefMigrationRecoveryReconciliationResult.MatchedHistoricalSignature &&
                        escaped is not null && !escaped(), "Execution read handle or guard escaped.");
                }
                if (mode == "execution-revoked-create") Check(File.Exists(path) && new FileInfo(path).Length == 0, "Interrupted execution marker lost.");
                if (mode == "execution-orphan")
                {
                    Check(CefMigrationRecoveryConsumptionFile.InspectFixture(directory, () => true, (_, _) => true, sid) ==
                        CefMigrationRecoveryReconciliationResult.Unresolved, "Orphan execution marker escaped original quarantine.");
                    Check(CefMigrationRecoveryResumeIntentFile.InspectIntentFixture(directory, () => true, (_, _) => true, sid) ==
                        CefMigrationRecoveryReconciliationResult.Unresolved, "Orphan execution marker escaped intent quarantine.");
                    Check(CefMigrationRecoveryConsumptionFile.WriteFixture(directory, proof, () => true, sid) == uncertain &&
                        CefMigrationRecoveryResumeIntentFile.PersistFixture(directory, intent, () => true, sid) == uncertain,
                        "Orphan execution marker admitted earlier stage.");
                }
                if (expected != refused)
                    Check(CefMigrationCompletionExecutionFile.PersistFixture(directory, execution, () => true, sid) == uncertain,
                        "Restart admitted existing execution marker.");
                else Check(!File.Exists(path), "Refused execution marker created.");
            }
            finally { Directory.Delete(directory, true); }
        }
        Console.WriteLine("PASS: protected completion execution and orphan quarantine (7 scenarios)");




    }
}
