// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using Veil.Desktop;
using Veil.Shared;
using Veil.VolumeBroker;

internal static class CefMigrationTransactionMatchTests
{
    private sealed class Storage(CefLibraryAnchorState anchor, byte[] journal) : ICefLibraryRecoveryEvidenceStorage
    {
        internal CefLibraryAnchorState Anchor = anchor;
        internal byte[] Journal = journal;
        internal readonly Dictionary<string, byte[]> Entries = new(StringComparer.Ordinal);
        internal int Reads;
        internal Func<string, byte[], byte[]>? Override;
        public CefLibraryAnchorState ReadAnchor() => Anchor;
        public byte[]? ReadJournal() => Journal.ToArray();
        public IEnumerable<string> ReadNames() => Entries.Keys.Reverse();
        public byte[]? ReadOwnedEntry(string name)
        {
            Reads++;
            if (!Entries.TryGetValue(name, out var value)) return null;
            var copy = value.ToArray();
            return Override is null ? copy : Override(name, copy);
        }
    }

    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        internal DateTimeOffset Now = now;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private static void Check(bool ok, string message)
    {
        if (!ok) throw new InvalidOperationException(message);
    }

    internal static void Run()
    {
        Guid store = Guid.NewGuid();
        byte[] secret = RandomNumberGenerator.GetBytes(32);
        byte[] root = "synthetic migration transaction root"u8.ToArray();
        var owner = new ClientIdentity(101, 1, "S-1-5-21-1-2-3-1001", @"C:\fixture\owner.exe", 123);
        var genesis = CefLibraryAnchorState.CreateGenesis(store, root);
        byte[] Payload(ulong revision, params string[] urls) =>
            CefLibraryMigrationPayload.Encode(new(revision, new CefLibraryProjection(
                urls.Select(url => new PageEntry(url, url, DateTimeOffset.UnixEpoch)).ToArray(), [], [])),
                CefMigrationUrlPolicy.Allowed);
        var one = "https://example.invalid/one";
        var two = "https://example.invalid/two";
        var three = "https://example.invalid/three";
        byte[] baseline = Payload(1, one);
        byte[] appended = Payload(2, one, two);
        byte[] altered = Payload(2, one, three);
        byte[] destructive = Payload(2, two);
        try
        {
            using var seed = CefLibraryKeyLease.Open(store, secret, () => true);
            byte[] first = seed.Encode(1, genesis.CopyAnchor().Tag, baseline);
            var prior = seed.ProposeAnchor(genesis, first);
            var armed = CefLibraryRecoveryJournalRecord.CleanGenesis(genesis).Arm().Complete(prior).Arm();
            foreach (string mode in new[] { "valid", "genesis", "wrong-store", "wrong-generation", "wrong-anchor",
                "wrong-revision", "wrong-payload", "destructive", "unanchored", "clean", "stage",
                "corrupt", "changed-read", "revoked" })
            {
                bool isGenesis = mode == "genesis";
                var predecessor = isGenesis ? genesis : prior;
                var journal = isGenesis ? CefLibraryRecoveryJournalRecord.CleanGenesis(genesis).Arm() : armed;
                byte[] target = isGenesis ? Payload(1, two) : mode == "destructive" ? destructive : appended;
                byte[] encoded = seed.Encode(predecessor.Generation + 1, predecessor.CopyAnchor().Tag,
                    mode == "wrong-payload" ? altered : target);
                var successor = seed.ProposeAnchor(predecessor, encoded);
                var request = CefMigrationWireRequest.Create(Guid.NewGuid(), mode == "wrong-store" ? Guid.NewGuid() : store,
                    mode == "wrong-generation" ? 0 : predecessor.Generation,
                    mode == "wrong-revision" ? 2UL : mode == "wrong-generation" || isGenesis ? 0UL : 1UL,
                    mode == "wrong-anchor" ? new byte[92] : predecessor.CopyRecord(), target);
                var approval = CefMigrationApproval.Create(Guid.NewGuid(), request, owner, Guid.NewGuid(),
                    DateTimeOffset.UtcNow.AddMinutes(-1));
                var claim = CefMigrationBoundClaim.Create(approval, request);
                var data = new Storage(mode is "unanchored" or "stage" ? predecessor : successor,
                    (mode == "clean" ? journal.Complete(successor) : journal).CopyRecord());
                if (!isGenesis) data.Entries.Add(CefLibraryGenerationCatalog.Name(1), first.ToArray());
                string tail = CefLibraryGenerationCatalog.Name(predecessor.Generation + 1, mode == "stage");
                data.Entries.Add(tail, encoded.ToArray());
                if (mode == "corrupt") data.Entries[tail][0] ^= 1;
                if (mode == "changed-read") data.Override = (name, bytes) =>
                {
                    // Two full initial observations each read 3 envelopes.
                    if (data.Reads == 7) bytes[0] ^= 1;
                    return bytes;
                };
                using var key = CefLibraryKeyLease.Open(store, secret, () => true);
                var result = CefMigrationTransactionMatch.Inspect(claim, key, store, root, data,
                    () => mode != "revoked" || data.Reads < 7);
                bool accepted = mode is "valid" or "genesis";
                Check((result is not null) == accepted && key.IsRevoked != accepted,
                    "Migration transaction correlation: " + mode);
                if (result is not null)
                    Check(result.Store == store && result.Disposition == CefLibraryRecoveryDisposition.ArmedAnchored,
                        "Unexpected transaction evidence");
                // Reopen a fixture key, reset the observation counter and
                // prove projection never modifies the real journal or anchor.
                data.Reads = 0;
                byte[] actualJournal = data.Journal.ToArray(), actualAnchor = data.Anchor.CopyRecord();
                var entries = data.Entries.ToDictionary(pair => pair.Key, pair => pair.Value.ToArray());
                using var planKey = CefLibraryKeyLease.Open(store, secret, () => true);
                var plan = CefMigrationTransactionMatch.PlanCompletion(claim, planKey, store, root, data,
                    () => mode != "revoked" || data.Reads < 7);
                Check((plan is not null) == accepted && planKey.IsRevoked != accepted, "Completion plan: " + mode);
                Check(data.Journal.SequenceEqual(actualJournal) && data.Anchor.CopyRecord().SequenceEqual(actualAnchor) &&
                    data.Entries.Count == entries.Count && entries.All(pair => data.Entries[pair.Key].SequenceEqual(pair.Value)),
                    "Completion projection modified real evidence.");
                if (plan is not null)
                {
                    Check(plan.Store == store && plan.ArmedFingerprint.SequenceEqual(result!.CopyFingerprint()) &&
                        plan.Anchor.SequenceEqual(actualAnchor) && plan.BeforeJournal.SequenceEqual(actualJournal) &&
                        plan.AfterJournal.SequenceEqual(journal.Complete(successor).CopyRecord()),
                        "Completion plan binding mismatch.");
                    var clean = new Storage(successor, plan.AfterJournal.ToArray());
                    foreach (var pair in entries) clean.Entries.Add(pair.Key, pair.Value.ToArray());
                    using var cleanKey = CefLibraryKeyLease.Open(store, secret, () => true);
                    var actual = CefLibraryRecoveryInspector.Inspect(cleanKey, store, root, clean, () => true);
                    Check(actual?.Disposition == CefLibraryRecoveryDisposition.Clean &&
                        plan.CleanFingerprint.SequenceEqual(actual.CopyFingerprint()), "Predicted clean fingerprint mismatch.");
                    if (mode == "valid") TestCompletionAuthorization(owner, store, approval, claim, result!, plan);
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            CryptographicOperations.ZeroMemory(baseline);
            CryptographicOperations.ZeroMemory(appended);
            CryptographicOperations.ZeroMemory(altered);
            CryptographicOperations.ZeroMemory(destructive);
        }
        Console.WriteLine("PASS: exact anchored migration transaction correlation and read-only completion prediction (14 scenarios each)");
    }

    private static void TestCompletionAuthorization(ClientIdentity owner, Guid store, CefMigrationApproval approval,
        CefMigrationBoundClaim claim, CefLibraryRecoveryEvidence armed, CefMigrationTransactionMatch.CompletionPlan plan)
    {
        Guid generation = Guid.NewGuid();
        var matched = CefMigrationMatchedRecoveryEvidence.Create(
            CefMigrationRecoveryEvidence.Create(CefMigrationRecoveryDisposition.BoundClaimed, approval.CopyRecord(), claim.CopyRecord()),
            CefLibraryRecoveryReviewExport.Create(armed, [1]));
        var observation = new CefMigrationCompletionObservation(matched, plan);
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var foreign = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] key = signer.ExportSubjectPublicKeyInfo(), pin = SHA256.HashData(key);
        var now = DateTimeOffset.UnixEpoch.AddDays(20000);
        byte[] Sign(byte[] message) => signer.SignData(message, HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        var originalRequest = CefMigrationRecoveryReviewRequest.Create(matched, RandomNumberGenerator.GetBytes(32), now.AddMinutes(-10));
        byte[] decision = originalRequest.CreateDecision();
        var original = CefMigrationRecoveryConsumedRecord.Create(originalRequest.CopyRecord(), decision,
            Sign(CefMigrationSignedRecoveryDecision.SigningMessage(decision)), key);
        var resume = CefMigrationRecoveryResumeSession.Begin(owner, Guid.NewGuid(), store, () => original,
            () => pin, () => true, new Clock(now.AddMinutes(-5))) ?? throw new InvalidOperationException("Fixture resume missing.");
        var intent = CefMigrationRecoveryResumeIntent.Create(resume.CopyReviewPackage(),
            Sign(CefMigrationRecoveryResumeSession.SigningMessage(resume.CopyRequest())), key);
        var anotherResume = CefMigrationRecoveryResumeSession.Begin(owner, Guid.NewGuid(), store, () => original,
            () => pin, () => true, new Clock(now.AddMinutes(-5))) ?? throw new InvalidOperationException("Fixture alternate resume missing.");
        var anotherIntent = CefMigrationRecoveryResumeIntent.Create(anotherResume.CopyReviewPackage(),
            Sign(CefMigrationRecoveryResumeSession.SigningMessage(anotherResume.CopyRequest())), key);
        foreach (string mode in new[] { "valid", "wrong-generation", "wrong-request", "wrong-key", "wrong-pin",
            "old-domain", "bad-signature", "wrong-intent", "changed-plan", "changed-journal", "late-change",
            "expired", "revoked", "missing-observation" })
        {
            var clock = new Clock(now);
            var session = CefMigrationCompletionAuthorization.Begin(owner, generation, store, intent, original,
                () => observation, () => pin, () => true, clock) ?? throw new InvalidOperationException("Fixture completion challenge missing.");
            byte[] request = session.CopyRequest();
            byte[] signature = Sign(mode == "old-domain" ? CefMigrationRecoveryResumeSession.SigningMessage(resume.CopyRequest()) :
                CefMigrationCompletionAuthorization.SigningMessage(request));
            if (mode == "bad-signature") signature[0] ^= 1;
            if (mode == "wrong-request") request[104] ^= 1;
            if (mode == "expired") clock.Now = now.AddMinutes(2);
            byte[] changed = plan.CleanFingerprint.ToArray(); changed[0] ^= 1;
            int samples = 0;
            CefMigrationCompletionObservation? Observe()
            {
                samples++;
                if (mode == "missing-observation") return null;
                if (mode == "changed-plan" || (mode == "late-change" && samples > 4))
                    return observation with { Plan = plan with { CleanFingerprint = changed } };
                if (mode == "changed-journal") return observation with { Plan = plan with { AfterJournal = plan.BeforeJournal } };
                return observation;
            }
            bool result = session.VerifyOnce(owner, mode == "wrong-generation" ? Guid.NewGuid() : generation,
                mode == "wrong-intent" ? anotherIntent : intent, original, request, signature,
                mode == "wrong-key" ? foreign.ExportSubjectPublicKeyInfo() : key,
                Observe, () => mode == "wrong-pin" ? new byte[32] : pin, () => mode != "revoked");
            Check(result == (mode == "valid"), "Completion authorization: " + mode);
            Check(!session.VerifyOnce(owner, generation, intent, original, request, signature, key,
                () => observation, () => pin, () => true), "Completion authorization replay.");
        }
        Check(CefMigrationCompletionAuthorization.Begin(owner, generation, store, intent, original,
            () => observation with { Plan = plan with { ArmedFingerprint = new byte[32] } },
            () => pin, () => true) is null, "Unmatched completion plan admitted.");
        Console.WriteLine("PASS: exact completion authorization (15 scenarios; no mutation permit)");
    }
}
