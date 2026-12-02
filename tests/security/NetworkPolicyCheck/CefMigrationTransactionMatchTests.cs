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

    private sealed class JournalAdapter(Storage storage, Func<byte[], byte[], bool> replace) : ICefLibraryRecoveryJournalStorage
    {
        public byte[]? ReadRecord() => storage.Journal.ToArray();
        public bool ReplaceFlushed(ReadOnlySpan<byte> expected, ReadOnlySpan<byte> replacement) =>
            replace(expected.ToArray(), replacement.ToArray());
    }

    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        internal DateTimeOffset Now = now;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class HandoffChannel(params byte[][] input) : ICefMigrationMessageChannel
    {
        private int message, offset;
        internal readonly List<byte[]> Written = [];
        internal Action? OnRead, OnWrite;
        internal int? Boundary;
        public bool IsMessageComplete { get; private set; }
        public ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellation)
        {
            cancellation.ThrowIfCancellationRequested();
            if (message >= input.Length) return ValueTask.FromResult(0);
            var frame = input[message];
            int length = message == 0 ? Math.Min(frame.Length, Boundary ?? frame.Length) : frame.Length;
            int count = Math.Min(Math.Min(buffer.Length, 19), length - offset);
            if (count <= 0) return ValueTask.FromResult(0);
            frame.AsMemory(offset, count).CopyTo(buffer);
            offset += count;
            IsMessageComplete = offset == length;
            if (IsMessageComplete) { message++; offset = 0; }
            OnRead?.Invoke();
            return ValueTask.FromResult(count);
        }
        public ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellation)
        {
            cancellation.ThrowIfCancellationRequested();
            Written.Add(buffer.ToArray());
            OnWrite?.Invoke();
            return ValueTask.CompletedTask;
        }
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
                    if (mode == "valid") TestCompletionAuthorization(owner, store, approval, claim, result!, plan, secret, root, data);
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
        CefMigrationBoundClaim claim, CefLibraryRecoveryEvidence armed, CefMigrationTransactionMatch.CompletionPlan plan,
        byte[] secret, byte[] root, Storage originalStorage)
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

        foreach (string mode in new[] { "sign-valid", "sign-reject", "sign-wrong-store", "sign-wrong-generation",
            "sign-wrong-key", "sign-wrong-pin", "sign-bad-domain", "sign-zero-nonce", "sign-short-package",
            "sign-changed-plan", "sign-bad-history", "sign-bad-resume", "sign-expired", "sign-revoked",
            "sign-late-revoke", "sign-pin-rotation", "sign-cancel-during", "sign-expiry-during",
            "sign-mutate-input", "sign-mutate-copy", "sign-approval-throw" })
        {
            var clock = new Clock(now);
            var session = CefMigrationCompletionAuthorization.Begin(owner, generation, store, intent, original,
                () => observation, () => pin, () => true, clock) ?? throw new InvalidOperationException("Fixture completion review missing.");
            byte[] package = session.CopyReviewPackage();
            if (mode == "sign-bad-domain") package[0] ^= 1;
            if (mode == "sign-zero-nonce") package.AsSpan(112, 32).Clear();
            if (mode == "sign-short-package") package = package[..^1];
            if (mode == "sign-changed-plan") package[8 + CefMigrationCompletionAuthorization.Size + CefMigrationRecoveryResumeIntent.Size + 32] ^= 1;
            if (mode is "sign-bad-history" or "sign-bad-resume")
            {
                var old = original;
                if (mode == "sign-bad-history")
                {
                    byte[] corrupted = original.CopySignature(); corrupted[0] ^= 1;
                    old = CefMigrationRecoveryConsumedRecord.Create(originalRequest.CopyRecord(), decision, corrupted, key);
                }
                var challenge = CefMigrationRecoveryResumeSession.Begin(owner, Guid.NewGuid(), store, () => old,
                    () => pin, () => true, new Clock(now.AddMinutes(-5)))
                    ?? throw new InvalidOperationException("Fixture malformed history missing.");
                byte[] resumeSig = Sign(CefMigrationRecoveryResumeSession.SigningMessage(challenge.CopyRequest()));
                if (mode == "sign-bad-resume") resumeSig[0] ^= 1;
                var bad = CefMigrationRecoveryResumeIntent.Create(challenge.CopyReviewPackage(), resumeSig, key);
                byte[] request = session.CopyRequest();
                SHA256.HashData(bad.CopyRecord()).CopyTo(request, 40);
                package = CefMigrationCompletionReview.Create(request, bad, observation).CopyRecord();
            }
            if (mode == "sign-expired") clock.Now = now.AddMinutes(2);
            bool live = mode != "sign-revoked";
            int confirmations = 0;
            using var cancellation = new CancellationTokenSource();
            byte[] Pin() => mode == "sign-wrong-pin" || (mode == "sign-pin-rotation" && confirmations > 0)
                ? new byte[32] : pin;
            bool Approve(CefMigrationCompletionReview review)
            {
                confirmations++;
                Check(review.CopyRecord().SequenceEqual(session.CopyReviewPackage()) &&
                    review.CopyRequest().SequenceEqual(session.CopyRequest()) &&
                    review.Observation.Plan.CleanFingerprint.SequenceEqual(plan.CleanFingerprint), "Completion review content mismatch.");
                if (mode == "sign-late-revoke") live = false;
                if (mode == "sign-cancel-during") cancellation.Cancel();
                if (mode == "sign-expiry-during") clock.Now = review.Expires;
                if (mode == "sign-mutate-input") package.AsSpan().Clear();
                if (mode == "sign-mutate-copy")
                {
                    review.CopyRecord().AsSpan().Clear();
                    review.Observation.Plan.CleanFingerprint.AsSpan().Clear();
                }
                if (mode == "sign-approval-throw") throw new IOException("Fixture approval failed.");
                return mode != "sign-reject";
            }
            var operation = new CefMigrationCompletionSigner();
            var signed = operation.Sign(package, mode == "sign-wrong-store" ? Guid.NewGuid() : store,
                mode == "sign-wrong-generation" ? Guid.NewGuid() : generation, mode == "sign-wrong-key" ? foreign : signer,
                Pin, () => live, Approve, cancellation.Token, clock);
            bool accepted = mode is "sign-valid" or "sign-mutate-input" or "sign-mutate-copy";
            Check((signed is not null) == accepted, "Completion signer: " + mode);
            Check(confirmations == (mode is "sign-valid" or "sign-reject" or "sign-late-revoke" or
                "sign-pin-rotation" or "sign-cancel-during" or "sign-expiry-during" or "sign-mutate-input" or
                "sign-mutate-copy" or "sign-approval-throw" ? 1 : 0), "Unexpected completion approval: " + mode);
            if (signed is not null)
                Check(session.VerifyOnce(owner, generation, intent, original, signed.Request, signed.Signature,
                    signed.PublicKey, () => observation, () => pin, () => true), "Completion signer/verifier round trip failed.");
            Check(operation.Sign(session.CopyReviewPackage(), store, generation, signer, () => pin, () => true,
                _ => true, default, clock) is null, "Completion signer replay.");
        }
        Console.WriteLine("PASS: explicit independent completion signer (21 scenarios)");

        foreach (string mode in new[] { "execution-valid", "execution-bad-signature", "execution-expired",
            "execution-writer-refused", "execution-writer-uncertain", "execution-writer-throw",
            "execution-revoked-after", "execution-changed-after", "execution-guard-latched",
            "execution-copy-isolation", "execution-foreign-thread" })
        {
            var clock = new Clock(now);
            var session = CefMigrationCompletionAuthorization.Begin(owner, generation, store, intent, original,
                () => observation, () => pin, () => true, clock) ?? throw new InvalidOperationException("Fixture execution review missing.");
            byte[] exactRequest = session.CopyRequest(), signature = Sign(CefMigrationCompletionAuthorization.SigningMessage(exactRequest));
            if (mode == "execution-bad-signature") signature[0] ^= 1;
            if (mode == "execution-expired") clock.Now = now.AddMinutes(2);
            bool live = true, changed = false;
            int calls = 0;
            Func<bool>? escaped = null;
            byte[] alteredClean = plan.CleanFingerprint.ToArray(); alteredClean[0] ^= 1;
            CefMigrationCompletionObservation Observe() => changed
                ? observation with { Plan = plan with { CleanFingerprint = alteredClean } } : observation;
            CefMigrationRecoveryConsumptionResult Write(CefMigrationCompletionExecutionRecord record, Func<bool> guard)
            {
                calls++;
                escaped = guard;
                Check(guard() && record.Review.CopyRecord().SequenceEqual(session.CopyReviewPackage()) &&
                    record.CopySignature().SequenceEqual(signature) && record.CopyPublicKey().SequenceEqual(key),
                    "Execution record exact bytes mismatch.");
                if (mode == "execution-copy-isolation")
                {
                    record.CopyRecord().AsSpan().Clear();
                    record.CopySignature().AsSpan().Clear();
                    Check(CefMigrationCompletionExecutionRecord.Parse(record.CopyRecord()).CopySignature().SequenceEqual(signature),
                        "Execution record mutable.");
                }
                if (mode == "execution-foreign-thread")
                {
                    bool foreignGuard = true;
                    var worker = new Thread(() => foreignGuard = guard());
                    worker.Start(); worker.Join();
                    Check(!foreignGuard, "Execution guard crossed threads.");
                }
                if (mode == "execution-revoked-after") live = false;
                if (mode == "execution-changed-after") changed = true;
                if (mode == "execution-guard-latched")
                {
                    live = false;
                    Check(!guard(), "Revoked execution guard admitted.");
                    live = true;
                    Check(!guard(), "Execution guard resurrected.");
                }
                if (mode == "execution-writer-throw") throw new IOException("Fixture execution writer failure.");
                return mode == "execution-writer-refused" ? CefMigrationRecoveryConsumptionResult.Refused :
                    mode == "execution-writer-uncertain" ? CefMigrationRecoveryConsumptionResult.ConsumptionUncertain :
                    CefMigrationRecoveryConsumptionResult.Consumed;
            }
            var receipt = session.RecordOnce(owner, generation, intent, original, exactRequest, signature, key,
                Observe, () => pin, () => live, Write);
            var expected = mode switch
            {
                "execution-valid" or "execution-copy-isolation" or "execution-foreign-thread" => CefMigrationRecoveryConsumptionResult.Consumed,
                "execution-bad-signature" or "execution-expired" or "execution-writer-refused" => CefMigrationRecoveryConsumptionResult.Refused,
                _ => CefMigrationRecoveryConsumptionResult.ConsumptionUncertain
            };
            Check(receipt == expected, "Completion execution record: " + mode);
            Check(calls == (mode is "execution-bad-signature" or "execution-expired" ? 0 : 1), "Unexpected execution writer call.");
            Check(escaped is null || !escaped(), "Execution guard escaped.");
            Check(session.RecordOnce(owner, generation, intent, original, exactRequest, signature, key,
                Observe, () => pin, () => true, Write) == CefMigrationRecoveryConsumptionResult.Refused,
                "Completion execution replay admitted.");
        }
        Console.WriteLine("PASS: exact guarded completion execution record (11 scenarios)");

        var historicalClock = new Clock(now);
        var historicalSession = CefMigrationCompletionAuthorization.Begin(owner, generation, store, intent, original,
            () => observation, () => pin, () => true, historicalClock)
            ?? throw new InvalidOperationException("Fixture historical completion missing.");
        var historicalRequest = historicalSession.CopyRequest();
        byte[] historicalSignature = Sign(CefMigrationCompletionAuthorization.SigningMessage(historicalRequest));
        var executionRecord = CefMigrationCompletionExecutionRecord.Create(historicalSession.CopyReviewPackage(),
            historicalSignature, key);

        foreach (string mode in new[] { "client-valid", "client-copy-isolation", "client-wrong-store", "client-wrong-generation",
            "client-wrong-request", "client-bad-signature", "client-bad-key", "client-pin-changed", "client-expired",
            "client-cancelled-capture", "client-revoked-before-query", "client-pin-before-query", "client-revoked-after-query",
            "client-pin-after-query", "client-query-throws", "client-query-missing", "client-cancelled-query" })
        {
            byte[] package = historicalSession.CopyReviewPackage();
            var signed = new CefMigrationRecoveryResumeSignature(historicalRequest.ToArray(), historicalSignature.ToArray(), key.ToArray());
            if (mode == "client-wrong-request") signed.Request[0] ^= 1;
            if (mode == "client-bad-signature") signed.Signature[0] ^= 1;
            if (mode == "client-bad-key") signed.PublicKey[0] ^= 1;
            byte[] currentPin = mode == "client-pin-changed" ? new byte[32] : pin.ToArray();
            bool live = true;
            using var cancellation = new CancellationTokenSource();
            if (mode == "client-cancelled-capture") cancellation.Cancel();
            var clock = new Clock(mode == "client-expired" ? now.AddDays(1) : now);
            var context = CefMigrationCompletionClientContext.Capture(package,
                mode == "client-wrong-store" ? Guid.NewGuid() : store,
                mode == "client-wrong-generation" ? Guid.NewGuid() : generation,
                signed, () => currentPin, () => live, cancellation.Token, clock);
            bool invalid = mode is "client-wrong-store" or "client-wrong-generation" or "client-wrong-request" or
                "client-bad-signature" or "client-bad-key" or "client-pin-changed" or "client-expired" or "client-cancelled-capture";
            Check((context is null) == invalid, "Client context capture: " + mode);
            if (context is null) continue;
            if (mode == "client-copy-isolation")
            {
                package.AsSpan().Clear();
                signed.Request.AsSpan().Clear(); signed.Signature.AsSpan().Clear(); signed.PublicKey.AsSpan().Clear();
                var copy = context.CopySigned();
                copy.Request.AsSpan().Clear(); copy.Signature.AsSpan().Clear(); copy.PublicKey.AsSpan().Clear();
            }
            var handoff = context.CopySigned();
            Check(handoff.Request.SequenceEqual(historicalRequest) && handoff.Signature.SequenceEqual(historicalSignature) &&
                handoff.PublicKey.SequenceEqual(key), "Client context handoff changed.");
            // A diagnosis can follow expired approval; it never renews it.
            clock.Now = now.AddDays(1);
            if (mode == "client-revoked-before-query") live = false;
            if (mode == "client-pin-before-query") currentPin = new byte[32];
            if (mode == "client-cancelled-query") cancellation.Cancel();
            int calls = 0;
            Task<CefMigrationCompletionResultReport?> Exchange(CefMigrationCompletionExecutionRecord expected, CancellationToken token)
            {
                calls++;
                Check(expected.CopyRecord().SequenceEqual(executionRecord.CopyRecord()), "Client queried different signed execution.");
                if (mode == "client-query-throws") throw new IOException("Fixture transport lost.");
                if (mode == "client-query-missing") return Task.FromResult<CefMigrationCompletionResultReport?>(null);
                var report = CefMigrationCompletionResultReport.Observe(expected, RandomNumberGenerator.GetBytes(32),
                    () => CefMigrationCompletionRestartState.CleanObserved, () => true);
                if (mode == "client-revoked-after-query") live = false;
                if (mode == "client-pin-after-query") currentPin = new byte[32];
                return Task.FromResult(report);
            }
            var result = context.QueryOnceAsync(Exchange, () => currentPin, () => live, cancellation.Token).GetAwaiter().GetResult();
            Check((result is not null) == (mode is "client-valid" or "client-copy-isolation"), "Client query outcome: " + mode);
            Check(calls == (mode is "client-revoked-before-query" or "client-pin-before-query" or "client-cancelled-query" ? 0 : 1),
                "Client query attempted without authority.");
            live = true; currentPin = pin;
            Check(context.QueryOnceAsync(Exchange, () => currentPin, () => true, CancellationToken.None).GetAwaiter().GetResult() is null,
                "Client query replay admitted.");
        }
        Console.WriteLine("PASS: exact signed client context and single query (17 scenarios)");


        // A fresh package for the live wire; historical fixtures above use a
        // deliberately fixed wall clock and must never enter this exchange.
        var wireSession = CefMigrationCompletionAuthorization.Begin(owner, generation, store, intent, original,
            () => observation, () => pin, () => true)
            ?? throw new InvalidOperationException("Fixture completion wire challenge missing.");
        byte[] wirePackage = wireSession.CopyReviewPackage();
        var wireReview = CefMigrationCompletionReview.Parse(wirePackage);
        var wireSigned = new CefMigrationRecoveryResumeSignature(wireSession.CopyRequest(),
            Sign(CefMigrationCompletionAuthorization.SigningMessage(wireSession.CopyRequest())), key);
        var wireMarker = CefMigrationCompletionExecutionRecord.Create(wirePackage, wireSigned.Signature, key);
        foreach (string mode in new[] { "handoff-send-valid", "handoff-send-domain", "handoff-send-digest",
            "handoff-send-signature", "handoff-send-short", "handoff-send-trailing", "handoff-send-split",
            "handoff-send-wrong-generation", "handoff-send-pin", "handoff-send-revoked", "handoff-ready-revoked" })
        {
            byte[] reply = CefMigrationCompletionHandoffWire.EncodeSigned(wireReview, wireSigned);
            if (mode == "handoff-send-domain") reply[0] ^= 1;
            if (mode == "handoff-send-digest") reply[8] ^= 1;
            if (mode == "handoff-send-signature") reply[40 + CefMigrationCompletionAuthorization.Size] ^= 1;
            if (mode == "handoff-send-short") reply = reply[..^1];
            if (mode == "handoff-send-trailing") reply = [..reply, 0];
            var channel = new HandoffChannel(reply);
            if (mode == "handoff-send-split") channel.Boundary = 20;
            bool live = true;
            byte[] trusted = pin.ToArray();
            if (mode == "handoff-send-pin") channel.OnRead = () => trusted = new byte[32];
            if (mode == "handoff-send-revoked") channel.OnRead = () => live = false;
            var handoff = new CefMigrationCompletionHandoff();
            var pending = handoff.SendAsync(channel, wirePackage, store,
                mode == "handoff-send-wrong-generation" ? Guid.NewGuid() : generation,
                () => trusted, () => live, CancellationToken.None).GetAwaiter().GetResult();
            bool valid = mode is "handoff-send-valid" or "handoff-ready-revoked";
            Check((pending is not null) == valid, "Completion handoff sender: " + mode);
            if (pending is not null)
            {
                Check(pending.CopySigned().Signature.SequenceEqual(wireSigned.Signature), "Handoff signature changed.");
                Check(channel.Written.Count == 1, "Readiness sent before listener creation.");
                if (mode == "handoff-ready-revoked") live = false;
                bool refused = false;
                try { pending.SignalReadyAsync(CancellationToken.None).GetAwaiter().GetResult(); }
                catch (UnauthorizedAccessException) { refused = true; }
                Check(refused == !live && channel.Written.Count == (live ? 2 : 1), "Readiness authority boundary.");
                if (live) Check(CefMigrationCompletionHandoffWire.MatchesReady(channel.Written[1], wireMarker), "Wrong ready marker.");
                live = true;
                bool replay = false;
                try { pending.SignalReadyAsync(CancellationToken.None).GetAwaiter().GetResult(); }
                catch (InvalidOperationException) { replay = true; }
                Check(replay, "Readiness replay accepted.");
            }
            Check(handoff.SendAsync(channel, wirePackage, store, generation, () => pin, () => true,
                CancellationToken.None).GetAwaiter().GetResult() is null, "Handoff sender replay accepted.");
        }
        foreach (string mode in new[] { "handoff-receive-valid", "handoff-receive-domain", "handoff-receive-split",
            "handoff-receive-denied", "handoff-receive-refused", "handoff-receive-wrong-store",
            "handoff-receive-ready-domain", "handoff-receive-ready-digest", "handoff-receive-ready-short",
            "handoff-receive-ready-trailing", "handoff-receive-ready-missing", "handoff-receive-pin" })
        {
            byte[] package = CefMigrationCompletionHandoffWire.EncodePackage(wirePackage);
            byte[] ready = CefMigrationCompletionHandoffWire.EncodeReady(wireMarker);
            if (mode == "handoff-receive-domain") package[0] ^= 1;
            if (mode == "handoff-receive-ready-domain") ready[0] ^= 1;
            if (mode == "handoff-receive-ready-digest") ready[8] ^= 1;
            if (mode == "handoff-receive-ready-short") ready = ready[..^1];
            if (mode == "handoff-receive-ready-trailing") ready = [..ready, 0];
            var channel = mode == "handoff-receive-ready-missing" ? new HandoffChannel(package) : new HandoffChannel(package, ready);
            if (mode == "handoff-receive-split") channel.Boundary = 20;
            byte[] trusted = pin.ToArray();
            if (mode == "handoff-receive-pin") channel.OnWrite = () => trusted = new byte[32];
            int signs = 0;
            Task<CefMigrationRecoveryResumeSignature?> SignReview(ReadOnlyMemory<byte> bytes, Func<bool> current, CancellationToken token)
            {
                signs++;
                Check(current() && bytes.Span.SequenceEqual(wirePackage), "Wrong completion package reviewed.");
                return Task.FromResult<CefMigrationRecoveryResumeSignature?>(mode == "handoff-receive-refused" ? null : wireSigned);
            }
            var handoff = new CefMigrationCompletionHandoff();
            bool accepted = handoff.ReceiveAsync(channel, mode == "handoff-receive-wrong-store" ? Guid.NewGuid() : store,
                generation, () => trusted, () => mode != "handoff-receive-denied", SignReview,
                CancellationToken.None).GetAwaiter().GetResult();
            bool shouldSign = mode is not ("handoff-receive-domain" or "handoff-receive-split" or "handoff-receive-denied" or "handoff-receive-wrong-store");
            Check(accepted == (mode == "handoff-receive-valid") && signs == (shouldSign ? 1 : 0), "Completion handoff receiver: " + mode);
            Check(!handoff.ReceiveAsync(channel, store, generation, () => pin, () => true, SignReview,
                CancellationToken.None).GetAwaiter().GetResult(), "Handoff receiver replay accepted.");
        }
        Console.WriteLine("PASS: signed completion handoff and correlated readiness (23 scenarios)");

        foreach (string mode in new[] { "execute-handoff-success", "execute-handoff-refused", "execute-handoff-exception" })
        {
            var channel = new HandoffChannel(CefMigrationCompletionHandoffWire.EncodeSigned(wireReview, wireSigned));
            var pending = new CefMigrationCompletionHandoff().SendAsync(channel, wirePackage, store, generation,
                () => pin, () => true, CancellationToken.None).GetAwaiter().GetResult()
                ?? throw new InvalidOperationException("Fixture execution handoff missing.");
            int executions = 0;
            async Task<CefLibraryRecoveryFinalizationResult> Execute(CefMigrationRecoveryResumeSignature signed,
                Func<CancellationToken, Task> ready)
            {
                executions++;
                Check(signed.Request.SequenceEqual(wireSigned.Request) &&
                    signed.Signature.SequenceEqual(wireSigned.Signature) &&
                    signed.PublicKey.SequenceEqual(wireSigned.PublicKey), "Execution handoff changed signed context.");
                if (mode == "execute-handoff-exception") throw new IOException("Fixture execution uncertain.");
                if (mode == "execute-handoff-refused") return CefLibraryRecoveryFinalizationResult.Refused;
                await ready(CancellationToken.None);
                return CefLibraryRecoveryFinalizationResult.Finalized;
            }
            var receipt = pending.ExecuteOnceAsync(Execute).GetAwaiter().GetResult();
            var expected = mode switch
            {
                "execute-handoff-success" => CefLibraryRecoveryFinalizationResult.Finalized,
                "execute-handoff-refused" => CefLibraryRecoveryFinalizationResult.Refused,
                _ => CefLibraryRecoveryFinalizationResult.CompletionUncertain
            };
            Check(receipt == expected && executions == 1 &&
                channel.Written.Count == (mode == "execute-handoff-success" ? 2 : 1), "Execution handoff outcome.");
            Check(pending.ExecuteOnceAsync(Execute).GetAwaiter().GetResult() == CefLibraryRecoveryFinalizationResult.Refused &&
                executions == 1, "Execution handoff replay accepted.");
        }
        Console.WriteLine("PASS: exact one-shot signed execution callback (3 scenarios)");


        historicalClock.Now = now.AddDays(1);
        Check(!CefMigrationCompletionReview.Parse(historicalSession.CopyReviewPackage()).Fresh(historicalClock.Now),
            "Historical fixture not expired.");
        foreach (string mode in new[] { "restart-armed", "restart-clean", "restart-bad-signature", "restart-wrong-intent",
            "restart-pin", "restart-wrong-store", "restart-wrong-journal", "restart-wrong-anchor", "restart-corrupt",
            "restart-extra-file", "restart-revoked", "restart-state-change", "restart-registration", "restart-changed-read",
            "restart-missing-observation", "restart-pin-rotation", "restart-exact-clean-marker",
            "restart-exact-armed-marker", "restart-other-challenge", "restart-other-signature",
            "restart-exact-invalid-signature" })
        {
            bool armedState = mode is "restart-armed" or "restart-exact-armed-marker";
            byte[] actualJournal = (armedState ? plan.BeforeJournal : plan.AfterJournal).ToArray();
            if (mode == "restart-wrong-journal") actualJournal[0] ^= 1;
            var actualAnchor = mode == "restart-wrong-anchor"
                ? CefLibraryRecoveryJournalRecord.Parse(plan.BeforeJournal).Anchor : originalStorage.Anchor;
            var storage = new Storage(actualAnchor, actualJournal);
            foreach (var entry in originalStorage.Entries) storage.Entries.Add(entry.Key, entry.Value.ToArray());
            if (mode == "restart-corrupt") storage.Entries.Values.Last()[0] ^= 1;
            if (mode == "restart-extra-file") storage.Entries.Add("unexpected", [1]);
            if (mode == "restart-changed-read") storage.Override = (name, bytes) =>
            {
                if (storage.Reads == 5) bytes[0] ^= 1;
                return bytes;
            };
            var entriesBefore = storage.Entries.ToDictionary(pair => pair.Key, pair => pair.Value.ToArray());
            var observedRecord = executionRecord;
            if (mode is "restart-bad-signature" or "restart-exact-invalid-signature")
            {
                byte[] invalid = historicalSignature.ToArray(); invalid[0] ^= 1;
                observedRecord = CefMigrationCompletionExecutionRecord.Create(historicalSession.CopyReviewPackage(), invalid, key);
            }
            CefMigrationCompletionExecutionRecord? expectedExecution = null;
            if (mode is "restart-exact-clean-marker" or "restart-exact-armed-marker" or "restart-exact-invalid-signature")
                expectedExecution = CefMigrationCompletionExecutionRecord.Parse(observedRecord.CopyRecord());
            if (mode == "restart-other-challenge")
            {
                var other = CefMigrationCompletionAuthorization.Begin(owner, generation, store, intent, original,
                    () => observation, () => pin, () => true, new Clock(now))
                    ?? throw new InvalidOperationException("Missing alternate completion challenge.");
                expectedExecution = CefMigrationCompletionExecutionRecord.Create(other.CopyReviewPackage(),
                    Sign(CefMigrationCompletionAuthorization.SigningMessage(other.CopyRequest())), key);
                Check(!expectedExecution.CopyRecord().SequenceEqual(observedRecord.CopyRecord()),
                    "Alternate execution unexpectedly identical.");
            }
            if (mode == "restart-other-signature")
            {
                byte[] otherSignature = historicalSignature.ToArray(); otherSignature[0] ^= 1;
                expectedExecution = CefMigrationCompletionExecutionRecord.Create(historicalSession.CopyReviewPackage(), otherSignature, key);
            }
            int samples = 0;
            CefMigrationCompletionRestartEvidence? ObserveRestart()
            {
                samples++;
                if (mode == "restart-missing-observation") return null;
                using var reopenedKey = CefLibraryKeyLease.Open(store, secret, () => true);
                var actual = CefMigrationTransactionMatch.ObserveRestart(claim, reopenedKey, store, root, storage, plan,
                    () => mode != "restart-revoked");
                if (actual is null) return null;
                if (mode == "restart-state-change" && samples > 1)
                    return new(CefMigrationCompletionRestartState.ArmedObserved, observation);
                var library = CefLibraryRecoveryReviewExport.Create(new CefLibraryRecoveryEvidence(store,
                    CefLibraryRecoveryDisposition.ArmedAnchored, actual.Plan.ArmedFingerprint),
                    mode == "restart-registration" ? new byte[] { 2 } : new byte[] { 1 });
                var evidence = CefMigrationMatchedRecoveryEvidence.Create(
                    CefMigrationRecoveryEvidence.Create(CefMigrationRecoveryDisposition.BoundClaimed,
                        approval.CopyRecord(), claim.CopyRecord()), library);
                return new(actual.State, new(evidence, actual.Plan));
            }
            var result = CefMigrationCompletionReconciliation.Classify(observedRecord,
                mode == "restart-wrong-intent" ? anotherIntent : intent, original,
                mode == "restart-wrong-store" ? Guid.NewGuid() : store, ObserveRestart,
                () => mode == "restart-pin" || (mode == "restart-pin-rotation" && samples > 0) ? new byte[32] : pin,
                () => true, expectedExecution);
            var expected = mode switch
            {
                "restart-armed" or "restart-exact-armed-marker" => CefMigrationCompletionRestartState.ArmedObserved,
                "restart-clean" or "restart-exact-clean-marker" => CefMigrationCompletionRestartState.CleanObserved,
                _ => CefMigrationCompletionRestartState.Unresolved
            };
            Check(result == expected, "Historical execution restart: " + mode);
            if (mode is "restart-other-challenge" or "restart-other-signature")
                Check(samples == 0, "Wrong execution marker reached protected observation.");
            Check(storage.Journal.SequenceEqual(actualJournal) && storage.Anchor.Matches(actualAnchor) &&
                storage.Entries.Count == entriesBefore.Count &&
                entriesBefore.All(pair => storage.Entries[pair.Key].SequenceEqual(pair.Value)),
                "Restart reconciliation modified real evidence.");
        }
        Console.WriteLine("PASS: historical signed execution restart classification (21 scenarios)");

        foreach (string mode in new[] { "report-clean", "report-armed", "report-unresolved", "report-unknown-state",
            "report-empty-challenge", "report-zero-challenge", "report-long-challenge", "report-revoked-before",
            "report-revoked-after", "report-classifier-throw", "report-mutable-challenge", "report-copy-isolation",
            "report-wrong-challenge", "report-wrong-marker", "report-bad-domain", "report-bad-status",
            "report-short", "report-trailing", "report-digest-change" })
        {
            byte[] nonce = RandomNumberGenerator.GetBytes(CefMigrationCompletionResultReport.ChallengeSize);
            if (mode == "report-empty-challenge") nonce = [];
            if (mode == "report-zero-challenge") nonce.AsSpan().Clear();
            if (mode == "report-long-challenge") nonce = new byte[33];
            byte[] exactNonce = nonce.ToArray();
            bool current = mode != "report-revoked-before";
            int samples = 0;
            var report = CefMigrationCompletionResultReport.Observe(executionRecord, nonce, () =>
            {
                samples++;
                if (mode == "report-classifier-throw") throw new IOException("Fixture classifier failed.");
                if (mode == "report-revoked-after") current = false;
                if (mode == "report-mutable-challenge") nonce.AsSpan().Clear();
                return mode switch
                {
                    "report-armed" => CefMigrationCompletionRestartState.ArmedObserved,
                    "report-unresolved" => CefMigrationCompletionRestartState.Unresolved,
                    "report-unknown-state" => (CefMigrationCompletionRestartState)99,
                    _ => CefMigrationCompletionRestartState.CleanObserved
                };
            }, () => current);
            bool refused = mode is "report-unresolved" or "report-unknown-state" or "report-empty-challenge" or
                "report-zero-challenge" or "report-long-challenge" or "report-revoked-before" or
                "report-revoked-after" or "report-classifier-throw";
            Check((report is null) == refused, "Completion result report: " + mode);
            if (mode is "report-empty-challenge" or "report-zero-challenge" or "report-long-challenge" or "report-revoked-before")
                Check(samples == 0, "Invalid report context reached classifier.");
            if (report is null) continue;
            byte[] bytes = report.CopyRecord();
            Check(bytes.Length == CefMigrationCompletionResultReport.Size &&
                report.State == (mode == "report-armed" ? CefMigrationCompletionRestartState.ArmedObserved :
                    CefMigrationCompletionRestartState.CleanObserved), "Report state/size mismatch.");
            byte[] parseNonce = exactNonce.ToArray();
            var parseMarker = executionRecord;
            if (mode == "report-copy-isolation") report.CopyRecord().AsSpan().Clear();
            if (mode == "report-wrong-challenge") parseNonce[0] ^= 1;
            if (mode == "report-wrong-marker")
            {
                byte[] differentSignature = historicalSignature.ToArray(); differentSignature[0] ^= 1;
                parseMarker = CefMigrationCompletionExecutionRecord.Create(historicalSession.CopyReviewPackage(), differentSignature, key);
            }
            if (mode == "report-bad-domain") bytes[0] ^= 1;
            if (mode == "report-bad-status") bytes[8] = 0;
            if (mode == "report-short") bytes = bytes[..^1];
            if (mode == "report-trailing") bytes = [..bytes, 0];
            if (mode == "report-digest-change") bytes[^1] ^= 1;
            bool invalid = mode is "report-wrong-challenge" or "report-wrong-marker" or "report-bad-domain" or
                "report-bad-status" or "report-short" or "report-trailing" or "report-digest-change";
            try
            {
                var parsed = CefMigrationCompletionResultReport.ParseExpected(bytes, parseNonce, parseMarker);
                Check(!invalid && parsed.State == report.State && parsed.CopyRecord().SequenceEqual(report.CopyRecord()),
                    "Invalid report accepted or detached record changed: " + mode);
            }
            catch (InvalidDataException) { Check(invalid, "Valid report rejected: " + mode); }
        }
        Console.WriteLine("PASS: bounded exact completion result report (19 scenarios)");

        foreach (string mode in new[] { "query-valid", "query-other-marker", "query-replay", "query-short",
            "query-trailing", "query-domain", "query-zero-challenge", "query-zero-digest", "query-copy" })
        {
            var query = CefMigrationCompletionResultQuery.Create(executionRecord);
            var next = CefMigrationCompletionResultQuery.Create(executionRecord);
            Check(!query.CopyChallenge().SequenceEqual(next.CopyChallenge()), "Result query reused challenge.");
            byte[] frame = query.CopyRecord();
            if (mode == "query-short") frame = frame[..^1];
            if (mode == "query-trailing") frame = [..frame, 0];
            if (mode == "query-domain") frame[0] ^= 1;
            if (mode == "query-zero-challenge") frame.AsSpan(8, 32).Clear();
            if (mode == "query-zero-digest") frame.AsSpan(40, 32).Clear();
            bool malformed = mode is "query-short" or "query-trailing" or "query-domain" or
                "query-zero-challenge" or "query-zero-digest";
            try
            {
                var parsed = CefMigrationCompletionResultQuery.Parse(frame);
                Check(!malformed && parsed.Matches(executionRecord), "Invalid query accepted: " + mode);
                if (mode == "query-copy") { frame.AsSpan().Clear(); parsed.CopyRecord().AsSpan().Clear(); }
                var expected = executionRecord;
                if (mode == "query-other-marker")
                {
                    byte[] otherSignature = historicalSignature.ToArray(); otherSignature[0] ^= 1;
                    expected = CefMigrationCompletionExecutionRecord.Create(historicalSession.CopyReviewPackage(), otherSignature, key);
                    Check(!parsed.Matches(expected), "Wrong execution matched query.");
                }
                var report = CefMigrationCompletionResultReport.Observe(executionRecord,
                    mode == "query-replay" ? next.CopyChallenge() : parsed.CopyChallenge(),
                    () => CefMigrationCompletionRestartState.CleanObserved, () => true)!;
                bool refused = mode is "query-other-marker" or "query-replay";
                try
                {
                    var result = parsed.ParseResponse(report.CopyRecord(), expected);
                    Check(!refused && result.State == CefMigrationCompletionRestartState.CleanObserved,
                        "Unexpected result response admitted: " + mode);
                }
                catch (InvalidDataException) { Check(refused, "Valid response rejected: " + mode); }
            }
            catch (InvalidDataException) { Check(malformed, "Valid query rejected: " + mode); }
        }
        Console.WriteLine("PASS: exact fresh completion result query (9 scenarios)");

        foreach (string mode in new[] { "admission-valid", "admission-wrong-owner", "admission-wrong-generation",
            "admission-empty-generation", "admission-cancelled", "admission-duplicate", "admission-concurrent" })
        {
            var admission = new CefMigrationCompletionResultAdmission(owner,
                mode == "admission-empty-generation" ? Guid.Empty : generation);
            using var cancellation = new CancellationTokenSource();
            if (mode == "admission-cancelled") cancellation.Cancel();
            if (mode == "admission-concurrent")
            {
                int admitted = 0;
                Parallel.For(0, 16, _ =>
                {
                    if (admission.TryReserve(owner, generation, CancellationToken.None))
                        Interlocked.Increment(ref admitted);
                });
                Check(admitted == 1, "Concurrent listener admitted more or less than one attempt.");
                continue;
            }
            bool reserved = admission.TryReserve(
                mode == "admission-wrong-owner" ? owner with { ProcessId = owner.ProcessId + 1 } : owner,
                mode == "admission-wrong-generation" ? Guid.NewGuid() : generation, cancellation.Token);
            Check(reserved == (mode is "admission-valid" or "admission-duplicate"), "Result listener admission: " + mode);
            if (mode == "admission-empty-generation") continue;
            Check(admission.TryReserve(owner, generation, CancellationToken.None) == !reserved,
                "Result listener reservation replay or invalid-context consumption: " + mode);
            Check(!admission.TryReserve(owner, generation, CancellationToken.None), "Result listener reservation reused.");
        }
        Console.WriteLine("PASS: one-shot completion result listener admission (7 scenarios)");

        foreach (string mode in new[] { "workflow-finalized", "workflow-recovery-required", "workflow-uncertain",
            "workflow-refused", "workflow-execution-throws", "workflow-invalid-receipt", "workflow-query-throws",
            "workflow-query-cancelled", "workflow-retire-throws" })
        {
            var events = new List<string>();
            bool retireThrew = false;
            CefLibraryRecoveryFinalizationResult receipt = CefLibraryRecoveryFinalizationResult.Refused;
            try
            {
                receipt = CefMigrationCompletionWorkflow.RunAsync(() =>
                {
                    events.Add("execute");
                    if (mode == "workflow-execution-throws") throw new IOException("Fixture execution uncertainty.");
                    return mode switch
                    {
                        "workflow-refused" => CefLibraryRecoveryFinalizationResult.Refused,
                        "workflow-recovery-required" => CefLibraryRecoveryFinalizationResult.RecoveryRequired,
                        "workflow-uncertain" or "workflow-query-throws" => CefLibraryRecoveryFinalizationResult.CompletionUncertain,
                        "workflow-invalid-receipt" => (CefLibraryRecoveryFinalizationResult)int.MaxValue,
                        _ => CefLibraryRecoveryFinalizationResult.Finalized
                    };
                }, async () =>
                {
                    events.Add("observe");
                    await Task.Yield();
                    if (mode == "workflow-query-throws") throw new IOException("Fixture report unavailable.");
                    if (mode == "workflow-query-cancelled") throw new OperationCanceledException();
                    events.Add("observed");
                }, () =>
                {
                    events.Add("retire");
                    if (mode == "workflow-retire-throws") throw new IOException("Fixture retirement failed.");
                }).GetAwaiter().GetResult();
            }
            catch (IOException) when (mode == "workflow-retire-throws") { retireThrew = true; }
            Check(retireThrew == (mode == "workflow-retire-throws"), "Workflow retirement exception handling: " + mode);
            var expectedEvents = mode switch
            {
                "workflow-refused" => new[] { "execute", "retire" },
                "workflow-query-throws" or "workflow-query-cancelled" => new[] { "execute", "observe", "retire" },
                _ => new[] { "execute", "observe", "observed", "retire" }
            };
            Check(events.SequenceEqual(expectedEvents), "Workflow ordering or repeat: " + mode);
            if (retireThrew) continue;
            var expectedReceipt = mode switch
            {
                "workflow-refused" => CefLibraryRecoveryFinalizationResult.Refused,
                "workflow-recovery-required" => CefLibraryRecoveryFinalizationResult.RecoveryRequired,
                "workflow-uncertain" or "workflow-execution-throws" or "workflow-invalid-receipt" or "workflow-query-throws" =>
                    CefLibraryRecoveryFinalizationResult.CompletionUncertain,
                _ => CefLibraryRecoveryFinalizationResult.Finalized
            };
            Check(receipt == expectedReceipt, "Diagnostic query changed execution receipt: " + mode);
        }
        Console.WriteLine("PASS: completion workflow receipt and retirement ordering (9 scenarios)");





        int genericAuthorityChecks = 0;
        foreach (bool retainedNativeMarkerCustody in new[] { false, true })
        foreach (string mode in new[] { "journal-valid", "journal-bad-signature", "journal-expired",
            "journal-marker-refused", "journal-marker-uncertain", "journal-marker-throw",
            "journal-marker-missing", "journal-marker-mismatch", "journal-marker-revoked",
            "journal-expiry-after-marker", "journal-pin-after-marker", "journal-changed-before",
            "journal-write-refused", "journal-write-throw", "journal-write-throw-after",
            "journal-readback-mismatch", "journal-revoked-after-write", "journal-corrupt-after-write",
            "journal-marker-lost-after-write", "journal-inspect-throw-after",
            "journal-marker-skipped-callback", "journal-marker-repeat-callback",
            "journal-corrupt-during-marker", "journal-corrupt-before-write", "journal-pin-during-marker",
            "journal-marker-guard-latched", "journal-marker-guard-thread",
            "journal-expiry-during-scan", "journal-pin-during-scan", "journal-authority-during-scan",
            "journal-expiry-during-clean-scan", "journal-pin-during-clean-scan" })
        {
            var clock = new Clock(now);
            var session = CefMigrationCompletionAuthorization.Begin(owner, generation, store, intent, original,
                () => observation, () => pin, () => true, clock) ?? throw new InvalidOperationException("Fixture journal challenge missing.");
            byte[] exactRequest = session.CopyRequest(), signature = Sign(CefMigrationCompletionAuthorization.SigningMessage(exactRequest));
            if (mode == "journal-bad-signature") signature[0] ^= 1;
            if (mode == "journal-expired") clock.Now = now.AddMinutes(2);
            var storage = new Storage(originalStorage.Anchor, plan.BeforeJournal.ToArray());
            foreach (var entry in originalStorage.Entries) storage.Entries.Add(entry.Key, entry.Value.ToArray());
            var entriesBefore = storage.Entries.ToDictionary(pair => pair.Key, pair => pair.Value.ToArray());
            CefMigrationCompletionExecutionRecord? markerRecord = null;
            int markerCalls = 0, writes = 0;
            Func<bool>? escapedMarkerGuard = null;
            bool live = true, markerLive = true, pinLive = true;
            int authorityChecks = 0;
            storage.Override = (name, bytes) =>
            {
                if (mode == "journal-expiry-during-scan" ||
                    (mode == "journal-expiry-during-clean-scan" && writes > 0))
                    clock.Now = now.AddMinutes(2);
                if (mode == "journal-pin-during-scan" ||
                    (mode == "journal-pin-during-clean-scan" && writes > 0))
                    pinLive = false;
                if (mode == "journal-authority-during-scan") live = false;
                return bytes;
            };
            var journal = new JournalAdapter(storage, (before, after) =>
            {
                writes++;
                Check(markerRecord is not null && markerLive && live && storage.Journal.SequenceEqual(before) &&
                    before.SequenceEqual(plan.BeforeJournal) && after.SequenceEqual(plan.AfterJournal),
                    "Journal mutation preceded exact durable marker or used wrong bytes.");
                if (mode == "journal-write-refused") return false;
                if (mode == "journal-write-throw") throw new IOException("Fixture write failed.");
                storage.Journal = after.ToArray();
                if (mode == "journal-write-throw-after") throw new IOException("Fixture write outcome uncertain.");
                if (mode == "journal-readback-mismatch") storage.Journal[0] ^= 1;
                if (mode == "journal-revoked-after-write") live = false;
                if (mode == "journal-marker-lost-after-write") markerLive = false;
                if (mode == "journal-corrupt-after-write") storage.Entries.Values.Last()[0] ^= 1;
                return true;
            });
            CefMigrationRecoveryConsumptionResult Persist(CefMigrationCompletionExecutionRecord record, Func<bool> guard)
            {
                markerCalls++;
                escapedMarkerGuard = guard;
                Check(writes == 0 && guard(), "Execution marker was not fresh.");
                if (mode == "journal-marker-refused") return CefMigrationRecoveryConsumptionResult.Refused;
                if (mode == "journal-marker-throw") throw new IOException("Fixture marker write failed.");
                markerRecord = record;
                if (mode == "journal-pin-during-marker")
                {
                    pinLive = false;
                    Check(!guard(), "Marker guard accepted revoked pin.");
                }
                if (mode == "journal-marker-guard-latched")
                {
                    live = false;
                    Check(!guard(), "Marker guard accepted revoked authority.");
                    live = true;
                    Check(!guard(), "Marker guard resurrected.");
                }
                if (mode == "journal-marker-guard-thread")
                {
                    bool foreign = true;
                    var worker = new Thread(() => foreign = guard());
                    worker.Start(); worker.Join();
                    Check(!foreign, "Marker guard crossed threads.");
                }
                if (mode == "journal-corrupt-during-marker") storage.Entries.Values.Last()[0] ^= 1;
                return mode == "journal-marker-uncertain" ? CefMigrationRecoveryConsumptionResult.ConsumptionUncertain :
                    CefMigrationRecoveryConsumptionResult.Consumed;
            }
            bool Inspect(Func<CefMigrationCompletionExecutionRecord, Func<bool>, bool> inspect)
            {
                if (markerRecord is null || mode == "journal-marker-missing") return false;
                if (mode == "journal-marker-skipped-callback") return true;
                var observed = markerRecord;
                if (mode == "journal-marker-mismatch")
                {
                    byte[] invalid = observed.CopySignature(); invalid[0] ^= 1;
                    observed = CefMigrationCompletionExecutionRecord.Create(observed.Review.CopyRecord(), invalid, observed.CopyPublicKey());
                }
                if (mode == "journal-marker-revoked") markerLive = false;
                if (mode == "journal-expiry-after-marker") clock.Now = now.AddMinutes(2);
                if (mode == "journal-pin-after-marker") pinLive = false;
                if (mode == "journal-changed-before") storage.Journal[0] ^= 1;
                if (mode == "journal-corrupt-before-write") storage.Entries.Values.Last()[0] ^= 1;
                bool result = inspect(observed, () => markerLive);
                if (mode == "journal-marker-repeat-callback")
                    Check(!inspect(observed, () => markerLive), "Repeated marker callback admitted.");
                if (mode == "journal-inspect-throw-after") throw new IOException("Fixture retained read failed.");
                return result && markerLive;
            }
            using var executionKey = CefLibraryKeyLease.Open(store, secret, () => true);
            var operation = new CefMigrationJournalCompletion();
            CefLibraryRecoveryFinalizationResult Run() => operation.Run(session, owner, generation, intent, original,
                exactRequest, signature, key, approval, claim, executionKey, store, root, new byte[] { 1 },
                storage, journal, Persist, Inspect, () => pinLive ? pin : new byte[32],
                () => { authorityChecks++; return live; }, retainedNativeMarkerCustody);
            var result = Run();
            var expected = mode switch
            {
                "journal-valid" or "journal-marker-guard-thread" => CefLibraryRecoveryFinalizationResult.Finalized,
                "journal-bad-signature" or "journal-expired" or "journal-marker-refused" or
                "journal-expiry-during-scan" or "journal-pin-during-scan" or "journal-authority-during-scan" => CefLibraryRecoveryFinalizationResult.Refused,
                "journal-marker-uncertain" or "journal-marker-throw" or "journal-marker-missing" or
                "journal-marker-mismatch" or "journal-marker-revoked" or "journal-expiry-after-marker" or
                "journal-pin-after-marker" or "journal-changed-before" or "journal-marker-skipped-callback" or
                "journal-corrupt-during-marker" or "journal-corrupt-before-write" or "journal-pin-during-marker" or
                "journal-marker-guard-latched" => CefLibraryRecoveryFinalizationResult.RecoveryRequired,
                _ => CefLibraryRecoveryFinalizationResult.CompletionUncertain
            };
            Check(result == expected, "Migration journal completion: " + mode + " " + result);
            Check(markerCalls == (mode is "journal-bad-signature" or "journal-expired" or "journal-expiry-during-scan" or
                "journal-pin-during-scan" or "journal-authority-during-scan" ? 0 : 1) &&
                writes == (expected is CefLibraryRecoveryFinalizationResult.Finalized or
                    CefLibraryRecoveryFinalizationResult.CompletionUncertain ? 1 : 0), "Unexpected marker/journal write count.");
            Check(escapedMarkerGuard is null || !escapedMarkerGuard(), "Marker guard escaped its write scope.");
            Check(executionKey.IsRevoked && Run() == CefLibraryRecoveryFinalizationResult.Refused,
                "Journal execution replay or key lifetime escaped.");
            Check(storage.Anchor.Matches(originalStorage.Anchor) &&
                (mode is "journal-corrupt-after-write" or "journal-corrupt-during-marker" or "journal-corrupt-before-write" || entriesBefore.All(pair => storage.Entries[pair.Key].SequenceEqual(pair.Value))),
                "Journal execution modified anchor or generation files.");
            if (mode == "journal-bad-signature") Check(storage.Reads == 0, "Invalid signature triggered generation scans.");
            if (mode == "journal-valid")
            {
                Check(storage.Journal.SequenceEqual(plan.AfterJournal), "Exact clean journal missing.");
                Check(storage.Reads <= 300, "Excessive repeated completion generation scans: " + storage.Reads);
                if (!retainedNativeMarkerCustody) genericAuthorityChecks = authorityChecks;
                else Check(authorityChecks < genericAuthorityChecks,
                    "Native read-only scan repeated outer custody checks: " + authorityChecks + "/" + genericAuthorityChecks);
            }
        }
        Console.WriteLine("PASS: narrow signed migration journal completion (32 scenarios x 2 marker guard modes)");




    }
}
