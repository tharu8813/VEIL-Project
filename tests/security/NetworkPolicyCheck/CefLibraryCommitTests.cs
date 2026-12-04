// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using Veil.VolumeBroker;

internal static class CefLibraryCommitTests
{
    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private sealed class Storage(CefLibraryAnchorState genesis, CefLibraryKeyLease key) : ICefLibraryCommitStorage
    {
        internal CefLibraryAnchorState Anchor = genesis;
        internal readonly Dictionary<int, byte[]> Files = new();
        internal byte[]? Stage;
        internal int StageGeneration;
        internal string Fault = "";
        internal bool Current = true;
        internal int AnchorCalls;
        internal int StageCalls;
        internal byte[]? LastRead;
        internal Action? OnStage, OnAnchor;
        public CefLibraryAnchorState ReadAnchor() => Anchor;
        public IEnumerable<string> ReadNames() => Files.Keys.Select(g => CefLibraryGenerationCatalog.Name(g))
            .Concat(Stage is null ? Array.Empty<string>() : new[] { CefLibraryGenerationCatalog.Name(StageGeneration, true) });
        public byte[]? ReadOwnedGeneration(int generation)
        {
            if (!Files.TryGetValue(generation, out var data)) return null;
            LastRead = data.ToArray();
            if (Fault == "tamper") LastRead[0] ^= 1;
            return LastRead;
        }
        public void StageNew(int generation, ReadOnlySpan<byte> encoded)
        {
            StageCalls++;
            if (Stage is not null || Files.ContainsKey(generation)) throw new IOException("collision");
            StageGeneration = generation;
            Stage = encoded.ToArray();
            OnStage?.Invoke();
            if (Fault == "stage") throw new IOException("stage interruption");
            if (Fault == "revoke-stage") Current = false;
        }
        public void PublishNew(int generation)
        {
            if (Stage is null || StageGeneration != generation || !Files.TryAdd(generation, Stage))
                throw new IOException("publication refused");
            Stage = null;
            if (Fault == "publish") throw new IOException("publication interruption");
        }
        public bool AdvanceAnchor(CefLibraryAnchorState expected, ReadOnlySpan<byte> published)
        {
            AnchorCalls++;
            if (!Anchor.Matches(expected) || Fault == "anchor-refuse") return false;
            var candidate = key.ProposeAnchor(expected, published);
            if (Fault == "false-receipt") return true;
            Anchor = candidate;
            OnAnchor?.Invoke();
            if (Fault == "anchor-interrupt") throw new IOException("anchor interruption");
            if (Fault == "revoke-committed") Current = false;
            return true;
        }
    }

    // Same synthetic journaled store as the commit fixtures; the baseline
    // adapter sees only the read-only evidence interface.
    private sealed class BaselineStorage(Storage storage, Journal journal) : ICefLibraryRecoveryEvidenceStorage
    {
        internal Action? OnRead;
        internal string[]? Names;
        internal CefLibraryAnchorState? AlternateAnchor;
        internal int NameReads;
        public CefLibraryAnchorState ReadAnchor() => AlternateAnchor ?? storage.Anchor;
        public byte[]? ReadJournal() => journal.ReadRecord();
        public IEnumerable<string> ReadNames() => ++NameReads > 1 && Names is not null ? Names : storage.ReadNames();
        public byte[]? ReadOwnedEntry(string name)
        {
            int generation = storage.Files.Keys.Single(g => CefLibraryGenerationCatalog.Name(g) == name);
            var bytes = storage.ReadOwnedGeneration(generation);
            OnRead?.Invoke();
            return bytes;
        }
    }

    internal static void RunMigrationBaseline()
    {
        foreach (string fault in new[] { "genesis", "clean", "missing-journal", "malformed-journal",
            "armed", "foreign-anchor", "tampered", "missing-file", "pending", "suffix",
            "changed-namespace", "changed-anchor", "changed-journal", "revoked", "foreign-payload" })
        {
            Guid store = Guid.NewGuid();
            byte[] root = RandomNumberGenerator.GetBytes(32);
            byte[] blob = "baseline-fixture"u8.ToArray();
            var genesis = CefLibraryAnchorState.CreateGenesis(store, blob);
            var entry = new Veil.Desktop.PageEntry("Fixture", "https://example.invalid/1", DateTimeOffset.UnixEpoch);
            byte[] payload = fault == "foreign-payload" ? "foreign format"u8.ToArray() :
                Veil.Desktop.CefLibraryMigrationPayload.Encode(new(7, new([entry], [], [])),
                    Veil.Shared.CefMigrationUrlPolicy.Allowed);
            try
            {
                using var key = CefLibraryKeyLease.Open(store, root, () => true);
                var storage = new Storage(genesis, key);
                var journal = new Journal(CefLibraryRecoveryJournalRecord.CleanGenesis(genesis).CopyRecord());
                if (fault != "genesis")
                    Check(new CefLibraryJournalCommit().Run(key, genesis, blob, payload, storage, journal, () => true) ==
                        CefLibraryJournalCommitResult.Committed, "Baseline seed failed.");
                var expected = storage.Anchor;
                var adapter = new BaselineStorage(storage, journal);
                bool live = true;
                var clean = CefLibraryRecoveryJournalRecord.Parse(journal.Bytes!);
                if (fault == "missing-journal") journal.Bytes = null;
                if (fault == "malformed-journal") journal.Bytes = [1];
                if (fault == "armed") journal.Bytes = clean.Arm().CopyRecord();
                if (fault == "foreign-anchor") adapter.AlternateAnchor = genesis;
                if (fault == "tampered") storage.Files[1][0] ^= 1;
                if (fault == "missing-file") storage.Files.Clear();
                if (fault == "pending") { storage.Stage = [1]; storage.StageGeneration = 2; }
                if (fault == "suffix") storage.Files[2] = storage.Files[1].ToArray();
                if (fault == "changed-namespace") adapter.Names = [CefLibraryGenerationCatalog.Name(2)];
                adapter.OnRead = () =>
                {
                    if (fault == "revoked") live = false;
                    if (fault == "changed-anchor") adapter.AlternateAnchor = genesis;
                    if (fault == "changed-journal") journal.Bytes = clean.Arm().CopyRecord();
                };
                int writes = journal.Writes, stages = storage.StageCalls, advances = storage.AnchorCalls;
                Veil.Desktop.CefMigrationBaseline? result = null;
                try { result = CefMigrationBaselineReader.Read(key, expected, blob, adapter, () => live); }
                catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
                    CryptographicException or InvalidOperationException or ArgumentException) { }
                bool success = fault is "genesis" or "clean";
                Check((result is not null) == success && key.IsRevoked != success, "Baseline result: " + fault);
                if (result is not null)
                {
                    Check(result.StoreId == store && result.CopyAnchor().SequenceEqual(expected.CopyRecord()) &&
                        result.Binding.Generation == expected.Generation &&
                        result.Binding.Snapshot.Revision == (fault == "genesis" ? 0UL : 7UL) &&
                        result.Binding.Snapshot.Data.Bookmarks.SequenceEqual(fault == "genesis" ?
                            Array.Empty<Veil.Desktop.PageEntry>() : new[] { entry }), "Authenticated baseline mismatch.");
                    byte[] request = Veil.Desktop.CefMigrationBaselineWire.CreateRequest(Guid.NewGuid());
                    byte[] frame = Veil.Desktop.CefMigrationBaselineWire.Encode(request, result);
                    try
                    {
                        int headerSize = Veil.Desktop.CefMigrationBaselineWire.HeaderSize;
                        byte[] body = frame[headerSize..];
                        try
                        {
                            var decoded = Veil.Desktop.CefMigrationBaselineWire.Decode(request, frame.AsSpan(0, headerSize), body);
                            Check(decoded.StoreId == result.StoreId &&
                                decoded.CopyAnchor().SequenceEqual(result.CopyAnchor()) &&
                                decoded.Binding.Generation == result.Binding.Generation &&
                                decoded.Binding.Snapshot.Revision == result.Binding.Snapshot.Revision &&
                                decoded.Binding.Snapshot.Data.Bookmarks.SequenceEqual(result.Binding.Snapshot.Data.Bookmarks),
                                "Baseline wire round trip mismatch.");
                        }
                        finally { CryptographicOperations.ZeroMemory(body); }
                    }
                    finally { CryptographicOperations.ZeroMemory(frame); }
                    var copy = result.CopyAnchor(); copy[0] ^= 1;
                    Check(result.CopyAnchor().SequenceEqual(expected.CopyRecord()), "Baseline anchor was mutable.");
                }
                Check(journal.Writes == writes && storage.StageCalls == stages && storage.AnchorCalls == advances,
                    "Baseline read mutated storage.");
            }
            finally { CryptographicOperations.ZeroMemory(root); CryptographicOperations.ZeroMemory(payload); }
        }
        Console.WriteLine("PASS: read-only anchored migration baseline, clean journal and owner checks");
    }

    internal static async Task RunSerializedAsync()
    {
        var gate = new CefBrokerOperationGate();
        var coordinator = new CefLibraryCommitCoordinator(gate);
        var store = Guid.NewGuid();
        byte[] root = RandomNumberGenerator.GetBytes(32);
        byte[] blob = "serialized-fixture-root"u8.ToArray();
        var genesis = CefLibraryAnchorState.CreateGenesis(store, blob);
        try
        {
            using var key = CefLibraryKeyLease.Open(store, root, () => true);
            var storage = new Storage(genesis, key);
            using var canceledWait = new CancellationTokenSource();
            bool authority = true;
            int callbacks = 0;
            CefLibraryCommitResult Commit(Func<bool> current)
            {
                callbacks++;
                return new CefLibraryCommitTransaction().Commit(key, storage.Anchor, blob,
                    "serialized payload"u8, storage, current);
            }

            // The same gate is already owned by a simulated broker operation.
            await gate.WaitAsync();
            try
            {
                var waiting = coordinator.CommitAsync(key, () => authority, Commit, canceledWait.Token);
                Check(!waiting.IsCompleted && callbacks == 0, "Commit bypassed broker gate.");
                canceledWait.Cancel();
                Check(await waiting.WaitAsync(TimeSpan.FromSeconds(5)) == CefLibraryCommitResult.Refused &&
                    callbacks == 0, "Canceled waiter entered commit.");
                var revoked = coordinator.CommitAsync(key, () => authority, Commit);
                authority = false;
                gate.Release();
                try
                {
                    Check(await revoked.WaitAsync(TimeSpan.FromSeconds(5)) == CefLibraryCommitResult.Refused &&
                        callbacks == 0, "Queued commit ignored revoked authority.");
                }
                finally { await gate.WaitAsync(); }
            }
            finally { gate.Release(); }

            authority = true;
            using var entered = new ManualResetEventSlim();
            using var release = new ManualResetEventSlim();
            storage.OnStage = () =>
            {
                entered.Set();
                if (!release.Wait(TimeSpan.FromSeconds(5))) throw new IOException("Fixture stage timed out.");
            };
            var first = Task.Run(() => coordinator.CommitAsync(key, () => authority, Commit));
            Task<CefLibraryCommitResult>? second = null;
            try
            {
                Check(entered.Wait(TimeSpan.FromSeconds(5)), "First serialized commit never entered.");
                second = coordinator.CommitAsync(key, () => authority, Commit);
                Check(!second.IsCompleted && callbacks == 1, "Concurrent commit entered active storage.");
            }
            finally { release.Set(); }
            Check(await first.WaitAsync(TimeSpan.FromSeconds(5)) == CefLibraryCommitResult.Committed &&
                await second!.WaitAsync(TimeSpan.FromSeconds(5)) == CefLibraryCommitResult.Committed &&
                callbacks == 2 && storage.Anchor.Generation == 2, "Serialized appends failed.");
            storage.OnStage = null;

            using var afterCommit = new CancellationTokenSource();
            storage.OnAnchor = afterCommit.Cancel;
            Check(await coordinator.CommitAsync(key, () => authority, Commit, afterCommit.Token) ==
                CefLibraryCommitResult.Committed && storage.Anchor.Generation == 3,
                "Cancellation after exact commit changed receipt.");
            storage.OnAnchor = null;

            using var duringStage = new CancellationTokenSource();
            storage.OnStage = duringStage.Cancel;
            Check(await coordinator.CommitAsync(key, () => authority, Commit, duringStage.Token) ==
                CefLibraryCommitResult.RecoveryRequired && key.IsRevoked && storage.Stage is not null &&
                storage.Anchor.Generation == 3, "Cancellation after stage did not preserve evidence.");
            int before = callbacks;
            using var fresh = CefLibraryKeyLease.Open(store, root, () => true);
            Check(await coordinator.CommitAsync(fresh, () => true, _ => { callbacks++; return CefLibraryCommitResult.Committed; }) ==
                CefLibraryCommitResult.RecoveryRequired && fresh.IsRevoked && callbacks == before,
                "Quarantined coordinator admitted fresh key.");
            // The original gate must not remain held after refusal/recovery.
            using var gateTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            await gate.WaitAsync(gateTimeout.Token);
            gate.Release();
        }
        finally { CryptographicOperations.ZeroMemory(root); }
        await RunOwnerLifetimeAsync();
        Console.WriteLine("PASS: serialized library commit, cancellation and terminal recovery quarantine");
    }

    private static async Task RunOwnerLifetimeAsync()
    {
        var gate = new CefBrokerOperationGate();
        object owner = new();
        object? currentOwner = owner;
        var old = new CefLibraryCommitCoordinator(gate, () => ReferenceEquals(owner, currentOwner));
        var store = Guid.NewGuid();
        byte[] root = RandomNumberGenerator.GetBytes(32);
        byte[] blob = "owner-lifetime-root"u8.ToArray();
        var genesis = CefLibraryAnchorState.CreateGenesis(store, blob);
        try
        {
            using var staleKey = CefLibraryKeyLease.Open(store, root, () => true);
            int attempts = 0;
            Task<CefLibraryCommitResult> Attempt(CefLibraryCommitCoordinator coordinator, CefLibraryKeyLease key) =>
                coordinator.CommitAsync(key, () => true, _ =>
                {
                    attempts++;
                    return CefLibraryCommitResult.Committed;
                });
            Task<CefLibraryCommitResult> queued;
            await gate.WaitAsync();
            try
            {
                queued = Attempt(old, staleKey);
                Check(!queued.IsCompleted, "Owner-bound request bypassed broker gate.");
                old.Revoke(); // same serialized path as explicit lock/session clear
                currentOwner = new object();
            }
            finally { gate.Release(); }
            Check(await queued.WaitAsync(TimeSpan.FromSeconds(5)) == CefLibraryCommitResult.Refused &&
                staleKey.IsRevoked && attempts == 0, "Retired owner admitted queued commit.");
            currentOwner = owner; // matching snapshot must never revive old lifetime
            using var oldRetry = CefLibraryKeyLease.Open(store, root, () => true);
            Check(await Attempt(old, oldRetry) == CefLibraryCommitResult.Refused &&
                oldRetry.IsRevoked && attempts == 0, "Retired owner lifetime revived.");

            object freshOwner = new();
            currentOwner = freshOwner;
            var fresh = new CefLibraryCommitCoordinator(gate, () => ReferenceEquals(freshOwner, currentOwner));
            using var freshKey = CefLibraryKeyLease.Open(store, root, () => true);
            var storage = new Storage(genesis, freshKey);
            storage.OnStage = () => currentOwner = null; // lost live authority after durable stage
            var interrupted = await fresh.CommitAsync(freshKey, () => true, current =>
                new CefLibraryCommitTransaction().Commit(freshKey, genesis, blob, "owner stage"u8, storage, current));
            Check(interrupted == CefLibraryCommitResult.RecoveryRequired && freshKey.IsRevoked &&
                storage.Stage is not null && storage.Files.Count == 0 && storage.Anchor.Matches(genesis),
                "Owner loss during stage failed to preserve evidence.");
            currentOwner = freshOwner;
            using var retryKey = CefLibraryKeyLease.Open(store, root, () => true);
            Check(await Attempt(fresh, retryKey) == CefLibraryCommitResult.RecoveryRequired &&
                retryKey.IsRevoked && attempts == 0, "Owner recovery quarantine was bypassed.");

            CefLibraryCommitCoordinator? reentrant = null;
            reentrant = new CefLibraryCommitCoordinator(gate, () => { reentrant!.Revoke(); return true; });
            using var reentrantKey = CefLibraryKeyLease.Open(store, root, () => true);
            Check(await Attempt(reentrant, reentrantKey) == CefLibraryCommitResult.Refused &&
                reentrantKey.IsRevoked && attempts == 0, "Reentrant owner revocation accepted.");
        }
        finally { CryptographicOperations.ZeroMemory(root); }
        Console.WriteLine("PASS: owner-bound library lifetime, queued retirement and stage interruption");
        await RunOwnedGateAsync();
    }

    private static void RunMigrationPayload()
    {
        var folder = Guid.NewGuid();
        var child = Guid.NewGuid();
        var time = new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.FromHours(9));
        var entry = new Veil.Desktop.PageEntry("한글 title", "http://localhost:12345/bookmark", time, child);
        bool Allowed(string url) => Uri.TryCreate(url, UriKind.Absolute, out var uri) &&
            uri.Scheme == "http" && uri.Host == "localhost" && uri.Port == 12345 && uri.UserInfo.Length == 0;
        var source = new Veil.Desktop.CefLibraryProjection([entry],
            [entry with { FolderId = null }, entry with { FolderId = null, Visited = time.ToUniversalTime() }],
            [new(folder, "Root"), new(child, "Child", folder)]);
        var migration = new Veil.Desktop.CefLibraryMigrationStore(Allowed);
        Check(migration.Preview(source, () => true, out var preview) ==
            Veil.Desktop.CefMigrationPreviewStatus.Ready && preview is not null &&
            migration.Confirm(preview, source, () => true), "migration preparation failed");
        var snapshot = migration.Read();
        byte[] payload = Veil.Desktop.CefLibraryMigrationPayload.Encode(snapshot, Allowed);
        byte[] root = RandomNumberGenerator.GetBytes(32);
        byte[] blob = "migration-payload-fixture-root"u8.ToArray();
        var storeId = Guid.NewGuid();
        try
        {
            Check(payload.Length <= Veil.Desktop.CefLibraryMigrationPayload.MaximumBytes &&
                payload.Length <= CefLibraryGenerationChain.MaximumPayloadBytes, "payload capacity");
            var second = Veil.Desktop.CefLibraryMigrationPayload.Encode(snapshot, Allowed);
            try { Check(second.SequenceEqual(payload), "non-deterministic payload"); }
            finally { CryptographicOperations.ZeroMemory(second); }
            for (int length = 0; length < payload.Length; length++)
                Check(!Veil.Desktop.CefLibraryMigrationPayload.TryDecode(payload[..length], Allowed, out _),
                    "truncated migration payload accepted");
            Check(!Veil.Desktop.CefLibraryMigrationPayload.TryDecode([..payload, 0], Allowed, out _) &&
                !Veil.Desktop.CefLibraryMigrationPayload.TryDecode(payload, _ => false, out _),
                "trailing bytes or denied URL accepted");
            var wrongVersion = payload.ToArray();
            wrongVersion[0] = 2;
            Check(!Veil.Desktop.CefLibraryMigrationPayload.TryDecode(wrongVersion, Allowed, out _), "foreign version accepted");
            var wrongCount = payload.ToArray();
            wrongCount[12] = 255;
            Check(!Veil.Desktop.CefLibraryMigrationPayload.TryDecode(wrongCount, Allowed, out _), "oversized count accepted");
            CryptographicOperations.ZeroMemory(wrongVersion);
            CryptographicOperations.ZeroMemory(wrongCount);
            foreach (string fault in new[] { "", "deny", "stage", "anchor-refuse" })
            {
                var genesis = CefLibraryAnchorState.CreateGenesis(storeId, blob);
                using var key = CefLibraryKeyLease.Open(storeId, root, () => true);
                var storage = new Storage(genesis, key) { Fault = fault, Current = fault != "deny" };
                var transaction = new CefLibraryCommitTransaction();
                var result = transaction.Commit(key, genesis, blob, payload, storage, () => storage.Current);
                var expected = fault == "" ? CefLibraryCommitResult.Committed :
                    fault == "deny" ? CefLibraryCommitResult.Refused : CefLibraryCommitResult.RecoveryRequired;
                Check(result == expected && storage.Anchor.Generation == (fault == "" ? 1 : 0),
                    "migration payload commit status: " + fault);
                Check(transaction.Commit(key, genesis, blob, payload, storage, () => true) ==
                    CefLibraryCommitResult.Refused, "migration commit replay accepted");
                if (fault != "")
                {
                    Check(fault == "deny" ? storage.StageCalls == 0 : key.IsRevoked,
                        "migration denial or recovery failed");
                    continue;
                }
                var record = key.Decode(1, genesis.CopyAnchor().Tag, storage.Files[1]);
                try
                {
                    Check(storage.Anchor.Matches(key.ProposeAnchor(genesis, storage.Files[1])) &&
                        Veil.Desktop.CefLibraryMigrationPayload.TryDecode(record.Payload, Allowed, out var restored) &&
                        restored is not null && restored.Revision == snapshot.Revision &&
                        restored.Data.Bookmarks.SequenceEqual(snapshot.Data.Bookmarks) &&
                        restored.Data.History.SequenceEqual(snapshot.Data.History) &&
                        restored.Data.History[0].Visited.EqualsExact(time) &&
                        restored.Data.History[1].Visited.EqualsExact(time.ToUniversalTime()) &&
                        restored.Data.Folders.SequenceEqual(snapshot.Data.Folders),
                        "authenticated migration round-trip mismatch");
                }
                finally { CryptographicOperations.ZeroMemory(record.Payload); }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
            CryptographicOperations.ZeroMemory(root);
        }
        Console.WriteLine("PASS: detached migration payload and authenticated generation commit fixture");
    }

    private static void RunMigrationPublication()
    {
        var time = new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.FromHours(9));
        var folder = Guid.NewGuid();
        var entry = new Veil.Desktop.PageEntry("bookmark", "http://localhost:12345/bookmark", time, folder);
        var original = new Veil.Desktop.CefLibraryProjection([entry], [entry with { FolderId = null }],
            [new(folder, "Folder")]);
        bool Allowed(string url) => Uri.TryCreate(url, UriKind.Absolute, out var uri) &&
            uri.Scheme == "http" && uri.Host == "localhost" && uri.Port == 12345 && uri.UserInfo.Length == 0;
        foreach (string fault in new[] { "", "cancel", "changed", "foreign", "denied", "retired",
            "stage", "anchor-refuse", "late-source", "lost-receipt", "wrong-receipt", "wrong-generation",
            "committed-recovery", "retire-committed", "clean-refusal", "forged-preview" })
        {
            var storeId = Guid.NewGuid();
            byte[] root = RandomNumberGenerator.GetBytes(32);
            byte[] blob = "migration-publication-fixture-root"u8.ToArray();
            try
            {
                var genesis = CefLibraryAnchorState.CreateGenesis(storeId, blob);
                using var key = CefLibraryKeyLease.Open(storeId, root, () => true);
                var storage = new Storage(genesis, key) { Fault = fault is "stage" or "anchor-refuse" ? fault : "" };
                var baseline = new Veil.Desktop.CefLibraryMigrationSnapshot(0, new([], [], []));
                var binding = new Veil.Desktop.CefMigrationDestinationBinding(0, baseline);
                Veil.Desktop.CefMigrationDestinationBinding? observed = binding;
                var source = original;
                bool authority = true;
                int calls = 0;
                var boundary = new Veil.Desktop.CefLibraryMigrationPublication(binding, Allowed,
                    () => storage.Anchor.Matches(genesis) ? observed : null, () => authority);
                Check(boundary.Preview(original, out var preview) == Veil.Desktop.CefMigrationPreviewStatus.Ready &&
                    preview is not null, "publication preview refused");
                if (fault == "cancel") Check(boundary.Cancel(preview!), "cancel refused");
                if (fault == "changed") source = original with { Bookmarks = [entry with { Title = "changed" }] };
                if (fault == "foreign") observed = binding with { };
                if (fault == "denied") authority = false;
                if (fault == "retired") boundary.Retire();
                if (fault == "late-source") storage.OnStage = () =>
                    source = original with { History = [entry with { FolderId = null, Visited = time.ToUniversalTime() }] };
                if (fault == "retire-committed") storage.OnAnchor = boundary.Retire;
                Veil.Desktop.CefMigrationPublicationReceipt Publish(
                    Veil.Desktop.CefMigrationDestinationBinding expected, ReadOnlySpan<byte> bytes, Func<bool> current)
                {
                    calls++;
                    Check(ReferenceEquals(expected, binding), "wrong destination passed to writer");
                    Check(boundary.Confirm(preview!, () => source, Publish) ==
                        Veil.Desktop.CefMigrationPublicationResult.Refused, "reentrant publication");
                    if (fault == "clean-refusal")
                        return new(expected, 0, Veil.Desktop.CefMigrationPublicationResult.Refused);
                    var result = new CefLibraryCommitTransaction().Commit(key, genesis, blob, bytes, storage, current);
                    if (fault == "lost-receipt") throw new IOException("lost after publication");
                    var mapped = result switch
                    {
                        CefLibraryCommitResult.Committed => Veil.Desktop.CefMigrationPublicationResult.Committed,
                        CefLibraryCommitResult.Refused => Veil.Desktop.CefMigrationPublicationResult.Refused,
                        _ => Veil.Desktop.CefMigrationPublicationResult.RecoveryRequired
                    };
                    if (fault == "wrong-receipt") return new(expected with { }, storage.Anchor.Generation, mapped);
                    if (fault == "wrong-generation") return new(expected, 0, mapped);
                    if (fault == "committed-recovery" && mapped == Veil.Desktop.CefMigrationPublicationResult.Committed)
                        mapped = Veil.Desktop.CefMigrationPublicationResult.CommittedRecoveryRequired;
                    return new(expected, storage.Anchor.Generation, mapped);
                }
                if (fault == "forged-preview")
                    Check(boundary.Confirm(preview! with { }, () => source, Publish) ==
                        Veil.Desktop.CefMigrationPublicationResult.Refused && calls == 0,
                        "forged preview reached writer");
                var result = boundary.Confirm(preview!, () => source, Publish);
                var expected = fault switch
                {
                    "" or "retire-committed" or "forged-preview" => Veil.Desktop.CefMigrationPublicationResult.Committed,
                    "committed-recovery" => Veil.Desktop.CefMigrationPublicationResult.CommittedRecoveryRequired,
                    "stage" or "anchor-refuse" or "late-source" or "lost-receipt" or "wrong-receipt" or "wrong-generation" =>
                        Veil.Desktop.CefMigrationPublicationResult.RecoveryRequired,
                    _ => Veil.Desktop.CefMigrationPublicationResult.Refused
                };
                bool noWriter = fault is "cancel" or "changed" or "foreign" or "denied" or "retired";
                bool anchored = fault is "" or "retire-committed" or "forged-preview" or "committed-recovery" or
                    "lost-receipt" or "wrong-receipt" or "wrong-generation";
                Check(result == expected && calls == (noWriter ? 0 : 1) &&
                    storage.Anchor.Generation == (anchored ? 1 : 0), "publication result: " + fault);
                Check(boundary.Confirm(preview!, () => source, Publish) ==
                    Veil.Desktop.CefMigrationPublicationResult.Refused && calls == (noWriter ? 0 : 1),
                    "publication replay: " + fault);
                if (anchored)
                {
                    var record = key.Decode(1, genesis.CopyAnchor().Tag, storage.Files[1]);
                    try
                    {
                        Check(Veil.Desktop.CefLibraryMigrationPayload.TryDecode(record.Payload, Allowed, out var restored) &&
                            restored is not null && restored.Revision == 1 &&
                            Veil.Desktop.CefLibraryMigrationStore.SameProjection(original, restored.Data),
                            "published candidate differs");
                    }
                    finally { CryptographicOperations.ZeroMemory(record.Payload); }
                }
            }
            finally { CryptographicOperations.ZeroMemory(root); }
        }
        // A nonempty anchored destination must survive the next append, including revision.
        var existing = new Veil.Desktop.PageEntry("existing", "http://localhost:12345/existing", time.AddDays(-1));
        var originalBaseline = new Veil.Desktop.CefLibraryMigrationSnapshot(7, new([existing], [], []));
        byte[] initialPayload = Veil.Desktop.CefLibraryMigrationPayload.Encode(originalBaseline, Allowed);
        byte[] initialRoot = RandomNumberGenerator.GetBytes(32);
        byte[] initialBlob = "migration-nonempty-fixture-root"u8.ToArray();
        var initialStoreId = Guid.NewGuid();
        try
        {
            var genesis = CefLibraryAnchorState.CreateGenesis(initialStoreId, initialBlob);
            using var key = CefLibraryKeyLease.Open(initialStoreId, initialRoot, () => true);
            var storage = new Storage(genesis, key);
            Check(new CefLibraryCommitTransaction().Commit(key, genesis, initialBlob, initialPayload, storage,
                () => true) == CefLibraryCommitResult.Committed, "baseline commit failed");
            var anchor = storage.Anchor;
            var firstRecord = key.Decode(1, genesis.CopyAnchor().Tag, storage.Files[1]);
            try
            {
                Check(Veil.Desktop.CefLibraryMigrationPayload.TryDecode(firstRecord.Payload, Allowed, out var decoded)
                    && decoded is not null, "baseline decode failed");
                var binding = new Veil.Desktop.CefMigrationDestinationBinding(1, decoded!);
                var boundary = new Veil.Desktop.CefLibraryMigrationPublication(binding, Allowed,
                    () => anchor.Matches(storage.Anchor) ? binding : null, () => true);
                Check(boundary.Preview(original, out var preview) == Veil.Desktop.CefMigrationPreviewStatus.Ready &&
                    preview is { DestinationRevision: 7, ResultBookmarks: 2 }, "nonempty preview mismatch");
                var result = boundary.Confirm(preview!, () => original, (expected, bytes, current) =>
                {
                    Check(new CefLibraryCommitTransaction().Commit(key, anchor, initialBlob, bytes, storage, current)
                        == CefLibraryCommitResult.Committed, "second generation commit failed");
                    return new(expected, storage.Anchor.Generation, Veil.Desktop.CefMigrationPublicationResult.Committed);
                });
                Check(result == Veil.Desktop.CefMigrationPublicationResult.Committed &&
                    storage.Anchor.Generation == 2, "successor receipt mismatch");
                var secondRecord = key.Decode(2, anchor.CopyAnchor().Tag, storage.Files[2]);
                try
                {
                    Check(Veil.Desktop.CefLibraryMigrationPayload.TryDecode(secondRecord.Payload, Allowed, out var merged)
                        && merged is not null && merged.Revision == 8 &&
                        merged.Data.Bookmarks.SequenceEqual(new[] { existing, entry }) &&
                        merged.Data.History.SequenceEqual(original.History) &&
                        merged.Data.Folders.SequenceEqual(original.Folders), "existing data lost");
                }
                finally { CryptographicOperations.ZeroMemory(secondRecord.Payload); }
            }
            finally { CryptographicOperations.ZeroMemory(firstRecord.Payload); }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(initialRoot);
            CryptographicOperations.ZeroMemory(initialPayload);
        }
        Console.WriteLine("PASS: migration publication binds preview, destination and durable receipt");
    }

    private static void RunMigrationWire()
    {
        var time = new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.FromHours(9));
        var source = new Veil.Desktop.CefLibraryProjection(
            [new("fixture", "http://localhost:12345/bookmark", time)], [], []);
        bool Allowed(string url) => Uri.TryCreate(url, UriKind.Absolute, out var uri) &&
            uri.Scheme == "http" && uri.Host == "localhost" && uri.Port == 12345 && uri.UserInfo.Length == 0;
        foreach (string fault in new[] { "", "wrong-store", "wrong-anchor", "wrong-revision", "changed-payload",
            "denied", "invalid-candidate", "stage", "anchor-refuse", "lost", "foreign-reply", "wrong-generation",
            "truncated-reply", "extra-reply", "transport-error" })
        {
            var storeId = Guid.NewGuid();
            byte[] root = RandomNumberGenerator.GetBytes(32);
            byte[] blob = "migration-wire-fixture-root"u8.ToArray();
            try
            {
                var genesis = CefLibraryAnchorState.CreateGenesis(storeId, blob);
                using var key = CefLibraryKeyLease.Open(storeId, root, () => true);
                var storage = new Storage(genesis, key) { Fault = fault is "stage" or "anchor-refuse" ? fault : "" };
                var binding = new Veil.Desktop.CefMigrationDestinationBinding(0, new(0, new([], [], [])));
                var boundary = new Veil.Desktop.CefLibraryMigrationPublication(binding, Allowed,
                    () => storage.Anchor.Matches(genesis) ? binding : null, () => true);
                Check(boundary.Preview(source, out var preview) == Veil.Desktop.CefMigrationPreviewStatus.Ready &&
                    preview is not null, "wire preview refused");
                int transports = 0;
                var broker = new CefMigrationWireCommit();
                byte[]? Transport(ReadOnlySpan<byte> metadata, ReadOnlySpan<byte> payload, Func<bool> current)
                {
                    transports++;
                    var request = Veil.Shared.CefMigrationWireRequest.Parse(metadata);
                    Check(request.MatchesPayload(payload) && request.Generation == 0 && request.Revision == 0,
                        "wire request mismatch");
                    var detached = metadata.ToArray();
                    detached[0] ^= 1;
                    Check(request.CopyRecord().SequenceEqual(metadata.ToArray()), "request aliases input");
                    if (fault == "transport-error") throw new IOException("transport failed");
                    byte[] candidate = payload.ToArray();
                    try
                    {
                        if (fault == "changed-payload") candidate[0] ^= 1;
                        bool Validate(ReadOnlySpan<byte> bytes, ulong revision)
                        {
                            if (fault == "invalid-candidate") return false;
                            byte[] decodedBytes = bytes.ToArray();
                            try
                            {
                                return Veil.Desktop.CefLibraryMigrationPayload.TryDecode(decodedBytes, Allowed, out var decoded) &&
                                    decoded is not null && decoded.Revision == revision + 1 &&
                                    Veil.Desktop.CefLibraryMigrationStore.SameProjection(source, decoded.Data);
                            }
                            finally { CryptographicOperations.ZeroMemory(decodedBytes); }
                        }
                        var reply = broker.Execute(request, candidate, key, genesis,
                            fault == "wrong-revision" ? 1UL : 0UL, blob, storage, Validate,
                            () => fault != "denied" && current());
                        if (fault == "lost") return null;
                        if (fault == "foreign-reply") reply[8] ^= 1;
                        if (fault == "wrong-generation") reply[41] = 0;
                        if (fault == "truncated-reply") return reply[..^1];
                        if (fault == "extra-reply") return [..reply, 0];
                        return reply;
                    }
                    finally { CryptographicOperations.ZeroMemory(candidate); }
                }
                byte[] anchor = genesis.CopyRecord();
                if (fault == "wrong-anchor") anchor[24] ^= 1;
                var publisher = new Veil.Desktop.CefMigrationWirePublisher(
                    fault == "wrong-store" ? Guid.NewGuid() : storeId, anchor, binding, Transport);
                var result = boundary.Confirm(preview!, () => source, publisher.Publish);
                var expected = fault switch
                {
                    "" => Veil.Desktop.CefMigrationPublicationResult.Committed,
                    "wrong-store" or "wrong-anchor" or "wrong-revision" or "changed-payload" or "denied" or
                        "invalid-candidate" => Veil.Desktop.CefMigrationPublicationResult.Refused,
                    _ => Veil.Desktop.CefMigrationPublicationResult.RecoveryRequired
                };
                bool anchored = fault is "" or "lost" or "foreign-reply" or "wrong-generation" or
                    "truncated-reply" or "extra-reply";
                Check(result == expected && transports == 1 && storage.Anchor.Generation == (anchored ? 1 : 0),
                    "wire transaction result: " + fault);
                Check(boundary.Confirm(preview!, () => source, publisher.Publish) ==
                    Veil.Desktop.CefMigrationPublicationResult.Refused && transports == 1,
                    "wire confirmation replay: " + fault);
            }
            finally { CryptographicOperations.ZeroMemory(root); }
        }
        // Exact fixed-width metadata and receipt framing, including all proper prefixes.
        byte[] anchorRecord = CefLibraryAnchorState.CreateGenesis(Guid.NewGuid(), "wire-root"u8).CopyRecord();
        var wire = Veil.Shared.CefMigrationWireRequest.Create(Guid.NewGuid(), new Guid(anchorRecord.AsSpan(8, 16)),
            0, 0, anchorRecord, "payload"u8);
        void Reject(Action action)
        {
            try { action(); }
            catch (InvalidDataException) { return; }
            throw new InvalidOperationException("malformed wire accepted");
        }
        var requestBytes = wire.CopyRecord();
        for (int i = 0; i < requestBytes.Length; i++)
            Reject(() => Veil.Shared.CefMigrationWireRequest.Parse(requestBytes[..i]));
        Reject(() => Veil.Shared.CefMigrationWireRequest.Parse([..requestBytes, 0]));
        var zeroNonce = requestBytes.ToArray();
        Array.Clear(zeroNonce, 8, 16);
        Reject(() => Veil.Shared.CefMigrationWireRequest.Parse(zeroNonce));
        var oversized = requestBytes.ToArray();
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(oversized.AsSpan(84, 4), int.MaxValue);
        Reject(() => Veil.Shared.CefMigrationWireRequest.Parse(oversized));
        foreach (var status in Enum.GetValues<Veil.Shared.CefMigrationWireStatus>())
        {
            int generation = status switch
            {
                Veil.Shared.CefMigrationWireStatus.Refused => 0,
                Veil.Shared.CefMigrationWireStatus.RecoveryRequired => -1,
                _ => 1
            };
            var reply = new Veil.Shared.CefMigrationWireReply(status, generation);
            var bytes = reply.Encode(wire);
            Check(Veil.Shared.CefMigrationWireReply.Parse(wire, bytes) == reply, "wire receipt round trip");
            for (int i = 0; i < bytes.Length; i++)
                Reject(() => Veil.Shared.CefMigrationWireReply.Parse(wire, bytes[..i]));
            Reject(() => Veil.Shared.CefMigrationWireReply.Parse(wire, [..bytes, 0]));
            bytes[40] = 255;
            Reject(() => Veil.Shared.CefMigrationWireReply.Parse(wire, bytes));
        }
        Console.WriteLine("PASS: detached migration wire request and exact correlated receipt");
    }

    private static void RunMigrationOwned()
    {
        var time = new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.FromHours(9));
        var folder = Guid.NewGuid();
        var child = Guid.NewGuid();
        var existing = new Veil.Desktop.PageEntry("existing", "http://localhost:12345/existing", time, folder);
        var added = new Veil.Desktop.PageEntry("new", "http://localhost:12345/new", time.AddMinutes(1), child);
        var visit = existing with { FolderId = null };
        var rootFolder = new Veil.Desktop.BookmarkFolder(folder, "Existing");
        var newFolder = new Veil.Desktop.BookmarkFolder(child, "New");
        var baseline = new Veil.Desktop.CefLibraryMigrationSnapshot(7, new([existing], [visit], [rootFolder]));
        var valid = new Veil.Desktop.CefLibraryMigrationSnapshot(8,
            new([existing, added], [visit, visit with { Visited = time.AddMinutes(1) }], [rootFolder, newFolder]));
        bool Allowed(string url) => Uri.TryCreate(url, UriKind.Absolute, out var uri) &&
            uri.Scheme == "http" && uri.Host == "localhost" && uri.Port == 12345 && uri.UserInfo.Length == 0;
        foreach (string fault in new[] { "", "delete", "rename", "offset", "folder-rename", "cross-folder",
            "empty-append", "revision", "request-revision", "owner-denied", "cancelled", "tampered-baseline",
            "pending", "foreign-payload", "stage", "missing-journal", "malformed-journal", "armed-journal",
            "foreign-journal", "stale-journal", "arm-before", "false-arm", "arm-after", "publish", "anchor-interrupt",
            "clean-before", "clean-after", "revoke-committed" })
        {
            var storeId = Guid.NewGuid();
            byte[] root = RandomNumberGenerator.GetBytes(32);
            byte[] blob = "migration-owned-fixture-root"u8.ToArray();
            byte[] old = Veil.Desktop.CefLibraryMigrationPayload.Encode(baseline, Allowed);
            var candidate = fault switch
            {
                "delete" => valid with { Data = valid.Data with { Bookmarks = [added] } },
                "rename" => valid with { Data = valid.Data with { Bookmarks = [existing with { Title = "changed" }, added] } },
                "offset" => valid with { Data = valid.Data with { History = [visit with { Visited = time.ToUniversalTime() }, valid.Data.History[1]] } },
                "folder-rename" => valid with { Data = valid.Data with { Folders = [rootFolder with { Name = "changed" }, newFolder] } },
                "cross-folder" => valid with { Data = valid.Data with { Folders = [rootFolder, newFolder with { ParentId = folder }] } },
                "empty-append" => baseline with { Revision = 8 },
                "revision" => valid with { Revision = 9 },
                _ => valid
            };
            byte[] bytes = fault == "foreign-payload" ? "foreign format"u8.ToArray() :
                Veil.Desktop.CefLibraryMigrationPayload.Encode(candidate, Allowed);
            try
            {
                var genesis = CefLibraryAnchorState.CreateGenesis(storeId, blob);
                using var key = CefLibraryKeyLease.Open(storeId, root, () => true);
                var storage = new Storage(genesis, key);
                var initialJournal = CefLibraryRecoveryJournalRecord.CleanGenesis(genesis);
                var journal = new Journal(initialJournal.CopyRecord());
                Check(new CefLibraryJournalCommit().Run(key, genesis, blob, old, storage, journal, () => true) ==
                    CefLibraryJournalCommitResult.Committed, "owned baseline initialization");
                journal.Writes = 0;
                var anchor = storage.Anchor;
                var read = key.ReadAnchoredPayload(anchor, blob, storage.ReadNames(), storage.ReadOwnedGeneration);
                try { Check(read is not null && read.SequenceEqual(old), "anchored payload mismatch"); }
                finally { if (read is not null) CryptographicOperations.ZeroMemory(read); }
                if (fault == "tampered-baseline") storage.Files[1][0] ^= 1;
                if (fault == "pending") { storage.Stage = [1]; storage.StageGeneration = 2; }
                if (fault is "stage" or "publish" or "anchor-interrupt" or "revoke-committed") storage.Fault = fault;
                if (fault is "arm-before" or "false-arm" or "arm-after" or "clean-before" or "clean-after") journal.Fault = fault;
                var cleanBytes = journal.Bytes!.ToArray();
                var clean = CefLibraryRecoveryJournalRecord.Parse(cleanBytes);
                journal.Bytes = fault switch
                {
                    "missing-journal" => null,
                    "malformed-journal" => [1],
                    "armed-journal" => clean.Arm().CopyRecord(),
                    "foreign-journal" => CefLibraryRecoveryJournalRecord.CleanGenesis(
                        CefLibraryAnchorState.CreateGenesis(Guid.NewGuid(), blob)).CopyRecord(),
                    "stale-journal" => initialJournal.CopyRecord(),
                    _ => journal.Bytes
                };
                var beforeJournal = journal.Bytes?.ToArray();
                storage.OnStage = () => Check(journal.Bytes is not null &&
                    clean.Arm().Matches(CefLibraryRecoveryJournalRecord.Parse(journal.Bytes)),
                    "migration staged before journal arm");
                var request = Veil.Shared.CefMigrationWireRequest.Create(Guid.NewGuid(), storeId, 1,
                    fault == "request-revision" ? 6UL : 7UL, anchor.CopyRecord(), bytes);
                var gate = new CefBrokerOperationGate();
                bool owner = fault != "owner-denied";
                var coordinator = new CefLibraryCommitCoordinator(gate, () => owner);
                var owned = new CefMigrationOwnedCommit(coordinator, Allowed);
                using var cancelled = new CancellationTokenSource();
                if (fault == "cancelled") cancelled.Cancel();
                gate.WaitAsync().GetAwaiter().GetResult();
                try
                {
                    var reply = Veil.Shared.CefMigrationWireReply.Parse(request, owned.ExecuteUnderGate(
                        request, bytes, key, anchor, blob, storage, journal, () => storage.Current, cancelled.Token));
                    var wanted = fault switch
                    {
                        "" => Veil.Shared.CefMigrationWireStatus.Committed,
                        "clean-before" or "clean-after" or "revoke-committed" => Veil.Shared.CefMigrationWireStatus.CommittedRecoveryRequired,
                        "tampered-baseline" or "pending" or "stage" or "missing-journal" or "malformed-journal" or
                        "armed-journal" or "foreign-journal" or "stale-journal" or "arm-before" or "false-arm" or
                        "arm-after" or "publish" or "anchor-interrupt" => Veil.Shared.CefMigrationWireStatus.RecoveryRequired,
                        _ => Veil.Shared.CefMigrationWireStatus.Refused
                    };
                    bool anchored = fault is "" or "anchor-interrupt" or "clean-before" or "clean-after" or "revoke-committed";
                    bool staged = anchored || fault is "stage" or "publish";
                    int writes = fault switch
                    {
                        "" or "clean-before" or "clean-after" => 2,
                        "arm-before" or "false-arm" or "arm-after" or "stage" or "publish" or
                            "anchor-interrupt" or "revoke-committed" => 1,
                        _ => 0
                    };
                    Check(reply.Status == wanted && storage.Anchor.Generation == (anchored ? 2 : 1) &&
                        storage.StageCalls == (staged ? 2 : 1) && journal.Writes == writes, "owned outcome: " + fault);
                    if (writes == 0)
                        Check(beforeJournal is null ? journal.Bytes is null : journal.Bytes is not null &&
                            beforeJournal.SequenceEqual(journal.Bytes), "refusal changed journal");
                    if (fault is "arm-after" or "stage" or "publish" or "anchor-interrupt" or "clean-before" or "revoke-committed")
                        Check(journal.Bytes is not null && clean.Arm().Matches(CefLibraryRecoveryJournalRecord.Parse(journal.Bytes)),
                            "interruption lost armed journal");
                    if (wanted is Veil.Shared.CefMigrationWireStatus.RecoveryRequired or Veil.Shared.CefMigrationWireStatus.CommittedRecoveryRequired)
                    {
                        Check(key.IsRevoked, "uncertain owned lifetime not revoked");
                        var retry = Veil.Shared.CefMigrationWireReply.Parse(request, owned.ExecuteUnderGate(
                            request, bytes, key, anchor, blob, storage, journal, () => true));
                        Check(retry.Status is Veil.Shared.CefMigrationWireStatus.RecoveryRequired or
                            Veil.Shared.CefMigrationWireStatus.Refused, "recovery permitted write");
                        Check(journal.Writes == writes && storage.StageCalls == (staged ? 2 : 1), "quarantine attempted a write");
                        // Simulate process restart with only persisted records and a fresh key.
                        // A clean-after interruption is intentionally excluded: its durable
                        // clean successor may be admissible after independent inspection.
                        if (fault is "armed-journal" or "arm-after" or "stage" or "publish" or
                            "anchor-interrupt" or "clean-before" or "revoke-committed")
                        {
                            using var fresh = CefLibraryKeyLease.Open(storeId, root, () => true);
                            var reopened = new Storage(storage.Anchor, fresh)
                            {
                                Stage = storage.Stage?.ToArray(), StageGeneration = storage.StageGeneration
                            };
                            foreach (var file in storage.Files) reopened.Files.Add(file.Key, file.Value.ToArray());
                            var reopenedJournal = new Journal(journal.Bytes);
                            var freshOwner = new CefMigrationOwnedCommit(new CefLibraryCommitCoordinator(gate), Allowed);
                            var reopenedReply = Veil.Shared.CefMigrationWireReply.Parse(request,
                                freshOwner.ExecuteUnderGate(request, bytes, fresh, reopened.Anchor, blob,
                                    reopened, reopenedJournal, () => true));
                            Check(reopenedReply.Status == Veil.Shared.CefMigrationWireStatus.RecoveryRequired &&
                                reopened.StageCalls == 0 && reopenedJournal.Writes == 0 && fresh.IsRevoked,
                                "reopened armed migration attempted repair");
                        }
                    }
                    if (wanted == Veil.Shared.CefMigrationWireStatus.Committed)
                    {
                        Check(journal.Bytes is not null && clean.Arm().Complete(storage.Anchor).Matches(
                            CefLibraryRecoveryJournalRecord.Parse(journal.Bytes)), "committed journal not clean");
                        var restored = key.ReadAnchoredPayload(storage.Anchor, blob, storage.ReadNames(), storage.ReadOwnedGeneration);
                        try { Check(restored is not null && restored.SequenceEqual(bytes), "owned candidate not preserved"); }
                        finally { if (restored is not null) CryptographicOperations.ZeroMemory(restored); }
                        var replay = Veil.Shared.CefMigrationWireReply.Parse(request, owned.ExecuteUnderGate(
                            request, bytes, key, storage.Anchor, blob, storage, journal, () => true));
                        Check(replay.Status == Veil.Shared.CefMigrationWireStatus.Refused &&
                            storage.Anchor.Generation == 2 && storage.StageCalls == 2 && journal.Writes == 2, "owned stale request replay");
                    }
                }
                finally { gate.Release(); }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(old);
                CryptographicOperations.ZeroMemory(bytes);
                CryptographicOperations.ZeroMemory(root);
            }
        }
        Console.WriteLine("PASS: broker-owned anchored migration append validation and retained owner gate");
    }

    internal static void Run()
    {
        RunMigrationPayload();
        RunMigrationOwned();
        RunMigrationWire();
        RunMigrationPublication();
        foreach (string fault in new[] { "", "deny", "stage", "revoke-stage", "publish",
            "tamper", "anchor-refuse", "false-receipt", "anchor-interrupt", "revoke-committed", "stale", "pending" })
        {
            var store = Guid.NewGuid();
            byte[] root = RandomNumberGenerator.GetBytes(32);
            byte[] blob = "synthetic-commit-root"u8.ToArray();
            try
            {
                var genesis = CefLibraryAnchorState.CreateGenesis(store, blob);
                using var key = CefLibraryKeyLease.Open(store, root, () => true);
                var storage = new Storage(genesis, key) { Fault = fault, Current = fault != "deny" };
                if (fault == "stale")
                    storage.Anchor = key.ProposeAnchor(genesis, key.Encode(1, genesis.CopyAnchor().Tag, "other"u8));
                if (fault == "pending")
                {
                    storage.StageGeneration = 1;
                    storage.Stage = new byte[] { 1 };
                }
                var transaction = new CefLibraryCommitTransaction();
                var result = transaction.Commit(key, genesis, blob, "new"u8, storage, () => storage.Current);
                var expectedResult = fault is "" or "revoke-committed" ? CefLibraryCommitResult.Committed :
                    fault == "deny" ? CefLibraryCommitResult.Refused : CefLibraryCommitResult.RecoveryRequired;
                Check(result == expectedResult, "unexpected commit outcome: " + fault);
                Check(key.IsRevoked == (expectedResult == CefLibraryCommitResult.RecoveryRequired),
                    "uncertain transaction did not retire key: " + fault);
                Check(storage.Anchor.Generation == (fault is "" or "anchor-interrupt" or "revoke-committed" or "stale" ? 1 : 0),
                    "unexpected anchor advancement: " + fault);
                Check((storage.Stage is not null) == (fault is "stage" or "revoke-stage" or "pending"),
                    "partial stage evidence lost: " + fault);
                Check(storage.Files.Count == (fault is "" or "publish" or "tamper" or "anchor-refuse" or
                    "false-receipt" or "anchor-interrupt" or "revoke-committed" ? 1 : 0),
                    "published evidence lost: " + fault);
                Check(storage.AnchorCalls == (fault is "" or "anchor-refuse" or "false-receipt" or
                    "anchor-interrupt" or "revoke-committed" ? 1 : 0), "unsafe anchor call: " + fault);
                Check(storage.LastRead is null || storage.LastRead.All(b => b == 0), "owned readback not cleared");
                int stages = storage.StageCalls;
                Check(transaction.Commit(key, genesis, blob, "retry"u8, storage, () => true) == CefLibraryCommitResult.Refused &&
                    storage.StageCalls == stages, "one-shot transaction permitted retry");
                if (fault == "")
                {
                    var second = new CefLibraryCommitTransaction().Commit(key, storage.Anchor, blob, "second"u8,
                        storage, () => storage.Current);
                    Check(second == CefLibraryCommitResult.Committed && storage.Files.Count == 2 &&
                        storage.Anchor.Generation == 2, "anchored append failed");
                }
            }
            finally { CryptographicOperations.ZeroMemory(root); }
        }
        Console.WriteLine("PASS: one-shot library commit order, exact readback and interruption evidence");
        RunJournal();
    }



    private sealed class Journal(byte[]? initial) : ICefLibraryRecoveryJournalStorage
    {
        internal byte[]? Bytes = initial?.ToArray();
        internal string Fault = "";
        internal int Writes;
        public byte[]? ReadRecord() => Bytes?.ToArray();
        public bool ReplaceFlushed(ReadOnlySpan<byte> expected, ReadOnlySpan<byte> replacement)
        {
            Writes++;
            if (Bytes is null || !expected.SequenceEqual(Bytes)) return false;
            if (Fault == "arm-before" && Writes == 1 || Fault == "clean-before" && Writes == 2)
                throw new IOException("interruption before journal write");
            if (Fault == "false-arm" && Writes == 1) return true;
            Bytes = replacement.ToArray();
            if (Fault == "arm-after" && Writes == 1 || Fault == "clean-after" && Writes == 2)
                throw new IOException("interruption after journal write");
            return true;
        }
    }

    private static void RunJournal()
    {
        foreach (string fault in new[] { "", "denied", "missing", "malformed", "foreign", "armed",
            "stale", "arm-before", "false-arm", "arm-after", "stage", "publish", "anchor-interrupt",
            "revoke-committed", "clean-before", "clean-after" })
        {
            var store = Guid.NewGuid();
            byte[] secret = RandomNumberGenerator.GetBytes(32);
            byte[] blob = "synthetic-journal-root"u8.ToArray();
            try
            {
                var genesis = CefLibraryAnchorState.CreateGenesis(store, blob);
                using var key = CefLibraryKeyLease.Open(store, secret, () => true);
                var initial = CefLibraryRecoveryJournalRecord.CleanGenesis(genesis);
                Check(initial.Matches(CefLibraryRecoveryJournalRecord.Parse(initial.CopyRecord())), "Journal roundtrip");
                var storage = new Storage(genesis, key) { Current = fault != "denied", Fault = fault };
                if (fault == "stale")
                    storage.Anchor = key.ProposeAnchor(genesis, key.Encode(1, genesis.CopyAnchor().Tag, "prior"u8));
                byte[]? bytes = fault switch
                {
                    "missing" => null,
                    "malformed" => new byte[] { 1 },
                    "foreign" => CefLibraryRecoveryJournalRecord.CleanGenesis(
                        CefLibraryAnchorState.CreateGenesis(Guid.NewGuid(), blob)).CopyRecord(),
                    "armed" => initial.Arm().CopyRecord(),
                    _ => initial.CopyRecord()
                };
                var journal = new Journal(bytes) { Fault = fault };
                storage.OnStage = () =>
                {
                    Check(journal.Bytes is not null &&
                        initial.Arm().Matches(CefLibraryRecoveryJournalRecord.Parse(journal.Bytes)),
                        "Stage preceded exact journal arm");
                };
                var result = new CefLibraryJournalCommit().Run(key, storage.Anchor, blob, "new"u8,
                    storage, journal, () => storage.Current);
                var expected = fault == "" ? CefLibraryJournalCommitResult.Committed :
                    fault == "denied" ? CefLibraryJournalCommitResult.Refused :
                    fault is "revoke-committed" or "clean-before" or "clean-after" ?
                        CefLibraryJournalCommitResult.CommittedRecoveryRequired :
                        CefLibraryJournalCommitResult.RecoveryRequired;
                Check(result == expected, "Journal outcome: " + fault);
                Check(key.IsRevoked == (expected is CefLibraryJournalCommitResult.RecoveryRequired or
                    CefLibraryJournalCommitResult.CommittedRecoveryRequired), "Journal key custody: " + fault);
                bool staged = fault is "" or "stage" or "publish" or "anchor-interrupt" or
                    "revoke-committed" or "clean-before" or "clean-after";
                Check(storage.StageCalls == (staged ? 1 : 0), "Journal stage count: " + fault);
                bool uncertain = fault is "arm-after" or "stage" or "publish" or "anchor-interrupt" or
                    "revoke-committed" or "clean-before";
                if (uncertain)
                    Check(initial.Arm().Matches(CefLibraryRecoveryJournalRecord.Parse(journal.Bytes!)),
                        "Interrupted journal lost armed evidence: " + fault);
                // New key, adapter and coordinator simulate a fresh lifetime.
                // Only the stored bytes and observed anchor/generation evidence survive.
                using var fresh = CefLibraryKeyLease.Open(store, secret, () => true);
                var reopened = new Journal(journal.Bytes);
                var resumed = new Storage(storage.Anchor, fresh)
                {
                    Stage = storage.Stage?.ToArray(), StageGeneration = storage.StageGeneration
                };
                foreach (var file in storage.Files) resumed.Files.Add(file.Key, file.Value.ToArray());
                var next = new CefLibraryJournalCommit().Run(fresh, resumed.Anchor, blob, "next"u8,
                    resumed, reopened, () => true);
                bool allows = fault is "" or "denied" or "arm-before" or "false-arm" or "clean-after";
                Check(next == (allows ? CefLibraryJournalCommitResult.Committed :
                    CefLibraryJournalCommitResult.RecoveryRequired), "Fresh journal admission: " + fault);
                Check(resumed.StageCalls == (allows ? 1 : 0), "Fresh journal stage count: " + fault);
                if (!allows)
                    Check(reopened.Writes == 0, "Fresh quarantine attempted repair: " + fault);
            }
            finally { CryptographicOperations.ZeroMemory(secret); }
        }
        Console.WriteLine("PASS: durable journal contract, arm-before-stage and fresh-lifetime refusal");
    }

    private static async Task RunOwnedGateAsync()
    {
        var gate = new CefBrokerOperationGate();
        bool live = true;
        int acquired = 0;
        var coordinator = new CefLibraryCommitCoordinator(gate, () => live);
        async Task<CefLibraryCommitResult> Attempt(CefLibraryCommitCoordinator target,
            Func<Func<bool>, CefLibraryCommitResult> commit, CancellationToken cancellation = default)
        {
            try { await gate.WaitAsync(cancellation); }
            catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
            { return CefLibraryCommitResult.Refused; }
            try { return target.CommitOwnedUnderGate(() => live, commit, cancellation); }
            finally { gate.Release(); }
        }

        CefLibraryCommitResult Success(Func<bool> current)
        {
            Check(current(), "Owned commit lacks authority.");
            acquired++;
            return CefLibraryCommitResult.Committed;
        }

        await gate.WaitAsync();
        Task<CefLibraryCommitResult> queued;
        try
        {
            using var canceled = new CancellationTokenSource();
            var waiting = Attempt(coordinator, Success, canceled.Token);
            Check(!waiting.IsCompleted, "Owned commit acquired custody outside gate.");
            canceled.Cancel();
            Check(await waiting.WaitAsync(TimeSpan.FromSeconds(5)) == CefLibraryCommitResult.Refused &&
                acquired == 0, "Canceled owned commit acquired custody.");
            queued = Attempt(coordinator, Success);
            coordinator.Revoke();
            live = false;
        }
        finally { gate.Release(); }
        Check(await queued.WaitAsync(TimeSpan.FromSeconds(5)) == CefLibraryCommitResult.Refused &&
            acquired == 0, "Revoked queued owned commit acquired custody.");
        live = true;
        Check(await Attempt(coordinator, Success) == CefLibraryCommitResult.Refused, "Retired owned commit revived.");

        var active = new CefLibraryCommitCoordinator(gate, () => live);
        Check(await Attempt(active, Success) == CefLibraryCommitResult.Committed &&
            await Attempt(active, Success) == CefLibraryCommitResult.Committed && acquired == 2,
            "Sequential owned commits failed.");
        Check(await Attempt(active, current =>
        {
            Check(current(), "Missing owned commit authority.");
            live = false;
            Check(!current(), "Owner loss was not observed during commit.");
            return CefLibraryCommitResult.RecoveryRequired;
        }) == CefLibraryCommitResult.RecoveryRequired, "Owned recovery receipt lost.");
        live = true;
        Check(await Attempt(active, Success) == CefLibraryCommitResult.RecoveryRequired && acquired == 2,
            "Owned commit recovery quarantine bypassed.");

        var committedRecovery = new CefLibraryCommitCoordinator(gate, () => live);
        Check(await Attempt(committedRecovery, current =>
        {
            Check(current(), "Committed recovery lacks authority.");
            return CefLibraryCommitResult.CommittedRecoveryRequired;
        }) == CefLibraryCommitResult.CommittedRecoveryRequired, "Committed recovery receipt downgraded.");
        Check(await Attempt(committedRecovery, Success) == CefLibraryCommitResult.RecoveryRequired && acquired == 2,
            "Committed recovery allowed retry under same owner.");

        using var late = new CancellationTokenSource();
        var complete = new CefLibraryCommitCoordinator(gate, () => live);
        Check(await Attempt(complete, current =>
        {
            Check(current(), "Missing pre-commit authority.");
            late.Cancel();
            return CefLibraryCommitResult.Committed;
        }, late.Token) == CefLibraryCommitResult.Committed, "Late cancellation changed owned commit receipt.");

        var failed = new CefLibraryCommitCoordinator(gate, () => live);
        bool thrown = false;
        try { await Attempt(failed, _ => throw new IOException("Synthetic custody failure.")); }
        catch (IOException) { thrown = true; }
        Check(thrown && await Attempt(failed, Success) == CefLibraryCommitResult.RecoveryRequired,
            "Owned custody exception failed to quarantine.");
        Console.WriteLine("PASS: gate-owned commit custody, cancellation, owner retirement and recovery quarantine");
    }
}
