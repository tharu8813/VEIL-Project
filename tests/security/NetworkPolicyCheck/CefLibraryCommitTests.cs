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
            if (Fault == "anchor-interrupt") throw new IOException("anchor interruption");
            if (Fault == "revoke-committed") Current = false;
            return true;
        }
    }

    internal static void Run()
    {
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
    }
}
