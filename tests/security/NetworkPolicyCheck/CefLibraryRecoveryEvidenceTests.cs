// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using Veil.VolumeBroker;

internal static class CefLibraryRecoveryEvidenceTests
{
    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private sealed class Storage(CefLibraryAnchorState anchor, byte[] journal) : ICefLibraryRecoveryEvidenceStorage
    {
        internal CefLibraryAnchorState Anchor = anchor;
        internal byte[]? Journal = journal;
        internal readonly Dictionary<string, byte[]> Entries = new(StringComparer.Ordinal);
        internal int Observations, Reads;
        internal Action? OnObserve;
        internal Func<string, byte[]?>? Override;
        public CefLibraryAnchorState ReadAnchor() { Observations++; OnObserve?.Invoke(); return Anchor; }
        public byte[]? ReadJournal() => Journal?.ToArray();
        public IEnumerable<string> ReadNames() => Entries.Keys.Reverse();
        public byte[]? ReadOwnedEntry(string name)
        {
            Reads++;
            return Override is not null ? Override(name) : Entries.TryGetValue(name, out var bytes) ? bytes.ToArray() : null;
        }
    }

    private static void Reject(Action action)
    {
        bool rejected = false;
        try { action(); }
        catch (InvalidDataException) { rejected = true; }
        Check(rejected, "Invalid recovery approval accepted.");
    }

    internal static void Run()
    {
        Guid store = Guid.NewGuid();
        byte[] secret = RandomNumberGenerator.GetBytes(32);
        byte[] blob = "recovery evidence protected root"u8.ToArray();
        byte[] registration = "independent registration"u8.ToArray();
        var genesis = CefLibraryAnchorState.CreateGenesis(store, blob);
        try
        {
            using var seed = CefLibraryKeyLease.Open(store, secret, () => true);
            var first = seed.Encode(1, genesis.CopyAnchor().Tag, "first"u8);
            var prior = seed.ProposeAnchor(genesis, first);
            var second = seed.Encode(2, prior.CopyAnchor().Tag, "second"u8);
            var successor = seed.ProposeAnchor(prior, second);
            var third = seed.Encode(3, successor.CopyAnchor().Tag, "third"u8);
            var clean = CefLibraryRecoveryJournalRecord.CleanGenesis(genesis).Arm().Complete(prior);
            var armed = clean.Arm();
            string one = CefLibraryGenerationCatalog.Name(1), two = CefLibraryGenerationCatalog.Name(2),
                three = CefLibraryGenerationCatalog.Name(3), stage = CefLibraryGenerationCatalog.Name(2, true);

            foreach (string mode in new[] { "clean", "unchanged", "stage", "partial-stage", "published", "anchored",
                "missing-journal", "bad-journal", "foreign", "stale-clean", "missing-prefix", "tampered-prefix",
                "tampered-tail", "wrong-anchor", "multiple-tail", "tail-and-stage", "advanced-missing",
                "changed-between", "changed-candidate", "oversize-stage", "missing-stage", "revoked" })
            {
                using var key = CefLibraryKeyLease.Open(store, secret, () => true);
                var data = new Storage(prior, (mode == "clean" || mode == "stale-clean" ? clean : armed).CopyRecord());
                data.Entries.Add(one, first.ToArray());
                if (mode is "stage" or "partial-stage" or "oversize-stage" or "missing-stage")
                    data.Entries.Add(stage, mode == "oversize-stage" ?
                        new byte[CefLibraryGenerationEnvelope.MaximumEncodedBytes + 1] :
                        mode == "partial-stage" ? [] : second.ToArray());
                if (mode is "published" or "anchored" or "stale-clean" or "tampered-tail" or "wrong-anchor" or
                    "multiple-tail" or "tail-and-stage" or "changed-candidate")
                    data.Entries.Add(two, second.ToArray());
                if (mode is "anchored" or "advanced-missing") data.Anchor = successor;
                if (mode == "wrong-anchor") data.Anchor = prior.Next(2, prior.CopyAnchor().Tag, new byte[32]);
                if (mode == "missing-journal") data.Journal = null;
                if (mode == "bad-journal") data.Journal![0] ^= 1;
                if (mode == "foreign") data.Journal = CefLibraryRecoveryJournalRecord.CleanGenesis(
                    CefLibraryAnchorState.CreateGenesis(Guid.NewGuid(), blob)).Arm().CopyRecord();
                if (mode == "missing-prefix") data.Entries.Remove(one);
                if (mode == "tampered-prefix") data.Entries[one][0] ^= 1;
                if (mode == "tampered-tail") data.Entries[two][0] ^= 1;
                if (mode == "multiple-tail") data.Entries.Add(three, third.ToArray());
                if (mode == "tail-and-stage") data.Entries.Add(CefLibraryGenerationCatalog.Name(3, true), []);
                if (mode == "changed-between") data.OnObserve = () =>
                {
                    if (data.Observations == 2) data.Journal = clean.CopyRecord();
                };
                if (mode == "changed-candidate") data.Override = name =>
                {
                    var copy = data.Entries[name].ToArray();
                    if (name == two && data.Reads == 3) copy[0] ^= 1;
                    return copy;
                };
                if (mode == "missing-stage") data.Override = name => name == stage ? null : data.Entries[name].ToArray();
                var evidence = CefLibraryRecoveryInspector.Inspect(key, store, blob, data, () => mode != "revoked");
                CefLibraryRecoveryDisposition? expected = mode switch
                {
                    "clean" => CefLibraryRecoveryDisposition.Clean,
                    "unchanged" => CefLibraryRecoveryDisposition.ArmedUnchanged,
                    "stage" or "partial-stage" => CefLibraryRecoveryDisposition.ArmedStage,
                    "published" => CefLibraryRecoveryDisposition.ArmedPublished,
                    "anchored" => CefLibraryRecoveryDisposition.ArmedAnchored,
                    _ => null
                };
                Check(evidence?.Disposition == expected && key.IsRevoked == (expected is null),
                    "Recovery evidence disposition mismatch: " + mode);
                if (evidence is null) continue;
                Check(data.Observations == 2 && evidence.Store == store, "Recovery evidence was not independently reobserved.");
                byte[] approval = new byte[CefLibraryRecoveryApproval.Size];
                "VEILREC1"u8.CopyTo(approval);
                Check(store.TryWriteBytes(approval.AsSpan(8, 16)), "Cannot bind review store.");
                SHA256.HashData(registration, approval.AsSpan(24, 32));
                evidence.CopyFingerprint().CopyTo(approval, 56);
                SHA256.HashData("synthetic independent review record"u8, approval.AsSpan(88, 32));
                if (mode != "anchored") Reject(() => CefLibraryRecoveryApproval.Require(approval, registration, evidence));
                else
                {
                    CefLibraryRecoveryApproval.Require(approval, registration, evidence);
                    Reject(() => CefLibraryRecoveryApproval.Require(approval, "different registration"u8, evidence));
                    foreach (int offset in new[] { 0, 8, 24, 56 })
                    {
                        byte[] changed = approval.ToArray();
                        changed[offset] ^= 1;
                        Reject(() => CefLibraryRecoveryApproval.Require(changed, registration, evidence));
                    }
                    byte[] missingReview = approval.ToArray();
                    Array.Clear(missingReview, 88, 32);
                    Reject(() => CefLibraryRecoveryApproval.Require(missingReview, registration, evidence));
                    Reject(() => CefLibraryRecoveryApproval.Require(approval[..^1], registration, evidence));
                    byte[] detached = evidence.CopyFingerprint();
                    detached[0] ^= 1;
                    CefLibraryRecoveryApproval.Require(approval, registration, evidence);
                    data.Journal = armed.Complete(successor).CopyRecord();
                    var changedEvidence = CefLibraryRecoveryInspector.Inspect(key, store, blob, data, () => true)!;
                    Reject(() => CefLibraryRecoveryApproval.Require(approval, registration, changedEvidence));
                }
            }
        }
        finally { CryptographicOperations.ZeroMemory(secret); }
        Console.WriteLine("PASS: authenticated recovery evidence classification, stable fingerprint and narrow review binding");
    }
}
