// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using Veil.VolumeBroker;

internal static class CefLibraryRecoveryFinalizationTests
{
    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private sealed class Storage(CefLibraryAnchorState anchor, byte[] journal,
        byte[] generation) : ICefLibraryRecoveryEvidenceStorage, ICefLibraryRecoveryJournalStorage,
        ICefLibraryRecoveryClaimStorage, ICefLibraryRecoveryApprovalPackageSource
    {
        internal CefLibraryAnchorState Anchor = anchor;
        internal byte[] Journal = journal, Generation = generation, Package = [], Pin = [];
        internal byte[]? ClaimBytes;
        internal int ClaimCalls, JournalCalls;
        internal bool Current = true;
        internal string Fault = "";
        public CefLibraryAnchorState ReadAnchor() => Anchor;
        public byte[]? ReadJournal() => Journal.ToArray();
        public IEnumerable<string> ReadNames() => new[] { CefLibraryGenerationCatalog.Name(1) };
        public byte[]? ReadOwnedEntry(string name) => Generation.ToArray();
        public byte[]? ReadRecord() => Journal.ToArray();
        public bool ReplaceFlushed(ReadOnlySpan<byte> expected, ReadOnlySpan<byte> replacement)
        {
            JournalCalls++;
            if (!expected.SequenceEqual(Journal) || Fault == "write-refused") return false;
            Journal = replacement.ToArray();
            if (Fault == "write-throws") throw new IOException("Synthetic post-write failure.");
            if (Fault == "write-tamper") Generation[0] ^= 1;
            if (Fault == "write-revoke") Current = false;
            if (Fault == "write-pin-change") Pin[0] ^= 1;
            if (Fault == "write-claim-change") ClaimBytes![0] ^= 1;
            return true;
        }
        public bool Exists(string slot) => ClaimBytes is not null;
        public byte[]? ReadRecord(string slot) => ClaimBytes?.ToArray();
        public bool CreateNewFlushed(string slot, ReadOnlySpan<byte> claim)
        {
            ClaimCalls++;
            if (ClaimBytes is not null) return false;
            ClaimBytes = [];
            if (Fault == "claim-partial") throw new IOException("Synthetic partial claim.");
            ClaimBytes = claim.ToArray();
            if (Fault == "claim-revoke") Current = false;
            if (Fault == "claim-package-change") Package[0] ^= 1;
            if (Fault == "claim-generation-change") Generation[0] ^= 1;
            if (Fault == "claim-bad-read") ClaimBytes[0] ^= 1;
            return true;
        }
        public byte[] ReadPackage() => Package.ToArray();
        public byte[] ReadTrustedDigest() => Pin.ToArray();
    }

    internal static void Run()
    {
        Guid store = Guid.NewGuid();
        byte[] secret = RandomNumberGenerator.GetBytes(32);
        byte[] root = "fixture protected root"u8.ToArray(), registration = "fixture registration"u8.ToArray();
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] spki = signer.ExportSubjectPublicKeyInfo(), pin = SHA256.HashData(spki);
        try
        {
            using var seed = CefLibraryKeyLease.Open(store, secret, () => true);
            var genesis = CefLibraryAnchorState.CreateGenesis(store, root);
            byte[] generation = seed.Encode(1, genesis.CopyAnchor().Tag, "finalization data"u8);
            var anchor = seed.ProposeAnchor(genesis, generation);
            var armed = CefLibraryRecoveryJournalRecord.CleanGenesis(genesis).Arm();
            byte[] clean = armed.Complete(anchor).CopyRecord();
            var original = new Storage(anchor, armed.CopyRecord(), generation.ToArray());
            var evidence = CefLibraryRecoveryInspector.Inspect(seed, store, root, original, () => true)!;
            Check(evidence.Disposition == CefLibraryRecoveryDisposition.ArmedAnchored, "Invalid fixture evidence.");
            byte[] approval = CefLibraryRecoveryApprovalPackage.ReviewRecord(evidence, registration, SHA256.HashData("review"u8));
            byte[] signature = signer.SignData(CefLibrarySignedRecoveryReview.SigningMessage(approval),
                HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            byte[] package = CefLibraryRecoveryApprovalPackage.Assemble(approval, signature, spki, pin,
                registration, evidence).CopyRecord();
            foreach (string fault in new[] { "success", "clean", "unanchored", "wrong-registration", "wrong-package", "wrong-pin",
                "denied", "existing", "claim-partial", "claim-revoke", "claim-package-change", "claim-generation-change",
                "claim-bad-read", "write-refused", "write-throws", "write-tamper", "write-revoke", "write-pin-change", "write-claim-change" })
            {
                using var key = CefLibraryKeyLease.Open(store, secret, () => true);
                var data = new Storage(anchor, armed.CopyRecord(), generation.ToArray())
                { Fault = fault, Package = package.ToArray(), Pin = pin.ToArray() };
                if (fault == "clean") data.Journal = clean.ToArray();
                if (fault == "unanchored") data.Anchor = genesis;
                if (fault == "wrong-package") data.Package[128] ^= 1;
                if (fault == "wrong-pin") data.Pin[0] ^= 1;
                if (fault == "denied") data.Current = false;
                if (fault == "existing") data.ClaimBytes = [];
                byte[] registered = registration.ToArray();
                if (fault == "wrong-registration") registered[0] ^= 1;
                byte[] before = data.Journal.ToArray();
                var tx = new CefLibraryRecoveryFinalization();
                var result = tx.Run(key, store, root, registered, data, data, data, data, () => data.Current);
                bool wrote = fault == "success" || fault.StartsWith("write-", StringComparison.Ordinal);
                bool consumed = wrote || fault.StartsWith("claim-", StringComparison.Ordinal);
                var expected = fault == "success" ? CefLibraryRecoveryFinalizationResult.Finalized :
                    wrote ? CefLibraryRecoveryFinalizationResult.CompletionUncertain :
                    consumed || fault == "existing" ? CefLibraryRecoveryFinalizationResult.RecoveryRequired :
                    CefLibraryRecoveryFinalizationResult.Refused;
                Check(result == expected && data.ClaimCalls == (consumed ? 1 : 0) &&
                    data.JournalCalls == (wrote ? 1 : 0) && key.IsRevoked, "Finalization receipt mismatch: " + fault);
                Check(data.Journal.SequenceEqual(wrote && fault != "write-refused" ? clean : before),
                    "Unexpected journal mutation: " + fault);
                Check(data.Anchor.Matches(fault == "unanchored" ? genesis : anchor) &&
                    (fault is "claim-generation-change" or "write-tamper" || data.Generation.SequenceEqual(generation)),
                    "Finalization changed immutable evidence.");
                using var retryKey = CefLibraryKeyLease.Open(store, secret, () => true);
                Check(tx.Run(retryKey, store, root, registration, data, data, data, data, () => true) ==
                    CefLibraryRecoveryFinalizationResult.Refused, "Finalization lifetime reused.");
                if (!consumed && fault != "existing") continue;
                // Restore injected read faults without removing the claim.
                // A fresh transaction cannot consume the same evidence again.
                data.Generation = generation.ToArray();
                data.Package = package.ToArray();
                data.Pin = pin.ToArray();
                data.Current = true;
                data.Fault = "";
                var fresh = new CefLibraryRecoveryFinalization().Run(retryKey, store, root, registration,
                    data, data, data, data, () => true);
                Check(fresh == (data.Journal.SequenceEqual(clean) ? CefLibraryRecoveryFinalizationResult.Refused :
                    CefLibraryRecoveryFinalizationResult.RecoveryRequired) &&
                    data.ClaimCalls == (consumed ? 1 : 0) && data.JournalCalls == (wrote ? 1 : 0),
                    "Fresh finalization replay changed persistent evidence.");
            }
        }
        finally { CryptographicOperations.ZeroMemory(secret); }
        Console.WriteLine("PASS: signed anchored-only journal finalization, fault receipts and fresh replay refusal");
    }
}
