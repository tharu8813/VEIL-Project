// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using Veil.VolumeBroker;

internal static class CefLibraryRecoveryClaimTests
{
    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private sealed class Storage : ICefLibraryRecoveryClaimStorage
    {
        internal readonly Dictionary<string, byte[]> Claims = new(StringComparer.Ordinal);
        internal string Fault = "";
        internal int Creates, Reads;
        public bool Exists(string slot) => Claims.ContainsKey(slot);
        public bool CreateNewFlushed(string slot, ReadOnlySpan<byte> claim)
        {
            Creates++;
            if (!Claims.TryAdd(slot, [])) return false;
            if (Fault == "partial") throw new IOException("Interrupted create.");
            Claims[slot] = claim.ToArray();
            return Fault != "uncertain";
        }
        public byte[]? ReadRecord(string slot)
        {
            Reads++;
            if (!Claims.TryGetValue(slot, out var bytes)) return null;
            var copy = bytes.ToArray();
            if (Fault == "bad-read" && copy.Length > 0) copy[0] ^= 1;
            return copy;
        }
    }

    internal static byte[] Approval(CefLibraryRecoveryEvidence evidence, byte[] registration, string review)
    {
        byte[] bytes = new byte[CefLibraryRecoveryApproval.Size];
        "VEILREC1"u8.CopyTo(bytes);
        Check(evidence.Store.TryWriteBytes(bytes.AsSpan(8, 16)), "Store encoding failed.");
        SHA256.HashData(registration, bytes.AsSpan(24, 32));
        evidence.CopyFingerprint().CopyTo(bytes, 56);
        SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(review), bytes.AsSpan(88, 32));
        return bytes;
    }

    internal static byte[] Sign(ECDsa signer, byte[] approval) =>
        signer.SignData(CefLibrarySignedRecoveryReview.SigningMessage(approval), HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

    internal static void Run()
    {
        var store = Guid.NewGuid();
        var evidence = new CefLibraryRecoveryEvidence(store, CefLibraryRecoveryDisposition.ArmedAnchored,
            SHA256.HashData("synthetic reviewed evidence"u8));
        var changed = new CefLibraryRecoveryEvidence(store, CefLibraryRecoveryDisposition.ArmedAnchored,
            SHA256.HashData("different evidence"u8));
        byte[] registration = "fixture registration"u8.ToArray();
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] spki = signer.ExportSubjectPublicKeyInfo(), trusted = SHA256.HashData(spki);
        byte[] approval = Approval(evidence, registration, "review one");
        byte[] signature = Sign(signer, approval);
        string slot = CefLibraryRecoveryClaimRecord.Slot(evidence);
        Check(slot.Length == 97, "Unexpected evidence slot length.");
        foreach (string fault in new[] { "success", "signature", "wrong-domain", "wrong-key", "wrong-pin",
            "registration", "approval", "stale", "denied", "partial", "uncertain", "bad-read",
            "after-claim-change", "after-claim-revoke", "existing-empty", "extra-key-byte", "extra-signature-byte" })
        {
            var storage = new Storage { Fault = fault };
            byte[] signed = signature.ToArray(), publicKey = spki.ToArray(), pin = trusted.ToArray();
            byte[] approved = approval.ToArray(), registered = registration.ToArray();
            if (fault == "signature") signed[0] ^= 1;
            if (fault == "wrong-domain") signed = signer.SignData(approved, HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            if (fault == "wrong-key") { publicKey = other.ExportSubjectPublicKeyInfo(); signed = Sign(other, approved); }
            if (fault == "wrong-pin") pin[0] ^= 1;
            if (fault == "registration") registered[0] ^= 1;
            if (fault == "approval") approved[88] ^= 1;
            if (fault == "existing-empty") storage.Claims.Add(slot, []);
            if (fault == "extra-key-byte") publicKey = [.. publicKey, 0];
            if (fault == "extra-signature-byte") signed = [.. signed, 0];
            int observations = 0;
            CefLibraryRecoveryEvidence? Observe() => ++observations == 1 && fault == "stale" ||
                fault == "after-claim-change" && observations > 1 ? changed : evidence;
            bool Current() => fault != "denied" && !(fault == "after-claim-revoke" && storage.Creates != 0);
            var tx = new CefLibraryRecoveryClaimTransaction();
            var receipt = tx.Claim(approved, signed, publicKey, pin, registered, evidence, Observe, storage, Current);
            bool attempted = fault is "success" or "partial" or "uncertain" or "bad-read" or "after-claim-change" or "after-claim-revoke";
            var expected = fault == "success" ? CefLibraryRecoveryClaimResult.Claimed :
                attempted || fault == "existing-empty" ? CefLibraryRecoveryClaimResult.RecoveryRequired :
                CefLibraryRecoveryClaimResult.Refused;
            Check(receipt == expected && storage.Creates == (attempted ? 1 : 0), "Claim receipt mismatch: " + fault);
            Check(tx.Claim(approval, signature, spki, trusted, registration, evidence, () => evidence, storage, () => true) ==
                CefLibraryRecoveryClaimResult.Refused, "Claim transaction reused.");
            if (!attempted && fault != "existing-empty") continue;
            byte[] before = storage.Claims[slot].ToArray();
            // A different independent review and a new signature do not
            // create a new slot for the same exact evidence.
            byte[] renewed = Approval(evidence, registration, "review two");
            Check(new CefLibraryRecoveryClaimTransaction().Claim(renewed, Sign(other, renewed),
                other.ExportSubjectPublicKeyInfo(), SHA256.HashData(other.ExportSubjectPublicKeyInfo()), registration,
                evidence, () => evidence, storage, () => true) == CefLibraryRecoveryClaimResult.RecoveryRequired &&
                storage.Claims.Count == 1 && before.SequenceEqual(storage.Claims[slot]),
                "Re-signed approval bypassed consumed evidence slot.");
        }
        Console.WriteLine("PASS: pinned ECDSA recovery signature, one-shot evidence claim and replay refusal");
    }
}
