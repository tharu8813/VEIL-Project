// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using Veil.Shared;
using Veil.VolumeBroker;

internal static class CefMigrationRecoveryReconciliationTests
{
    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private static void Check(bool ok, string message)
    {
        if (!ok) throw new InvalidOperationException(message);
    }

    internal static void Run()
    {
        Guid store = Guid.NewGuid(), generation = Guid.NewGuid();
        var owner = new ClientIdentity(101, 1, "S-1-5-21-1-2-3-1001", @"C:\fixture\owner.exe", 123);
        var wire = CefMigrationWireRequest.Create(Guid.NewGuid(), store, 0, 0, new byte[92], [1, 2]);
        var approval = CefMigrationApproval.Create(Guid.NewGuid(), wire, owner, generation, DateTimeOffset.UtcNow.AddMinutes(-1));
        var migration = CefMigrationRecoveryEvidence.Create(CefMigrationRecoveryDisposition.BoundClaimed,
            approval.CopyRecord(), CefMigrationBoundClaim.Create(approval, wire).CopyRecord());
        CefMigrationMatchedRecoveryEvidence Evidence(byte seed) => CefMigrationMatchedRecoveryEvidence.Create(migration,
            CefLibraryRecoveryReviewExport.Create(new CefLibraryRecoveryEvidence(store,
                CefLibraryRecoveryDisposition.ArmedAnchored, Enumerable.Repeat(seed, 32).ToArray()), [1]));
        var matched = Evidence(7);
        var changed = Evidence(8);
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var outsider = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] key = signer.ExportSubjectPublicKeyInfo(), pin = SHA256.HashData(key);
        foreach (string mode in new[] { "valid", "expired-history", "bad-signature", "foreign-key", "foreign-domain",
            "wrong-pin", "rotated-pin", "missing-evidence", "changed-evidence", "late-change",
            "foreign-store", "revoked", "late-revoke", "observer-throw" })
        {
            var request = CefMigrationRecoveryReviewRequest.Create(matched, RandomNumberGenerator.GetBytes(32),
                DateTimeOffset.UtcNow.AddMinutes(mode == "expired-history" ? -1 : 1));
            byte[] decision = request.CreateDecision();
            byte[] signed = signer.SignData(mode == "foreign-domain" ? decision :
                CefMigrationSignedRecoveryDecision.SigningMessage(decision), HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            if (mode == "bad-signature") signed[0] ^= 1;
            var proof = CefMigrationRecoveryConsumedRecord.Create(request.CopyRecord(), decision, signed,
                mode == "foreign-key" ? outsider.ExportSubjectPublicKeyInfo() : key);
            int observations = 0, pins = 0;
            CefMigrationMatchedRecoveryEvidence? Observe()
            {
                observations++;
                if (mode == "observer-throw") throw new IOException("Fixture observer failure.");
                return mode == "missing-evidence" ? null :
                    mode == "changed-evidence" || (mode == "late-change" && observations > 1) ? changed : matched;
            }
            byte[] Pin()
            {
                pins++;
                return mode == "wrong-pin" || (mode == "rotated-pin" && pins > 1) ? new byte[32] : pin;
            }
            bool Current() => mode != "revoked" && (mode != "late-revoke" || observations < 2);
            bool result = CefMigrationRecoveryReconciliation.MatchesHistoricalSignature(proof,
                mode == "foreign-store" ? Guid.NewGuid() : store, Observe, Pin, Current);
            Check(result == (mode is "valid" or "expired-history"), "Historical reconciliation: " + mode);
            if (result) Check(observations == 2 && pins == 3, "Historical observations not repeated.");
            if (mode == "expired-history")
            {
                Check(!CefMigrationSignedRecoveryDecision.Verify(decision, signed, key, request.CopyChallenge(),
                    matched, () => matched, () => pin, () => true), "Historical signature became live approval.");
            }
        }
        Console.WriteLine("PASS: historical migration recovery reconciliation (14 scenarios; no live reauthorization)");

        var oldRequest = CefMigrationRecoveryReviewRequest.Create(matched, RandomNumberGenerator.GetBytes(32),
            DateTimeOffset.UtcNow.AddMinutes(-10));
        byte[] oldDecision = oldRequest.CreateDecision();
        byte[] oldSignature = signer.SignData(CefMigrationSignedRecoveryDecision.SigningMessage(oldDecision),
            HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        var original = CefMigrationRecoveryConsumedRecord.Create(oldRequest.CopyRecord(), oldDecision, oldSignature, key);
        var otherRequest = CefMigrationRecoveryReviewRequest.Create(matched, RandomNumberGenerator.GetBytes(32),
            DateTimeOffset.UtcNow.AddMinutes(-10));
        var other = CefMigrationRecoveryConsumedRecord.Create(otherRequest.CopyRecord(), otherRequest.CreateDecision(),
            signer.SignData(CefMigrationSignedRecoveryDecision.SigningMessage(otherRequest.CreateDecision()),
                HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation), key);
        foreach (string mode in new[] { "intent-valid", "intent-expired", "intent-bad-old", "intent-bad-new",
            "intent-old-domain", "intent-wrong-original", "intent-wrong-store", "intent-missing-evidence",
            "intent-late-evidence", "intent-rotated-pin", "intent-revoked", "intent-observer-throw" })
        {
            var proof = original;
            if (mode == "intent-bad-old")
            {
                byte[] corrupt = oldSignature.ToArray(); corrupt[0] ^= 1;
                proof = CefMigrationRecoveryConsumedRecord.Create(oldRequest.CopyRecord(), oldDecision, corrupt, key);
            }
            var clock = new Clock(DateTimeOffset.UtcNow.AddMinutes(mode == "intent-expired" ? -10 : 0));
            var session = CefMigrationRecoveryResumeSession.Begin(owner, generation, store, () => proof,
                () => pin, () => true, clock) ?? throw new InvalidOperationException("Fixture intent session missing.");
            byte[] signature = signer.SignData(mode == "intent-old-domain" ?
                CefMigrationSignedRecoveryDecision.SigningMessage(oldDecision) :
                CefMigrationRecoveryResumeSession.SigningMessage(session.CopyRequest()),
                HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            if (mode == "intent-bad-new") signature[0] ^= 1;
            var intent = CefMigrationRecoveryResumeIntent.Create(session.CopyReviewPackage(), signature, key);
            int observations = 0, pins = 0;
            CefMigrationMatchedRecoveryEvidence? ObserveIntent()
            {
                observations++;
                if (mode == "intent-observer-throw") throw new IOException("Fixture evidence unavailable.");
                return mode == "intent-missing-evidence" ? null :
                    mode == "intent-late-evidence" && observations > 2 ? changed : matched;
            }
            byte[] PinIntent() => mode == "intent-rotated-pin" && ++pins > 5 ? new byte[32] : pin;
            bool CurrentIntent() => mode != "intent-revoked" || observations < 3;
            bool result = CefMigrationRecoveryReconciliation.MatchesHistoricalIntent(intent,
                mode == "intent-wrong-original" ? other : proof,
                mode == "intent-wrong-store" ? Guid.NewGuid() : store, ObserveIntent, PinIntent, CurrentIntent);
            Check(result == (mode is "intent-valid" or "intent-expired"), "Historical intent: " + mode);
            if (result) Check(observations == 4, "Historical intent evidence not repeated.");
            if (mode == "intent-expired")
                Check(!intent.Review.Fresh(DateTimeOffset.UtcNow), "Expired intent became fresh.");
        }
        Console.WriteLine("PASS: historical resumption intent reconciliation (12 scenarios; diagnostic only)");

    }
}
