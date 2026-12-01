// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using Veil.Shared;
using Veil.VolumeBroker;

internal static class CefMigrationRecoveryResumeSignerTests
{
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
        Guid store = Guid.NewGuid(), generation = Guid.NewGuid();
        var owner = new ClientIdentity(101, 1, "S-1-5-21-1-2-3-1001", @"C:\fixture\owner.exe", 123);
        var wire = CefMigrationWireRequest.Create(Guid.NewGuid(), store, 0, 0, new byte[92], [1, 2]);
        var approval = CefMigrationApproval.Create(Guid.NewGuid(), wire, owner, generation, DateTimeOffset.UtcNow.AddMinutes(-1));
        var migration = CefMigrationRecoveryEvidence.Create(CefMigrationRecoveryDisposition.BoundClaimed,
            approval.CopyRecord(), CefMigrationBoundClaim.Create(approval, wire).CopyRecord());
        var library = CefLibraryRecoveryReviewExport.Create(new CefLibraryRecoveryEvidence(store,
            CefLibraryRecoveryDisposition.ArmedAnchored, Enumerable.Repeat((byte)7, 32).ToArray()), [1]);
        var matched = CefMigrationMatchedRecoveryEvidence.Create(migration, library);
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var outsider = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] key = signer.ExportSubjectPublicKeyInfo(), pin = SHA256.HashData(key);
        var now = DateTimeOffset.UnixEpoch.AddDays(20000);

        CefMigrationRecoveryConsumedRecord Proof(bool badSignature = false, bool foreignKey = false)
        {
            var request = CefMigrationRecoveryReviewRequest.Create(matched, RandomNumberGenerator.GetBytes(32), now.AddMinutes(-1));
            byte[] decision = request.CreateDecision();
            byte[] signed = signer.SignData(CefMigrationSignedRecoveryDecision.SigningMessage(decision),
                HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            if (badSignature) signed[0] ^= 1;
            return CefMigrationRecoveryConsumedRecord.Create(request.CopyRecord(), decision, signed,
                foreignKey ? outsider.ExportSubjectPublicKeyInfo() : key);
        }

        var prior = Proof();
        var different = Proof();
        foreach (string mode in new[] { "valid", "reject", "wrong-store", "wrong-generation", "wrong-pin", "wrong-key",
            "old-bad-signature", "old-foreign-key", "wrong-proof", "wrong-domain", "zero-challenge", "short-package",
            "expired", "revoked", "late-revoke", "cancel-during", "expiry-during", "pin-rotation", "review-throw",
            "mutated-input", "mutated-review-copy" })
        {
            var clock = new Clock(now);
            var proof = mode == "old-bad-signature" ? Proof(badSignature: true) :
                mode == "old-foreign-key" ? Proof(foreignKey: true) : prior;
            // Deliberately allow synthetic bad historical material through the
            // fixture observation seam; the independent signer must refuse it.
            var session = CefMigrationRecoveryResumeSession.Begin(owner, generation, store,
                () => proof, () => pin, () => true, clock)
                ?? throw new InvalidOperationException("Resumption session unavailable.");
            byte[] package = session.CopyReviewPackage();
            if (mode == "wrong-proof") different.CopyRecord().CopyTo(package, 8 + CefMigrationRecoveryResumeSession.Size);
            if (mode == "wrong-domain") package[8] ^= 1;
            if (mode == "zero-challenge") package.AsSpan(80, 32).Clear();
            if (mode == "short-package") package = package[..^1];
            if (mode == "expired") clock.Now = now.AddMinutes(2);
            bool live = mode != "revoked";
            using var cancellation = new CancellationTokenSource();
            int confirmations = 0;
            byte[] Pin() => mode == "wrong-pin" || (mode == "pin-rotation" && confirmations > 0) ? new byte[32] : pin;
            bool Approve(CefMigrationRecoveryResumeReview review)
            {
                confirmations++;
                Check(review.Store == store && review.Generation == generation &&
                    review.Proof.CopyRecord().SequenceEqual(prior.CopyRecord()) &&
                    review.CopyRequest().SequenceEqual(session.CopyRequest()), "Review content mismatch.");
                if (mode == "review-throw") throw new IOException("Fixture approval failure.");
                if (mode == "late-revoke") live = false;
                if (mode == "cancel-during") cancellation.Cancel();
                if (mode == "expiry-during") clock.Now = review.Expires;
                if (mode == "mutated-input") package.AsSpan().Clear();
                if (mode == "mutated-review-copy") review.CopyRecord().AsSpan().Clear();
                return mode != "reject";
            }
            var operation = new CefMigrationRecoveryResumeSigner();
            var result = operation.Sign(package, mode == "wrong-store" ? Guid.NewGuid() : store,
                mode == "wrong-generation" ? Guid.NewGuid() : generation,
                mode == "wrong-key" ? outsider : signer, Pin, () => live, Approve, cancellation.Token, clock);
            bool expected = mode is "valid" or "mutated-input" or "mutated-review-copy";
            Check((result is not null) == expected, "Resumption signing: " + mode);
            Check(confirmations == (mode is "valid" or "reject" or "late-revoke" or "cancel-during" or
                "expiry-during" or "pin-rotation" or "review-throw" or "mutated-input" or "mutated-review-copy" ? 1 : 0),
                "Unexpected resumption confirmation: " + mode);
            if (result is not null)
                Check(session.VerifyOnce(owner, generation, result.Request, result.Signature, result.PublicKey,
                    () => prior, () => pin, () => true), "Resumption signer/verifier round trip failed.");
            Check(operation.Sign(session.CopyReviewPackage(), store, generation, signer, () => pin, () => true,
                _ => true, default, clock) is null, "Resumption signer replay: " + mode);
        }
        Console.WriteLine("PASS: explicit resumption signer and verifier round trip (21 scenarios)");
        foreach (string mode in new[] { "persist-valid", "bad-signature", "wrong-request", "writer-refused",
            "writer-uncertain", "writer-throws", "authority-loss", "proof-change", "pin-change", "expiry-after",
            "mutated-copy" })
        {
            var clock = new Clock(now);
            bool live = true, changed = false, rotated = false;
            var session = CefMigrationRecoveryResumeSession.Begin(owner, generation, store,
                () => prior, () => pin, () => true, clock)
                ?? throw new InvalidOperationException("Intent session unavailable.");
            var signed = new CefMigrationRecoveryResumeSigner().Sign(session.CopyReviewPackage(), store,
                generation, signer, () => pin, () => true, _ => true, default, clock)
                ?? throw new InvalidOperationException("Intent signature unavailable.");
            if (mode == "bad-signature") signed.Signature[0] ^= 1;
            if (mode == "wrong-request") signed.Request[72] ^= 1;
            int writes = 0;
            Func<bool>? retained = null;
            CefMigrationRecoveryConsumptionResult Write(CefMigrationRecoveryResumeIntent intent, Func<bool> guard)
            {
                writes++;
                retained = guard;
                Check(guard(), "Intent guard unavailable.");
                var copy = CefMigrationRecoveryResumeIntent.Parse(intent.CopyRecord());
                Check(copy.Review.CopyRecord().SequenceEqual(session.CopyReviewPackage()) &&
                    copy.CopySignature().SequenceEqual(signed.Signature) &&
                    copy.CopyPublicKey().SequenceEqual(key), "Intent exact proof mismatch.");
                if (mode == "mutated-copy")
                {
                    intent.CopyRecord().AsSpan().Clear();
                    Check(intent.CopyRecord().SequenceEqual(copy.CopyRecord()), "Intent copy was mutable.");
                }
                if (mode == "writer-refused") return CefMigrationRecoveryConsumptionResult.Refused;
                if (mode == "writer-uncertain") return CefMigrationRecoveryConsumptionResult.ConsumptionUncertain;
                if (mode == "writer-throws") throw new IOException("Ambiguous fixture write.");
                if (mode == "authority-loss") live = false;
                if (mode == "proof-change") changed = true;
                if (mode == "pin-change") rotated = true;
                if (mode == "expiry-after") clock.Now = now.AddMinutes(2);
                return CefMigrationRecoveryConsumptionResult.Consumed;
            }
            var expected = mode is "persist-valid" or "mutated-copy" ? CefMigrationRecoveryConsumptionResult.Consumed :
                mode is "bad-signature" or "wrong-request" or "writer-refused" ? CefMigrationRecoveryConsumptionResult.Refused :
                CefMigrationRecoveryConsumptionResult.ConsumptionUncertain;
            var result = session.RecordOnce(owner, generation, signed.Request, signed.Signature, signed.PublicKey,
                () => changed ? different : prior, () => rotated ? new byte[32] : pin, () => live, Write);
            Check(result == expected, "Intent receipt: " + mode);
            Check(writes == (mode is "bad-signature" or "wrong-request" ? 0 : 1), "Intent writer count: " + mode);
            Check(retained is null || !retained(), "Intent guard escaped its lifetime.");
            Check(session.RecordOnce(owner, generation, signed.Request, signed.Signature, signed.PublicKey,
                () => prior, () => pin, () => true, Write) == CefMigrationRecoveryConsumptionResult.Refused,
                "Intent replay: " + mode);
        }
        Console.WriteLine("PASS: guarded resumption intent persistence (11 scenarios)");

    }
}
