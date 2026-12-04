// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using Veil.Shared;
using Veil.VolumeBroker;

internal static class CefMigrationRecoveryReviewSignerTests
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
        using var wrongCurve = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        byte[] key = signer.ExportSubjectPublicKeyInfo(), pin = SHA256.HashData(key);
        var now = DateTimeOffset.UnixEpoch.AddDays(20000);

        foreach (string mode in new[] { "valid", "rejected", "review-error", "revoked-before", "revoked-during",
            "cancel-during", "expiry-during", "expired", "overlong", "wrong-pin", "pin-changed",
            "wrong-key", "wrong-curve", "truncated", "foreign-domain", "generic-evidence", "zero-challenge",
            "mutated-input", "mutated-review-copy" })
        {
            var clock = new Clock(now);
            var session = CefMigrationRecoveryReviewSession.Begin(owner, generation, store,
                () => matched, () => pin, () => true, clock)
                ?? throw new InvalidOperationException("Review session unavailable.");
            byte[] package = mode is "expired" or "overlong"
                ? CefMigrationRecoveryReviewRequest.Create(matched, session.CopyChallenge(),
                    mode == "expired" ? now : now.AddMinutes(3)).CopyRecord()
                : session.CopyReviewRequest();
            if (mode == "foreign-domain") package[0] ^= 1;
            if (mode == "generic-evidence")
                CefMigrationJointRecoveryEvidence.Create(migration, library).CopyRecord().CopyTo(package, 8);
            if (mode == "zero-challenge")
                package.AsSpan(8 + CefMigrationMatchedRecoveryEvidence.Size, 32).Clear();
            if (mode == "truncated") package = package[..^1];

            using var cancellation = new CancellationTokenSource();
            bool live = mode != "revoked-before";
            int confirmations = 0;
            byte[] Pin() => mode == "wrong-pin" || (mode == "pin-changed" && confirmations != 0) ? new byte[32] : pin;
            bool Confirm(CefMigrationRecoveryReviewRequest review)
            {
                confirmations++;
                Check(review.Store == store && review.Evidence.CopyRecord().SequenceEqual(matched.CopyRecord()) &&
                    review.CopyChallenge().SequenceEqual(session.CopyChallenge()), "Incorrect review material.");
                if (mode == "review-error") throw new InvalidOperationException("Review unavailable.");
                if (mode == "revoked-during") live = false;
                if (mode == "cancel-during") cancellation.Cancel();
                if (mode == "expiry-during") clock.Now = review.Expires;
                if (mode == "mutated-input") package.AsSpan().Clear();
                if (mode == "mutated-review-copy") review.CopyRecord().AsSpan().Clear();
                return mode != "rejected";
            }
            var reviewSigner = new CefMigrationRecoveryReviewSigner();
            var signed = reviewSigner.Sign(package, mode == "wrong-key" ? outsider : mode == "wrong-curve" ? wrongCurve : signer,
                Pin, () => live, Confirm, cancellation.Token, clock);
            bool success = mode is "valid" or "mutated-input" or "mutated-review-copy";
            Check((signed is not null) == success, "Recovery signing: " + mode);
            Check(confirmations == (mode is "valid" or "rejected" or "review-error" or "revoked-during" or
                "cancel-during" or "expiry-during" or "pin-changed" or "mutated-input" or "mutated-review-copy" ? 1 : 0),
                "Unexpected confirmation: " + mode);
            if (signed is not null)
            {
                Check(session.VerifyOnce(owner, generation, signed.Decision, signed.Signature, signed.PublicKey,
                    () => matched, verify => verify(() => pin), () => true), "Signer/verifier round trip failed.");
            }
            Check(reviewSigner.Sign(session.CopyReviewRequest(), signer, () => pin, () => true,
                _ => true, default, clock) is null, "Recovery signer replay: " + mode);
        }
        Console.WriteLine("PASS: explicit one-use migration recovery signing and verifier round trip (19 scenarios)");
    }
}
