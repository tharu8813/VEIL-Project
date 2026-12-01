// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using Veil.Shared;
using Veil.VolumeBroker;

internal static class CefMigrationRecoveryResumeSessionTests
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
        CefMigrationRecoveryConsumedRecord Proof()
        {
            var request = CefMigrationRecoveryReviewRequest.Create(matched, RandomNumberGenerator.GetBytes(32), now.AddMinutes(-1));
            byte[] decision = request.CreateDecision();
            byte[] signature = signer.SignData(CefMigrationSignedRecoveryDecision.SigningMessage(decision),
                HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            return CefMigrationRecoveryConsumedRecord.Create(request.CopyRecord(), decision, signature, key);
        }
        var prior = Proof();
        var changed = Proof();
        CefMigrationRecoveryConsumedRecord? Verified(CefMigrationRecoveryConsumedRecord proof) =>
            CefMigrationRecoveryReconciliation.MatchesHistoricalSignature(proof, store, () => matched, () => pin, () => true)
                ? proof : null;
        Check(Verified(prior) is not null, "Historical fixture must match.");
        foreach (string mode in new[] { "valid", "foreign-owner", "foreign-generation", "foreign-request",
            "old-signature", "old-domain", "bad-signature", "wrong-key", "expired", "revoked",
            "changed-proof", "late-change", "missing-proof", "pin-rotation", "observer-throw", "late-revoke", "short-request" })
        {
            var clock = new Clock(now);
            var session = CefMigrationRecoveryResumeSession.Begin(owner, generation, store,
                () => Verified(prior), () => pin, () => true, clock)
                ?? throw new InvalidOperationException("Resume session unavailable.");
            byte[] request = session.CopyRequest();
            byte[] copy = session.CopyRequest();
            copy[40] ^= 1;
            Check(!copy.SequenceEqual(session.CopyRequest()), "Request snapshot not isolated.");
            if (mode == "foreign-request")
            {
                var other = CefMigrationRecoveryResumeSession.Begin(owner, generation, store,
                    () => Verified(prior), () => pin, () => true, clock)
                    ?? throw new InvalidOperationException("Second resume session unavailable.");
                request = other.CopyRequest();
            }
            byte[] signature = mode == "old-signature" ? prior.CopySignature() :
                signer.SignData(mode == "old-domain" ? CefMigrationSignedRecoveryDecision.SigningMessage(prior.CopyDecision()) :
                    CefMigrationRecoveryResumeSession.SigningMessage(request), HashAlgorithmName.SHA256,
                    DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            if (mode == "bad-signature") signature[0] ^= 1;
            if (mode == "expired") clock.Now = now.AddMinutes(2);
            int reads = 0, pins = 0;
            CefMigrationRecoveryConsumedRecord? Observe()
            {
                reads++;
                if (mode == "observer-throw") throw new IOException("Fixture observer unavailable.");
                return mode == "missing-proof" ? null :
                    Verified(mode == "changed-proof" || (mode == "late-change" && reads > 1) ? changed : prior);
            }
            byte[] Pin() => mode == "pin-rotation" && ++pins > 1 ? new byte[32] : pin;
            bool Current() => mode != "revoked" && (mode != "late-revoke" || reads < 2);
            bool result = session.VerifyOnce(mode == "foreign-owner" ? owner with { ProcessId = 102 } : owner,
                mode == "foreign-generation" ? Guid.NewGuid() : generation,
                mode == "short-request" ? request[..^1] : request, signature,
                mode == "wrong-key" ? outsider.ExportSubjectPublicKeyInfo() : key, Observe, Pin, Current);
            Check(result == (mode == "valid"), "Recovery resumption: " + mode);
            if (result) Check(reads == 2, "Resumption did not reobserve exact proof.");
            Check(!session.VerifyOnce(owner, generation, session.CopyRequest(), signature, key,
                () => Verified(prior), () => pin, () => true), "Resumption replay: " + mode);
        }
        foreach (string mode in new[] { "missing", "changed", "wrong-store", "empty-generation", "revoked", "pin-rotation" })
        {
            int reads = 0, pins = 0;
            var session = CefMigrationRecoveryResumeSession.Begin(owner,
                mode == "empty-generation" ? Guid.Empty : generation, mode == "wrong-store" ? Guid.NewGuid() : store,
                () => mode == "missing" ? null : Verified(mode == "changed" && ++reads > 1 ? changed : prior),
                () => mode == "pin-rotation" && ++pins > 1 ? new byte[32] : pin, () => mode != "revoked");
            Check(session is null, "Unsafe resumption challenge issued: " + mode);
        }
        Console.WriteLine("PASS: separate one-use recovery resumption authorization (17 verification, 6 admission scenarios)");
    }
}
