// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using Veil.Shared;
using Veil.VolumeBroker;

internal static class CefMigrationSignedRecoveryDecisionTests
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
        Guid store = Guid.NewGuid();
        var owner = new ClientIdentity(101, 1, "S-1-5-21-1-2-3-1001", @"C:\fixture\owner.exe", 123);
        var request = CefMigrationWireRequest.Create(Guid.NewGuid(), store, 0, 0, new byte[92], [1, 2]);
        var approval = CefMigrationApproval.Create(Guid.NewGuid(), request, owner, Guid.NewGuid(), DateTimeOffset.UtcNow.AddMinutes(-1));
        var migration = CefMigrationRecoveryEvidence.Create(CefMigrationRecoveryDisposition.BoundClaimed,
            approval.CopyRecord(), CefMigrationBoundClaim.Create(approval, request).CopyRecord());
        var legacy = CefMigrationRecoveryEvidence.Create(CefMigrationRecoveryDisposition.Claimed,
            approval.CopyRecord(), approval.ClaimRecord());
        CefLibraryRecoveryReviewExport Library(byte seed, CefLibraryRecoveryDisposition disposition = CefLibraryRecoveryDisposition.ArmedAnchored) =>
            CefLibraryRecoveryReviewExport.Create(new CefLibraryRecoveryEvidence(store, disposition, Enumerable.Repeat(seed, 32).ToArray()), [1]);
        var library = Library(7);
        var matched = CefMigrationMatchedRecoveryEvidence.Create(migration, library);
        var changed = CefMigrationMatchedRecoveryEvidence.Create(migration, Library(8));
        foreach (Action reject in new Action[] {
            () => CefMigrationMatchedRecoveryEvidence.Parse(CefMigrationJointRecoveryEvidence.Create(migration, library).CopyRecord()),
            () => CefMigrationMatchedRecoveryEvidence.Create(legacy, library),
            () => CefMigrationMatchedRecoveryEvidence.Create(migration, Library(7, CefLibraryRecoveryDisposition.ArmedPublished)),
            () => CefMigrationJointRecoveryEvidence.Parse(matched.CopyRecord()) })
        {
            bool denied = false;
            try { reject(); } catch (InvalidDataException) { denied = true; }
            Check(denied, "Unmatched evidence accepted in matched domain.");
        }
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var outsider = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] key = signer.ExportSubjectPublicKeyInfo(), pin = SHA256.HashData(key);
        byte[] challenge = RandomNumberGenerator.GetBytes(32);
        var now = DateTimeOffset.UnixEpoch.AddDays(20000);
        foreach (string mode in new[] { "valid", "expired", "overlong", "foreign-challenge", "zero-challenge",
            "wrong-pin", "wrong-key", "bad-signature", "foreign-domain", "changed-review", "changed-fresh",
            "missing-fresh", "revoked", "pin-rotation", "late-expiry", "truncated", "foreign-store" })
        {
            var clock = new Clock(now);
            byte[] decision = CefMigrationSignedRecoveryDecision.Create(matched, challenge,
                mode == "expired" ? now : now.AddMinutes(mode == "overlong" ? 3 : 1));
            if (mode == "foreign-store") Guid.NewGuid().TryWriteBytes(decision.AsSpan(8, 16));
            byte[] signature = signer.SignData(CefMigrationSignedRecoveryDecision.SigningMessage(decision),
                HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            if (mode == "bad-signature") signature[0] ^= 1;
            if (mode == "foreign-domain")
                signature = signer.SignData(decision, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            int observations = 0, pins = 0;
            CefMigrationMatchedRecoveryEvidence? Observe()
            {
                observations++;
                if (mode == "late-expiry" && observations == 2) clock.Now = now.AddMinutes(1);
                return mode == "missing-fresh" ? null : mode == "changed-fresh" && observations == 2 ? changed : matched;
            }
            byte[] Pin()
            {
                pins++;
                return mode == "wrong-pin" || (mode == "pin-rotation" && pins > 2) ? new byte[32] : pin;
            }
            bool valid = CefMigrationSignedRecoveryDecision.Verify(mode == "truncated" ? decision[..^1] : decision,
                signature, mode == "wrong-key" ? outsider.ExportSubjectPublicKeyInfo() : key,
                mode == "foreign-challenge" ? RandomNumberGenerator.GetBytes(32) : mode == "zero-challenge" ? new byte[32] : challenge,
                mode == "changed-review" ? changed : matched, Observe, Pin,
                () => mode != "revoked" || observations == 0, clock);
            Check(valid == (mode == "valid"), "Signed migration recovery decision: " + mode);
            if (valid) Check(observations == 2 && pins >= 3, "Review did not reobserve evidence and trust.");
        }
        Console.WriteLine("PASS: distinct matched recovery domain and signed decision (17 scenarios, 4 domain refusals)");
    }
}
