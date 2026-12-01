// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using Veil.Shared;
using Veil.VolumeBroker;

internal static class CefMigrationRecoveryReviewSessionTests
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
        var request = CefMigrationWireRequest.Create(Guid.NewGuid(), store, 0, 0, new byte[92], [1, 2]);
        var approval = CefMigrationApproval.Create(Guid.NewGuid(), request, owner, generation, DateTimeOffset.UtcNow.AddMinutes(-1));
        var migration = CefMigrationRecoveryEvidence.Create(CefMigrationRecoveryDisposition.BoundClaimed,
            approval.CopyRecord(), CefMigrationBoundClaim.Create(approval, request).CopyRecord());
        CefMigrationMatchedRecoveryEvidence Evidence(byte seed) => CefMigrationMatchedRecoveryEvidence.Create(migration,
            CefLibraryRecoveryReviewExport.Create(new CefLibraryRecoveryEvidence(store,
                CefLibraryRecoveryDisposition.ArmedAnchored, Enumerable.Repeat(seed, 32).ToArray()), [1]));
        var matched = Evidence(7);
        var changed = Evidence(8);
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var outsider = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] key = signer.ExportSubjectPublicKeyInfo(), pin = SHA256.HashData(key);
        var now = DateTimeOffset.UnixEpoch.AddDays(20000);

        foreach (string mode in new[] { "valid", "wrong-owner", "wrong-generation", "changed-evidence",
            "missing-evidence", "pin-changed", "wrong-key", "foreign-challenge", "overlong", "expired",
            "revoked", "trust-error", "trust-no-callback", "trust-double-callback", "late-revoke", "invalid-input" })
        {
            var clock = new Clock(now);
            var session = CefMigrationRecoveryReviewSession.Begin(owner, generation, store,
                () => matched, () => pin, () => true, clock)
                ?? throw new InvalidOperationException("Begin failed");
            byte[] challenge = session.CopyChallenge();
            byte[] decision = CefMigrationSignedRecoveryDecision.Create(matched,
                mode == "foreign-challenge" ? RandomNumberGenerator.GetBytes(32) : challenge,
                mode == "overlong" ? session.Expires.AddTicks(1) : now.AddMinutes(1));
            byte[] signature = signer.SignData(CefMigrationSignedRecoveryDecision.SigningMessage(decision),
                HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            bool live = mode != "revoked";
            if (mode == "expired") clock.Now = session.Expires;
            bool WithTrust(Func<Func<byte[]>, bool> verify)
            {
                if (mode == "trust-error") throw new InvalidOperationException("Unavailable trust.");
                if (mode == "trust-no-callback") return true;
                bool valid = verify(() => mode == "pin-changed" ? new byte[32] : pin);
                if (mode == "trust-double-callback") _ = verify(() => pin);
                if (mode == "late-revoke") live = false;
                return valid;
            }
            bool result = session.VerifyOnce(mode == "wrong-owner" ? owner with { ProcessId = 102 } : owner,
                mode == "wrong-generation" ? Guid.NewGuid() : generation,
                mode == "invalid-input" ? decision[..^1] : decision, signature,
                mode == "wrong-key" ? outsider.ExportSubjectPublicKeyInfo() : key,
                () => mode == "missing-evidence" ? null : mode == "changed-evidence" ? changed : matched,
                WithTrust, () => live);
            Check(result == (mode == "valid"), "Recovery verification: " + mode);
            Check(!session.VerifyOnce(owner, generation, decision, signature, key, () => matched,
                verify => verify(() => pin), () => true), "Session replay: " + mode);
        }

        foreach (string mode in new[] { "missing", "changed", "wrong-store", "wrong-generation", "revoked", "pin-rotation" })
        {
            int reads = 0, pins = 0;
            var session = CefMigrationRecoveryReviewSession.Begin(owner,
                mode == "wrong-generation" ? Guid.Empty : generation,
                mode == "wrong-store" ? Guid.NewGuid() : store,
                () => mode == "missing" ? null : mode == "changed" && ++reads == 2 ? changed : matched,
                () => mode == "pin-rotation" && ++pins > 1 ? new byte[32] : pin,
                () => mode != "revoked");
            Check(session is null, "Unsafe challenge issued: " + mode);
        }
        var first = CefMigrationRecoveryReviewSession.Begin(owner, generation, store, () => matched, () => pin, () => true)
            ?? throw new InvalidOperationException("First challenge unavailable.");
        var second = CefMigrationRecoveryReviewSession.Begin(owner, generation, store, () => matched, () => pin, () => true)
            ?? throw new InvalidOperationException("Second challenge unavailable.");
        byte[] original = first.CopyChallenge(), copy = first.CopyChallenge();
        copy[0] ^= 1;
        Check(first.CopyChallenge().SequenceEqual(original) && !original.SequenceEqual(second.CopyChallenge()), "Challenge custody");
        Console.WriteLine("PASS: one-use migration recovery review session (16 verification, 6 admission scenarios)");
    }
}
