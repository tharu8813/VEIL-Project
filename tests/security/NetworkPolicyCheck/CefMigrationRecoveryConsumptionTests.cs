// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using Veil.Shared;
using Veil.VolumeBroker;

internal static class CefMigrationRecoveryConsumptionTests
{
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
        var library = CefLibraryRecoveryReviewExport.Create(new CefLibraryRecoveryEvidence(store,
            CefLibraryRecoveryDisposition.ArmedAnchored, Enumerable.Repeat((byte)7, 32).ToArray()), [1]);
        var matched = CefMigrationMatchedRecoveryEvidence.Create(migration, library);
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] key = signer.ExportSubjectPublicKeyInfo(), pin = SHA256.HashData(key);
        var refused = CefMigrationRecoveryConsumptionResult.Refused;
        var consumed = CefMigrationRecoveryConsumptionResult.Consumed;
        var uncertain = CefMigrationRecoveryConsumptionResult.ConsumptionUncertain;
        foreach (string mode in new[] { "valid", "invalid-signature", "foreign-decision", "short-proof",
            "verify-throw", "fresh-before", "fresh-after", "write-refused", "write-uncertain", "write-throw", "mutated-input" })
        {
            var session = CefMigrationRecoveryReviewSession.Begin(owner, generation, store,
                () => matched, () => pin, () => true)
                ?? throw new InvalidOperationException("Recovery session unavailable.");
            byte[] package = session.CopyReviewRequest();
            byte[] exact = CefMigrationRecoveryReviewRequest.Parse(package).CreateDecision();
            byte[] decision = exact.ToArray();
            if (mode == "foreign-decision") decision[56] ^= 1;
            byte[] signature = signer.SignData(CefMigrationSignedRecoveryDecision.SigningMessage(decision),
                HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            if (mode == "invalid-signature") signature[0] ^= 1;
            if (mode == "short-proof") signature = signature[..^1];
            int verifies = 0, writes = 0;
            bool Verify(CefMigrationRecoveryConsumedRecord proof)
            {
                verifies++;
                if (mode == "verify-throw") throw new IOException("Synthetic verification failure.");
                bool accepted = session.VerifyOnce(owner, generation, proof.CopyDecision(), proof.CopySignature(),
                    proof.CopyPublicKey(), () => matched, verify => verify(() => pin), () => true);
                if (mode == "mutated-input") { package.AsSpan().Clear(); decision.AsSpan().Clear(); signature.AsSpan().Clear(); }
                return accepted;
            }
            bool Fresh(CefMigrationRecoveryConsumedRecord proof) =>
                proof.CopyDecision().SequenceEqual(exact) && mode != "fresh-before" &&
                (mode != "fresh-after" || writes == 0);
            CefMigrationRecoveryConsumptionResult Write(CefMigrationRecoveryConsumedRecord proof, Func<bool> current)
            {
                Check(current(), "Unverified write boundary.");
                writes++;
                Check(CefMigrationRecoveryConsumedRecord.Parse(proof.CopyRecord()).CopyDecision().SequenceEqual(exact),
                    "Consumption record altered.");
                if (mode == "write-throw") throw new IOException("Synthetic partial write.");
                return mode == "write-refused" ? refused : mode == "write-uncertain" ? uncertain : consumed;
            }
            var operation = new CefMigrationRecoveryConsumption();
            var result = operation.Run(package, decision, signature, key, Verify, Fresh, Write);
            var expected = mode switch
            {
                "valid" or "mutated-input" => consumed,
                "fresh-after" or "write-uncertain" or "write-throw" => uncertain,
                _ => refused
            };
            Check(result == expected, "Recovery consumption: " + mode);
            Check(writes == (mode is "valid" or "mutated-input" or "fresh-after" or "write-uncertain" or "write-refused" or "write-throw" ? 1 : 0),
                "Unexpected durable writer: " + mode);
            int before = verifies;
            Check(operation.Run(package, decision, signature, key, Verify, Fresh, Write) == refused && verifies == before,
                "Consumption replay: " + mode);
        }
        Console.WriteLine("PASS: one-use recovery consumption and uncertain boundary (11 scenarios)");
    }
}
