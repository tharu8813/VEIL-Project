// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using Veil.Desktop;
using Veil.Shared;
using Veil.VolumeBroker;

internal static class CefMigrationSignedReviewTests
{
    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    internal static void Run()
    {
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var foreignSigner = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] key = signer.ExportSubjectPublicKeyInfo(), pin = SHA256.HashData(key);
        var owner = new ClientIdentity(101, 1, "S-1-5-21-1-2-3-1001", @"C:\fixture\Veil.Desktop.exe", 123456);
        var generation = Guid.NewGuid();
        var store = Guid.NewGuid();
        var anchor = CefLibraryAnchorState.CreateGenesis(store, "signed-migration-fixture"u8.ToArray());
        var baseline = CefMigrationBaseline.FromAuthenticated(store, anchor.CopyRecord(), null);
        var entry = new PageEntry("reviewed", "https://example.invalid/", DateTimeOffset.UnixEpoch);
        var source = new CefLibraryProjection(new[] { entry }, [], []);
        byte[] candidate = CefLibraryMigrationPayload.Encode(new(1, source), CefMigrationUrlPolicy.Allowed);
        var request = CefMigrationWireRequest.Create(Guid.NewGuid(), store, 0, 0, anchor.CopyRecord(), candidate);
        foreach (string mode in new[] { "valid", "new-nonce", "wrong-key", "wrong-signature", "wrong-domain",
            "expired", "overlong", "wrong-owner", "wrong-generation", "wrong-candidate", "wrong-store",
            "trust-changed", "source-changed", "revoked", "cancelled", "mutated-input" })
        {
            using var cancellation = new CancellationTokenSource();
            var reviewedRequest = mode == "wrong-candidate"
                ? CefMigrationWireRequest.Create(Guid.NewGuid(), store, 0, 0, anchor.CopyRecord(), "other"u8)
                : mode == "wrong-store"
                    ? CefMigrationWireRequest.Create(Guid.NewGuid(), Guid.NewGuid(), 0, 0, anchor.CopyRecord(), candidate)
                    : request;
            var approval = CefMigrationApproval.Create(Guid.NewGuid(), reviewedRequest,
                mode == "wrong-owner" ? owner with { ProcessId = 102 } : owner,
                mode == "wrong-generation" ? Guid.NewGuid() : generation,
                DateTimeOffset.UtcNow.AddMinutes(mode == "expired" ? -1 : mode == "overlong" ? 3 : 1));
            byte[] record = approval.CopyRecord();
            byte[] message = mode == "wrong-domain" ? record : CefMigrationSignedReview.SigningMessage(record);
            byte[] signature = (mode == "wrong-signature" ? foreignSigner : signer).SignData(message,
                HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            byte[] presentedKey = mode == "wrong-key" ? foreignSigner.ExportSubjectPublicKeyInfo() : key.ToArray();
            int reads = 0;
            byte[] ObservePin() => mode == "trust-changed" && ++reads >= 3 ? new byte[32] : pin.ToArray();
            var signed = new CefMigrationSignedReview(record, signature, presentedKey, ObservePin);
            if (mode == "mutated-input") { record[24] ^= 1; signature[0] ^= 1; presentedKey[0] ^= 1; }
            int sourceReads = 0;
            CefLibraryProjection ObserveSource() => mode == "source-changed" && ++sourceReads >= 3
                ? source with { Bookmarks = new[] { entry with { Title = "changed" } } } : source;
            if (mode == "cancelled") cancellation.Cancel();
            var issuer = new CefMigrationApprovalIssuer(owner, generation, () => mode != "revoked",
                () => baseline, ObserveSource);
            var actualRequest = mode == "new-nonce" ? CefMigrationWireRequest.Create(Guid.NewGuid(), store, 0, 0,
                anchor.CopyRecord(), candidate) : request;
            var issued = issuer.IssueSigned(actualRequest, candidate, signed, cancellation.Token);
            bool success = mode is "valid" or "new-nonce" or "mutated-input";
            Check((issued is not null) == success, "Signed migration review: " + mode);
            if (issued is not null)
                Check(issued.CopyRecord().SequenceEqual(approval.CopyRecord()), "Signed approval ID or record replaced.");
            Check(issuer.IssueSigned(actualRequest, candidate, signed) is null, "Signed issuer reused.");
        }
        CryptographicOperations.ZeroMemory(candidate);
        Console.WriteLine("PASS: independent migration signature and exact issued record (16 scenarios)");
    }
}
