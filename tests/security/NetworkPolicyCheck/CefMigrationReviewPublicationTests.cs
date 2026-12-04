// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using Veil.Desktop;
using Veil.Shared;
using Veil.VolumeBroker;

internal static class CefMigrationReviewPublicationTests
{
    private static void Check(bool ok, string message)
    {
        if (!ok) throw new InvalidOperationException(message);
    }

    internal static void Run()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] pin = SHA256.HashData(key.ExportSubjectPublicKeyInfo());
        var owner = new ClientIdentity(101, 1, "S-1-5-21-1-2-3-1001", @"C:\fixture\Veil.Desktop.exe", 123456);
        Guid generation = Guid.NewGuid(), store = Guid.NewGuid();
        var anchor = CefLibraryAnchorState.CreateGenesis(store, "review-publication-fixture"u8.ToArray());
        var baseline = CefMigrationBaseline.FromAuthenticated(store, anchor.CopyRecord(), null);
        var source = new CefLibraryProjection([new PageEntry("review", "https://example.invalid/", DateTimeOffset.UnixEpoch)], [], []);
        byte[] candidate = CefLibraryMigrationPayload.Encode(new(1, source), CefMigrationUrlPolicy.Allowed);
        var request = CefMigrationWireRequest.Create(Guid.NewGuid(), store, 0, 0, anchor.CopyRecord(), candidate);
        byte[] package = CefMigrationReviewExport.Create(request, candidate, owner, generation,
            () => new(baseline, source), () => true) ?? throw new InvalidOperationException("Missing package");
        var signed = new CefMigrationReviewSigner().Sign(package, owner, generation, key, () => pin, () => true, _ => true)
            ?? throw new InvalidOperationException("Missing proof");
        foreach (string mode in new[] { "valid", "wrong-approval", "wrong-request", "wrong-candidate", "wrong-owner",
            "wrong-generation", "wrong-signature", "changed-source", "changed-destination", "cancelled",
            "revoked-before-publish", "changed-during-publish", "post-publication-change", "publisher-throws", "uncertain" })
        {
            bool live = true;
            var observedSource = mode == "changed-source" ? source with { Bookmarks = [] } : source;
            var observedBaseline = mode == "changed-destination" ?
                CefMigrationBaseline.FromAuthenticated(store, CefLibraryAnchorState.CreateGenesis(store, "other-anchor"u8.ToArray()).CopyRecord(), null) : baseline;
            var proof = new CefMigrationReviewSignature(signed.Approval.ToArray(), signed.Signature.ToArray(), signed.PublicKey.ToArray());
            if (mode == "wrong-approval") proof.Approval[8] ^= 1;
            if (mode == "wrong-signature") proof.Signature[0] ^= 1;
            var input = candidate.ToArray();
            if (mode == "wrong-candidate") input[^1] ^= 1;
            var req = mode == "wrong-request" ? CefMigrationWireRequest.Create(Guid.NewGuid(), store, 0, 0, anchor.CopyRecord(), candidate) : request;
            using var cancel = new CancellationTokenSource();
            if (mode == "cancelled") cancel.Cancel();
            int calls = 0;
            var operation = new CefMigrationReviewPublication();
            var result = operation.Run(req, input, package, proof, mode == "wrong-owner" ? owner with { ProcessId = 102 } : owner,
                mode == "wrong-generation" ? Guid.NewGuid() : generation, () => live,
                inspect => CefMigrationJointObservation.Run(() => observedBaseline, () => observedSource, () => live, inspect),
                (issuer, payload, exact, current) =>
                {
                    calls++;
                    if (mode == "publisher-throws") throw new IOException("Unknown rename outcome");
                    if (mode == "revoked-before-publish") live = false;
                    if (mode == "changed-during-publish") observedSource = source with { Bookmarks = [] };
                    if (mode == "uncertain") return CefMigrationApprovalPublicationResult.PublicationUncertain;
                    var verified = new CefMigrationSignedReview(exact.Approval, exact.Signature, exact.PublicKey, () => pin);
                    var approval = issuer.IssueSigned(req, payload.Span, verified, cancel.Token);
                    if (approval is null) return CefMigrationApprovalPublicationResult.Refused;
                    Check(current() && approval.CopyRecord().SequenceEqual(signed.Approval), "Wrong approval issued");
                    if (mode == "post-publication-change") live = false;
                    return CefMigrationApprovalPublicationResult.Published;
                }, cancel.Token);
            var expected = mode == "valid" ? CefMigrationApprovalPublicationResult.Published :
                mode is "post-publication-change" or "publisher-throws" or "uncertain" ?
                    CefMigrationApprovalPublicationResult.PublicationUncertain : CefMigrationApprovalPublicationResult.Refused;
            Check(result == expected, "Publication result: " + mode + " " + result);
            bool admitted = mode is "valid" or "wrong-signature" or "revoked-before-publish" or "changed-during-publish" or
                "post-publication-change" or "publisher-throws" or "uncertain";
            Check(calls == (admitted ? 1 : 0), "Publication admission: " + mode);
            Check(operation.Run(request, candidate, package, signed, owner, generation, () => true,
                _ => throw new InvalidOperationException("Reused scope"), (_, _, _, _) => throw new InvalidOperationException("Reused publisher"))
                == CefMigrationApprovalPublicationResult.Refused, "Publication reused");
            CryptographicOperations.ZeroMemory(input);
        }
        CryptographicOperations.ZeroMemory(candidate);
        CryptographicOperations.ZeroMemory(package);
        Console.WriteLine("PASS: fresh exact reviewed approval publication (15 scenarios)");
    }
}
