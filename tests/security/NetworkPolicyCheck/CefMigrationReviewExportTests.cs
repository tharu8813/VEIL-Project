// SPDX-License-Identifier: MPL-2.0
using System.Buffers.Binary;
using System.Security.Cryptography;
using Veil.Desktop;
using Veil.Shared;
using Veil.VolumeBroker;

internal static class CefMigrationReviewExportTests
{
    private static void Check(bool ok, string message)
    {
        if (!ok) throw new InvalidOperationException(message);
    }

    internal static void Run()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var foreign = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] pin = SHA256.HashData(key.ExportSubjectPublicKeyInfo());
        var owner = new ClientIdentity(101, 1, "S-1-5-21-1-2-3-1001", @"C:\fixture\Veil.Desktop.exe", 123456);
        Guid generation = Guid.NewGuid(), store = Guid.NewGuid();
        var anchor = CefLibraryAnchorState.CreateGenesis(store, "review-export-fixture"u8.ToArray());
        var baseline = CefMigrationBaseline.FromAuthenticated(store, anchor.CopyRecord(), null);
        var entry = new PageEntry("review", "https://example.invalid/", new DateTimeOffset(2026, 1, 1, 9, 0, 0, TimeSpan.FromHours(9)));
        var source = new CefLibraryProjection([entry], [], []);
        byte[] candidate = CefLibraryMigrationPayload.Encode(new(1, source), CefMigrationUrlPolicy.Allowed);
        var request = CefMigrationWireRequest.Create(Guid.NewGuid(), store, 0, 0, anchor.CopyRecord(), candidate);
        byte[] package = CefMigrationJointObservation.Run(() => baseline, () => source, () => true,
            observe => CefMigrationReviewExport.Create(request, candidate, owner, generation, observe, () => true))
            ?? throw new InvalidOperationException("Review export refused.");
        var material = CefMigrationReviewExport.Read(package, owner, generation, DateTimeOffset.UtcNow);
        Check(material.Request.CopyRecord().SequenceEqual(request.CopyRecord()) &&
            material.Review.Source.Bookmarks.Single().Visited.EqualsExact(entry.Visited) &&
            material.Review.Candidate.Data.Bookmarks.SequenceEqual(source.Bookmarks), "Review material mismatch.");
        foreach (string mode in new[] { "valid", "refused", "revoked", "cancelled", "wrong-owner", "wrong-generation",
            "wrong-key", "pin-changed", "expired", "length", "suffix", "source-changed", "candidate-changed",
            "anchor-changed", "mutated-input", "review-error" })
        {
            byte[] bytes = package.ToArray();
            if (mode == "expired") BinaryPrimitives.WriteInt64LittleEndian(bytes.AsSpan(216, 8), DateTimeOffset.UtcNow.AddSeconds(-1).UtcTicks);
            if (mode == "length") BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(320, 4), int.MaxValue);
            if (mode == "suffix") bytes = [.. bytes, 0];
            if (mode == "source-changed") bytes[CefMigrationReviewExport.HeaderSize + 24] ^= 1;
            if (mode == "candidate-changed") bytes[^1] ^= 1;
            if (mode == "anchor-changed") bytes[224 + 24] ^= 1;
            bool live = true;
            byte[] trusted = pin.ToArray();
            using var cancel = new CancellationTokenSource();
            int reviewed = 0;
            bool Review(CefMigrationApprovalReview review)
            {
                reviewed++;
                Check(review.Source.Bookmarks.Single().Visited.EqualsExact(entry.Visited) &&
                    review.Candidate.Data.Bookmarks.SequenceEqual(source.Bookmarks), "Reviewer received wrong metadata.");
                if (mode == "revoked") live = false;
                if (mode == "cancelled") cancel.Cancel();
                if (mode == "pin-changed") trusted = new byte[32];
                if (mode == "mutated-input") bytes[^1] ^= 1;
                if (mode == "review-error") throw new InvalidOperationException("Synthetic review failure.");
                return mode != "refused";
            }
            var signer = new CefMigrationReviewSigner();
            var signed = signer.Sign(bytes, mode == "wrong-owner" ? owner with { ProcessId = 102 } : owner,
                mode == "wrong-generation" ? Guid.NewGuid() : generation, mode == "wrong-key" ? foreign : key,
                () => trusted, () => live, Review, cancel.Token);
            bool success = mode is "valid" or "mutated-input";
            bool seesReview = success || mode is "refused" or "revoked" or "cancelled" or "pin-changed" or "review-error";
            Check((signed is not null) == success && reviewed == (seesReview ? 1 : 0), "Review signer result: " + mode);
            if (signed is not null)
            {
                var proof = new CefMigrationSignedReview(signed.Approval, signed.Signature, signed.PublicKey, () => pin);
                var issued = new CefMigrationApprovalIssuer(owner, generation, () => true, () => baseline, () => source)
                    .IssueSigned(request, candidate, proof);
                Check(issued is not null && issued.CopyRecord().SequenceEqual(material.Approval.CopyRecord()),
                    "Existing signed issuance failed.");
            }
            Check(signer.Sign(package, owner, generation, key, () => pin, () => true, _ => true) is null,
                "Signer reused.");
            CryptographicOperations.ZeroMemory(bytes);
        }
        Check(CefMigrationReviewExport.Create(request, candidate, owner, generation,
            () => new(baseline, source with { Bookmarks = [] }), () => true) is null, "Wrong source exported.");
        Check(CefMigrationReviewExport.Create(request, candidate, owner, generation,
            () => new(baseline, source), () => false) is null, "Revoked export admitted.");
        // A non-genesis export must preserve the old metadata and append
        // exactly the independently observed source at the next revision.
        byte[] rootKey = RandomNumberGenerator.GetBytes(32);
        byte[] previous = CefLibraryMigrationPayload.Encode(new(7,
            new([new PageEntry("existing", "https://example.invalid/existing", DateTimeOffset.UnixEpoch)], [], [])),
            CefMigrationUrlPolicy.Allowed);
        byte[]? combined = null, laterPackage = null;
        try
        {
            using var libraryKey = CefLibraryKeyLease.Open(store, rootKey, () => true);
            var encoded = libraryKey.Encode(1, anchor.CopyAnchor().Tag, previous);
            var nextAnchor = libraryKey.ProposeAnchor(anchor, encoded);
            var existing = CefMigrationBaseline.FromAuthenticated(store, nextAnchor.CopyRecord(), previous);
            combined = CefLibraryMigrationPayload.Encode(new(8, new(
                existing.Binding.Snapshot.Data.Bookmarks.Concat(source.Bookmarks).ToArray(), [], [])),
                CefMigrationUrlPolicy.Allowed);
            var laterRequest = CefMigrationWireRequest.Create(Guid.NewGuid(), store, 1, 7, nextAnchor.CopyRecord(), combined);
            laterPackage = CefMigrationJointObservation.Run(() => existing, () => source, () => true,
                observe => CefMigrationReviewExport.Create(laterRequest, combined, owner, generation, observe, () => true))
                ?? throw new InvalidOperationException("Non-genesis review export refused.");
            var later = new CefMigrationReviewSigner().Sign(laterPackage, owner, generation, key,
                () => pin, () => true, review => review.Baseline.Revision == 7 && review.Candidate.Revision == 8 &&
                review.Baseline.Data.Bookmarks.Single().Title == "existing" &&
                review.Source.Bookmarks.Single().Title == "review" && review.Candidate.Data.Bookmarks.Count == 2);
            Check(later is not null, "Non-genesis review signer refused.");
            laterPackage[CefMigrationReviewExport.HeaderSize + 24] ^= 1;
            Check(new CefMigrationReviewSigner().Sign(laterPackage, owner, generation, key,
                () => pin, () => true, _ => true) is null, "Changed destination prefix signed.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rootKey);
            CryptographicOperations.ZeroMemory(previous);
            if (combined is not null) CryptographicOperations.ZeroMemory(combined);
            if (laterPackage is not null) CryptographicOperations.ZeroMemory(laterPackage);
        }
        CryptographicOperations.ZeroMemory(package);
        CryptographicOperations.ZeroMemory(candidate);
        Console.WriteLine("PASS: detached migration review export and independent signer (21 scenarios)");
    }
}
