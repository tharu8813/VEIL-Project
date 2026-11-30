// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using Veil.Desktop;
using Veil.Shared;
using Veil.VolumeBroker;

internal static class CefMigrationApprovalIssuerTests
{
    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    internal static void Run()
    {
        var owner = new ClientIdentity(101, 1, "S-1-5-21-1-2-3-1001",
            @"C:\Program Files\VEIL\Veil.Desktop.exe", 123456);
        var generation = Guid.NewGuid();
        var store = Guid.NewGuid();
        var anchor = CefLibraryAnchorState.CreateGenesis(store, "issuer-fixture"u8.ToArray());
        var baseline = CefMigrationBaseline.FromAuthenticated(store, anchor.CopyRecord(), null);
        var foreignStore = Guid.NewGuid();
        var foreignAnchor = CefLibraryAnchorState.CreateGenesis(foreignStore, "other-fixture"u8.ToArray());
        var foreign = CefMigrationBaseline.FromAuthenticated(foreignStore, foreignAnchor.CopyRecord(), null);
        var folder = new BookmarkFolder(Guid.NewGuid(), "review folder");
        var visit = new DateTimeOffset(2026, 1, 1, 9, 0, 0, TimeSpan.FromHours(9));
        var bookmark = new PageEntry("review bookmark", "https://example.invalid/a", visit, folder.Id);
        var history = new PageEntry("review visit", "https://example.invalid/b", visit);
        var expected = new CefLibraryProjection(new[] { bookmark }, new[] { history }, new[] { folder });
        foreach (string mode in new[] { "valid", "denied", "review-error", "owner-denied", "owner-changed",
            "cancelled", "missing-baseline", "foreign-baseline", "baseline-changed", "missing-source",
            "source-changed", "different-title", "different-offset", "different-folder",
            "foreign-request", "wrong-digest", "wrong-revision", "empty-source", "mutate-candidate" })
        {
            using var cancellation = new CancellationTokenSource();
            bool live = mode != "owner-denied";
            CefMigrationBaseline? observed = mode switch
            {
                "missing-baseline" => null,
                "foreign-baseline" => foreign,
                _ => baseline
            };
            CefLibraryProjection? source = mode switch
            {
                "missing-source" => null,
                "different-title" => expected with { Bookmarks = new[] { bookmark with { Title = "other" } } },
                "different-offset" => expected with { History = new[] { history with { Visited = visit.ToUniversalTime() } } },
                "different-folder" => expected with { Folders = new[] { folder with { Name = "other folder" } } },
                "empty-source" => new([], [], []),
                _ => expected
            };
            byte[] candidate = CefLibraryMigrationPayload.Encode(new(mode == "wrong-revision" ? 2UL : 1UL, expected),
                CefMigrationUrlPolicy.Allowed);
            byte[] original = candidate.ToArray();
            var request = CefMigrationWireRequest.Create(Guid.NewGuid(),
                mode == "foreign-request" ? foreignStore : store, 0, 0, anchor.CopyRecord(), candidate);
            if (mode == "wrong-digest") candidate[^1] ^= 1;
            int reviews = 0;
            var issuer = new CefMigrationApprovalIssuer(owner, generation, () => live, () => observed, () => source);
            bool Review(CefMigrationApprovalReview review)
            {
                reviews++;
                Check(review.Owner == owner && review.StoreId == store && review.Generation == 0 &&
                    review.Baseline.Revision == 0 && review.Candidate.Revision == 1 &&
                    review.Source.Bookmarks.SequenceEqual(expected.Bookmarks) &&
                    review.Source.History.Single().Visited.EqualsExact(visit) &&
                    review.Source.Folders.SequenceEqual(expected.Folders), "Exact review mismatch.");
                if (mode == "review-error") throw new InvalidOperationException("fixture review interrupted");
                if (mode == "owner-changed") live = false;
                if (mode == "cancelled") cancellation.Cancel();
                if (mode == "baseline-changed") observed = foreign;
                if (mode == "source-changed") source = expected with { History = [] };
                if (mode == "mutate-candidate") candidate[^1] ^= 1;
                return mode != "denied";
            }
            try
            {
                var approval = issuer.Issue(request, candidate, Review, cancellation.Token);
                bool success = mode is "valid" or "mutate-candidate";
                bool reviewed = success || mode is "denied" or "review-error" or "owner-changed" or
                    "cancelled" or "baseline-changed" or "source-changed";
                Check((approval is not null) == success && reviews == (reviewed ? 1 : 0),
                    "Approval issuer outcome: " + mode);
                if (approval is not null)
                {
                    var parsed = CefMigrationApproval.Parse(approval.CopyRecord());
                    var later = CefMigrationWireRequest.Create(Guid.NewGuid(), store, 0, 0, anchor.CopyRecord(), original);
                    var now = DateTimeOffset.UtcNow;
                    Check(parsed.Id != Guid.Empty && parsed.Matches(later, owner, generation, now) &&
                        !parsed.Matches(later, owner, Guid.NewGuid(), now) &&
                        !parsed.Matches(later, owner, generation, now.AddMinutes(2)),
                        "Issued approval did not bind exact destination, owner and expiry.");
                    if (mode == "mutate-candidate")
                    {
                        var altered = CefMigrationWireRequest.Create(Guid.NewGuid(), store, 0, 0, anchor.CopyRecord(), candidate);
                        Check(!parsed.Matches(altered, owner, generation, now), "Reviewed candidate mutation was authorized.");
                    }
                }
                Check(issuer.Issue(request, original, Review) is null && reviews == (reviewed ? 1 : 0),
                    "Issuer reused after attempt.");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(candidate);
                CryptographicOperations.ZeroMemory(original);
            }
        }
        Console.WriteLine("PASS: detached independent migration approval issuer (19 scenarios)");
    }
}
