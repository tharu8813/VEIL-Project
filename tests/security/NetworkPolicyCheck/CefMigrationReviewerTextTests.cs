// SPDX-License-Identifier: MPL-2.0
using Veil.Desktop;
using Veil.MigrationReviewer;
using Veil.VolumeBroker;

internal static class CefMigrationReviewerTextTests
{
    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    internal static void Run()
    {
        var folder = Guid.NewGuid();
        var parent = Guid.NewGuid();
        var stamp = new DateTimeOffset(2026, 6, 1, 12, 30, 15, TimeSpan.FromHours(9));
        var title = "Title \"quoted\" \\ \u202e \u2066 \u2028";
        var url = "https://example.invalid/" + new string('a', 1900);
        var entry = new PageEntry(title, url, stamp, folder);
        var history = new PageEntry("History", "https://example.invalid/h", stamp);
        var source = new CefLibraryProjection([entry], [history],
            [new(parent, "Parent"), new(folder, "Child", parent)]);
        var empty = new CefLibraryProjection([], [], []);
        var owner = new ClientIdentity(101, 1, "S-1-5-21-1-2-3-1001", @"C:\fixture\Veil.Desktop.exe", 123456);
        var store = Guid.NewGuid();
        var review = new CefMigrationApprovalReview(store, 0, new(0, empty), source, new(1, source), owner);
        string text = ReviewText.Projection(source);
        Check(text.Contains(ReviewText.Literal(title), StringComparison.Ordinal) &&
            text.Contains(ReviewText.Literal(url), StringComparison.Ordinal), "Review omitted title or long URL.");
        Check(text.Contains("\\u{202E}", StringComparison.Ordinal) &&
            text.Contains("\\u{2066}", StringComparison.Ordinal) &&
            text.Contains("\\u{2028}", StringComparison.Ordinal) &&
            !text.Contains('\u202e') && !text.Contains('\u2066') && !text.Contains('\u2028'),
            "Invisible format controls were rendered.");
        Check(ReviewText.Literal("\r\n\t") == "\"\\u{D}\\u{A}\\u{9}\"", "Control escaping mismatch.");
        Check(ReviewText.Literal("한국어 😀") == "\"한국어 😀\"", "Ordinary Unicode changed.");
        Check(text.Contains("2026-06-01T12:30:15.0000000+09:00", StringComparison.Ordinal),
            "Visit offset was lost.");
        Check(text.Contains($"Folder: {folder:D}", StringComparison.Ordinal) &&
            text.Contains($"ID: {folder:D}", StringComparison.Ordinal) &&
            text.Contains($"Parent: {parent:D}", StringComparison.Ordinal) &&
            text.Contains("Folder: (root)", StringComparison.Ordinal), "Folder binding omitted.");
        Check(text.Contains("History (1)", StringComparison.Ordinal) &&
            text.Contains(ReviewText.Literal(history.Url), StringComparison.Ordinal), "History omitted.");
        string summary = ReviewText.Summary(review);
        Check(summary.Contains(store.ToString("D"), StringComparison.Ordinal) &&
            summary.Contains("Destination revision: 0 -> 1", StringComparison.Ordinal) &&
            summary.Contains("Owner PID: 101; session: 1", StringComparison.Ordinal) &&
            summary.Contains(ReviewText.Literal(owner.ImagePath), StringComparison.Ordinal) &&
            summary.Contains("Folders: 0 + 2 = 2", StringComparison.Ordinal), "Summary omitted identity or counts.");
        Check(ReviewText.Projection(empty).Contains("Bookmarks (0)", StringComparison.Ordinal) &&
            ReviewText.Projection(empty).Contains("History (0)", StringComparison.Ordinal) &&
            ReviewText.Projection(empty).Contains("Folders (0)", StringComparison.Ordinal), "Empty sections hidden.");
        Console.WriteLine("PASS: independent reviewer exact plain-text presentation (9 scenarios)");
    }
}
