// SPDX-License-Identifier: MPL-2.0
using Veil.Desktop;

internal static class CefLibraryMigrationStoreTests
{
    internal static void Run()
    {
        static void Check(bool ok, string message)
        {
            if (!ok) throw new InvalidOperationException(message);
        }
        var root = Guid.NewGuid();
        var child = Guid.NewGuid();
        var other = Guid.NewGuid();
        var when = new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.FromHours(9));
        var first = new PageEntry("First", "http://localhost:12345/first", when, child);
        var second = new PageEntry("Second", "http://localhost:12345/second", when.AddMinutes(1), other);
        var visit = first with { FolderId = null };
        var repeat = visit with { Visited = when.AddMinutes(2) };
        bool Allowed(string url) => Uri.TryCreate(url, UriKind.Absolute, out var uri) &&
            uri.Scheme == "http" && uri.Host == "localhost" && uri.Port == 12345 && uri.UserInfo.Length == 0;
        var sourceBookmarks = new List<PageEntry> { first };
        var sourceHistory = new List<PageEntry> { visit };
        var sourceFolders = new List<BookmarkFolder> { new(root, "Root"), new(child, "Child", root) };
        var initial = new CefLibraryProjection(sourceBookmarks, sourceHistory, sourceFolders);
        var addition = new CefLibraryProjection([second], [repeat], [new(other, "Other")]);
        var empty = new CefLibraryProjection([], [], []);
        var store = new CefLibraryMigrationStore(Allowed);
        var baseline = store.Read();
        Check(!store.TryAppend(baseline, empty, () => true), "empty append accepted");
        Check(store.TryAppend(baseline, initial, () => true), "valid initial append refused");
        var saved = store.Read();
        Check(saved.Revision == 1 && saved.Data.Bookmarks.SequenceEqual(sourceBookmarks) &&
            saved.Data.History.SequenceEqual(sourceHistory) && saved.Data.Folders.SequenceEqual(sourceFolders),
            "initial snapshot lost data");
        sourceBookmarks.Clear(); sourceHistory.Clear(); sourceFolders.Clear();
        Check(saved.Data.Bookmarks.Count == 1 && saved.Data.History.Count == 1 &&
            saved.Data.Folders.Count == 2 && baseline.Data.Folders.Count == 0, "snapshot not detached");
        void Reject(CefLibraryMigrationProjectionCase row)
        {
            Check(!store.TryAppend(saved, row.Data, row.Authorize) &&
                ReferenceEquals(store.Read(), saved), "failed append modified snapshot: " + row.Name);
        }
        Reject(new("duplicate URL", new([first with { FolderId = null }], [repeat], []), () => true));
        Reject(new("folder ID collision", new([], [repeat], [new(root, "Root")]), () => true));
        Reject(new("cross-source parent", new([], [repeat], [new(other, "Other", root)]), () => true));
        Reject(new("cross-source bookmark folder", new([second with { FolderId = root }], [repeat], []), () => true));
        Reject(new("folder cycle", new([], [repeat], [new(other, "Other", other)]), () => true));
        Reject(new("foreign URL", new([], [repeat with { Url = "https://example.invalid/" }], []), () => true));
        Reject(new("folder-bearing history", new([], [second], [new(other, "Other")]), () => true));
        Reject(new("initial refusal", addition, () => false));
        int calls = 0;
        Reject(new("final refusal", addition, () => ++calls == 1));
        Check(calls == 2, "missing final authority check");
        Reject(new("authority failure", addition, () => throw new IOException("fixture")));
        Check(!store.TryAppend(baseline, addition, () => true) && ReferenceEquals(store.Read(), saved),
            "stale snapshot accepted");
        bool crossThreadAccepted = true;
        var thread = new Thread(() => crossThreadAccepted = store.TryAppend(saved, addition, () => true));
        thread.Start(); thread.Join();
        Check(!crossThreadAccepted && ReferenceEquals(store.Read(), saved), "foreign thread accepted");
        bool nestedAccepted = true;
        Check(store.TryAppend(saved, addition, () =>
        {
            nestedAccepted = store.TryAppend(saved, addition, () => true);
            return !nestedAccepted;
        }) && !nestedAccepted, "reentrant append accepted or outer append failed");
        var committed = store.Read();
        Check(committed.Revision == 2 && committed.Data.Bookmarks.SequenceEqual(new[] { first, second }) &&
            committed.Data.History.SequenceEqual(new[] { visit, repeat }) &&
            committed.Data.Folders.Select(f => f.Id).SequenceEqual(new[] { root, child, other }) &&
            committed.Data.History[0].Visited.Offset == when.Offset && saved.Data.Folders.Count == 2,
            "combined snapshot lost identity or ordering");
        var fullCases = new CefLibraryProjection[]
        {
            new(Enumerable.Range(0,64).Select(i => first with { FolderId = null, Url = first.Url + "?n=" + i }).ToArray(), [], []),
            new([], Enumerable.Repeat(visit,128).ToArray(), []),
            new([], [], Enumerable.Range(0,64).Select(i => new BookmarkFolder(Guid.NewGuid(),"Folder "+i)).ToArray())
        };
        foreach (var full in fullCases)
        {
            var bounded = new CefLibraryMigrationStore(Allowed);
            Check(bounded.TryAppend(bounded.Read(), full, () => true), "capacity baseline refused");
            var prior = bounded.Read();
            Check(!bounded.TryAppend(prior, addition, () => true) &&
                ReferenceEquals(bounded.Read(), prior), "capacity failure partially published");
        }
        var retiring = new CefLibraryMigrationStore(Allowed);
        var beforeRetire = retiring.Read();
        int retireCalls = 0;
        Check(!retiring.TryAppend(beforeRetire, addition, () =>
        {
            if (++retireCalls == 2)
            {
                var worker = new Thread(retiring.Retire);
                worker.Start(); worker.Join();
            }
            return true;
        }) && retireCalls == 2 && ReferenceEquals(retiring.Read(), beforeRetire) &&
            !retiring.TryAppend(beforeRetire, addition, () => true), "retired store published");
        Console.WriteLine("PASS: shared migration transaction publishes all three collections or none");
    }
    private sealed record CefLibraryMigrationProjectionCase(string Name, CefLibraryProjection Data, Func<bool> Authorize);
}
