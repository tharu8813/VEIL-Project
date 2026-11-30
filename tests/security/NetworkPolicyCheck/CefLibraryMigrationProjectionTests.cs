// SPDX-License-Identifier: MPL-2.0
using Veil.Desktop;

internal static class CefLibraryMigrationProjectionTests
{
    internal static void Run()
    {
        static void Check(bool ok, string message)
        {
            if (!ok) throw new InvalidOperationException(message);
        }
        var root = Guid.NewGuid();
        var child = Guid.NewGuid();
        var time = new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.FromHours(9));
        var first = new PageEntry("첫 북마크", "http://localhost:12345/first", time, child);
        var second = new PageEntry("Second", "http://localhost:12345/second", time.AddMinutes(1));
        var visit = first with { FolderId = null };
        var repeated = visit with { Visited = time.AddMinutes(2) };
        var folders = new List<BookmarkFolder> { new(root, "Root"), new(child, "Child", root) };
        var bookmarks = new List<PageEntry> { first, second };
        var history = new List<PageEntry> { visit, repeated, second };
        bool Allowed(string url) => Uri.TryCreate(url, UriKind.Absolute, out var uri) &&
            uri.Scheme == "http" && uri.Host == "localhost" && uri.Port == 12345 && uri.UserInfo.Length == 0;
        Check(CefLibraryMigrationProjection.TryPlan(bookmarks, history, folders, Allowed, out var plan) &&
            plan is not null, "valid shared library projection refused");
        var saved = plan!;
        Check(saved.Bookmarks.SequenceEqual(bookmarks) && saved.History.SequenceEqual(history) &&
            saved.Folders.SequenceEqual(folders) && saved.History[0].Visited.Offset == time.Offset,
            "projection lost metadata or timestamp offset");
        bookmarks.Clear(); history.Clear(); folders.Clear();
        Check(saved.Bookmarks.Count == 2 && saved.History.Count == 3 && saved.Folders.Count == 2,
            "projection retained mutable source lists");
        void Reject(IReadOnlyList<PageEntry> b, IReadOnlyList<PageEntry> h, IReadOnlyList<BookmarkFolder> f,
            Func<string,bool>? allowed = null)
        {
            Check(!CefLibraryMigrationProjection.TryPlan(b,h,f,allowed ?? Allowed,out var refused) &&
                refused is null, "invalid library projection accepted");
        }
        Reject([first], [], []);
        Reject([first], [], [new(root,"Root"),new(child,"Child",child)]);
        Reject([first], [], [new(root,"Root",child),new(child,"Child",root)]);
        Reject([first], [], [new(root,"Root"),new(root,"Duplicate")]);
        Reject([first], [], [new(root,"Root"),new(child," Child ",root)]);
        Reject([], [first], saved.Folders);
        Reject([second,second], [], []);
        Reject([second with { Url = "https://example.invalid/" }], [], []);
        Reject([second with { Url = "http://user@localhost:12345/" }], [], []);
        Reject([second with { Title = "bad\nname" }], [], []);
        Reject(Enumerable.Repeat(second,65).ToArray(), [], []);
        Reject([], Enumerable.Repeat(visit,129).ToArray(), []);
        Reject([], [], Enumerable.Range(0,65).Select(i=>new BookmarkFolder(Guid.NewGuid(),"Folder "+i)).ToArray());
        Reject([second], [], [], _ => throw new InvalidOperationException());
        var chain = new List<BookmarkFolder>();
        for (int i=0;i<17;i++) chain.Add(new(Guid.NewGuid(),"Level "+i, i==0 ? null : chain[i-1].Id));
        Reject([], [], chain);
        Check(CefLibraryMigrationProjection.TryPlan([],[],[],Allowed,out var empty) &&
            empty is not null && empty.Bookmarks.Count == 0 && empty.History.Count == 0 &&
            empty.Folders.Count == 0, "empty projection refused");
        Console.WriteLine("PASS: shared PageEntry migration projection preserves folders, repeated visits and refuses invalid metadata");
    }
}
