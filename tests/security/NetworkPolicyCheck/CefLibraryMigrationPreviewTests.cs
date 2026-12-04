// SPDX-License-Identifier: MPL-2.0
using Veil.Desktop;

internal static class CefLibraryMigrationPreviewTests
{
    internal static void Run()
    {
        static void Check(bool ok, string message)
        {
            if (!ok) throw new InvalidOperationException(message);
        }
        var time = new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.FromHours(9));
        var folder = Guid.NewGuid();
        var other = Guid.NewGuid();
        var first = new PageEntry("First", "http://localhost:12345/first", time, folder);
        var second = new PageEntry("Second", "http://localhost:12345/second", time.AddMinutes(1), other);
        var visit = first with { FolderId = null };
        bool Allowed(string url) => Uri.TryCreate(url, UriKind.Absolute, out var uri) &&
            uri.Scheme == "http" && uri.Host == "localhost" && uri.Port == 12345 && uri.UserInfo.Length == 0;
        var initial = new CefLibraryProjection([first], [visit], [new(folder,"Root")]);
        var next = new CefLibraryProjection([second], [visit with { Visited = time.AddMinutes(2) }], [new(other,"Other")]);
        var store = new CefLibraryMigrationStore(Allowed);
        var empty = new CefLibraryProjection([], [], []);
        Check(store.TryAppend(store.Read(), initial, () => true), "baseline");
        var baseline = store.Read();
        void Refuse(CefLibraryProjection data, CefMigrationPreviewStatus status)
        {
            Check(store.Preview(data, () => true, out var result) == status && result is null &&
                ReferenceEquals(store.Read(), baseline), "unexpected preview status " + status);
        }
        Refuse(empty, CefMigrationPreviewStatus.Empty);
        Refuse(new([first],[],[new(folder,"Root")]), CefMigrationPreviewStatus.BookmarkCollision);
        Refuse(new([],[],[new(folder,"Different")]), CefMigrationPreviewStatus.FolderCollision);
        Refuse(new([second],[],[]), CefMigrationPreviewStatus.Invalid);
        Refuse(new([],[],Enumerable.Range(0,64).Select(i=>new BookmarkFolder(Guid.NewGuid(),"Folder "+i)).ToArray()),
            CefMigrationPreviewStatus.Capacity);
        CefMigrationPreview Ready(CefLibraryProjection data)
        {
            Check(store.Preview(data, () => true, out var result) == CefMigrationPreviewStatus.Ready &&
                result is not null, "ready preview refused");
            return result!;
        }
        var preview = Ready(next);
        Check(preview.DestinationRevision == 1 && preview.Bookmarks == 1 && preview.Visits == 1 &&
            preview.Folders == 1 && preview.ResultBookmarks == 2 && preview.ResultVisits == 2 &&
            preview.ResultFolders == 2 && ReferenceEquals(store.Read(), baseline), "preview changed destination or counts");
        Check(!store.Confirm(preview with { }, next, () => true), "forged token accepted");
        Check(store.Cancel(preview) && !store.Confirm(preview,next,()=>true), "cancel/replay");
        preview = Ready(next);
        Check(!store.Confirm(preview, next with { History = [next.History[0] with { Visited = next.History[0].Visited.ToUniversalTime() }] },
            () => true) && !store.Confirm(preview,next,()=>true), "offset-only change/replay accepted");
        preview = Ready(next);
        Check(!store.Confirm(preview, next with { Bookmarks = [second with { Title = "Changed" }] }, () => true),
            "changed title accepted");
        preview = Ready(next);
        int authority = 0;
        Check(!store.Confirm(preview,next,()=>++authority==1) && authority==2, "final authority loss accepted");
        preview = Ready(next);
        var mutable = new List<PageEntry>(next.Bookmarks);
        var observed = next with { Bookmarks = mutable };
        authority = 0;
        Check(!store.Confirm(preview,observed,()=>
        {
            if (++authority==2) mutable[0] = second with { Title = "Late change" };
            return true;
        }) && authority==2, "late source change accepted");
        preview = Ready(next);
        var newer = Ready(next);
        Check(!store.Confirm(preview,next,()=>true) && store.Cancel(newer), "superseded token accepted");
        preview = Ready(next);
        Check(ReferenceEquals(store.Read(), baseline), "failed confirmation changed destination");
        Check(store.Confirm(preview,next,()=>true) && !store.Confirm(preview,next,()=>true), "valid confirmation/replay");
        var saved = store.Read();
        Check(saved.Revision==2 && saved.Data.Bookmarks.SequenceEqual(new[]{first,second}) &&
            saved.Data.History.SequenceEqual(initial.History.Concat(next.History)) &&
            saved.Data.Folders.SequenceEqual(initial.Folders.Concat(next.Folders)), "commit mismatch");
        var stale = new CefLibraryMigrationStore(Allowed);
        Check(stale.Preview(next,()=>true,out var token)==CefMigrationPreviewStatus.Ready &&
            token is not null && stale.TryAppend(stale.Read(),initial,()=>true) &&
            !stale.Confirm(token,next,()=>true), "stale destination accepted");
        var retiring = new CefLibraryMigrationStore(Allowed);
        Check(retiring.Preview(next,()=>true,out token)==CefMigrationPreviewStatus.Ready && token is not null,
            "retirement preview refused");
        retiring.Retire();
        Check(!retiring.Confirm(token!,next,()=>true) && retiring.Read().Revision==0,"retired preview accepted");
        Console.WriteLine("PASS: migration preview binds source and destination and refuses cancellation, staleness and replay");
    }
}
