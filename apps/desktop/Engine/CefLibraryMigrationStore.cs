// SPDX-License-Identifier: MPL-2.0
namespace Veil.Desktop;

// Detached, in-memory migration destination. A snapshot publishes all three
// collections together; it is not an authenticated or durable profile writer.
internal sealed record CefLibraryMigrationSnapshot(ulong Revision, CefLibraryProjection Data);


// Summary is detached and contains no titles or URLs. Only the exact issued
// object can be confirmed; counts alone never authorize a write.
internal enum CefMigrationPreviewStatus { Ready, Invalid, Empty, Capacity, BookmarkCollision, FolderCollision, Unavailable }
internal sealed record CefMigrationPreview(ulong DestinationRevision, int Bookmarks, int Visits, int Folders,
    int ResultBookmarks, int ResultVisits, int ResultFolders);

internal sealed class CefLibraryMigrationStore(Func<string, bool> allowedUrl)
{
    private readonly int ownerThread = Environment.CurrentManagedThreadId;
    private readonly object publication = new();
    private CefLibraryMigrationSnapshot current = new(0, new(
        Array.Empty<PageEntry>(), Array.Empty<PageEntry>(), Array.Empty<BookmarkFolder>()));
    private bool editing;
    private bool retired;
    private CefMigrationPreview? pendingPreview;
    private CefLibraryMigrationSnapshot? pendingDestination;
    private CefLibraryProjection? pendingSource;

    // A detached baseline from a caller that has separately authenticated
    // the destination. This constructor does not authenticate or read storage.
    internal CefLibraryMigrationStore(Func<string, bool> allowedUrl, CefLibraryMigrationSnapshot initial)
        : this(allowedUrl)
    {
        var data = initial.Data;
        if (!CefLibraryMigrationProjection.TryPlan(data.Bookmarks, data.History, data.Folders,
                allowedUrl, out var detached) || detached is null)
            throw new System.IO.InvalidDataException("Invalid migration baseline.");
        current = new(initial.Revision, detached);
    }

    private void ClearPreview()
    {
        pendingPreview = null;
        pendingDestination = null;
        pendingSource = null;
    }

    internal CefLibraryMigrationSnapshot Read()
    {
        lock (publication) return current;
    }

    internal void Retire()
    {
        lock (publication)
        {
            retired = true;
            ClearPreview();
        }
    }

    private bool Current(CefLibraryMigrationSnapshot expected)
    {
        lock (publication) return !retired && ReferenceEquals(current, expected);
    }

    internal CefMigrationPreviewStatus Preview(CefLibraryProjection input,
        Func<bool> authorized, out CefMigrationPreview? preview)
    {
        preview = null;
        if (Environment.CurrentManagedThreadId != ownerThread || editing) return CefMigrationPreviewStatus.Unavailable;
        editing = true;
        try
        {
            var expected = Read();
            lock (publication) ClearPreview();
            if (!Current(expected) || expected.Revision == ulong.MaxValue || !authorized())
                return CefMigrationPreviewStatus.Unavailable;
            if (!CefLibraryMigrationProjection.TryPlan(input.Bookmarks, input.History, input.Folders,
                    allowedUrl, out var source) || source is null) return CefMigrationPreviewStatus.Invalid;
            var old = expected.Data;
            if (source.Bookmarks.Count == 0 && source.History.Count == 0 && source.Folders.Count == 0)
                return CefMigrationPreviewStatus.Empty;
            if (source.Bookmarks.Count > CefLibraryMigrationProjection.MaximumBookmarks - old.Bookmarks.Count ||
                source.History.Count > CefLibraryMigrationProjection.MaximumHistory - old.History.Count ||
                source.Folders.Count > CefLibraryMigrationProjection.MaximumFolders - old.Folders.Count)
                return CefMigrationPreviewStatus.Capacity;
            if (old.Bookmarks.Select(e => e.Url).Intersect(source.Bookmarks.Select(e => e.Url), StringComparer.Ordinal).Any())
                return CefMigrationPreviewStatus.BookmarkCollision;
            if (old.Folders.Select(f => f.Id).Intersect(source.Folders.Select(f => f.Id)).Any())
                return CefMigrationPreviewStatus.FolderCollision;
            if (!CefLibraryMigrationProjection.TryPlan(old.Bookmarks.Concat(source.Bookmarks).ToArray(),
                    old.History.Concat(source.History).ToArray(), old.Folders.Concat(source.Folders).ToArray(),
                    allowedUrl, out var combined) || combined is null) return CefMigrationPreviewStatus.Invalid;
            if (!authorized()) return CefMigrationPreviewStatus.Unavailable;
            lock (publication)
            {
                if (retired || !ReferenceEquals(current, expected)) return CefMigrationPreviewStatus.Unavailable;
                preview = new(expected.Revision, source.Bookmarks.Count, source.History.Count, source.Folders.Count,
                    combined.Bookmarks.Count, combined.History.Count, combined.Folders.Count);
                pendingPreview = preview;
                pendingDestination = expected;
                pendingSource = source;
                return CefMigrationPreviewStatus.Ready;
            }
        }
        catch (Exception error) when (RecoverableFailure.Is(error)) { return CefMigrationPreviewStatus.Unavailable; }
        finally { editing = false; }
    }

    internal bool Cancel(CefMigrationPreview preview)
    {
        if (Environment.CurrentManagedThreadId != ownerThread || editing) return false;
        lock (publication)
        {
            if (preview is null || !ReferenceEquals(pendingPreview, preview)) return false;
            ClearPreview();
            return true;
        }
    }

    // A caller must supply its freshly observed source, not just counts or
    // the preview itself. DateTimeOffset equality alone loses offset identity.
    private static bool SameEntries(IReadOnlyList<PageEntry> a, IReadOnlyList<PageEntry> b) =>
        a.Count == b.Count && a.Zip(b).All(pair => pair.First == pair.Second &&
            pair.First.Visited.EqualsExact(pair.Second.Visited));

    internal static bool SameProjection(CefLibraryProjection a, CefLibraryProjection b) =>
        SameEntries(a.Bookmarks, b.Bookmarks) && SameEntries(a.History, b.History) &&
        a.Folders.SequenceEqual(b.Folders);

    internal bool Confirm(CefMigrationPreview preview, CefLibraryProjection freshSource,
        Func<bool> authorized)
    {
        if (Environment.CurrentManagedThreadId != ownerThread || editing) return false;
        CefLibraryMigrationSnapshot? expected;
        CefLibraryProjection? source;
        lock (publication)
        {
            if (retired || preview is null || !ReferenceEquals(pendingPreview, preview)) return false;
            expected = pendingDestination;
            source = pendingSource;
            ClearPreview(); // single attempt, including refusal
        }
        if (expected is null || source is null || !Current(expected)) return false;
        return TryAppend(expected, source, () =>
        {
            if (!authorized() ||
                !CefLibraryMigrationProjection.TryPlan(freshSource.Bookmarks, freshSource.History, freshSource.Folders,
                    allowedUrl, out var observed) || observed is null) return false;
            return SameProjection(source, observed);
        });
    }

    // Incoming data must be independently valid (no cross-source dangling
    // folder references). An exact URL or folder ID collision refuses the
    // whole append. Repeated visits are retained; no native IDs are invented.
    // Only the owning thread may edit. Retire and final publication serialize
    // with one another; the external authority is only a caller observation.
    internal bool TryAppend(CefLibraryMigrationSnapshot expected, CefLibraryProjection incoming,
        Func<bool> authorized)
    {
        if (Environment.CurrentManagedThreadId != ownerThread || editing ||
            !Current(expected) || expected.Revision == ulong.MaxValue) return false;
        editing = true;
        try
        {
            if (!authorized() || !Current(expected)) return false;
            var old = expected.Data;
            if (!CefLibraryMigrationProjection.TryPlan(incoming.Bookmarks, incoming.History, incoming.Folders,
                    allowedUrl, out var detached) || detached is null ||
                (detached.Bookmarks.Count == 0 && detached.History.Count == 0 && detached.Folders.Count == 0) ||
                detached.Bookmarks.Count > CefLibraryMigrationProjection.MaximumBookmarks - old.Bookmarks.Count ||
                detached.History.Count > CefLibraryMigrationProjection.MaximumHistory - old.History.Count ||
                detached.Folders.Count > CefLibraryMigrationProjection.MaximumFolders - old.Folders.Count) return false;
            // The shared validator checks duplicate URLs, duplicate folder IDs,
            // merged hierarchy, URL policy and every collection's bounds.
            if (!CefLibraryMigrationProjection.TryPlan(old.Bookmarks.Concat(detached.Bookmarks).ToArray(),
                    old.History.Concat(detached.History).ToArray(),
                    old.Folders.Concat(detached.Folders).ToArray(), allowedUrl, out var combined) ||
                combined is null) return false;
            var candidate = new CefLibraryMigrationSnapshot(expected.Revision + 1, combined);
            if (!authorized()) return false;
            lock (publication)
            {
                if (retired || !ReferenceEquals(current, expected)) return false;
                current = candidate;
                ClearPreview();
                return true;
            }
        }
        catch (Exception error) when (RecoverableFailure.Is(error)) { return false; }
        finally { editing = false; }
    }
}
