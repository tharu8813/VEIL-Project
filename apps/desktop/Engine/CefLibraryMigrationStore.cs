// SPDX-License-Identifier: MPL-2.0
namespace Veil.Desktop;

// Detached, in-memory migration destination. A snapshot publishes all three
// collections together; it is not an authenticated or durable profile writer.
internal sealed record CefLibraryMigrationSnapshot(ulong Revision, CefLibraryProjection Data);

internal sealed class CefLibraryMigrationStore(Func<string, bool> allowedUrl)
{
    private readonly int ownerThread = Environment.CurrentManagedThreadId;
    private readonly object publication = new();
    private CefLibraryMigrationSnapshot current = new(0, new(
        Array.Empty<PageEntry>(), Array.Empty<PageEntry>(), Array.Empty<BookmarkFolder>()));
    private bool editing;
    private bool retired;

    internal CefLibraryMigrationSnapshot Read()
    {
        lock (publication) return current;
    }

    internal void Retire()
    {
        lock (publication) retired = true;
    }

    private bool Current(CefLibraryMigrationSnapshot expected)
    {
        lock (publication) return !retired && ReferenceEquals(current, expected);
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
                return true;
            }
        }
        catch (Exception error) when (RecoverableFailure.Is(error)) { return false; }
        finally { editing = false; }
    }
}
