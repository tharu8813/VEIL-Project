// SPDX-License-Identifier: MPL-2.0
namespace Veil.Desktop;

// Detached metadata only. No profile reader, writer, navigation, credentials,
// native visit identities or authority. The caller supplies the URL boundary.
internal sealed record CefLibraryProjection(IReadOnlyList<PageEntry> Bookmarks,
    IReadOnlyList<PageEntry> History, IReadOnlyList<BookmarkFolder> Folders);

// Detached data revision, not a durable generation or authority.
internal sealed record CefLibraryMigrationSnapshot(ulong Revision, CefLibraryProjection Data);

internal static class CefLibraryMigrationProjection
{
    internal const int MaximumBookmarks = 64;
    internal const int MaximumHistory = 128;
    internal const int MaximumFolders = 64;

    internal static bool TryPlan(IReadOnlyList<PageEntry> bookmarks, IReadOnlyList<PageEntry> history,
        IReadOnlyList<BookmarkFolder> folders, Func<string, bool> allowedUrl, out CefLibraryProjection? plan)
    {
        plan = null;
        if (bookmarks.Count > MaximumBookmarks || history.Count > MaximumHistory ||
            folders.Count > MaximumFolders) return false;
        // Copy before validation and publication. Record fields are immutable.
        var b = bookmarks.ToList();
        var h = history.ToList();
        var f = folders.ToList();
        if (b.Count > MaximumBookmarks || h.Count > MaximumHistory || f.Count > MaximumFolders) return false;
        bool Valid(PageEntry entry) => entry is not null &&
            !string.IsNullOrWhiteSpace(entry.Title) && entry.Title.Length <= 120 &&
            !entry.Title.Any(char.IsControl) && !string.IsNullOrWhiteSpace(entry.Url) &&
            entry.Url.Length <= 2048 && entry.Url == entry.Url.Trim() &&
            !entry.Url.Any(char.IsControl) && allowedUrl(entry.Url);
        try
        {
            if (!b.All(Valid) || !h.All(e => Valid(e) && e.FolderId is null) ||
                !BookmarkPolicy.Valid(f, b)) return false;
            // Match the existing fixture collision rule: reject exact URL
            // duplicates rather than silently merge or discard user metadata.
            if (b.Select(e => e.Url).Distinct(StringComparer.Ordinal).Count() != b.Count) return false;
            plan = new CefLibraryProjection(b.AsReadOnly(), h.AsReadOnly(), f.AsReadOnly());
            return true;
        }
        catch (InvalidOperationException) { return false; }
    }
}
