// SPDX-License-Identifier: MPL-2.0
using System.Globalization;
using System.Text;
using Veil.Desktop;
using Veil.VolumeBroker;

namespace Veil.MigrationReviewer;

// Plain, non-navigable representation of every validated field. Escape
// invisible formatting and directional controls instead of rendering them.
internal static class ReviewText
{
    internal static string Literal(string value)
    {
        var result = new StringBuilder();
        result.Append('"');
        foreach (var rune in value.EnumerateRunes())
        {
            var category = Rune.GetUnicodeCategory(rune);
            if (rune.Value is '"' or '\\') result.Append('\\').Append(rune.ToString());
            else if (category is UnicodeCategory.Control or UnicodeCategory.Format or
                UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator or UnicodeCategory.Surrogate)
                result.Append("\\u{").Append(rune.Value.ToString("X", CultureInfo.InvariantCulture)).Append('}');
            else result.Append(rune.ToString());
        }
        return result.Append('"').ToString();
    }

    internal static string Summary(CefMigrationApprovalReview review) =>
        $"Store: {review.StoreId:D}\r\nGeneration: {review.Generation}\r\n" +
        $"Destination revision: {review.Baseline.Revision} -> {review.Candidate.Revision}\r\n" +
        $"Owner PID: {review.Owner.ProcessId}; session: {review.Owner.SessionId}\r\n" +
        $"Owner SID: {Literal(review.Owner.UserSid)}\r\nOwner image: {Literal(review.Owner.ImagePath)}\r\n" +
        $"Owner creation FILETIME: {review.Owner.CreatedFileTime}\r\n" +
        $"Bookmarks: {review.Baseline.Data.Bookmarks.Count} + {review.Source.Bookmarks.Count} = {review.Candidate.Data.Bookmarks.Count}\r\n" +
        $"History: {review.Baseline.Data.History.Count} + {review.Source.History.Count} = {review.Candidate.Data.History.Count}\r\n" +
        $"Folders: {review.Baseline.Data.Folders.Count} + {review.Source.Folders.Count} = {review.Candidate.Data.Folders.Count}";

    internal static string Projection(CefLibraryProjection projection)
    {
        var result = new StringBuilder();
        void Entries(string name, IReadOnlyList<PageEntry> entries)
        {
            result.AppendLine($"{name} ({entries.Count})");
            for (int index = 0; index < entries.Count; index++)
            {
                var entry = entries[index];
                result.AppendLine($"[{index + 1}] Title: {Literal(entry.Title)}");
                result.AppendLine($"URL: {Literal(entry.Url)}");
                result.AppendLine($"Visited: {entry.Visited.ToString("O", CultureInfo.InvariantCulture)}");
                result.AppendLine($"Folder: {entry.FolderId?.ToString("D") ?? "(root)"}");
                result.AppendLine();
            }
        }
        Entries("Bookmarks", projection.Bookmarks);
        Entries("History", projection.History);
        result.AppendLine($"Folders ({projection.Folders.Count})");
        for (int index = 0; index < projection.Folders.Count; index++)
        {
            var folder = projection.Folders[index];
            result.AppendLine($"[{index + 1}] Name: {Literal(folder.Name)}");
            result.AppendLine($"ID: {folder.Id:D}");
            result.AppendLine($"Parent: {folder.ParentId?.ToString("D") ?? "(root)"}");
            result.AppendLine();
        }
        return result.ToString();
    }
}
