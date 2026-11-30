// SPDX-License-Identifier: MPL-2.0
using System.IO;
using System.Text.Json;
using Veil.Desktop;
using Veil.Shared;

namespace Veil.VolumeBroker;

// Strict projection of the actual legacy BrowserData JSON. Only three
// metadata collections are decoded; never import tabs, preferences, site
// permissions, credentials, cookies or native WebView2 profile contents.
internal static class CefLegacyMigrationProjection
{
    internal const int MaximumBytes = 2 * 1024 * 1024;
    private static Dictionary<string, JsonElement> Fields(JsonElement value)
    {
        if (value.ValueKind != JsonValueKind.Object) throw new InvalidDataException("Expected legacy object.");
        var fields = new Dictionary<string, JsonElement>(StringComparer.OrdinalIgnoreCase);
        foreach (var field in value.EnumerateObject())
            if (!fields.TryAdd(field.Name, field.Value))
                throw new InvalidDataException("Ambiguous legacy field.");
        return fields;
    }

    private static JsonElement Required(Dictionary<string, JsonElement> fields, string name) =>
        fields.TryGetValue(name, out var value) ? value : throw new InvalidDataException("Missing legacy field.");

    private static void ExactNames(Dictionary<string, JsonElement> fields, params string[] names)
    {
        if (fields.Keys.Any(key => !names.Contains(key, StringComparer.Ordinal)))
            throw new InvalidDataException("Unexpected legacy metadata field.");
    }

    private static string Text(JsonElement value) => value.GetString() ??
        throw new InvalidDataException("Null legacy metadata.");

    private static Guid? OptionalId(Dictionary<string, JsonElement> fields, string name) =>
        !fields.TryGetValue(name, out var value) || value.ValueKind == JsonValueKind.Null ? null : value.GetGuid();

    private static DateTimeOffset Timestamp(JsonElement value)
    {
        string text = Text(value);
        // The legacy serializer emits an explicit offset. Never interpret
        // a timezone-less timestamp using the broker machine's local zone.
        if (!text.EndsWith("Z", StringComparison.Ordinal) &&
            (text.Length < 6 || text[^6] is not ('+' or '-') || text[^3] != ':'))
            throw new InvalidDataException("Legacy timestamp lacks offset.");
        return value.GetDateTimeOffset();
    }

    private static PageEntry[] Entries(JsonElement value, int maximum)
    {
        if (value.ValueKind != JsonValueKind.Array || value.GetArrayLength() > maximum)
            throw new InvalidDataException("Legacy entry count refused.");
        return value.EnumerateArray().Select(item =>
        {
            var fields = Fields(item);
            ExactNames(fields, "Title", "Url", "Visited", "FolderId");
            return new PageEntry(Text(Required(fields, "Title")), Text(Required(fields, "Url")),
                Timestamp(Required(fields, "Visited")), OptionalId(fields, "FolderId"));
        }).ToArray();
    }

    internal static CefLibraryProjection Parse(ReadOnlyMemory<byte> bytes)
    {
        try { return ParseCore(bytes); }
        catch (Exception error) when (error is JsonException or InvalidOperationException or FormatException or ArgumentException)
        { throw new InvalidDataException("Malformed legacy metadata.", error); }
    }

    private static CefLibraryProjection ParseCore(ReadOnlyMemory<byte> bytes)
    {
        if (bytes.Length is <= 0 or > MaximumBytes) throw new InvalidDataException("Legacy source size refused.");
        using var doc = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 32 });
        var root = Fields(doc.RootElement);
        // BrowserData.Load is case-sensitive. Refuse aliases rather than
        // treating data the legacy browser ignored as migration metadata.
        foreach (string name in new[] { "Bookmarks", "History", "BookmarkFolders" })
            if (root.Keys.Any(key => string.Equals(key, name, StringComparison.OrdinalIgnoreCase) && key != name))
                throw new InvalidDataException("Noncanonical legacy collection.");
        var bookmarks = Entries(Required(root, "Bookmarks"), CefLibraryMigrationProjection.MaximumBookmarks);
        var history = Entries(Required(root, "History"), CefLibraryMigrationProjection.MaximumHistory);
        // Older valid BrowserData has no BookmarkFolders property.
        BookmarkFolder[] folders = [];
        if (root.TryGetValue("BookmarkFolders", out var folderArray))
        {
            if (folderArray.ValueKind != JsonValueKind.Array ||
                folderArray.GetArrayLength() > CefLibraryMigrationProjection.MaximumFolders)
                throw new InvalidDataException("Legacy folder count refused.");
            folders = folderArray.EnumerateArray().Select(item =>
            {
                var fields = Fields(item);
                ExactNames(fields, "Id", "Name", "ParentId");
                return new BookmarkFolder(Required(fields, "Id").GetGuid(),
                    Text(Required(fields, "Name")), OptionalId(fields, "ParentId"));
            }).ToArray();
        }
        if (!CefLibraryMigrationProjection.TryPlan(bookmarks, history, folders, CefMigrationUrlPolicy.Allowed,
            out var result) || result is null)
            throw new InvalidDataException("Legacy metadata projection refused.");
        return result;
    }
}
