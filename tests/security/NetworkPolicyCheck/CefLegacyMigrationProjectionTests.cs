// SPDX-License-Identifier: MPL-2.0
using System.Text;
using System.Text.Json;
using Veil.Desktop;
using Veil.VolumeBroker;

internal static class CefLegacyMigrationProjectionTests
{
    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    internal static void Run()
    {
        Guid folder = Guid.NewGuid();
        var when = new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.FromHours(9));
        var bookmark = new PageEntry("bookmark", "https://example.invalid/a", when, folder);
        var visit = new PageEntry("visit", "https://example.invalid/b", when);
        var group = new BookmarkFolder(folder, "folder");
        string valid = JsonSerializer.Serialize(new { Bookmarks = new[] { bookmark }, History = new[] { visit, visit },
            BookmarkFolders = new[] { group }, Tabs = new[] { "veil://settings" }, SitePermissions = new[] { "not imported" } });
        var projection = CefLegacyMigrationProjection.Parse(Encoding.UTF8.GetBytes(valid));
        Check(projection.Bookmarks.SequenceEqual(new[] { bookmark }) &&
            projection.History.SequenceEqual(new[] { visit, visit }) &&
            projection.History[0].Visited.EqualsExact(when) && projection.Folders.SequenceEqual(new[] { group }),
            "Legacy projection lost exact metadata.");
        string older = JsonSerializer.Serialize(new { Bookmarks = new[] { bookmark with { FolderId = null } },
            History = Array.Empty<PageEntry>() });
        Check(CefLegacyMigrationProjection.Parse(Encoding.UTF8.GetBytes(older)).Folders.Count == 0,
            "Older folder-free state refused.");
        foreach (string invalid in new[] { "{}", "null", "[]", "{", valid + "{}", 
            valid.Replace("\"Bookmarks\"", "\"bookmarks\""),
            valid.Replace("\"History\":", "\"History\":[],\"History\":"),
            valid.Replace("\"Title\":", "\"title\":"),
            valid.Replace("\"Title\":", "\"Title\":\"duplicate\",\"Title\":"),
            valid.Replace("https://example.invalid/a", "file:///private"),
            valid.Replace("2026-01-02T03:04:05+09:00", "2026-01-02T03:04:05"),
            valid.Replace("\"Name\":\"folder\"", "\"Name\":null"),
            valid.Replace("\"ParentId\":null", "\"ParentId\":\"" + folder + "\""),
            JsonSerializer.Serialize(new { Bookmarks = new[] { bookmark }, History = new[] { visit } }),
            JsonSerializer.Serialize(new { Bookmarks = new[] { bookmark, bookmark }, History = new[] { visit }, BookmarkFolders = new[] { group } }),
            JsonSerializer.Serialize(new { Bookmarks = Array.Empty<PageEntry>(), History = Enumerable.Repeat(visit, 129).ToArray() }),
            new string(' ', CefLegacyMigrationProjection.MaximumBytes + 1) })
        {
            bool rejected = false;
            try { _ = CefLegacyMigrationProjection.Parse(Encoding.UTF8.GetBytes(invalid)); }
            catch (Exception error) when (error is InvalidDataException or JsonException or InvalidOperationException or FormatException or ArgumentException)
            { rejected = true; }
            Check(rejected, "Invalid legacy projection accepted.");
        }
        Console.WriteLine("PASS: strict legacy metadata projection (19 scenarios)");
    }
}
