// SPDX-License-Identifier: MPL-2.0
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace Veil.Desktop;

// Detached, versioned plaintext payload for the existing authenticated generation
// transaction on an encrypted volume. Not encryption, a profile reader or write authority.
internal static class CefLibraryMigrationPayload
{
    internal const int MaximumBytes = 2 * 1024 * 1024;
    private static readonly UTF8Encoding Utf8 = new(false, true);

    private static void Require(bool ok)
    {
        if (!ok) throw new InvalidDataException("Invalid migration payload.");
    }

    private static void WriteText(BinaryWriter writer, string value)
    {
        var bytes = Utf8.GetBytes(value);
        try { writer.Write(bytes.Length); writer.Write(bytes); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private static byte[] ReadExact(BinaryReader reader, int count)
    {
        var bytes = reader.ReadBytes(count);
        if (bytes.Length == count) return bytes;
        CryptographicOperations.ZeroMemory(bytes);
        throw new EndOfStreamException();
    }

    private static string ReadText(BinaryReader reader, int maximumChars)
    {
        int length = reader.ReadInt32();
        Require(length > 0 && length <= maximumChars * 4);
        var bytes = ReadExact(reader, length);
        try
        {
            var value = Utf8.GetString(bytes);
            Require(value.Length <= maximumChars);
            return value;
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private static void WriteId(BinaryWriter writer, Guid? id)
    {
        writer.Write((byte)(id.HasValue ? 1 : 0));
        if (id is Guid value) writer.Write(value.ToByteArray());
    }

    private static Guid? ReadId(BinaryReader reader)
    {
        byte flag = reader.ReadByte();
        Require(flag <= 1);
        return flag == 0 ? null : new Guid(ReadExact(reader, 16));
    }

    private static void WriteEntries(BinaryWriter writer, IReadOnlyList<PageEntry> entries)
    {
        writer.Write(entries.Count);
        foreach (var entry in entries)
        {
            WriteText(writer, entry.Title);
            WriteText(writer, entry.Url);
            writer.Write(entry.Visited.Ticks);
            writer.Write((short)entry.Visited.Offset.TotalMinutes);
            WriteId(writer, entry.FolderId);
        }
    }

    private static PageEntry[] ReadEntries(BinaryReader reader, int maximum)
    {
        int count = reader.ReadInt32();
        Require(count >= 0 && count <= maximum);
        var entries = new PageEntry[count];
        for (int i = 0; i < count; i++)
        {
            string title = ReadText(reader, 120);
            string url = ReadText(reader, 2048);
            var visited = new DateTimeOffset(reader.ReadInt64(), TimeSpan.FromMinutes(reader.ReadInt16()));
            entries[i] = new(title, url, visited, ReadId(reader));
        }
        return entries;
    }

    internal static byte[] Encode(CefLibraryMigrationSnapshot snapshot, Func<string, bool> allowedUrl)
    {
        var data = snapshot.Data;
        if (!CefLibraryMigrationProjection.TryPlan(data.Bookmarks, data.History, data.Folders,
                allowedUrl, out var plan) || plan is null)
            throw new InvalidDataException("Invalid migration snapshot.");
        using var stream = new MemoryStream();
        try
        {
            using var writer = new BinaryWriter(stream, Utf8, leaveOpen: true);
            writer.Write(1);
            writer.Write(snapshot.Revision);
            WriteEntries(writer, plan.Bookmarks);
            WriteEntries(writer, plan.History);
            writer.Write(plan.Folders.Count);
            foreach (var folder in plan.Folders)
            {
                writer.Write(folder.Id.ToByteArray());
                WriteText(writer, folder.Name);
                WriteId(writer, folder.ParentId);
            }
            writer.Flush();
            Require(stream.Length <= MaximumBytes);
            return stream.ToArray();
        }
        finally
        {
            if (stream.TryGetBuffer(out var buffer))
                CryptographicOperations.ZeroMemory(buffer.AsSpan());
        }
    }

    // Only decode bytes returned by an independently authenticated, anchored
    // generation reader. This method itself does not authenticate the bytes.
    internal static bool TryDecode(byte[] bytes, Func<string, bool> allowedUrl,
        out CefLibraryMigrationSnapshot? snapshot)
    {
        snapshot = null;
        if (bytes.Length is < 24 or > MaximumBytes) return false;
        try
        {
            using var stream = new MemoryStream(bytes, writable: false);
            using var reader = new BinaryReader(stream, Utf8);
            Require(reader.ReadInt32() == 1);
            ulong revision = reader.ReadUInt64();
            var bookmarks = ReadEntries(reader, CefLibraryMigrationProjection.MaximumBookmarks);
            var history = ReadEntries(reader, CefLibraryMigrationProjection.MaximumHistory);
            int count = reader.ReadInt32();
            Require(count >= 0 && count <= CefLibraryMigrationProjection.MaximumFolders);
            var folders = new BookmarkFolder[count];
            for (int i = 0; i < count; i++)
                folders[i] = new(new Guid(ReadExact(reader, 16)), ReadText(reader, 120), ReadId(reader));
            Require(stream.Position == stream.Length);
            if (!CefLibraryMigrationProjection.TryPlan(bookmarks, history, folders, allowedUrl, out var plan)
                || plan is null) return false;
            snapshot = new(revision, plan);
            return true;
        }
        catch (Exception error) when (error is IOException || error is InvalidDataException ||
            error is ArgumentException || error is InvalidOperationException)
        { return false; }
    }
}
