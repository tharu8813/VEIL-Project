// SPDX-License-Identifier: MPL-2.0
using System.Security.Principal;
using System.Text;
using Veil.VolumeBroker;

// Actual file handles on a disposable synthetic protection-status fixture.
internal static class CefLegacyMigrationSourceWindowsTests
{
    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private static void Reject(Action action)
    {
        bool refused = false;
        try { action(); }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            System.ComponentModel.Win32Exception or System.Text.Json.JsonException or InvalidOperationException)
        { refused = true; }
        Check(refused, "Legacy source unexpectedly admitted.");
    }

    internal static void Run(string volume, BackendStatus status)
    {
        using var user = WindowsIdentity.GetCurrent();
        foreach (string mode in new[] { "valid", "missing", "pending", "directory", "busy", "invalid-json",
            "revoked", "pending-after-open" })
        {
            string root = Directory.CreateTempSubdirectory("veil-legacy-source-").FullName;
            string path = Path.Combine(root, "browser-state.json");
            string pending = path + ".new";
            byte[] original = Encoding.UTF8.GetBytes("""
                {"Bookmarks":[{"Title":"fixture","Url":"https://example.invalid/","Visited":"2026-01-01T12:00:00+09:00"}],"History":[]}
                """);
            bool live = mode != "revoked";
            try
            {
                if (mode == "directory") Directory.CreateDirectory(path);
                else if (mode != "missing") File.WriteAllBytes(path,
                    mode == "invalid-json" ? Encoding.UTF8.GetBytes("{}") : original);
                if (mode == "pending") File.WriteAllBytes(pending, [1]);
                CefLegacyMigrationSource Open() => CefLegacyMigrationSource.Open(root, volume, () => status,
                    user.AccessToken, () => live);
                if (mode == "busy")
                {
                    // Hold the competing writer only during the refusal check.
                    // Windows sharing is symmetric: File.ReadAllBytes also
                    // denies write sharing, so verify bytes after disposal.
                    using (var writer = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite))
                    {
                        bool sharingDenied = false;
                        try { using var ignored = Open(); }
                        catch (System.ComponentModel.Win32Exception error) when (error.NativeErrorCode == 32)
                        { sharingDenied = true; }
                        Check(sharingDenied, "Busy source did not fail with a sharing violation.");
                    }
                    // A fresh read after the writer closes must succeed;
                    // failed acquisition must not leak a file pin or handle.
                    using (var reopened = Open())
                        Check(reopened.Observe().Bookmarks.Single().Title == "fixture", "Legacy source did not reopen.");
                }
                else if (mode is "valid" or "pending-after-open")
                {
                    using var source = Open();
                    Check(source.Observe().Bookmarks.Single().Title == "fixture", "Legacy source metadata lost.");
                    Reject(() => { using var denied = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite); });
                    Reject(() => File.Delete(path));
                    if (mode == "pending-after-open")
                    {
                        File.WriteAllBytes(pending, [2]);
                        Reject(() => source.Observe());
                        File.Delete(pending);
                        Reject(() => source.Observe());
                    }
                    else
                    {
                        live = false;
                        Reject(() => source.Observe());
                        live = true;
                        Reject(() => source.Observe());
                    }
                }
                else Reject(() => { using var ignored = Open(); });
                if (mode is "valid" or "pending-after-open" or "busy" or "pending")
                    Check(File.ReadAllBytes(path).SequenceEqual(original), "Legacy source modified.");
                if (mode == "missing") Check(!File.Exists(path), "Missing legacy source synthesized.");
            }
            finally { Directory.Delete(root, recursive: true); }
        }
        Console.WriteLine("PASS: retained legacy source, competing write refusal and revocation (8 scenarios)");
    }
}
