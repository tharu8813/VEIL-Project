#if DEBUG
using System.IO;
using System.Text.Json;
using System.Windows;

namespace Veil.Desktop;

public partial class BrowserWindow
{
    /// <summary>Debug-only: startup while the engine cannot use its data folder (tests/phase3/engine-blocked.mjs).</summary>
    private void ConfigureBlockedEngineSmoke(string stage, string report)
    {
        // Held from before startup, as another engine process would hold it.
        FileStream? engineLock = stage == "engine-locked"
            ? new FileStream(Path.Combine(session.Root, "webview2", "EBWebView", "lockfile"),
                FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None)
            : null;
        Loaded += async (_, _) =>
        {
            var checks = new List<string>();
            string? error = null;
            string status = "";
            try
            {
                await WaitFor(() => startupBlocked, "blocked engine start detected");
                status = Status.Text;
                Check(Tabs.Items.Count == 0 && status.Contains(engineLock is null ? "쓸 수 없습니다" : "사용 중입니다"), "cause reported");
                Check(!session.Save(), "empty window does not replace the saved tabs");
                if (engineLock is not null)
                {
                    NewTabClick(this, new RoutedEventArgs());
                    await WaitFor(() => startupBlocked && Tabs.Items.Count == 0, "retry while still blocked stays blocked");
                    engineLock.Dispose();
                    NewTabClick(this, new RoutedEventArgs());
                    await WaitFor(() => !restoring, "new tab retries the restore");
                    Check(Tabs.Items.Count == 3 && Tabs.SelectedIndex == 1, "saved tabs and selection restored");
                }
            }
            catch (Exception exception) { error = $"{exception.GetType().Name}: {exception.Message} [{Status.Text}]"; }
            finally { engineLock?.Dispose(); }
            File.WriteAllText(report, JsonSerializer.Serialize(new { checks, error, status }));
            Close(); // ordinary close path, including its tab save

            void Check(bool passed, string name)
            {
                if (!passed) throw new InvalidOperationException(name);
                checks.Add(name);
            }

            async Task WaitFor(Func<bool> condition, string name)
            {
                for (int attempt = 0; attempt < 200; attempt++)
                {
                    if (condition()) { checks.Add(name); return; }
                    await Task.Delay(75);
                }
                throw new TimeoutException(name);
            }
        };
    }
}
#endif
