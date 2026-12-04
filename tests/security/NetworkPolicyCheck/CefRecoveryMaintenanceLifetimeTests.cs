// SPDX-License-Identifier: MPL-2.0
using Veil.VolumeBroker;

internal static class CefRecoveryMaintenanceLifetimeTests
{
    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    internal static async Task Run()
    {
        int starts = 0;
        using (var disabled = CefRecoveryMaintenanceLifetime.Start(
            CefRecoveryMaintenanceLifetime.InstalledEnabled, _ => { starts++; return Task.CompletedTask; }, default))
            await disabled.DrainAsync();
        Check(starts == 0, "Installed maintenance unexpectedly enabled.");

        using var service = new CancellationTokenSource();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var cancelled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        bool exited = false;
        using (var active = CefRecoveryMaintenanceLifetime.Start(true, async stop =>
        {
            starts++;
            using var registration = stop.Register(() => cancelled.TrySetResult());
            entered.SetResult();
            await cancelled.Task;
            await release.Task;
            exited = true;
        }, service.Token))
        {
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            await service.CancelAsync();
            await cancelled.Task.WaitAsync(TimeSpan.FromSeconds(5));
            var draining = active.DrainAsync();
            Check(!draining.IsCompleted && !exited, "Maintenance drain returned before worker exit.");
            bool refused = false;
            try { active.Dispose(); }
            catch (InvalidOperationException) { refused = true; }
            Check(refused, "Undrained maintenance disposed.");
            release.SetResult();
            await draining.WaitAsync(TimeSpan.FromSeconds(5));
            Check(exited && starts == 1, "Maintenance worker restarted or did not exit.");
        }

        using var stopped = new CancellationTokenSource();
        stopped.Cancel();
        using (var prior = CefRecoveryMaintenanceLifetime.Start(true, _ =>
            { starts++; return Task.CompletedTask; }, stopped.Token))
            await prior.DrainAsync();
        Check(starts == 1, "Cancelled service started maintenance.");

        using (var faulty = CefRecoveryMaintenanceLifetime.Start(true, _ =>
            { starts++; throw new IOException("Synthetic listener fault."); }, default))
        {
            bool faulted = false;
            try { await faulty.DrainAsync(); }
            catch (IOException) { faulted = true; }
            Check(faulted && starts == 2, "Faulted maintenance restarted or hid failure.");
        }
        Console.WriteLine("PASS: maintenance disabled default, cancellation, drain ordering and no restart on fault");
    }
}
