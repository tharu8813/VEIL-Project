// SPDX-License-Identifier: MPL-2.0
using System.Diagnostics;
using Veil.VolumeBroker;

internal static class CefMigrationReviewerLifetimeTests
{
    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    internal static async Task RunAsync()
    {
        using var self = Process.GetCurrentProcess();
        var owner = Native.ObserveProcess(self.SafeHandle);
        foreach (string mode in new[] { "valid", "wrong-owner", "wrong-generation", "revoked",
            "exited", "disposed", "empty-generation", "same-process" })
        {
            using var child = Process.Start(new ProcessStartInfo
            {
                FileName = Environment.ProcessPath!,
                ArgumentList = { "--child" },
                UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardInput = true, RedirectStandardOutput = true
            }) ?? throw new InvalidOperationException("Reviewer fixture did not start.");
            try
            {
                Check(await child.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(10)) == "ready",
                    "Reviewer fixture not ready.");
                Guid generation = Guid.NewGuid();
                bool live = true;
                var actual = Native.ObserveProcess(child.SafeHandle);
                var primary = CefProcessTokenObserver.ObserveReviewAdministratorPrimary(child.SafeHandle, actual);
                Check(primary.Identity == actual && primary.TokenId != 0 && primary.AuthenticationId != 0,
                    "Primary reviewer observation unavailable.");

                if (mode is "empty-generation" or "same-process")
                {
                    bool denied = false;
                    try
                    {
                        using var refused = CefMigrationReviewerLifetime.AcquireFixture(
                            mode == "same-process" ? self.SafeHandle : child.SafeHandle,
                            owner, mode == "empty-generation" ? Guid.Empty : generation, () => live);
                    }
                    catch (UnauthorizedAccessException) { denied = true; }
                    Check(denied, "Invalid launch admitted: " + mode);
                    continue;
                }

                CefMigrationReviewerLifetime lease;
                using (var supplied = Native.OpenForWait(actual, child.SafeHandle))
                    lease = CefMigrationReviewerLifetime.AcquireFixture(supplied, owner, generation,
                        () => Volatile.Read(ref live));
                using (lease)
                {
                    Check(lease.Reviewer == actual && Native.SameLiveProcess(lease.ProcessHandle, child.SafeHandle) &&
                        lease.Current(owner, generation), "Retained launch handle failed after original disposed.");
                    if (mode == "valid") continue;
                    if (mode == "wrong-owner")
                        Check(!lease.Current(owner with { CreatedFileTime = owner.CreatedFileTime + 1 }, generation),
                            "Wrong owner admitted.");
                    else if (mode == "wrong-generation")
                        Check(!lease.Current(owner, Guid.NewGuid()), "Wrong generation admitted.");
                    else if (mode == "disposed") lease.Dispose();
                    else
                    {
                        // Real blocked pipe wait must be cancelled by loss of
                        // process/owner, not merely a direct Current() check.
                        using var pipe = CefRecoveryMaintenanceTransport.CreateReviewFixture(Guid.NewGuid());
                        using var operation = new CancellationTokenSource();
                        using var stop = new CancellationTokenSource();
                        Task watcher = lease.WatchAsync(operation, stop.Token);
                        Task wait = pipe.WaitForConnectionAsync(operation.Token);
                        try
                        {
                            if (mode == "revoked") Volatile.Write(ref live, false);
                            if (mode == "exited")
                            {
                                await child.StandardInput.WriteLineAsync("exit");
                                await child.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
                                Check(child.ExitCode == 0, "Reviewer fixture exit failed.");
                            }
                            await watcher.WaitAsync(TimeSpan.FromSeconds(5));
                            bool cancelled = false;
                            try { await wait.WaitAsync(TimeSpan.FromSeconds(5)); }
                            catch (OperationCanceledException) { cancelled = true; }
                            Check(operation.IsCancellationRequested && cancelled, "Lifetime did not cancel pipe wait: " + mode);
                        }
                        finally
                        {
                            stop.Cancel();
                            operation.Cancel();
                            await watcher;
                        }
                    }
                    Volatile.Write(ref live, true);
                    Check(!lease.Current(owner, generation), "Retired launch revived: " + mode);
                }
            }
            finally
            {
                if (!child.HasExited)
                {
                    child.Kill();
                    await child.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
                }
            }
        }
        Console.WriteLine("PASS: retained reviewer lifetime, owner binding and cancellation of native pipe wait (8 scenarios)");
    }
}
