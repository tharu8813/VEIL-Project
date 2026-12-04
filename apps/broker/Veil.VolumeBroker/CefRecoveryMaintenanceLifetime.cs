// SPDX-License-Identifier: MPL-2.0
namespace Veil.VolumeBroker;

// Service-owned worker: no detached task, no restart after fault, and
// no volume cleanup until the worker has observed cancellation and exited.
internal sealed class CefRecoveryMaintenanceLifetime : IDisposable
{
    // Remains off in every installed build until independent review and
    // installed service/BitLocker validation. Not a runtime config switch.
#if VEIL_CEF_RECOVERY_VM
    internal static bool InstalledEnabled => CefRecoveryVmGate.Current();
#else
    internal static bool InstalledEnabled => false;
#endif

    private readonly CancellationTokenSource stop;
    private readonly Task worker;
    private bool disposed;

    private CefRecoveryMaintenanceLifetime(bool enabled, Func<CancellationToken, Task> run,
        CancellationToken serviceStop)
    {
        stop = CancellationTokenSource.CreateLinkedTokenSource(serviceStop);
        worker = enabled ? RunWorker(run, stop.Token) : Task.CompletedTask;
    }

    internal static CefRecoveryMaintenanceLifetime Start(bool enabled,
        Func<CancellationToken, Task> run, CancellationToken serviceStop)
    {
        ArgumentNullException.ThrowIfNull(run);
        return new(enabled, run, serviceStop);
    }

    private static async Task RunWorker(Func<CancellationToken, Task> run, CancellationToken stop)
    {
        if (stop.IsCancellationRequested) return;
        try { await run(stop).ConfigureAwait(false); }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
    }

    internal async Task DrainAsync()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        // Even a cancellation callback failure cannot bypass the join.
        try { await stop.CancelAsync().ConfigureAwait(false); }
        finally { await worker.ConfigureAwait(false); }
    }

    public void Dispose()
    {
        if (disposed) return;
        if (!worker.IsCompleted)
            throw new InvalidOperationException("Maintenance worker must be drained before disposal.");
        disposed = true;
        stop.Dispose();
    }
}
