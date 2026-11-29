// SPDX-License-Identifier: MPL-2.0
using Veil.VolumeBroker;

internal static class CefLibraryEnrollmentCoordinatorTests
{
    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    internal static async Task RunAsync()
    {
        var gate = new CefBrokerOperationGate();
        object owner = new();
        object? live = owner;
        int calls = 0;
        var old = new CefLibraryEnrollmentCoordinator(() => ReferenceEquals(owner, live));

        async Task<CefLibraryEnrollmentResult> Attempt(CefLibraryEnrollmentCoordinator coordinator,
            Func<bool> fresh, Func<Func<bool>, CefLibraryEnrollmentResult> work, CancellationToken cancellation = default)
        {
            try { await gate.WaitAsync(cancellation); }
            catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
            { return CefLibraryEnrollmentResult.Refused; }
            try { return coordinator.EnrollUnderGate(fresh, work, cancellation); }
            finally { gate.Release(); }
        }

        CefLibraryEnrollmentResult Success(Func<bool> current)
        {
            calls++;
            Check(current(), "Enrollment callback lacks current owner.");
            return CefLibraryEnrollmentResult.Enrolled;
        }

        await gate.WaitAsync();
        Task<CefLibraryEnrollmentResult> queued;
        try
        {
            using var canceled = new CancellationTokenSource();
            var waiting = Attempt(old, () => true, Success, canceled.Token);
            Check(!waiting.IsCompleted, "Enrollment bypassed shared gate.");
            canceled.Cancel();
            Check(await waiting.WaitAsync(TimeSpan.FromSeconds(5)) == CefLibraryEnrollmentResult.Refused &&
                calls == 0, "Canceled enrollment reached storage.");
            queued = Attempt(old, () => true, Success);
            old.Revoke();
            live = null;
        }
        finally { gate.Release(); }
        Check(await queued.WaitAsync(TimeSpan.FromSeconds(5)) == CefLibraryEnrollmentResult.Refused &&
            calls == 0, "Revoked queued enrollment reached storage.");
        live = owner;
        Check(await Attempt(old, () => true, Success) == CefLibraryEnrollmentResult.Refused,
            "Retired enrollment revived.");

        var denied = new CefLibraryEnrollmentCoordinator(() => true);
        Check(await Attempt(denied, () => false, Success) == CefLibraryEnrollmentResult.Refused &&
            await Attempt(denied, () => true, Success) == CefLibraryEnrollmentResult.Refused && calls == 0,
            "Missing independent freshness permitted enrollment or retry.");

        var first = new CefLibraryEnrollmentCoordinator(() => true);
        using var entered = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        var running = Task.Run(() => Attempt(first, () => true, current =>
        {
            entered.Set();
            if (!release.Wait(TimeSpan.FromSeconds(5))) throw new IOException("Enrollment test timed out.");
            return Success(current);
        }));
        Task<CefLibraryEnrollmentResult>? duplicate = null;
        try
        {
            Check(entered.Wait(TimeSpan.FromSeconds(5)), "Enrollment did not enter.");
            duplicate = Attempt(first, () => true, Success);
            Check(!duplicate.IsCompleted, "Concurrent enrollment bypassed gate.");
        }
        finally { release.Set(); }
        Check(await running.WaitAsync(TimeSpan.FromSeconds(5)) == CefLibraryEnrollmentResult.Enrolled &&
            await duplicate!.WaitAsync(TimeSpan.FromSeconds(5)) == CefLibraryEnrollmentResult.Refused &&
            calls == 1, "Duplicate enrollment executed.");

        bool freshNow = true;
        var interrupted = new CefLibraryEnrollmentCoordinator(() => true);
        Check(await Attempt(interrupted, () => freshNow, current =>
        {
            Check(current(), "Missing initial fresh authority.");
            freshNow = false;
            Check(!current(), "Revoked freshness accepted during enrollment.");
            return CefLibraryEnrollmentResult.RecoveryRequired;
        }) == CefLibraryEnrollmentResult.RecoveryRequired, "Interrupted enrollment lost recovery receipt.");
        freshNow = true;
        Check(await Attempt(interrupted, () => true, Success) == CefLibraryEnrollmentResult.RecoveryRequired &&
            calls == 1, "Interrupted enrollment admitted retry.");

        using var lateCancel = new CancellationTokenSource();
        var complete = new CefLibraryEnrollmentCoordinator(() => true);
        Check(await Attempt(complete, () => true, current =>
        {
            Check(current(), "Missing authority before receipt.");
            lateCancel.Cancel();
            return CefLibraryEnrollmentResult.Enrolled;
        }, lateCancel.Token) == CefLibraryEnrollmentResult.Enrolled, "Late cancellation changed exact receipt.");

        CefLibraryEnrollmentCoordinator? reentrant = null;
        reentrant = new CefLibraryEnrollmentCoordinator(() => { reentrant!.Revoke(); return true; });
        Check(await Attempt(reentrant, () => true, Success) == CefLibraryEnrollmentResult.Refused &&
            calls == 1, "Reentrant owner retirement bypassed.");

        var failed = new CefLibraryEnrollmentCoordinator(() => true);
        bool thrown = false;
        try { await Attempt(failed, () => true, _ => throw new IOException("Synthetic uncertain enrollment.")); }
        catch (IOException) { thrown = true; }
        Check(thrown && await Attempt(failed, () => true, Success) == CefLibraryEnrollmentResult.RecoveryRequired,
            "Thrown enrollment did not quarantine.");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await gate.WaitAsync(timeout.Token);
        gate.Release();
        Console.WriteLine("PASS: owner-bound one-shot enrollment, cancellation and recovery quarantine");
    }
}
