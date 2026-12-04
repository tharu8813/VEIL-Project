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
        RunInitializationMatrix();
    }


    private sealed class Approval(Action verify, Action release) : IDisposable
    {
        internal void RequireCurrent() => verify();
        public void Dispose() => release();
    }

    private static void RunInitializationMatrix()
    {
        foreach (string fault in new[] { "success", "denied", "existing", "claim-interrupted",
            "after-claim-existing", "claim-revoked", "provision-interrupted", "approval-lost",
            "nonempty", "enroll-refused", "enroll-interrupted", "late-revoke" })
        {
            bool live = fault != "denied", claimExists = false, directory = false, root = false,
                held = false, released = false, approvalCurrent = true;
            int preflights = 0, claims = 0, provisions = 0, enrollments = 0;
            var transaction = new CefLibraryInitializationTransaction();
            CefLibraryEnrollmentResult Run(CefLibraryInitializationTransaction operation) =>
                operation.Run(() => live, () =>
                {
                    preflights++;
                    if (fault == "existing" || directory || root ||
                        (fault == "after-claim-existing" && preflights == 2))
                        throw new IOException("Existing enrollment evidence.");
                }, current =>
                {
                    Check(current(), "Claim lacks fresh authority.");
                    claims++;
                    if (claimExists) throw new IOException("Claim already consumed.");
                    claimExists = true;
                    if (fault == "claim-interrupted") throw new IOException("Partial durable claim.");
                    held = true;
                    if (fault == "claim-revoked") live = false;
                    return new Approval(() =>
                    {
                        if (!held || !approvalCurrent) throw new UnauthorizedAccessException("Approval lost.");
                    }, () => { held = false; released = true; });
                }, approval => approval.RequireCurrent(), approved =>
                {
                    Check(held && approved() && claimExists, "Provisioning preceded durable approval.");
                    provisions++;
                    directory = true;
                    if (fault == "provision-interrupted") throw new IOException("Partial namespace.");
                    if (fault == "approval-lost") approvalCurrent = false;
                }, () =>
                {
                    Check(held && directory, "Empty namespace checked before provision or after release.");
                    if (fault == "nonempty") throw new InvalidDataException("Unexpected data.");
                }, ready =>
                {
                    Check(held && ready() && claimExists && directory, "Enrollment lacks retained approval or namespace.");
                    enrollments++;
                    if (fault == "enroll-refused") return CefLibraryEnrollmentResult.Refused;
                    root = true;
                    if (fault == "enroll-interrupted") throw new IOException("Partial root.");
                    if (fault == "late-revoke") live = false;
                    return CefLibraryEnrollmentResult.Enrolled;
                });

            var result = Run(transaction);
            var expected = fault is "success" or "late-revoke" ? CefLibraryEnrollmentResult.Enrolled :
                fault == "denied" ? CefLibraryEnrollmentResult.Refused : CefLibraryEnrollmentResult.RecoveryRequired;
            Check(result == expected, "Initialization receipt mismatch: " + fault);
            Check(claimExists == (fault is not ("denied" or "existing")) &&
                directory == (fault is "success" or "provision-interrupted" or "approval-lost" or "nonempty" or
                    "enroll-refused" or "enroll-interrupted" or "late-revoke") &&
                root == (fault is "success" or "enroll-interrupted" or "late-revoke"),
                "Initialization evidence mismatch: " + fault);
            Check(!held && released == (claimExists && fault != "claim-interrupted"),
                "Approval custody release mismatch: " + fault);
            Check(enrollments == (fault is "success" or "enroll-refused" or "enroll-interrupted" or "late-revoke" ? 1 : 0),
                "Unexpected root enrollment: " + fault);
            int priorClaims = claims, priorProvisions = provisions, priorEnrollments = enrollments;
            live = true;
            Check(Run(transaction) == CefLibraryEnrollmentResult.Refused &&
                claims == priorClaims && provisions == priorProvisions && enrollments == priorEnrollments,
                "Initialization transaction reused.");
            if (claimExists)
            {
                Check(Run(new CefLibraryInitializationTransaction()) == CefLibraryEnrollmentResult.RecoveryRequired &&
                    provisions == priorProvisions && enrollments == priorEnrollments,
                    "Consumed claim or retained evidence allowed new initialization.");
            }
        }
        Console.WriteLine("PASS: integrated enrollment ordering, retained approval and interruption matrix");
    }
}
