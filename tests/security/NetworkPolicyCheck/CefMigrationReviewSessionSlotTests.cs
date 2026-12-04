// SPDX-License-Identifier: MPL-2.0
using Veil.VolumeBroker;

internal static class CefMigrationReviewSessionSlotTests
{
    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    internal static void Run()
    {
        var slot = new CefMigrationReviewSessionSlot<object>();
        Check(!slot.Occupied && slot.TryStartDrain(out var empty) && empty is null, "Idle slot");
        var scope = new object();
        var first = slot.TryStart(scope) ?? throw new InvalidOperationException("Initial admission");
        Check(slot.Occupied && ReferenceEquals(first.Scope, scope), "Exact retained scope");
        Check(slot.TryStart(new object()) is null, "Concurrent launch admitted");
        Check(!slot.TryStartDrain(out _), "Active launch drained concurrently");
        Check(!slot.Complete(new(scope), true) && slot.Occupied, "Foreign ticket released scope");
        Check(slot.Complete(first, false) && slot.Occupied, "Failed launch lost cleanup custody");
        Check(slot.TryStart(new object()) is null, "Pending cleanup replaced");
        Check(slot.TryStartDrain(out var retry) && retry is not null && ReferenceEquals(retry.Scope, scope),
            "Retry did not retain original scope");
        Check(!slot.TryStartDrain(out _), "Concurrent cleanup admitted");
        Check(!slot.Complete(first, true) && slot.Occupied, "Stale launch released retry");
        Check(slot.Complete(retry!, false) && slot.Occupied, "Failed drain lost custody");
        Check(slot.TryStartDrain(out var next) && next is not null && ReferenceEquals(next.Scope, scope),
            "Repeated drain lost custody");
        Check(!slot.Complete(retry!, true) && slot.Occupied, "Stale drain released later retry");
        Check(slot.Complete(next!, true) && !slot.Occupied, "Verified drain did not release");
        var fresh = slot.TryStart(new object()) ?? throw new InvalidOperationException("Fresh admission");
        Check(!slot.Complete(next!, true) && slot.Occupied, "Old cleanup released new launch");
        Check(slot.Complete(fresh, true) && !slot.Occupied, "Clean launch retained slot");

        var winners = new System.Collections.Concurrent.ConcurrentBag<CefMigrationReviewSessionSlot<object>.Ticket>();
        Parallel.For(0, 64, _ =>
        {
            var ticket = slot.TryStart(new object());
            if (ticket is not null) winners.Add(ticket);
        });
        Check(winners.Count == 1 && slot.Occupied, "Parallel admission was not exclusive");
        Check(slot.Complete(winners.Single(), false), "Parallel winner custody lost");
        var drains = new System.Collections.Concurrent.ConcurrentBag<CefMigrationReviewSessionSlot<object>.Ticket>();
        Parallel.For(0, 64, _ =>
        {
            if (slot.TryStartDrain(out var ticket) && ticket is not null) drains.Add(ticket);
        });
        Check(drains.Count == 1 && slot.Occupied, "Parallel drain was not exclusive");
        Check(slot.Complete(drains.Single(), true) && !slot.Occupied, "Parallel drain failed");
        var revoked = slot.TryStart(new object()) ?? throw new InvalidOperationException("Revocation admission");
        Check(slot.Current(revoked), "Live review not current");
        slot.Revoke();
        slot.Revoke();
        Check(!slot.Current(revoked) && slot.Occupied, "Revocation lost custody or remained current");
        Check(!slot.TryStartDrain(out _), "Revocation allowed concurrent drain");
        Check(!slot.CompleteRun(revoked, true) && !slot.Occupied, "Revoked signature admitted");
        var failed = slot.TryStart(new object()) ?? throw new InvalidOperationException("Fresh review after revoke");
        Check(slot.Current(failed) && !slot.Current(revoked), "Stale review authority");
        slot.Revoke();
        Check(!slot.CompleteRun(failed, false) && slot.Occupied, "Revoked failed drain lost custody");
        Check(slot.TryStartDrain(out var retired) && retired is not null, "Revoked retry refused");
        Check(!slot.Current(retired!) && slot.Complete(retired!, true) && !slot.Occupied, "Retired scope not released");
        var success = slot.TryStart(new object()) ?? throw new InvalidOperationException("New review");
        Check(slot.CompleteRun(success, true) && !slot.Occupied, "Current drained review refused");
        Check(!slot.CompleteRun(success, true), "Repeated review completion accepted");
        CheckExecutionTicket();
        CheckSerializedAdmissionAsync().GetAwaiter().GetResult();
        Console.WriteLine("PASS: exclusive review session ownership, revocation and retained cleanup");
    }

    private static void CheckExecutionTicket()
    {
        var slot = new CefMigrationReviewSessionSlot<object>();
        var foreign = new CefMigrationReviewSessionSlot<object>();
        Check(!slot.Current(null!), "Null ticket admitted in idle slot");
        var live = slot.TryStart(new object())!;
        var other = foreign.TryStart(live.Scope)!;
        Check(slot.Current(live) && !slot.Current(other), "Foreign execution ticket admitted");
        Check(slot.Complete(live, false) && !slot.Current(live), "Retired launch still current");
        Check(slot.TryStartDrain(out var drain) && drain is not null, "Cleanup reservation missing");
        Check(!slot.Current(drain!) && !slot.Current(live), "Cleanup ticket gained execution authority");
        Check(!slot.CompleteRun(drain!, false) && slot.Occupied, "Cleanup ticket admitted signature or lost custody");
        Check(slot.TryStartDrain(out var retry) && retry is not null && slot.Complete(retry!, true), "Cleanup release failed");
        var next = slot.TryStart(new object())!;
        Check(slot.Current(next) && !slot.Current(live) && !slot.Current(drain!), "Stale ticket admitted after new launch");
        slot.Revoke();
        Check(!slot.Current(next) && !slot.CompleteRun(next, true) && !slot.Occupied, "Revoked execution admitted");
    }

    private static async Task CheckSerializedAdmissionAsync()
    {
        var gate = new CefBrokerOperationGate();
        var slot = new CefMigrationReviewSessionSlot<object>();
        bool authority = true;
        await gate.WaitAsync();
        var delayed = slot.TryStartUnderGateAsync(gate, new object(), () => authority, CancellationToken.None);
        Check(!delayed.IsCompleted && !slot.Occupied, "Admission escaped held broker gate");
        authority = false;
        slot.Revoke();
        gate.Release();
        Check(await delayed is null && !slot.Occupied, "Revocation before reservation admitted stale authority");

        authority = true;
        using var cancel = new CancellationTokenSource();
        await gate.WaitAsync();
        var canceled = slot.TryStartUnderGateAsync(gate, new object(), () => authority, cancel.Token);
        cancel.Cancel();
        Check(await canceled is null && !slot.Occupied, "Canceled waiter retained scope");
        gate.Release();

        var ticket = await slot.TryStartUnderGateAsync(gate, new object(), () => authority, CancellationToken.None)
            ?? throw new InvalidOperationException("Serialized admission refused");
        Check(await slot.TryStartUnderGateAsync(gate, new object(), () => throw new InvalidOperationException(),
            CancellationToken.None) is null, "Occupied slot evaluated new authority");
        await gate.WaitAsync();
        authority = false;
        slot.Revoke();
        gate.Release();
        Check(!slot.Current(ticket) && !slot.CompleteRun(ticket, true) && !slot.Occupied,
            "Revocation after reservation accepted signature");

        authority = true;
        try
        {
            await slot.TryStartUnderGateAsync(gate, new object(), () => throw new InvalidOperationException(),
                CancellationToken.None);
            throw new Exception("Expected authority failure");
        }
        catch (InvalidOperationException) { }
        var fresh = await slot.TryStartUnderGateAsync(gate, new object(), () => authority, CancellationToken.None)
            ?? throw new InvalidOperationException("Admission failure leaked gate");
        Check(slot.CompleteRun(fresh, true), "Fresh admission could not complete");
    }
}
