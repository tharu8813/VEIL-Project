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
        Console.WriteLine("PASS: exclusive review session ownership, retained cleanup and stale ticket refusal");
    }
}
