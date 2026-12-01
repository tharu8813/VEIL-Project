// SPDX-License-Identifier: MPL-2.0
namespace Veil.VolumeBroker;

// One process-wide owner is used by the installed adapter. A distinct operation
// ticket prevents a stale completion from releasing a later drain attempt.
internal sealed class CefMigrationReviewSessionSlot<T> where T : class
{
    private readonly object gate = new();
    private T? retained;
    private Ticket? active;
    private bool revoked;

    internal sealed class Ticket(T scope)
    {
        internal T Scope { get; } = scope;
    }

    internal bool Occupied
    {
        get { lock (gate) return retained is not null; }
    }

    internal Ticket? TryStart(T candidate)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        lock (gate)
        {
            if (retained is not null) return null;
            var ticket = new Ticket(candidate);
            retained = candidate;
            active = ticket;
            revoked = false;
            return ticket;
        }
    }

    // No callbacks or waits under the broker serial gate.
    internal void Revoke()
    {
        lock (gate)
            if (retained is not null) revoked = true;
    }

    internal bool Current(Ticket ticket)
    {
        lock (gate) return ReferenceEquals(active, ticket) && !revoked;
    }

    // Signature eligibility and release share one linearization point.
    // Publication must still revalidate fresh broker authority.
    internal bool CompleteRun(Ticket ticket, bool drained)
    {
        lock (gate)
        {
            bool current = !revoked;
            return Complete(ticket, drained) && drained && current;
        }
    }

    // True with no ticket means there is nothing to drain. A busy session
    // cannot be drained or replaced by a competing request.
    internal bool TryStartDrain(out Ticket? ticket)
    {
        lock (gate)
        {
            ticket = null;
            if (active is not null) return false;
            if (retained is not null)
                active = ticket = new Ticket(retained);
            return true;
        }
    }

    internal bool Complete(Ticket ticket, bool drained)
    {
        lock (gate)
        {
            if (!ReferenceEquals(active, ticket) || active is null) return false;
            if (drained) retained = null;
            active = null;
            return true;
        }
    }
}
