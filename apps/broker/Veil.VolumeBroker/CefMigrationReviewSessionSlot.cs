// SPDX-License-Identifier: MPL-2.0
namespace Veil.VolumeBroker;

// One process-wide owner is used by the installed adapter. A distinct operation
// ticket prevents a stale completion from releasing a later drain attempt.
internal sealed class CefMigrationReviewSessionSlot<T> where T : class
{
    private readonly object gate = new();
    private T? retained;
    private Ticket? active, launch;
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
            launch = ticket;
            revoked = false;
            return ticket;
        }
    }

    // Admission shares the exact broker gate used for owner retirement.
    // The synchronous authority callback must not reenter that gate.
    internal async Task<Ticket?> TryStartUnderGateAsync(CefBrokerOperationGate serial, T candidate,
        Func<bool> current, CancellationToken cancellation)
    {
        ArgumentNullException.ThrowIfNull(serial);
        ArgumentNullException.ThrowIfNull(candidate);
        ArgumentNullException.ThrowIfNull(current);
        try { await serial.WaitAsync(cancellation).ConfigureAwait(false); }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { return null; }
        try
        {
            if (cancellation.IsCancellationRequested || Occupied || !current() ||
                cancellation.IsCancellationRequested) return null;
            return TryStart(candidate);
        }
        finally { serial.Release(); }
    }

    // No callbacks or waits under the broker serial gate.
    internal void Revoke()
    {
        lock (gate)
            if (retained is not null) revoked = true;
    }

    internal bool Current(Ticket ticket)
    {
        // A drain ticket owns cleanup only, never an execution or signature.
        lock (gate) return launch is not null && ReferenceEquals(launch, ticket) &&
            ReferenceEquals(active, ticket) && !revoked;
    }

    // Signature eligibility and release share one linearization point.
    // Publication must still revalidate fresh broker authority.
    internal bool CompleteRun(Ticket ticket, bool drained)
    {
        lock (gate)
        {
            bool current = launch is not null && ReferenceEquals(launch, ticket) && !revoked;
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
            launch = null;
            return true;
        }
    }
}
