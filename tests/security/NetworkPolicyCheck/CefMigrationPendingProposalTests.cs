// SPDX-License-Identifier: MPL-2.0
using Veil.Shared;
using Veil.VolumeBroker;

internal static class CefMigrationPendingProposalTests
{
    private sealed class Clock : TimeProvider
    {
        private long stamp;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => stamp;
        internal void Advance(TimeSpan duration) => stamp += duration.Ticks;
    }

    private static void Check(bool ok, string message)
    {
        if (!ok) throw new InvalidOperationException(message);
    }

    internal static void Run()
    {
        var clock = new Clock();
        var slot = new CefMigrationPendingProposal(clock);
        object generation = new();
        var owner = new ClientIdentity(100, 1, "S-1-5-21-1-2-3-1001", @"C:\fixture\owner.exe", 101);
        Guid approval = Guid.NewGuid();
        byte[] candidate = [4, 5, 6];
        var request = CefMigrationWireRequest.Create(Guid.NewGuid(), Guid.NewGuid(), 0, 0, new byte[92], candidate);
        var other = CefMigrationWireRequest.Create(Guid.NewGuid(), request.StoreId, 0, 0, new byte[92], candidate);
        bool Stage() => slot.TryStage(generation, owner, approval, request, candidate, _ => true);
        Check(!slot.TryStage(generation, owner, approval, request, new byte[] { 1 }, _ => true), "Wrong candidate staged");
        Check(!slot.TryStage(generation, owner, Guid.Empty, request, candidate, _ => true), "Empty approval GUID");
        byte[]? rejected = null;
        Check(!slot.TryStage(generation, owner, approval, request, candidate, bytes => { rejected = bytes; return false; })
            && rejected!.All(b => b == 0), "Refused bytes retained");
        Check(!slot.TryStage(generation, owner, approval, request, candidate, bytes => { bytes[0] ^= 1; return true; }),
            "Mutated proposal staged");
        Check(Stage() && !Stage(), "Duplicate proposal");
        Check(slot.TryClaim(new object(), owner, approval, request) is null, "Foreign generation");
        Check(slot.TryClaim(generation, owner with { ProcessId = 101 }, approval, request) is null, "Foreign owner");
        Check(slot.TryClaim(generation, owner, Guid.NewGuid(), request) is null, "Foreign approval GUID");
        Check(slot.TryClaim(generation, owner, approval, other) is null, "Foreign request");
        candidate[0] = 99;
        var first = slot.TryClaim(generation, owner, approval, request) ?? throw new InvalidOperationException("Missing retained proposal");
        candidate[0] = 4;
        Check(first.Candidate.SequenceEqual(candidate) && slot.Current(first), "Detached proposal changed");
        Check(slot.TryClaim(generation, owner, approval, request) is null && !Stage(), "Active proposal duplicate");
        slot.Revoke();
        Check(!slot.Current(first) && !Stage(), "Revocation released active custody");
        slot.Complete(first);
        Check(first.Candidate.All(b => b == 0) && Stage(), "Completion failed to erase or release");
        var second = slot.TryClaim(generation, owner, approval, request) ?? throw new InvalidOperationException("Second claim missing");
        slot.Complete(first);
        Check(slot.Current(second) && second.Candidate.SequenceEqual(candidate), "Stale completion released current claim");
        slot.Complete(second);
        byte[]? expiring = null;
        Check(slot.TryStage(generation, owner, approval, request, candidate, bytes =>
            { expiring = bytes; return true; }), "Cannot stage after completion");
        clock.Advance(TimeSpan.FromMinutes(5) - TimeSpan.FromTicks(1));
        slot.Expire();
        Check(expiring!.SequenceEqual(candidate), "Premature proactive expiry");
        clock.Advance(TimeSpan.FromTicks(1));
        slot.Expire();
        Check(expiring!.All(b => b == 0), "Idle expired bytes not wiped");
        Check(slot.TryClaim(generation, owner, approval, request) is null && Stage(), "Expired proposal accepted or stranded");
        var held = slot.TryClaim(generation, owner, approval, request) ?? throw new InvalidOperationException("Active expiry fixture");
        clock.Advance(TimeSpan.FromMinutes(10));
        slot.Expire();
        Check(slot.ClaimOccupied && slot.Current(held) && held.Candidate.SequenceEqual(candidate),
            "Idle expiry released an active claim");
        slot.Revoke();
        Check(slot.ClaimOccupied && !slot.Current(held), "Revoked active claim must block commits");
        slot.Complete(held);
        Check(!slot.ClaimOccupied && Stage(), "Active claim cleanup failed");
        slot.Revoke();
        Check(!slot.Matches(generation, owner, approval, request) && Stage(), "Pending revocation failed");
        slot.Revoke();
        Console.WriteLine("PASS: pending migration proposal (exact matching, copy, expiry, revocation, one-shot custody)");
    }
}
