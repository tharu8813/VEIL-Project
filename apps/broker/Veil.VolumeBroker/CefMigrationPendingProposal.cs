// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using Veil.Shared;

namespace Veil.VolumeBroker;

// Broker-owned, memory-only slot. All operations require the existing
// broker serial gate. Never retain a caller buffer or accept a client clock.
internal sealed class CefMigrationPendingProposal(TimeProvider? time = null)
{
    private readonly TimeProvider clock = time ?? TimeProvider.System;
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);
    internal sealed class Claim(object generation, ClientIdentity owner, Guid approvalGeneration,
        CefMigrationWireRequest request, byte[] candidate, long timestamp)
    {
        internal object Generation { get; } = generation;
        internal ClientIdentity Owner { get; } = owner;
        internal Guid ApprovalGeneration { get; } = approvalGeneration;
        internal CefMigrationWireRequest Request { get; } = request;
        internal byte[] Candidate { get; } = candidate;
        internal long Timestamp { get; } = timestamp;
    }

    private Claim? pending, active;
    private bool revoked;

    internal bool ClaimOccupied => active is not null;

    internal void Expire()
    {
        if (pending is { } item && clock.GetElapsedTime(item.Timestamp) >= Lifetime)
        {
            pending = null;
            CryptographicOperations.ZeroMemory(item.Candidate);
        }
    }

    internal bool TryStage(object generation, ClientIdentity owner, Guid approvalGeneration,
        CefMigrationWireRequest request, ReadOnlyMemory<byte> candidate, Func<byte[], bool> validate)
    {
        Expire();
        if (pending is not null || active is not null || approvalGeneration == Guid.Empty ||
            candidate.Length is <= 0 or > CefMigrationWireRequest.MaximumPayloadBytes)
            return false;
        byte[] owned = candidate.ToArray();
        bool retained = false;
        try
        {
            if (!request.MatchesPayload(owned) || !validate(owned) || !request.MatchesPayload(owned) ||
                pending is not null || active is not null) return false;
            pending = new(generation, owner, approvalGeneration, request, owned, clock.GetTimestamp());
            retained = true;
            return true;
        }
        finally { if (!retained) CryptographicOperations.ZeroMemory(owned); }
    }

    internal bool Matches(object generation, ClientIdentity owner, Guid approvalGeneration,
        CefMigrationWireRequest request)
    {
        Expire();
        return pending is { } item && active is null &&
            ReferenceEquals(item.Generation, generation) && item.Owner == owner &&
            item.ApprovalGeneration == approvalGeneration &&
            item.Request.CopyRecord().AsSpan().SequenceEqual(request.CopyRecord()) &&
            request.MatchesPayload(item.Candidate);
    }

    internal Claim? TryClaim(object generation, ClientIdentity owner, Guid approvalGeneration,
        CefMigrationWireRequest request)
    {
        if (!Matches(generation, owner, approvalGeneration, request)) return null;
        active = pending;
        pending = null;
        revoked = false;
        return active;
    }

    internal bool Current(Claim claim) => ReferenceEquals(active, claim) && !revoked;

    internal void Complete(Claim claim)
    {
        if (!ReferenceEquals(active, claim)) return;
        CryptographicOperations.ZeroMemory(claim.Candidate);
        active = null;
        revoked = false;
    }

    internal void Revoke()
    {
        if (pending is { } item)
        {
            pending = null;
            CryptographicOperations.ZeroMemory(item.Candidate);
        }
        // The active caller may still be copying its detached input.
        // Retire authority now; its exact completion clears its bytes.
        if (active is not null) revoked = true;
    }
}
