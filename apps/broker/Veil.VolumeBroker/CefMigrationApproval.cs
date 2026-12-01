// SPDX-License-Identifier: MPL-2.0
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Veil.Shared;

namespace Veil.VolumeBroker;

// Detached exact-candidate approval record. The independent issuer must
// inspect the candidate/source and authenticated destination/owner first.
// The client-generated request nonce is intentionally excluded: the approval
// can precede the final wire request. All other 96 request bytes are bound.
// No caller-controlled flag, path or URL policy is encoded.
internal sealed class CefMigrationApproval
{
    internal const int Size = 96;
    private readonly byte[] bytes;
    private CefMigrationApproval(byte[] bytes) => this.bytes = bytes;
    internal Guid Id => new(bytes.AsSpan(8, 16));
    private long Expiry => BinaryPrimitives.ReadInt64LittleEndian(bytes.AsSpan(88, 8));
    internal byte[] CopyRecord() => bytes.ToArray();

    private static byte[] OwnerDigest(ClientIdentity owner, Guid generation)
    {
        if (generation == Guid.Empty || owner.ProcessId <= 0 || owner.SessionId <= 0 || owner.CreatedFileTime <= 0 ||
            string.IsNullOrWhiteSpace(owner.UserSid) || string.IsNullOrWhiteSpace(owner.ImagePath))
            throw new InvalidDataException("Invalid migration approval owner.");
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Span<byte> fixedFields = stackalloc byte[16];
        BinaryPrimitives.WriteInt32LittleEndian(fixedFields, owner.ProcessId);
        BinaryPrimitives.WriteInt32LittleEndian(fixedFields[4..], owner.SessionId);
        BinaryPrimitives.WriteInt64LittleEndian(fixedFields[8..], owner.CreatedFileTime);
        hash.AppendData(fixedFields);
        hash.AppendData(generation.ToByteArray());
        foreach (string text in new[] { owner.UserSid, owner.ImagePath })
        {
            byte[] encoded = Encoding.UTF8.GetBytes(text);
            BinaryPrimitives.WriteInt32LittleEndian(fixedFields, encoded.Length);
            hash.AppendData(fixedFields[..4]);
            hash.AppendData(encoded);
        }
        return hash.GetHashAndReset();
    }

    private static byte[] CandidateDigest(CefMigrationWireRequest request) =>
        SHA256.HashData(request.CopyRecord().AsSpan(24));

    internal static CefMigrationApproval Create(Guid id, CefMigrationWireRequest request,
        ClientIdentity owner, Guid generation, DateTimeOffset expires)
    {
        byte[] record = new byte[Size];
        "VEILMAP1"u8.CopyTo(record);
        id.TryWriteBytes(record.AsSpan(8, 16));
        CandidateDigest(request).CopyTo(record, 24);
        OwnerDigest(owner, generation).CopyTo(record, 56);
        BinaryPrimitives.WriteInt64LittleEndian(record.AsSpan(88, 8), expires.UtcTicks);
        return Parse(record);
    }

    internal static CefMigrationApproval Parse(ReadOnlySpan<byte> record)
    {
        if (record.Length != Size || !record[..8].SequenceEqual("VEILMAP1"u8))
            throw new InvalidDataException("Invalid migration approval record.");
        var approval = new CefMigrationApproval(record.ToArray());
        if (approval.Id == Guid.Empty || approval.Expiry <= 0 || approval.Expiry > DateTimeOffset.MaxValue.UtcTicks ||
            record.Slice(24, 32).SequenceEqual(new byte[32]) || record.Slice(56, 32).SequenceEqual(new byte[32]))
            throw new InvalidDataException("Invalid migration approval fields.");
        return approval;
    }

    internal bool Matches(CefMigrationWireRequest request, ClientIdentity owner, Guid generation, DateTimeOffset now) =>
        Expiry > now.UtcTicks && Expiry - now.UtcTicks <= TimeSpan.FromMinutes(5).Ticks &&
        CryptographicOperations.FixedTimeEquals(bytes.AsSpan(24, 32), CandidateDigest(request)) &&
        CryptographicOperations.FixedTimeEquals(bytes.AsSpan(56, 32), OwnerDigest(owner, generation));

    // Recovery correlation only: intentionally ignores expiry and owner
    // authority. Never use this predicate to authorize a new claim.
    internal bool MatchesCandidate(CefMigrationWireRequest request) =>
        CryptographicOperations.FixedTimeEquals(bytes.AsSpan(24, 32), CandidateDigest(request));

    internal byte[] ClaimRecord() => SHA256.HashData(bytes);
}

// Versioned durable consumption evidence. The request nonce is recorded
// exactly as consumed; approval intentionally binds the other fields only.
// This record is not a new approval, transaction receipt or retry permit.
internal sealed class CefMigrationBoundClaim
{
    internal const int Size = 8 + 32 + CefMigrationWireRequest.Size;
    private readonly byte[] record;
    private CefMigrationBoundClaim(byte[] record) => this.record = record;
    internal byte[] CopyRecord() => record.ToArray();
    internal CefMigrationWireRequest Request => CefMigrationWireRequest.Parse(record.AsSpan(40));

    internal static CefMigrationBoundClaim Create(CefMigrationApproval approval, CefMigrationWireRequest request)
    {
        byte[] bytes = new byte[Size];
        "VEILMCL2"u8.CopyTo(bytes);
        approval.ClaimRecord().CopyTo(bytes, 8);
        request.CopyRecord().CopyTo(bytes, 40);
        return Parse(approval, bytes);
    }

    internal static CefMigrationBoundClaim Parse(CefMigrationApproval approval, ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != Size || !bytes[..8].SequenceEqual("VEILMCL2"u8) ||
            !CryptographicOperations.FixedTimeEquals(bytes.Slice(8, 32), approval.ClaimRecord()))
            throw new InvalidDataException("Invalid bound migration claim.");
        var request = CefMigrationWireRequest.Parse(bytes[40..]);
        if (!approval.MatchesCandidate(request))
            throw new InvalidDataException("Bound claim candidate mismatch.");
        return new(bytes.ToArray());
    }
}
