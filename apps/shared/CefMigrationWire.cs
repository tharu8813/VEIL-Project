// SPDX-License-Identifier: MPL-2.0
using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;

namespace Veil.Shared;

// Prospective detached IPC contract. No pipe, dispatch, authentication or
// authority. Metadata is fixed-size; payload is separately bounded and bound
// by digest. Never enlarge or reuse the existing broker command channel.
internal sealed class CefMigrationWireRequest
{
    internal const int Size = 120;
    internal const int MaximumPayloadBytes = 2 * 1024 * 1024;
    internal const int MaximumGeneration = 1024;
    private readonly byte[] record;
    private CefMigrationWireRequest(byte[] record) => this.record = record;
    internal Guid RequestId => new(record.AsSpan(8, 16));
    internal Guid StoreId => new(record.AsSpan(24, 16));
    internal int Generation => BinaryPrimitives.ReadInt32LittleEndian(record.AsSpan(40, 4));
    internal ulong Revision => BinaryPrimitives.ReadUInt64LittleEndian(record.AsSpan(44, 8));
    internal int PayloadLength => BinaryPrimitives.ReadInt32LittleEndian(record.AsSpan(84, 4));
    internal byte[] CopyRecord() => record.ToArray();
    internal byte[] Digest() => SHA256.HashData(record);

    internal static CefMigrationWireRequest Create(Guid requestId, Guid storeId, int generation,
        ulong revision, ReadOnlySpan<byte> anchorRecord, ReadOnlySpan<byte> payload)
    {
        if (anchorRecord.Length != 92 || payload.Length is <= 0 or > MaximumPayloadBytes)
            throw new InvalidDataException("Invalid migration request input.");
        byte[] bytes = new byte[Size];
        "VEILMIG1"u8.CopyTo(bytes);
        requestId.TryWriteBytes(bytes.AsSpan(8, 16));
        storeId.TryWriteBytes(bytes.AsSpan(24, 16));
        BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(40, 4), generation);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(44, 8), revision);
        SHA256.HashData(anchorRecord, bytes.AsSpan(52, 32));
        BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(84, 4), payload.Length);
        SHA256.HashData(payload, bytes.AsSpan(88, 32));
        return Parse(bytes);
    }

    internal static CefMigrationWireRequest Parse(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != Size || !bytes[..8].SequenceEqual("VEILMIG1"u8))
            throw new InvalidDataException("Invalid migration request record.");
        var result = new CefMigrationWireRequest(bytes.ToArray());
        if (result.RequestId == Guid.Empty || result.StoreId == Guid.Empty ||
            result.Generation is < 0 or >= MaximumGeneration || result.Revision == ulong.MaxValue ||
            (result.Generation == 0 && result.Revision != 0) ||
            result.PayloadLength is <= 0 or > MaximumPayloadBytes ||
            bytes.Slice(52, 32).SequenceEqual(new byte[32]) || bytes.Slice(88, 32).SequenceEqual(new byte[32]))
            throw new InvalidDataException("Invalid migration request fields.");
        return result;
    }

    // Inputs must come from independently retained and authenticated broker
    // state. A matching hash is correlation, not proof of owner or custody.
    internal bool MatchesDestination(Guid storeId, int generation, ulong revision, ReadOnlySpan<byte> anchorRecord) =>
        StoreId == storeId && Generation == generation && Revision == revision && anchorRecord.Length == 92 &&
        CryptographicOperations.FixedTimeEquals(record.AsSpan(52, 32), SHA256.HashData(anchorRecord));

    internal bool MatchesPayload(ReadOnlySpan<byte> payload) => payload.Length == PayloadLength &&
        CryptographicOperations.FixedTimeEquals(record.AsSpan(88, 32), SHA256.HashData(payload));
}

internal enum CefMigrationWireStatus : byte { Refused = 0, Committed = 1, RecoveryRequired = 2, CommittedRecoveryRequired = 3 }

// The response binds the exact request bytes, not merely its nonce. A caller
// must separately authenticate the transport and trust the broker's receipt.
internal sealed record CefMigrationWireReply(CefMigrationWireStatus Status, int Generation)
{
    internal const int Size = 45;

    private static bool Valid(CefMigrationWireRequest request, CefMigrationWireStatus status, int generation) =>
        status switch
        {
            CefMigrationWireStatus.Refused => generation == request.Generation,
            CefMigrationWireStatus.Committed or CefMigrationWireStatus.CommittedRecoveryRequired =>
                generation == request.Generation + 1,
            CefMigrationWireStatus.RecoveryRequired => generation == -1,
            _ => false
        };

    internal byte[] Encode(CefMigrationWireRequest request)
    {
        if (!Valid(request, Status, Generation))
            throw new InvalidDataException("Invalid migration response.");
        byte[] bytes = new byte[Size];
        "VEILMIR1"u8.CopyTo(bytes);
        request.Digest().CopyTo(bytes, 8);
        bytes[40] = (byte)Status;
        BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(41, 4), Generation);
        return bytes;
    }

    internal static CefMigrationWireReply Parse(CefMigrationWireRequest request, ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != Size || !bytes[..8].SequenceEqual("VEILMIR1"u8) ||
            !CryptographicOperations.FixedTimeEquals(bytes.Slice(8, 32), request.Digest()))
            throw new InvalidDataException("Mismatched migration response.");
        var status = (CefMigrationWireStatus)bytes[40];
        int generation = BinaryPrimitives.ReadInt32LittleEndian(bytes.Slice(41, 4));
        if (!Valid(request, status, generation))
            throw new InvalidDataException("Invalid migration response fields.");
        return new(status, generation);
    }
}

// Separate receipt domain: staging is not approval or migration commit.
internal sealed record CefMigrationProposalReply(bool Staged)
{
    internal const int Size = 41;

    internal byte[] Encode(CefMigrationWireRequest request)
    {
        byte[] bytes = new byte[Size];
        "VEILMPS1"u8.CopyTo(bytes);
        request.Digest().CopyTo(bytes, 8);
        bytes[40] = Staged ? (byte)1 : (byte)0;
        return bytes;
    }

    internal static CefMigrationProposalReply Parse(CefMigrationWireRequest request, ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != Size || !bytes[..8].SequenceEqual("VEILMPS1"u8) ||
            !CryptographicOperations.FixedTimeEquals(bytes.Slice(8, 32), request.Digest()) ||
            bytes[40] > 1)
            throw new InvalidDataException("Invalid proposal staging receipt.");
        return new(bytes[40] == 1);
    }
}
