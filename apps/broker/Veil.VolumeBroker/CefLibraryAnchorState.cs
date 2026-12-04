// SPDX-License-Identifier: MPL-2.0
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Veil.VolumeBroker;

// Prospective independently protected anchor record. Its bytes are NOT a
// signature or evidence of durable storage. A trusted external store must
// bind the expected store ID and exact protected-root digest to enrollment.
internal sealed class CefLibraryAnchorState
{
    internal const int Size = 92;
    private readonly byte[] bytes;
    private CefLibraryAnchorState(byte[] bytes) => this.bytes = bytes;

    internal Guid StoreId => new(bytes.AsSpan(8, 16));
    internal int Generation => BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(56, 4));
    internal byte[] CopyRecord() => bytes.ToArray();
    internal CefLibraryGenerationAnchor CopyAnchor() => new(Generation, bytes.AsSpan(60, 32).ToArray());

    internal static CefLibraryAnchorState Parse(ReadOnlySpan<byte> record)
    {
        if (record.Length != Size || !record[..8].SequenceEqual("VEILANC1"u8))
            throw new InvalidDataException("Invalid library anchor format.");
        byte[] detached = record.ToArray();
        var state = new CefLibraryAnchorState(detached);
        if (state.StoreId == Guid.Empty ||
            state.Generation < 0 || state.Generation > CefLibraryGenerationCatalog.MaximumGenerations ||
            CryptographicOperations.FixedTimeEquals(detached.AsSpan(24, 32), new byte[32]) ||
            (state.Generation == 0 && !CryptographicOperations.FixedTimeEquals(detached.AsSpan(60, 32), new byte[32])))
            throw new InvalidDataException("Invalid library anchor fields.");
        return state;
    }

    // Explicit enrollment only. Never synthesize genesis when a read fails.
    internal static CefLibraryAnchorState CreateGenesis(Guid store, ReadOnlySpan<byte> protectedRoot)
    {
        if (store == Guid.Empty || protectedRoot.Length is <= 0 or > 16384)
            throw new InvalidDataException("Invalid library anchor enrollment.");
        byte[] record = new byte[Size];
        "VEILANC1"u8.CopyTo(record);
        if (!store.TryWriteBytes(record.AsSpan(8, 16)))
            throw new InvalidOperationException("Cannot encode library anchor store.");
        SHA256.HashData(protectedRoot, record.AsSpan(24, 32));
        return Parse(record);
    }

    internal void RequireRoot(Guid store, ReadOnlySpan<byte> protectedRoot)
    {
        if (store != StoreId || protectedRoot.Length is <= 0 or > 16384 ||
            !CryptographicOperations.FixedTimeEquals(bytes.AsSpan(24, 32), SHA256.HashData(protectedRoot)))
            throw new InvalidDataException("Library anchor root binding mismatch.");
    }

    internal bool Matches(CefLibraryAnchorState? other) => other is not null &&
        CryptographicOperations.FixedTimeEquals(bytes, other.bytes);

    // Internal candidate constructor, not a publication permit. Only
    // authenticated readback from a retained, durably published generation
    // may be used by the future coordinator.
    internal CefLibraryAnchorState Next(int generation, ReadOnlySpan<byte> previous, ReadOnlySpan<byte> tag)
    {
        if (Generation >= CefLibraryGenerationCatalog.MaximumGenerations || generation != Generation + 1 ||
            previous.Length != 32 || tag.Length != 32 ||
            !CryptographicOperations.FixedTimeEquals(previous, bytes.AsSpan(60, 32)))
            throw new InvalidDataException("Library anchor successor mismatch.");
        byte[] next = CopyRecord();
        BinaryPrimitives.WriteInt32LittleEndian(next.AsSpan(56, 4), generation);
        tag.CopyTo(next.AsSpan(60, 32));
        return Parse(next);
    }

    internal bool IsImmediateSuccessor(CefLibraryAnchorState candidate) =>
        Generation < CefLibraryGenerationCatalog.MaximumGenerations &&
        candidate.Generation == Generation + 1 &&
        CryptographicOperations.FixedTimeEquals(bytes.AsSpan(0, 56), candidate.bytes.AsSpan(0, 56));
}

internal enum CefLibraryAnchorOutcome { Unchanged, CandidateObserved, RecoveryRequired }

// Readback classification only. CandidateObserved is not proof of flush
// or durability; exceptions/missing data must never trigger blind retry,
// reset, or rollback. Caller owns serialization and the protected store.
internal static class CefLibraryAnchorTransition
{
    internal static CefLibraryAnchorOutcome Observe(CefLibraryAnchorState expected,
        CefLibraryAnchorState candidate, CefLibraryAnchorState? observed)
    {
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentNullException.ThrowIfNull(candidate);
        if (!expected.IsImmediateSuccessor(candidate))
            throw new InvalidDataException("Invalid library anchor transition.");
        if (candidate.Matches(observed)) return CefLibraryAnchorOutcome.CandidateObserved;
        if (expected.Matches(observed)) return CefLibraryAnchorOutcome.Unchanged;
        return CefLibraryAnchorOutcome.RecoveryRequired;
    }
}
