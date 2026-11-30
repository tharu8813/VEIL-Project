// SPDX-License-Identifier: MPL-2.0
using System.Buffers.Binary;
using System.IO;
using Veil.Shared;

namespace Veil.Desktop;

internal sealed record CefMigrationDestinationBinding(int Generation, CefLibraryMigrationSnapshot Snapshot);

// Detached result of a broker-authenticated read. This constructor checks
// structure, not authenticity; it may only consume an independently verified
// anchor and exact authenticated payload, never arbitrary local files.
internal sealed class CefMigrationBaseline
{
    private readonly byte[] anchor;
    internal Guid StoreId { get; }
    internal CefMigrationDestinationBinding Binding { get; }

    private CefMigrationBaseline(Guid store, byte[] anchor, CefMigrationDestinationBinding binding)
    {
        StoreId = store;
        this.anchor = anchor;
        Binding = binding;
    }

    internal byte[] CopyAnchor() => anchor.ToArray();

    internal static CefMigrationBaseline FromAuthenticated(Guid store, ReadOnlySpan<byte> anchor,
        byte[]? payload)
    {
        if (store == Guid.Empty || anchor.Length != 92 || !anchor[..8].SequenceEqual("VEILANC1"u8) ||
            new Guid(anchor.Slice(8, 16)) != store || anchor.Slice(24, 32).SequenceEqual(new byte[32]))
            throw new InvalidDataException("Invalid migration baseline anchor.");
        int generation = BinaryPrimitives.ReadInt32LittleEndian(anchor.Slice(56, 4));
        if (generation < 0 || generation > CefMigrationWireRequest.MaximumGeneration)
            throw new InvalidDataException("Invalid migration baseline generation.");
        CefLibraryMigrationSnapshot snapshot;
        if (generation == 0)
        {
            if (payload is not null || !anchor.Slice(60, 32).SequenceEqual(new byte[32]))
                throw new InvalidDataException("Invalid authenticated genesis.");
            snapshot = new(0, new([], [], []));
        }
        else
        {
            if (payload is null || !CefLibraryMigrationPayload.TryDecode(payload, CefMigrationUrlPolicy.Allowed, out var decoded) ||
                decoded is null || decoded.Revision == ulong.MaxValue)
                throw new InvalidDataException("Invalid authenticated migration snapshot.");
            snapshot = decoded;
        }
        return new(store, anchor.ToArray(), new(generation, snapshot));
    }
}
