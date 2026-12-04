// SPDX-License-Identifier: MPL-2.0
using Veil.Shared;

namespace Veil.VolumeBroker;

// Transport completion only, not publication, durable approval or migration.
// Keeps the reviewer live until the broker validates the signed reply.
internal static class CefMigrationReviewCompletion
{
    private static ReadOnlySpan<byte> Record => "VEILMRD1"u8;

    internal static async Task WriteAsync(ICefMigrationMessageChannel channel, Func<bool> current,
        CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        if (!current()) throw new UnauthorizedAccessException("Review authority changed.");
        await channel.WriteAsync(Record.ToArray(), cancellation).ConfigureAwait(false);
        cancellation.ThrowIfCancellationRequested();
        if (!current()) throw new UnauthorizedAccessException("Review authority changed.");
    }

    internal static async Task<bool> ReadAsync(ICefMigrationMessageChannel channel, Func<bool> current,
        CancellationToken cancellation)
    {
        var frame = new byte[9];
        int used = 0;
        while (used < frame.Length)
        {
            cancellation.ThrowIfCancellationRequested();
            if (!current()) return false;
            int count = await channel.ReadAsync(frame.AsMemory(used), cancellation).ConfigureAwait(false);
            if (count <= 0 || count > frame.Length - used) return false;
            used += count;
            if (channel.IsMessageComplete)
            {
                cancellation.ThrowIfCancellationRequested();
                return used == 8 && frame.AsSpan(0, used).SequenceEqual(Record) && current();
            }
        }
        return false;
    }
}
