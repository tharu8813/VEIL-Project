// SPDX-License-Identifier: MPL-2.0
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Veil.Shared;

namespace Veil.VolumeBroker;

// Context is delivered only on the already authenticated reviewer pipe,
// after the exact hello. It is not a bearer credential or proof of unlock.
internal sealed record CefMigrationReviewContext(ClientIdentity Owner, Guid Generation);

internal static class CefMigrationReviewContextWire
{
    internal const int HeaderSize = 64;
    internal const int MaximumSidBytes = 184;
    internal const int MaximumPathBytes = 4096;
    internal const int MaximumBytes = HeaderSize + MaximumSidBytes + MaximumPathBytes;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    private static void RequireHello(ReadOnlySpan<byte> hello)
    {
        if (hello.Length != 24 || !hello[..8].SequenceEqual("VEILMRH1"u8) ||
            new Guid(hello[8..]) == Guid.Empty)
            throw new InvalidDataException("Invalid review context hello.");
    }

    private static void RequireFields(ClientIdentity owner, Guid generation)
    {
        if (generation == Guid.Empty || owner.ProcessId <= 0 || owner.SessionId <= 0 ||
            owner.CreatedFileTime <= 0 || string.IsNullOrWhiteSpace(owner.UserSid) ||
            string.IsNullOrWhiteSpace(owner.ImagePath) || !owner.UserSid.StartsWith("S-1-", StringComparison.Ordinal) ||
            owner.UserSid.AsSpan(4).IsEmpty || owner.UserSid[4..].Split('-').Any(part =>
                part.Length == 0 || part.Any(value => value is < '0' or > '9')) ||
            owner.ImagePath.Any(char.IsControl))
            throw new InvalidDataException("Invalid review context owner.");
    }

    internal static byte[] Encode(ReadOnlySpan<byte> hello, ClientIdentity owner, Guid generation)
    {
        RequireHello(hello);
        RequireFields(owner, generation);
        int sidLength = StrictUtf8.GetByteCount(owner.UserSid), pathLength = StrictUtf8.GetByteCount(owner.ImagePath);
        if (sidLength is <= 0 or > MaximumSidBytes || pathLength is <= 0 or > MaximumPathBytes)
            throw new InvalidDataException("Review context size refused.");
        byte[] frame = new byte[HeaderSize + sidLength + pathLength];
        "VEILMRC1"u8.CopyTo(frame);
        hello[8..].CopyTo(frame.AsSpan(8, 16));
        generation.TryWriteBytes(frame.AsSpan(24, 16));
        BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(40, 4), owner.ProcessId);
        BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(44, 4), owner.SessionId);
        BinaryPrimitives.WriteInt64LittleEndian(frame.AsSpan(48, 8), owner.CreatedFileTime);
        BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(56, 4), sidLength);
        BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(60, 4), pathLength);
        StrictUtf8.GetBytes(owner.UserSid, frame.AsSpan(HeaderSize, sidLength));
        StrictUtf8.GetBytes(owner.ImagePath, frame.AsSpan(HeaderSize + sidLength, pathLength));
        return frame;
    }

    internal static CefMigrationReviewContext Decode(ReadOnlySpan<byte> hello, ReadOnlySpan<byte> frame)
    {
        RequireHello(hello);
        if (frame.Length is < HeaderSize or > MaximumBytes || !frame[..8].SequenceEqual("VEILMRC1"u8) ||
            !CryptographicOperations.FixedTimeEquals(hello[8..], frame.Slice(8, 16)))
            throw new InvalidDataException("Review context correlation refused.");
        int sidLength = BinaryPrimitives.ReadInt32LittleEndian(frame.Slice(56, 4));
        int pathLength = BinaryPrimitives.ReadInt32LittleEndian(frame.Slice(60, 4));
        if (sidLength is <= 0 or > MaximumSidBytes || pathLength is <= 0 or > MaximumPathBytes ||
            frame.Length != HeaderSize + sidLength + pathLength)
            throw new InvalidDataException("Invalid review context length.");
        var owner = new ClientIdentity(BinaryPrimitives.ReadInt32LittleEndian(frame.Slice(40, 4)),
            BinaryPrimitives.ReadInt32LittleEndian(frame.Slice(44, 4)),
            StrictUtf8.GetString(frame.Slice(HeaderSize, sidLength)),
            StrictUtf8.GetString(frame.Slice(HeaderSize + sidLength, pathLength)),
            BinaryPrimitives.ReadInt64LittleEndian(frame.Slice(48, 8)));
        var generation = new Guid(frame.Slice(24, 16));
        RequireFields(owner, generation);
        return new(owner, generation);
    }

    private static void RequireCurrent(Func<bool> current, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        if (!current()) throw new UnauthorizedAccessException("Review context authority changed.");
        cancellation.ThrowIfCancellationRequested();
    }

    internal static async Task WriteAsync(ICefMigrationMessageChannel channel, ReadOnlyMemory<byte> hello,
        ClientIdentity owner, Guid generation, Func<bool> current, CancellationToken cancellation)
    {
        RequireCurrent(current, cancellation);
        byte[] frame = Encode(hello.Span, owner, generation);
        try
        {
            RequireCurrent(current, cancellation);
            await channel.WriteAsync(frame, cancellation).ConfigureAwait(false);
            RequireCurrent(current, cancellation);
        }
        finally { CryptographicOperations.ZeroMemory(frame); }
    }

    internal static async Task<CefMigrationReviewContext> ReadAsync(ICefMigrationMessageChannel channel,
        ReadOnlyMemory<byte> hello, Func<bool> current, CancellationToken cancellation)
    {
        byte[] frame = new byte[MaximumBytes + 1];
        try
        {
            int offset = 0;
            while (offset < frame.Length)
            {
                RequireCurrent(current, cancellation);
                int count = await channel.ReadAsync(frame.AsMemory(offset), cancellation).ConfigureAwait(false);
                if (count <= 0 || count > frame.Length - offset)
                    throw new InvalidDataException("Invalid review context read.");
                offset += count;
                if (!channel.IsMessageComplete) continue;
                var context = Decode(hello.Span, frame.AsSpan(0, offset));
                RequireCurrent(current, cancellation);
                return context;
            }
            throw new InvalidDataException("Oversized review context.");
        }
        finally { CryptographicOperations.ZeroMemory(frame); }
    }
}
