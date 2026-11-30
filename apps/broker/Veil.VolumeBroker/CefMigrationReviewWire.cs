// SPDX-License-Identifier: MPL-2.0
using System.Buffers.Binary;
using System.Security.Cryptography;
using Veil.Shared;

namespace Veil.VolumeBroker;

// One confidential review exchange on an ALREADY authenticated independent
// reviewer channel. Hashes correlate messages; they do not authenticate a
// peer or encrypt data. Never use the requesting owner's migration pipe.
internal static class CefMigrationReviewWire
{
    internal const int HeaderSize = 60;
    internal const int ReplySize = 8 + 32 + CefMigrationApproval.Size +
        CefMigrationSignedReview.SignatureSize + CefMigrationSignedReview.PublicKeySize;

    internal static byte[] Encode(Guid nonce, ReadOnlySpan<byte> package)
    {
        if (nonce == Guid.Empty || package.Length is < CefMigrationReviewExport.HeaderSize or > CefMigrationReviewExport.MaximumBytes)
            throw new InvalidDataException("Invalid review delivery.");
        byte[] frame = new byte[HeaderSize + package.Length];
        "VEILMRQ1"u8.CopyTo(frame);
        nonce.TryWriteBytes(frame.AsSpan(8, 16));
        BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(24, 4), package.Length);
        package.CopyTo(frame.AsSpan(HeaderSize));
        SHA256.HashData(frame.AsSpan(HeaderSize), frame.AsSpan(28, 32));
        return frame;
    }

    internal static int ReadLength(ReadOnlySpan<byte> header)
    {
        if (header.Length != HeaderSize || !header[..8].SequenceEqual("VEILMRQ1"u8) ||
            new Guid(header.Slice(8, 16)) == Guid.Empty)
            throw new InvalidDataException("Invalid review header.");
        int length = BinaryPrimitives.ReadInt32LittleEndian(header.Slice(24, 4));
        if (length is < CefMigrationReviewExport.HeaderSize or > CefMigrationReviewExport.MaximumBytes)
            throw new InvalidDataException("Invalid review length.");
        return length;
    }

    internal static void RequireBody(ReadOnlySpan<byte> header, ReadOnlySpan<byte> body)
    {
        if (ReadLength(header) != body.Length ||
            !CryptographicOperations.FixedTimeEquals(header.Slice(28, 32), SHA256.HashData(body)))
            throw new InvalidDataException("Review delivery body changed.");
    }

    internal static byte[] EncodeReply(ReadOnlySpan<byte> header, CefMigrationReviewSignature signed)
    {
        _ = ReadLength(header);
        if (signed.Approval.Length != CefMigrationApproval.Size ||
            signed.Signature.Length != CefMigrationSignedReview.SignatureSize ||
            signed.PublicKey.Length != CefMigrationSignedReview.PublicKeySize)
            throw new InvalidDataException("Invalid review response size.");
        byte[] reply = new byte[ReplySize];
        "VEILMRP1"u8.CopyTo(reply);
        SHA256.HashData(header, reply.AsSpan(8, 32));
        signed.Approval.CopyTo(reply, 40);
        signed.Signature.CopyTo(reply, 136);
        signed.PublicKey.CopyTo(reply, 200);
        return reply;
    }

    internal static CefMigrationReviewSignature DecodeReply(ReadOnlySpan<byte> header, ReadOnlySpan<byte> reply,
        CefMigrationReviewMaterial material, ClientIdentity owner, Guid generation, Func<byte[]> observePin)
    {
        _ = ReadLength(header);
        if (reply.Length != ReplySize || !reply[..8].SequenceEqual("VEILMRP1"u8) ||
            !CryptographicOperations.FixedTimeEquals(reply.Slice(8, 32), SHA256.HashData(header)) ||
            !CryptographicOperations.FixedTimeEquals(reply.Slice(40, 96), material.Approval.CopyRecord()))
            throw new InvalidDataException("Uncorrelated review response.");
        var signed = new CefMigrationSignedReview(reply.Slice(40, 96), reply.Slice(136, 64),
            reply.Slice(200, 91), observePin);
        _ = signed.Require(material.Request, owner, generation);
        return new(reply.Slice(40, 96).ToArray(), reply.Slice(136, 64).ToArray(), reply.Slice(200, 91).ToArray());
    }
}

// One attempt in either role; caller must retain the independently verified
// peer and owner session through all awaits, and close the connection on
// completion/refusal. This layer never publishes or consumes an approval.
internal sealed class CefMigrationReviewExchange
{
    private int attempted;

    private static bool Expected(Exception error) => error is IOException or InvalidDataException or
        UnauthorizedAccessException or InvalidOperationException or ArgumentException or OperationCanceledException or
        CryptographicException or System.ComponentModel.Win32Exception or System.Security.SecurityException;

    private static void RequireCurrent(Func<bool> current, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        if (!current()) throw new UnauthorizedAccessException("Independent review session changed.");
        cancellation.ThrowIfCancellationRequested();
    }

    private static Func<byte[]> RetainPin(Func<byte[]> observePin)
    {
        byte[] pin = observePin().ToArray();
        if (pin.Length != 32 || pin.All(value => value == 0))
            throw new UnauthorizedAccessException("Independent reviewer pin unavailable.");
        return () =>
        {
            if (!CryptographicOperations.FixedTimeEquals(pin, observePin()))
                throw new UnauthorizedAccessException("Independent reviewer pin changed.");
            return pin.ToArray();
        };
    }

    private static async Task ReadAsync(ICefMigrationMessageChannel channel, Memory<byte> target,
        bool final, Func<bool> current, CancellationToken cancellation)
    {
        int offset = 0;
        while (offset < target.Length)
        {
            RequireCurrent(current, cancellation);
            int count = await channel.ReadAsync(target[offset..], cancellation).ConfigureAwait(false);
            if (count <= 0 || count > target.Length - offset)
                throw new InvalidDataException("Invalid review read.");
            offset += count;
            if (channel.IsMessageComplete != (final && offset == target.Length))
                throw new InvalidDataException("Invalid review message boundary.");
        }
        RequireCurrent(current, cancellation);
    }

    internal async Task<CefMigrationReviewSignature?> SendAsync(ICefMigrationMessageChannel channel,
        ReadOnlyMemory<byte> package, ClientIdentity owner, Guid generation, Func<byte[]> observePin,
        Func<bool> reviewerCurrent, CancellationToken cancellation = default)
    {
        if (Interlocked.Exchange(ref attempted, 1) != 0) return null;
        byte[]? frame = null;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            timeout.CancelAfter(TimeSpan.FromMinutes(2));
            var token = timeout.Token;
            RequireCurrent(reviewerCurrent, token);
            var pinned = RetainPin(observePin);
            frame = CefMigrationReviewWire.Encode(Guid.NewGuid(), package.Span);
            var material = CefMigrationReviewExport.Read(frame.AsSpan(CefMigrationReviewWire.HeaderSize),
                owner, generation, DateTimeOffset.UtcNow);
            byte[] header = frame.AsSpan(0, CefMigrationReviewWire.HeaderSize).ToArray();
            RequireCurrent(reviewerCurrent, token);
            _ = pinned();
            await channel.WriteAsync(frame, token).ConfigureAwait(false);
            CryptographicOperations.ZeroMemory(frame);
            byte[] reply = new byte[CefMigrationReviewWire.ReplySize];
            await ReadAsync(channel, reply, true, reviewerCurrent, token).ConfigureAwait(false);
            var result = CefMigrationReviewWire.DecodeReply(header, reply, material, owner, generation, pinned);
            _ = pinned();
            RequireCurrent(reviewerCurrent, token);
            return result;
        }
        catch (Exception error) when (Expected(error)) { return null; }
        finally { if (frame is not null) CryptographicOperations.ZeroMemory(frame); }
    }

    // The trusted reviewer dispatcher must marshal to its own UI thread if
    // needed and call the explicit-review signer; no UI is supplied here.
    internal async Task<bool> ReceiveAsync(ICefMigrationMessageChannel channel, ClientIdentity owner,
        Guid generation, Func<byte[]> observePin, Func<bool> brokerCurrent,
        Func<ReadOnlyMemory<byte>, Func<bool>, CancellationToken, Task<CefMigrationReviewSignature?>> review,
        CancellationToken cancellation = default)
    {
        if (Interlocked.Exchange(ref attempted, 1) != 0) return false;
        byte[]? body = null;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            timeout.CancelAfter(TimeSpan.FromMinutes(2));
            var token = timeout.Token;
            bool Current() => !token.IsCancellationRequested && brokerCurrent();
            RequireCurrent(Current, token);
            var pinned = RetainPin(observePin);
            byte[] header = new byte[CefMigrationReviewWire.HeaderSize];
            await ReadAsync(channel, header, false, Current, token).ConfigureAwait(false);
            body = new byte[CefMigrationReviewWire.ReadLength(header)];
            await ReadAsync(channel, body, true, Current, token).ConfigureAwait(false);
            CefMigrationReviewWire.RequireBody(header, body);
            var material = CefMigrationReviewExport.Read(body, owner, generation, DateTimeOffset.UtcNow);
            RequireCurrent(Current, token);
            _ = pinned();
            bool ReviewCurrent() { _ = pinned(); return Current(); }
            var signed = await review(body, ReviewCurrent, token).ConfigureAwait(false);
            if (signed is null) return false;
            RequireCurrent(Current, token);
            CefMigrationReviewWire.RequireBody(header, body);
            byte[] reply = CefMigrationReviewWire.EncodeReply(header, signed);
            _ = CefMigrationReviewWire.DecodeReply(header, reply, material, owner, generation, pinned);
            _ = pinned();
            RequireCurrent(Current, token);
            await channel.WriteAsync(reply, token).ConfigureAwait(false);
            _ = pinned();
            RequireCurrent(Current, token);
            return true;
        }
        catch (Exception error) when (Expected(error)) { return false; }
        finally { if (body is not null) CryptographicOperations.ZeroMemory(body); }
    }
}
