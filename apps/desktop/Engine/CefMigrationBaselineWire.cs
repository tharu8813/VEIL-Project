// SPDX-License-Identifier: MPL-2.0
using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using Veil.Shared;

namespace Veil.Desktop;

// Separate read-only protocol. Correlation/digests are not authentication.
// Only an independently authenticated, retained session may use this exchange.
internal static class CefMigrationBaselineWire
{
    internal const int RequestSize = 24;
    internal const int HeaderSize = 76;
    internal const int AnchorSize = 92;

    internal static byte[] CreateRequest(Guid nonce)
    {
        if (nonce == Guid.Empty) throw new InvalidDataException("Empty baseline nonce.");
        byte[] request = new byte[RequestSize];
        "VEILBRQ1"u8.CopyTo(request);
        nonce.TryWriteBytes(request.AsSpan(8));
        return request;
    }

    internal static void ValidateRequest(ReadOnlySpan<byte> request)
    {
        if (request.Length != RequestSize || !request[..8].SequenceEqual("VEILBRQ1"u8) ||
            new Guid(request[8..]) == Guid.Empty)
            throw new InvalidDataException("Invalid baseline request.");
    }

    // Re-encode validated metadata, not the original encrypted generation.
    // The authenticated sender vouches for the semantic snapshot.
    internal static byte[] Encode(ReadOnlySpan<byte> request, CefMigrationBaseline baseline)
    {
        ValidateRequest(request);
        byte[]? payload = null;
        try
        {
            payload = baseline.Binding.Generation == 0 ? [] :
                CefLibraryMigrationPayload.Encode(baseline.Binding.Snapshot, CefMigrationUrlPolicy.Allowed);
            byte[] frame = new byte[HeaderSize + AnchorSize + payload.Length];
            "VEILBRS1"u8.CopyTo(frame);
            SHA256.HashData(request, frame.AsSpan(8, 32));
            BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(40, 4), payload.Length);
            baseline.CopyAnchor().CopyTo(frame, HeaderSize);
            payload.CopyTo(frame, HeaderSize + AnchorSize);
            SHA256.HashData(frame.AsSpan(HeaderSize), frame.AsSpan(44, 32));
            return frame;
        }
        finally { if (payload is not null) CryptographicOperations.ZeroMemory(payload); }
    }

    internal static int ReadPayloadLength(ReadOnlySpan<byte> request, ReadOnlySpan<byte> header)
    {
        ValidateRequest(request);
        if (header.Length != HeaderSize || !header[..8].SequenceEqual("VEILBRS1"u8) ||
            !CryptographicOperations.FixedTimeEquals(header.Slice(8, 32), SHA256.HashData(request)))
            throw new InvalidDataException("Mismatched baseline reply.");
        int length = BinaryPrimitives.ReadInt32LittleEndian(header.Slice(40, 4));
        if (length < 0 || length > CefMigrationWireRequest.MaximumPayloadBytes)
            throw new InvalidDataException("Invalid baseline length.");
        return length;
    }

    internal static CefMigrationBaseline Decode(ReadOnlySpan<byte> request, ReadOnlySpan<byte> header, byte[] body)
    {
        int length = ReadPayloadLength(request, header);
        if (body.Length != AnchorSize + length ||
            !CryptographicOperations.FixedTimeEquals(header.Slice(44, 32), SHA256.HashData(body)))
            throw new InvalidDataException("Invalid baseline reply body.");
        var anchor = body.AsSpan(0, AnchorSize);
        var store = new Guid(anchor.Slice(8, 16));
        byte[]? payload = length == 0 ? null : body.AsSpan(AnchorSize).ToArray();
        try { return CefMigrationBaseline.FromAuthenticated(store, anchor, payload); }
        finally { if (payload is not null) CryptographicOperations.ZeroMemory(payload); }
    }
}

// Detached single exchange: caller owns connection and guarantees session
// authority through delivery. A refusal closes the connection without data.
// No named-pipe creation, installed dispatch, approval or mutation.
internal sealed class CefMigrationBaselineExchange
{
    private int consumed;

    private static void RequireCurrent(Func<bool> current, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (!current()) throw new UnauthorizedAccessException("Baseline session changed.");
        token.ThrowIfCancellationRequested();
    }

    private static async Task ReadAsync(ICefMigrationMessageChannel channel, Memory<byte> buffer,
        bool final, Func<bool> current, CancellationToken token)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            RequireCurrent(current, token);
            int count = await channel.ReadAsync(buffer[offset..], token).ConfigureAwait(false);
            if (count <= 0 || count > buffer.Length - offset)
                throw new InvalidDataException("Invalid baseline read.");
            offset += count;
            if (channel.IsMessageComplete != (final && offset == buffer.Length))
                throw new InvalidDataException("Invalid baseline message boundary.");
        }
        RequireCurrent(current, token);
    }

    private static bool Expected(Exception e) => e is IOException or InvalidDataException or
        UnauthorizedAccessException or InvalidOperationException or ArgumentException or
        OperationCanceledException or CryptographicException or
        System.ComponentModel.Win32Exception or System.Security.SecurityException;

    internal async Task<CefMigrationBaseline?> RequestAsync(ICefMigrationMessageChannel channel,
        Func<bool> serverCurrent, CancellationToken cancellation = default)
    {
        if (Interlocked.Exchange(ref consumed, 1) != 0) return null;
        byte[]? body = null;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            timeout.CancelAfter(TimeSpan.FromMinutes(4));
            var token = timeout.Token;
            byte[] request = CefMigrationBaselineWire.CreateRequest(Guid.NewGuid());
            RequireCurrent(serverCurrent, token);
            await channel.WriteAsync(request, token).ConfigureAwait(false);
            byte[] header = new byte[CefMigrationBaselineWire.HeaderSize];
            await ReadAsync(channel, header, false, serverCurrent, token).ConfigureAwait(false);
            int length = CefMigrationBaselineWire.ReadPayloadLength(request, header);
            body = new byte[CefMigrationBaselineWire.AnchorSize + length];
            await ReadAsync(channel, body, true, serverCurrent, token).ConfigureAwait(false);
            var baseline = CefMigrationBaselineWire.Decode(request, header, body);
            RequireCurrent(serverCurrent, token);
            return baseline;
        }
        catch (Exception error) when (Expected(error)) { return null; }
        finally { if (body is not null) CryptographicOperations.ZeroMemory(body); }
    }

    internal Task<bool> RespondAsync(ICefMigrationMessageChannel channel, Func<bool> ownerCurrent,
        Func<Func<bool>, CancellationToken, Task<CefMigrationBaseline?>> read,
        CancellationToken cancellation = default) =>
        RespondUnderCustodyAsync(channel, ownerCurrent, async (deliver, current, stop) =>
        {
            var baseline = await read(current, stop).ConfigureAwait(false);
            return baseline is not null && await deliver(baseline, current, stop).ConfigureAwait(false);
        }, cancellation);

    // The trusted dispatcher owns the serial/session gate through delivery.
    // The callback is one-shot, bounded, and never exposes the encoded frame.
    internal async Task<bool> RespondUnderCustodyAsync(ICefMigrationMessageChannel channel,
        Func<bool> peerCurrent,
        Func<Func<CefMigrationBaseline, Func<bool>, CancellationToken, Task<bool>>,
            Func<bool>, CancellationToken, Task<bool>> dispatch,
        CancellationToken cancellation = default)
    {
        if (Interlocked.Exchange(ref consumed, 1) != 0) return false;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            timeout.CancelAfter(TimeSpan.FromMinutes(3));
            var token = timeout.Token;
            bool Current() => !token.IsCancellationRequested && peerCurrent();
            byte[] request = new byte[CefMigrationBaselineWire.RequestSize];
            await ReadAsync(channel, request, true, Current, token).ConfigureAwait(false);
            CefMigrationBaselineWire.ValidateRequest(request);
            RequireCurrent(Current, token);
            int delivered = 0;
            bool completed = false;
            async Task<bool> Deliver(CefMigrationBaseline baseline, Func<bool> custodyCurrent,
                CancellationToken stop)
            {
                if (Interlocked.Exchange(ref delivered, 1) != 0) return false;
                using var delivery = CancellationTokenSource.CreateLinkedTokenSource(token, stop);
                delivery.CancelAfter(TimeSpan.FromSeconds(5));
                bool Authorized() => Current() && custodyCurrent() && Current();
                byte[]? frame = null;
                try
                {
                    RequireCurrent(Authorized, delivery.Token);
                    frame = CefMigrationBaselineWire.Encode(request, baseline);
                    RequireCurrent(Authorized, delivery.Token);
                    await channel.WriteAsync(frame, delivery.Token).ConfigureAwait(false);
                    RequireCurrent(Authorized, delivery.Token);
                    completed = true;
                    return true;
                }
                finally { if (frame is not null) CryptographicOperations.ZeroMemory(frame); }
            }
            return await dispatch(Deliver, Current, token).ConfigureAwait(false) && completed;
        }
        catch (Exception error) when (Expected(error)) { return false; }
    }
}
