// SPDX-License-Identifier: MPL-2.0
using System.IO;
using System.IO.Pipes;
using System.Security.Cryptography;

namespace Veil.Shared;

// One local message exchange, deliberately separate from the ordinary command
// protocol. The caller owns and closes the connected pipe, retains independent
// peer authentication, and must not reuse the connection. No listener or
// installed endpoint is created here.
internal interface ICefMigrationMessageChannel
{
    bool IsMessageComplete { get; }
    ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellation);
    ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellation);
}

internal sealed class CefMigrationPipeChannel(PipeStream pipe) : ICefMigrationMessageChannel
{
    public bool IsMessageComplete => pipe.IsMessageComplete;
    public ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellation) =>
        pipe.ReadAsync(buffer, cancellation);
    public ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellation) =>
        pipe.WriteAsync(buffer, cancellation);

    internal static CefMigrationPipeChannel Open(PipeStream pipe)
    {
        if (!pipe.IsConnected || pipe.ReadMode != PipeTransmissionMode.Message)
            throw new InvalidDataException("Migration requires a connected message-mode pipe.");
        return new(pipe);
    }
}

internal sealed record CefMigrationExchangeResult(CefMigrationWireReply? Reply, bool RequestAttempted);

internal sealed record CefMigrationProposalExchangeResult(CefMigrationProposalReply? Reply, bool RequestAttempted)
{
    internal bool OutcomeUncertain => RequestAttempted && Reply is null;
}

internal sealed class CefMigrationMessageExchange
{
    private int attempted;

    private static void RequireCurrent(Func<bool> current, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        if (!current()) throw new UnauthorizedAccessException("Migration peer authority changed.");
        cancellation.ThrowIfCancellationRequested();
    }

    // Exact message boundary, never read into a second message. Read the
    // fixed metadata before allocating the separately bounded candidate.
    private static async Task ReadPartAsync(ICefMigrationMessageChannel channel, Memory<byte> target,
        bool final, Func<bool> current, CancellationToken cancellation)
    {
        int offset = 0;
        while (offset < target.Length)
        {
            RequireCurrent(current, cancellation);
            int count = await channel.ReadAsync(target[offset..], cancellation).ConfigureAwait(false);
            if (count <= 0 || count > target.Length - offset)
                throw new InvalidDataException("Invalid migration message read.");
            offset += count;
            bool complete = channel.IsMessageComplete;
            if (complete != (final && offset == target.Length) &&
                (complete || offset == target.Length))
                throw new InvalidDataException("Invalid migration message boundary.");
        }
        RequireCurrent(current, cancellation);
    }

    internal async Task<CefMigrationExchangeResult> SendAsync(ICefMigrationMessageChannel channel,
        CefMigrationWireRequest request, ReadOnlyMemory<byte> payload, Func<bool> serverCurrent,
        CancellationToken cancellation = default, Func<bool>? beforeSend = null)
    {
        if (Interlocked.Exchange(ref attempted, 1) != 0) return new(null, true); // consumed: never invite replay
        bool sent = false;
        byte[]? frame = null;
        try
        {
            if (!request.MatchesPayload(payload.Span)) return new(null, false);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            timeout.CancelAfter(TimeSpan.FromMinutes(5));
            RequireCurrent(serverCurrent, timeout.Token);
            frame = new byte[CefMigrationWireRequest.Size + request.PayloadLength];
            request.CopyRecord().CopyTo(frame, 0);
            payload.CopyTo(frame.AsMemory(CefMigrationWireRequest.Size));
            if (!request.MatchesPayload(frame.AsSpan(CefMigrationWireRequest.Size))) return new(null, false);
            RequireCurrent(serverCurrent, timeout.Token);
            // Caller-owned UI/source checks run once on the initiating
            // thread, immediately before the first write. After an await,
            // only the retained server identity and cancellation are checked.
            if (beforeSend is not null && !beforeSend()) return new(null, false);
            timeout.Token.ThrowIfCancellationRequested();
            sent = true; // The write may reach the server even if it throws.
            await channel.WriteAsync(frame, timeout.Token).ConfigureAwait(false);
            CryptographicOperations.ZeroMemory(frame);
            byte[] reply = new byte[CefMigrationWireReply.Size];
            await ReadPartAsync(channel, reply, true, serverCurrent, timeout.Token).ConfigureAwait(false);
            return new(CefMigrationWireReply.Parse(request, reply), true);
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            InvalidOperationException or ArgumentException or OperationCanceledException or CryptographicException or
            System.ComponentModel.Win32Exception or System.Security.SecurityException)
        {
            return new(null, sent);
        }
        finally { if (frame is not null) CryptographicOperations.ZeroMemory(frame); }
    }

    // A trusted dispatch callback must retain the same authenticated owner
    // and recheck current inside its serialization gate and before mutation.
    // No callback is invoked for a malformed or incomplete message.
    internal async Task<bool> ReceiveAsync(ICefMigrationMessageChannel channel, Func<bool> ownerCurrent,
        Func<CefMigrationWireRequest, ReadOnlyMemory<byte>, Func<bool>, CancellationToken, Task<byte[]>> dispatch,
        CancellationToken cancellation = default)
    {
        if (Interlocked.Exchange(ref attempted, 1) != 0) return false;
        byte[]? payload = null;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            timeout.CancelAfter(TimeSpan.FromSeconds(15));
            byte[] header = new byte[CefMigrationWireRequest.Size];
            await ReadPartAsync(channel, header, false, ownerCurrent, timeout.Token).ConfigureAwait(false);
            var request = CefMigrationWireRequest.Parse(header);
            payload = new byte[request.PayloadLength];
            await ReadPartAsync(channel, payload, true, ownerCurrent, timeout.Token).ConfigureAwait(false);
            if (!request.MatchesPayload(payload)) return false;
            using var operation = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            operation.CancelAfter(TimeSpan.FromMinutes(4));
            bool Current() => !operation.IsCancellationRequested && ownerCurrent();
            if (!Current()) return false;
            var reply = await dispatch(request, payload, Current, operation.Token).ConfigureAwait(false);
            _ = CefMigrationWireReply.Parse(request, reply);
            // Do not downgrade an exact committed receipt on late cancellation.
            // Delivery failure leaves the client uncertain, never permits retry.
            using var delivery = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            await channel.WriteAsync(reply, delivery.Token).ConfigureAwait(false);
            return true;
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            InvalidOperationException or ArgumentException or OperationCanceledException or CryptographicException or
            System.ComponentModel.Win32Exception or System.Security.SecurityException)
        {
            return false;
        }
        finally { if (payload is not null) CryptographicOperations.ZeroMemory(payload); }
    }
    // Proposal messages use a separate magic and a dedicated pipe. The
    // canonical migration request is restored only for digest validation.
    internal async Task<CefMigrationProposalExchangeResult> SendProposalAsync(ICefMigrationMessageChannel channel,
        CefMigrationWireRequest request, ReadOnlyMemory<byte> payload, Func<bool> serverCurrent,
        CancellationToken cancellation = default, Func<bool>? beforeSend = null)
    {
        if (Interlocked.Exchange(ref attempted, 1) != 0) return new(null, true);
        bool sent = false;
        byte[]? frame = null;
        try
        {
            if (!request.MatchesPayload(payload.Span)) return new(null, false);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            timeout.CancelAfter(TimeSpan.FromSeconds(30));
            RequireCurrent(serverCurrent, timeout.Token);
            frame = new byte[CefMigrationWireRequest.Size + request.PayloadLength];
            request.CopyRecord().CopyTo(frame, 0);
            "VEILMIP1"u8.CopyTo(frame);
            payload.CopyTo(frame.AsMemory(CefMigrationWireRequest.Size));
            if (!request.MatchesPayload(frame.AsSpan(CefMigrationWireRequest.Size))) return new(null, false);
            RequireCurrent(serverCurrent, timeout.Token);
            if (beforeSend is not null && !beforeSend()) return new(null, false);
            timeout.Token.ThrowIfCancellationRequested();
            sent = true;
            await channel.WriteAsync(frame, timeout.Token).ConfigureAwait(false);
            CryptographicOperations.ZeroMemory(frame);
            byte[] reply = new byte[CefMigrationProposalReply.Size];
            await ReadPartAsync(channel, reply, true, serverCurrent, timeout.Token).ConfigureAwait(false);
            return new(CefMigrationProposalReply.Parse(request, reply), true);
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            InvalidOperationException or ArgumentException or OperationCanceledException or CryptographicException or
            System.ComponentModel.Win32Exception or System.Security.SecurityException)
        { return new(null, sent); }
        finally { if (frame is not null) CryptographicOperations.ZeroMemory(frame); }
    }

    internal async Task<bool> ReceiveProposalAsync(ICefMigrationMessageChannel channel, Func<bool> ownerCurrent,
        Func<CefMigrationWireRequest, ReadOnlyMemory<byte>, Func<bool>, CancellationToken, Task<bool>> dispatch,
        CancellationToken cancellation = default)
    {
        if (Interlocked.Exchange(ref attempted, 1) != 0) return false;
        byte[]? payload = null;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            timeout.CancelAfter(TimeSpan.FromSeconds(15));
            byte[] header = new byte[CefMigrationWireRequest.Size];
            await ReadPartAsync(channel, header, false, ownerCurrent, timeout.Token).ConfigureAwait(false);
            if (!header.AsSpan(0, 8).SequenceEqual("VEILMIP1"u8)) return false;
            "VEILMIG1"u8.CopyTo(header);
            var request = CefMigrationWireRequest.Parse(header);
            payload = new byte[request.PayloadLength];
            await ReadPartAsync(channel, payload, true, ownerCurrent, timeout.Token).ConfigureAwait(false);
            if (!request.MatchesPayload(payload)) return false;
            bool Current() => !timeout.IsCancellationRequested && ownerCurrent();
            if (!Current()) return false;
            bool staged = await dispatch(request, payload, Current, timeout.Token).ConfigureAwait(false);
            // A staged result must remain exact even on late cancellation.
            byte[] reply = new CefMigrationProposalReply(staged).Encode(request);
            using var delivery = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            await channel.WriteAsync(reply, delivery.Token).ConfigureAwait(false);
            return true;
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            InvalidOperationException or ArgumentException or OperationCanceledException or CryptographicException or
            System.ComponentModel.Win32Exception or System.Security.SecurityException)
        { return false; }
        finally { if (payload is not null) CryptographicOperations.ZeroMemory(payload); }
    }

}
