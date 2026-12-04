// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using Veil.Shared;

internal static class CefMigrationMessageTests
{
    private static void Check(bool value, string message)
    {
        if (!value) throw new InvalidOperationException(message);
    }

    private sealed class Channel(byte[][] messages, int fragment = 17) : ICefMigrationMessageChannel
    {
        private int message, offset;
        public bool IsMessageComplete { get; private set; }
        internal int Reads, Writes;
        internal bool FailWrite;
        internal byte[]? Written;
        internal Memory<byte> LastRead;
        internal ReadOnlyMemory<byte> LastWrite;
        internal Action? OnRead;
        public ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellation)
        {
            cancellation.ThrowIfCancellationRequested();
            Reads++;
            LastRead = buffer;
            if (message >= messages.Length) return ValueTask.FromResult(0);
            byte[] data = messages[message];
            int count = Math.Min(fragment, Math.Min(buffer.Length, data.Length - offset));
            data.AsMemory(offset, count).CopyTo(buffer);
            offset += count;
            IsMessageComplete = offset == data.Length;
            if (IsMessageComplete) { message++; offset = 0; }
            OnRead?.Invoke();
            return ValueTask.FromResult(count);
        }

        public ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellation)
        {
            cancellation.ThrowIfCancellationRequested();
            Writes++;
            LastWrite = buffer;
            Written = buffer.ToArray();
            if (FailWrite) throw new IOException("fixture write interrupted");
            return ValueTask.CompletedTask;
        }
    }

    internal static async Task RunAsync()
    {
        byte[] payload = "synthetic migration candidate"u8.ToArray();
        var request = CefMigrationWireRequest.Create(Guid.NewGuid(), Guid.NewGuid(), 0, 0, new byte[92], payload);
        byte[] header = request.CopyRecord();
        byte[] frame = [..header, ..payload];
        var committed = new CefMigrationWireReply(CefMigrationWireStatus.Committed, 1);
        byte[] response = committed.Encode(request);

        foreach (string fault in new[] { "", "header-only", "truncated-header", "split-message", "truncated-payload",
            "extra-byte", "bad-hash", "bad-length", "foreign-header", "owner-denied", "owner-revoked",
            "cancelled", "dispatch-error", "bad-reply", "reply-lost", "late-cancel", "second-message" })
        {
            byte[] wrongLength = frame.ToArray();
            System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(wrongLength.AsSpan(84, 4), int.MaxValue);
            byte[] wrongHash = frame.ToArray(); wrongHash[^1] ^= 1;
            byte[] foreign = frame.ToArray(); foreign[0] ^= 1;
            byte[][] messages = fault switch
            {
                "header-only" => [header],
                "truncated-header" => [header[..^1]],
                "split-message" => [header, payload],
                "truncated-payload" => [frame[..^1]],
                "extra-byte" => [[..frame, 0]],
                "bad-hash" => [wrongHash],
                "bad-length" => [wrongLength],
                "foreign-header" => [foreign],
                "second-message" => [frame, frame],
                _ => [frame]
            };
            var channel = new Channel(messages) { FailWrite = fault == "reply-lost" };
            bool live = fault != "owner-denied";
            if (fault == "owner-revoked") channel.OnRead = () => live = false;
            using var cancellation = new CancellationTokenSource();
            if (fault == "cancelled") cancellation.Cancel();
            var exchange = new CefMigrationMessageExchange();
            int dispatched = 0;
            ReadOnlyMemory<byte> retained = default;
            Task<byte[]> Dispatch(CefMigrationWireRequest observed, ReadOnlyMemory<byte> candidate,
                Func<bool> current, CancellationToken operation)
            {
                dispatched++;
                retained = candidate;
                Check(observed.CopyRecord().SequenceEqual(header) && candidate.Span.SequenceEqual(payload) &&
                    current() && !operation.IsCancellationRequested, "migration dispatch boundary: " + fault);
                if (fault == "dispatch-error") throw new IOException("fixture dispatch failed");
                if (fault == "late-cancel") cancellation.Cancel();
                return Task.FromResult(fault == "bad-reply" ? new byte[45] : response);
            }
            bool sent = await exchange.ReceiveAsync(channel, () => live, Dispatch, cancellation.Token);
            bool dispatchedExpected = fault is "" or "dispatch-error" or "bad-reply" or "reply-lost" or "late-cancel" or "second-message";
            bool replyExpected = fault is "" or "late-cancel" or "second-message";
            Check(dispatched == (dispatchedExpected ? 1 : 0) && sent == replyExpected &&
                channel.Writes == (replyExpected || fault == "reply-lost" ? 1 : 0), "migration receive: " + fault);
            if (dispatchedExpected) Check(retained.Span.SequenceEqual(new byte[retained.Length]), "migration payload not cleared");
            if (replyExpected) Check(channel.Written!.SequenceEqual(response), "exact committed receipt changed");
            Check(!await exchange.ReceiveAsync(channel, () => true, Dispatch) &&
                dispatched == (dispatchedExpected ? 1 : 0), "migration connection replay");
        }

        foreach (string fault in new[] { "", "wrong-payload", "server-denied", "cancelled", "write-error",
            "missing-reply", "truncated-reply", "extra-reply", "foreign-reply", "server-revoked" })
        {
            byte[] foreignReply = response.ToArray(); foreignReply[8] ^= 1;
            byte[][] messages = fault switch
            {
                "missing-reply" => [],
                "truncated-reply" => [response[..^1]],
                "extra-reply" => [[..response, 0]],
                "foreign-reply" => [foreignReply],
                _ => [response]
            };
            var channel = new Channel(messages) { FailWrite = fault == "write-error" };
            bool live = fault != "server-denied";
            if (fault == "server-revoked") channel.OnRead = () => live = false;
            using var cancellation = new CancellationTokenSource();
            if (fault == "cancelled") cancellation.Cancel();
            var exchange = new CefMigrationMessageExchange();
            var result = await exchange.SendAsync(channel, request,
                fault == "wrong-payload" ? new byte[payload.Length] : payload, () => live, cancellation.Token);
            bool attempted = fault is not ("wrong-payload" or "server-denied" or "cancelled");
            Check(result.RequestAttempted == attempted && (result.Reply == committed) == (fault == "") &&
                channel.Writes == (attempted ? 1 : 0), "migration send: " + fault);
            if (attempted)
            {
                Check(channel.Written!.SequenceEqual(frame), "migration write not a single exact message");
                Check(channel.LastWrite.Span.SequenceEqual(new byte[channel.LastWrite.Length]), "migration send buffer not cleared");
            }
            var replay = await exchange.SendAsync(channel, request, payload, () => true);
            Check(replay.Reply is null && replay.RequestAttempted && channel.Writes == (attempted ? 1 : 0),
                "migration send replay");
        }
        await ProposalCases(request, payload, frame, response);
        CryptographicOperations.ZeroMemory(payload);
        CryptographicOperations.ZeroMemory(frame);
        Console.WriteLine("PASS: one-message migration exchange, bounds, peer checks and uncertain receipt");
    }
    private static async Task ProposalCases(CefMigrationWireRequest request, byte[] payload, byte[] commitFrame, byte[] commitReply)
    {
        byte[] frame = commitFrame.ToArray();
        "VEILMIP1"u8.CopyTo(frame);
        byte[] staged = new CefMigrationProposalReply(true).Encode(request);
        foreach (string mode in new[] { "valid", "refused", "commit-domain", "split", "bad-hash",
            "extra", "revoked", "reply-lost", "late-cancel", "second-message" })
        {
            byte[] corrupt = frame.ToArray(); corrupt[^1] ^= 1;
            byte[][] messages = mode switch
            {
                "commit-domain" => [commitFrame],
                "split" => [frame[..CefMigrationWireRequest.Size], payload],
                "bad-hash" => [corrupt],
                "extra" => [[..frame, 0]],
                "second-message" => [frame, frame],
                _ => [frame]
            };
            var channel = new Channel(messages) { FailWrite = mode == "reply-lost" };
            bool current = true;
            if (mode == "revoked") channel.OnRead = () => current = false;
            int calls = 0;
            ReadOnlyMemory<byte> retained = default;
            using var cancel = new CancellationTokenSource();
            var exchange = new CefMigrationMessageExchange();
            Task<bool> Stage(CefMigrationWireRequest observed, ReadOnlyMemory<byte> candidate, Func<bool> live, CancellationToken stop)
            {
                calls++;
                retained = candidate;
                Check(observed.CopyRecord().SequenceEqual(request.CopyRecord()) &&
                    candidate.Span.SequenceEqual(payload) && live(), "Proposal identity changed");
                if (mode == "late-cancel") cancel.Cancel();
                return Task.FromResult(mode != "refused");
            }
            bool sent = await exchange.ReceiveProposalAsync(channel, () => current, Stage, cancel.Token);
            bool expected = mode is "valid" or "refused" or "reply-lost" or "late-cancel" or "second-message";
            Check(calls == (expected ? 1 : 0) && sent == (expected && mode != "reply-lost"), "Proposal dispatch: " + mode);
            if (expected) Check(retained.Span.SequenceEqual(new byte[retained.Length]), "Proposal input not cleared");
            if (sent) Check(CefMigrationProposalReply.Parse(request, channel.Written!).Staged == (mode != "refused"), "Proposal receipt");
            Check(!await exchange.ReceiveProposalAsync(channel, () => true, Stage), "Proposal replay");
        }
        foreach (string mode in new[] { "valid", "refused", "commit-reply", "foreign", "lost", "before-send", "write-error", "server-revoked" })
        {
            byte[] foreign = staged.ToArray(); foreign[8] ^= 1;
            byte[][] messages = mode switch
            {
                "refused" => [new CefMigrationProposalReply(false).Encode(request)],
                "commit-reply" => [commitReply],
                "foreign" => [foreign],
                "lost" => [],
                _ => [staged]
            };
            var channel = new Channel(messages) { FailWrite = mode == "write-error" };
            bool live = true;
            if (mode == "server-revoked") channel.OnRead = () => live = false;
            var exchange = new CefMigrationMessageExchange();
            var result = await exchange.SendProposalAsync(channel, request, payload, () => live,
                beforeSend: () => mode != "before-send");
            Check(result.RequestAttempted == (mode != "before-send") &&
                result.OutcomeUncertain == (mode is not ("valid" or "refused" or "before-send")) &&
                result.Reply?.Staged == (mode == "valid" ? true : mode == "refused" ? false : (bool?)null),
                "Proposal send receipt: " + mode);
            if (result.RequestAttempted)
                Check(channel.Written!.SequenceEqual(frame) &&
                    channel.LastWrite.Span.SequenceEqual(new byte[channel.LastWrite.Length]), "Proposal write or clearing");
            Check((await exchange.SendProposalAsync(channel, request, payload, () => true)).OutcomeUncertain, "Proposal send replay");
        }
        Console.WriteLine("PASS: isolated proposal domain and receipt (18 scenarios)");
    }

}
