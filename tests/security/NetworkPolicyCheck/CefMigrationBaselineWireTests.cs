// SPDX-License-Identifier: MPL-2.0
using System.Buffers.Binary;
using Veil.Desktop;
using Veil.Shared;
using Veil.VolumeBroker;

internal static class CefMigrationBaselineWireTests
{
    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private sealed class Channel(byte[] input, int chunk = 7) : ICefMigrationMessageChannel
    {
        private byte[] data = input;
        private int offset;
        internal Action? OnRead;
        internal Func<byte[], byte[]>? Reply;
        internal byte[]? Written;
        internal int WriteCount;
        internal int? Boundary;
        public bool IsMessageComplete => offset == (Boundary ?? data.Length);

        public ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellation)
        {
            cancellation.ThrowIfCancellationRequested();
            int remaining = (Boundary ?? data.Length) - offset;
            int count = Math.Min(Math.Min(buffer.Length, chunk), Math.Min(data.Length - offset, remaining));
            if (count <= 0) return ValueTask.FromResult(0);
            data.AsMemory(offset, count).CopyTo(buffer);
            offset += count;
            OnRead?.Invoke();
            return ValueTask.FromResult(count);
        }

        public ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellation)
        {
            cancellation.ThrowIfCancellationRequested();
            Written = buffer.ToArray();
            WriteCount++;
            if (Reply is not null)
            {
                data = Reply(Written);
                offset = 0;
            }
            return ValueTask.CompletedTask;
        }
    }

    internal static async Task RunAsync()
    {
        var store = Guid.NewGuid();
        var anchor = CefLibraryAnchorState.CreateGenesis(store, "baseline-wire-fixture"u8.ToArray());
        var baseline = CefMigrationBaseline.FromAuthenticated(store, anchor.CopyRecord(), null);
        foreach (string fault in new[] { "valid", "foreign-nonce", "bad-magic", "oversized",
            "negative-length", "body-tamper", "truncated", "trailing", "split-header", "split-body",
            "revoked", "cancelled", "denied" })
        {
            using var cancellation = new CancellationTokenSource();
            bool current = fault != "denied";
            var channel = new Channel([])
            {
                Reply = request =>
                {
                    byte[] frame = CefMigrationBaselineWire.Encode(
                        fault == "foreign-nonce" ? CefMigrationBaselineWire.CreateRequest(Guid.NewGuid()) : request, baseline);
                    switch (fault)
                    {
                        case "bad-magic": frame[0] ^= 1; break;
                        case "oversized": BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(40, 4),
                            CefMigrationWireRequest.MaximumPayloadBytes + 1); break;
                        case "negative-length": BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(40, 4), -1); break;
                        case "body-tamper": frame[^1] ^= 1; break;
                        case "truncated": return frame[..^1];
                        case "trailing": return [..frame, 0];
                    }
                    return frame;
                }
            };
            if (fault == "split-header") channel.Boundary = CefMigrationBaselineWire.HeaderSize;
            if (fault == "split-body") channel.Boundary = CefMigrationBaselineWire.HeaderSize + 10;
            if (fault == "revoked") channel.OnRead = () => current = false;
            if (fault == "cancelled") channel.OnRead = cancellation.Cancel;
            var exchange = new CefMigrationBaselineExchange();
            var result = await exchange.RequestAsync(channel, () => current, cancellation.Token);
            Check((result is not null) == (fault == "valid"), "Baseline client: " + fault);
            if (result is not null)
                Check(result.StoreId == store && result.CopyAnchor().SequenceEqual(anchor.CopyRecord()) &&
                    result.Binding.Generation == 0 && result.Binding.Snapshot.Revision == 0, "Baseline identity.");
            int writes = channel.WriteCount;
            Check(await exchange.RequestAsync(channel, () => true) is null && channel.WriteCount == writes,
                "Baseline client replay.");
            if (fault == "denied") Check(writes == 0, "Denied client sent a request.");
        }

        foreach (string fault in new[] { "valid", "malformed", "zero-nonce", "trailing", "truncated",
            "revoked-before-read", "revoked-in-read", "cancelled-in-read", "missing" })
        {
            byte[] request = CefMigrationBaselineWire.CreateRequest(Guid.NewGuid());
            if (fault == "malformed") request[0] ^= 1;
            if (fault == "zero-nonce") Array.Clear(request, 8, 16);
            if (fault == "trailing") request = [..request, 0];
            if (fault == "truncated") request = request[..^1];
            var channel = new Channel(request);
            using var cancellation = new CancellationTokenSource();
            bool current = true;
            if (fault == "revoked-before-read") channel.OnRead = () => current = false;
            int reads = 0;
            Task<CefMigrationBaseline?> Read(Func<bool> authorized, CancellationToken token)
            {
                reads++;
                Check(authorized() && !token.IsCancellationRequested, "Invalid read admission.");
                if (fault == "revoked-in-read") current = false;
                if (fault == "cancelled-in-read") cancellation.Cancel();
                return Task.FromResult<CefMigrationBaseline?>(fault == "missing" ? null : baseline);
            }
            var exchange = new CefMigrationBaselineExchange();
            bool result = await exchange.RespondAsync(channel, () => current, Read, cancellation.Token);
            Check(result == (fault == "valid") && channel.WriteCount == (fault == "valid" ? 1 : 0),
                "Baseline server: " + fault);
            Check(reads == (fault is "valid" or "revoked-in-read" or "cancelled-in-read" or "missing" ? 1 : 0),
                "Invalid request reached baseline reader: " + fault);
            Check(!await exchange.RespondAsync(channel, () => true, Read), "Baseline server replay.");
        }
        Console.WriteLine("PASS: detached read-only baseline wire exchange (22 scenarios)");
    }
}
