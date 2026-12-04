// SPDX-License-Identifier: MPL-2.0
using System.Buffers.Binary;
using System.Security.Cryptography;
using Veil.Desktop;
using Veil.Shared;
using Veil.VolumeBroker;

internal static class CefMigrationReviewWireTests
{
    private static void Check(bool ok, string message)
    {
        if (!ok) throw new InvalidOperationException(message);
    }

    private sealed class Channel(byte[] input, int chunk = 13) : ICefMigrationMessageChannel
    {
        private byte[] data = input;
        private int offset;
        internal Func<byte[], byte[]>? Reply;
        internal Action? OnRead, OnWrite;
        internal byte[]? Written;
        internal ReadOnlyMemory<byte> RetainedWrite;
        internal int Writes;
        internal int? Boundary;
        public bool IsMessageComplete => offset == (Boundary ?? data.Length);
        public ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellation)
        {
            cancellation.ThrowIfCancellationRequested();
            int count = Math.Min(Math.Min(buffer.Length, chunk),
                Math.Min(data.Length - offset, (Boundary ?? data.Length) - offset));
            if (count <= 0) return ValueTask.FromResult(0);
            data.AsMemory(offset, count).CopyTo(buffer);
            offset += count;
            OnRead?.Invoke();
            return ValueTask.FromResult(count);
        }
        public ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellation)
        {
            cancellation.ThrowIfCancellationRequested();
            Writes++;
            RetainedWrite = buffer;
            Written = buffer.ToArray();
            if (Reply is not null) { data = Reply(Written); offset = 0; }
            OnWrite?.Invoke();
            return ValueTask.CompletedTask;
        }
    }

    internal static async Task RunAsync()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] pin = SHA256.HashData(key.ExportSubjectPublicKeyInfo());
        var owner = new ClientIdentity(101, 1, "S-1-5-21-1-2-3-1001", @"C:\fixture\Veil.Desktop.exe", 123456);
        Guid generation = Guid.NewGuid(), store = Guid.NewGuid();
        var anchor = CefLibraryAnchorState.CreateGenesis(store, "review-wire-fixture"u8.ToArray());
        var baseline = CefMigrationBaseline.FromAuthenticated(store, anchor.CopyRecord(), null);
        var source = new CefLibraryProjection([new PageEntry("review", "https://example.invalid/", DateTimeOffset.UnixEpoch)], [], []);
        byte[] candidate = CefLibraryMigrationPayload.Encode(new(1, source), CefMigrationUrlPolicy.Allowed);
        var request = CefMigrationWireRequest.Create(Guid.NewGuid(), store, 0, 0, anchor.CopyRecord(), candidate);
        byte[] package = CefMigrationJointObservation.Run(() => baseline, () => source, () => true,
            observe => CefMigrationReviewExport.Create(request, candidate, owner, generation, observe, () => true))
            ?? throw new InvalidOperationException("Review wire fixture refused.");
        CefMigrationReviewSignature Sign(ReadOnlySpan<byte> bytes) =>
            new CefMigrationReviewSigner().Sign(bytes, owner, generation, key, () => pin, () => true, _ => true)
                ?? throw new InvalidOperationException("Fixture signer refused.");
        var signature = Sign(package);
        try
        {
            foreach (string mode in new[] { "valid", "denied", "zero-pin", "pin-changed", "revoked", "cancelled",
                "foreign-nonce", "bad-magic", "wrong-approval", "bad-signature", "bad-key", "truncated", "trailing", "split" })
            {
                bool live = mode != "denied";
                byte[] trusted = mode == "zero-pin" ? new byte[32] : pin.ToArray();
                using var cancel = new CancellationTokenSource();
                var channel = new Channel([])
                {
                    Reply = frame =>
                    {
                        var header = frame.AsSpan(0, CefMigrationReviewWire.HeaderSize).ToArray();
                        CefMigrationReviewWire.RequireBody(header, frame.AsSpan(CefMigrationReviewWire.HeaderSize));
                        Check(frame.AsSpan(CefMigrationReviewWire.HeaderSize).SequenceEqual(package), "Wrong package sent.");
                        if (mode == "foreign-nonce") Guid.NewGuid().TryWriteBytes(header.AsSpan(8, 16));
                        byte[] reply = CefMigrationReviewWire.EncodeReply(header, signature);
                        if (mode == "bad-magic") reply[0] ^= 1;
                        if (mode == "wrong-approval") reply[48] ^= 1;
                        if (mode == "bad-signature") reply[136] ^= 1;
                        if (mode == "bad-key") reply[200] ^= 1;
                        if (mode == "truncated") return reply[..^1];
                        if (mode == "trailing") return [.. reply, 0];
                        return reply;
                    }
                };
                if (mode == "split") channel.Boundary = 20;
                if (mode == "pin-changed") channel.OnRead = () => trusted = new byte[32];
                if (mode == "revoked") channel.OnRead = () => live = false;
                if (mode == "cancelled") channel.OnRead = cancel.Cancel;
                var exchange = new CefMigrationReviewExchange();
                var result = await exchange.SendAsync(channel, package, owner, generation, () => trusted, () => live, cancel.Token);
                Check((result is not null) == (mode == "valid"), "Review wire sender: " + mode);
                int writes = channel.Writes;
                Check(writes == (mode is "denied" or "zero-pin" ? 0 : 1), "Unexpected review send: " + mode);
                Check(channel.RetainedWrite.ToArray().All(b => b == 0), "Sent review frame not cleared.");
                if (result is not null) Check(result.Approval.SequenceEqual(signature.Approval), "Signed approval changed.");
                Check(await exchange.SendAsync(channel, package, owner, generation, () => pin, () => true) is null &&
                    channel.Writes == writes, "Review sender reused.");
            }

            foreach (string mode in new[] { "valid", "bad-header", "zero-nonce", "oversized", "short-length", "body-tamper",
                "truncated", "trailing", "split-header", "split-body", "wrong-owner", "wrong-generation",
                "denied", "revoked-read", "refused", "revoked-review", "cancelled-review", "pin-changed",
                "mutated-body", "wrong-approval", "late-revocation" })
            {
                byte[] frame = CefMigrationReviewWire.Encode(Guid.NewGuid(), package);
                if (mode == "bad-header") frame[0] ^= 1;
                if (mode == "zero-nonce") Array.Clear(frame, 8, 16);
                if (mode == "oversized") BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(24, 4), int.MaxValue);
                if (mode == "short-length") BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(24, 4), 1);
                if (mode == "body-tamper") frame[^1] ^= 1;
                if (mode == "truncated") frame = frame[..^1];
                if (mode == "trailing") frame = [.. frame, 0];
                var channel = new Channel(frame);
                if (mode == "split-header") channel.Boundary = CefMigrationReviewWire.HeaderSize;
                if (mode == "split-body") channel.Boundary = CefMigrationReviewWire.HeaderSize + 20;
                bool live = mode != "denied";
                byte[] trusted = pin.ToArray();
                using var cancel = new CancellationTokenSource();
                if (mode == "revoked-read") channel.OnRead = () => live = false;
                if (mode == "late-revocation") channel.OnWrite = () => live = false;
                int reviews = 0;
                ReadOnlyMemory<byte> retained = default;
                Task<CefMigrationReviewSignature?> Review(ReadOnlyMemory<byte> bytes, Func<bool> current, CancellationToken stop)
                {
                    reviews++;
                    retained = bytes;
                    Check(current() && !stop.IsCancellationRequested && bytes.Span.SequenceEqual(package), "Invalid reviewer admission.");
                    if (mode == "refused") return Task.FromResult<CefMigrationReviewSignature?>(null);
                    var signed = Sign(bytes.Span);
                    if (mode == "revoked-review") live = false;
                    if (mode == "cancelled-review") cancel.Cancel();
                    if (mode == "pin-changed") trusted = new byte[32];
                    if (mode == "mutated-body" && System.Runtime.InteropServices.MemoryMarshal.TryGetArray(bytes, out var segment))
                        segment.Array![segment.Offset + segment.Count - 1] ^= 1;
                    if (mode == "wrong-approval") signed.Approval[8] ^= 1;
                    return Task.FromResult<CefMigrationReviewSignature?>(signed);
                }
                var exchange = new CefMigrationReviewExchange();
                bool result = await exchange.ReceiveAsync(channel, mode == "wrong-owner" ? owner with { ProcessId = 102 } : owner,
                    mode == "wrong-generation" ? Guid.NewGuid() : generation, () => trusted, () => live, Review, cancel.Token);
                bool reviewed = mode is "valid" or "refused" or "revoked-review" or "cancelled-review" or
                    "pin-changed" or "mutated-body" or "wrong-approval" or "late-revocation";
                Check(result == (mode == "valid") && reviews == (reviewed ? 1 : 0), "Review wire receiver: " + mode);
                Check(channel.Writes == (mode is "valid" or "late-revocation" ? 1 : 0), "Unexpected review reply: " + mode);
                Check(retained.ToArray().All(b => b == 0), "Received review material not cleared.");
                Check(!await exchange.ReceiveAsync(channel, owner, generation, () => pin, () => true, Review), "Reviewer reused.");
                CryptographicOperations.ZeroMemory(frame);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(package);
            CryptographicOperations.ZeroMemory(candidate);
        }
        Console.WriteLine("PASS: independent review wire, exact signature correlation and retained peer checks (35 scenarios)");
    }
}
