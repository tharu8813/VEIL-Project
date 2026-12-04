// SPDX-License-Identifier: MPL-2.0
using System.Buffers.Binary;
using Veil.Shared;
using Veil.VolumeBroker;

internal static class CefMigrationReviewContextTests
{
    private static void Check(bool value, string message)
    {
        if (!value) throw new InvalidOperationException(message);
    }

    private sealed class Channel(byte[] input) : ICefMigrationMessageChannel
    {
        private int offset;
        internal int Boundary = input.Length;
        internal Action? AfterRead, AfterWrite;
        internal ReadOnlyMemory<byte> Written;
        internal Memory<byte> LastRead;
        internal int Writes;
        public bool IsMessageComplete => offset >= Boundary;
        public ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellation)
        {
            cancellation.ThrowIfCancellationRequested();
            int count = Math.Min(9, Math.Min(buffer.Length, Math.Min(input.Length - offset, Boundary - offset)));
            if (count <= 0) return ValueTask.FromResult(0);
            LastRead = buffer;
            input.AsMemory(offset, count).CopyTo(buffer);
            offset += count;
            AfterRead?.Invoke();
            return ValueTask.FromResult(count);
        }
        public ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellation)
        {
            cancellation.ThrowIfCancellationRequested();
            Written = buffer;
            Writes++;
            AfterWrite?.Invoke();
            return ValueTask.CompletedTask;
        }
    }

    internal static async Task RunAsync()
    {
        byte[] hello = new byte[24];
        "VEILMRH1"u8.CopyTo(hello);
        Guid.NewGuid().TryWriteBytes(hello.AsSpan(8));
        var owner = new ClientIdentity(101, 1, "S-1-5-21-1-2-3-1001", @"C:\fixture\Veil.Desktop.exe", 123456);
        Guid generation = Guid.NewGuid();
        byte[] valid = CefMigrationReviewContextWire.Encode(hello, owner, generation);
        foreach (string mode in new[] { "valid", "wrong-hello", "bad-magic", "zero-generation", "zero-pid", "zero-session",
            "zero-time", "oversized-sid", "oversized-path", "invalid-utf8", "bad-sid", "control-path",
            "trailing", "truncated", "split", "oversized-frame", "revoked", "cancelled" })
        {
            byte[] frame = valid.ToArray();
            switch (mode)
            {
                case "wrong-hello": frame[8] ^= 1; break;
                case "bad-magic": frame[0] ^= 1; break;
                case "zero-generation": Array.Clear(frame, 24, 16); break;
                case "zero-pid": Array.Clear(frame, 40, 4); break;
                case "zero-session": Array.Clear(frame, 44, 4); break;
                case "zero-time": Array.Clear(frame, 48, 8); break;
                case "oversized-sid": BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(56), int.MaxValue); break;
                case "oversized-path": BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(60), int.MaxValue); break;
                case "invalid-utf8": frame[64] = 0xff; break;
                case "bad-sid": frame[68] = (byte)'x'; break;
                case "control-path": frame[64 + owner.UserSid.Length] = 0; break;
                case "trailing": frame = [.. frame, 0]; break;
                case "truncated": frame = frame[..^1]; break;
                case "oversized-frame": Array.Resize(ref frame, CefMigrationReviewContextWire.MaximumBytes + 2); break;
            }
            var channel = new Channel(frame);
            bool live = true;
            using var cancel = new CancellationTokenSource();
            if (mode == "split") channel.Boundary = 20;
            if (mode == "revoked") channel.AfterRead = () => live = false;
            if (mode == "cancelled") channel.AfterRead = cancel.Cancel;
            CefMigrationReviewContext? observed = null;
            try { observed = await CefMigrationReviewContextWire.ReadAsync(channel, hello, () => live, cancel.Token); }
            catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
                ArgumentException or OperationCanceledException) { }
            Check((observed is not null) == (mode == "valid"), "Context admission: " + mode);
            if (observed is not null) Check(observed.Owner == owner && observed.Generation == generation, "Context fields changed.");
            Check(channel.LastRead.Span.IndexOfAnyExcept((byte)0) < 0, "Received context bytes not cleared.");
        }
        foreach (string mode in new[] { "valid", "denied", "revoked-after-write", "cancelled-after-write" })
        {
            bool live = mode != "denied";
            using var cancel = new CancellationTokenSource();
            var channel = new Channel([]);
            if (mode == "revoked-after-write") channel.AfterWrite = () => live = false;
            if (mode == "cancelled-after-write") channel.AfterWrite = cancel.Cancel;
            bool sent = false;
            try
            {
                await CefMigrationReviewContextWire.WriteAsync(channel, hello, owner, generation, () => live, cancel.Token);
                sent = true;
            }
            catch (Exception error) when (error is UnauthorizedAccessException or OperationCanceledException) { }
            Check(sent == (mode == "valid") && channel.Writes == (mode == "denied" ? 0 : 1),
                "Context send: " + mode);
            Check(channel.Written.Span.IndexOfAnyExcept((byte)0) < 0, "Sent context bytes not cleared.");
        }
        Console.WriteLine("PASS: exact review context framing, authority and buffer cleanup (22 scenarios)");
    }
}
