// SPDX-License-Identifier: MPL-2.0
using Veil.Shared;
using Veil.VolumeBroker;

internal static class CefMigrationReviewCompletionTests
{
    private sealed class Channel(byte[] input) : ICefMigrationMessageChannel
    {
        private int offset;
        internal bool NeverComplete;
        internal byte[]? Written;
        internal Action? AfterRead, AfterWrite;
        public bool IsMessageComplete => !NeverComplete && offset == input.Length;
        public ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellation)
        {
            cancellation.ThrowIfCancellationRequested();
            int count = Math.Min(3, Math.Min(buffer.Length, input.Length - offset));
            input.AsMemory(offset, count).CopyTo(buffer);
            offset += count;
            AfterRead?.Invoke();
            return ValueTask.FromResult(count);
        }
        public ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellation)
        {
            cancellation.ThrowIfCancellationRequested();
            Written = buffer.ToArray();
            AfterWrite?.Invoke();
            return ValueTask.CompletedTask;
        }
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    internal static async Task RunAsync()
    {
        byte[] exact = "VEILMRD1"u8.ToArray();
        foreach (string mode in new[] { "valid", "empty", "short", "extra", "wrong", "boundary", "revoked", "cancelled" })
        {
            byte[] input = mode switch
            {
                "empty" => [], "short" => exact[..7], "extra" => [..exact, 0],
                "wrong" => "VEILMRD2"u8.ToArray(), _ => exact
            };
            var channel = new Channel(input) { NeverComplete = mode == "boundary" };
            using var stop = new CancellationTokenSource();
            bool current = true;
            if (mode == "revoked") channel.AfterRead = () => current = false;
            if (mode == "cancelled") channel.AfterRead = stop.Cancel;
            bool accepted = false;
            try { accepted = await CefMigrationReviewCompletion.ReadAsync(channel, () => current, stop.Token); }
            catch (OperationCanceledException) when (mode == "cancelled") { }
            Check(accepted == (mode == "valid"), "Invalid review completion admitted: " + mode);
        }
        foreach (string mode in new[] { "valid", "revoked", "cancelled", "revoked-after-write", "cancelled-after-write" })
        {
            var channel = new Channel([]);
            using var stop = new CancellationTokenSource();
            bool current = mode != "revoked";
            if (mode == "cancelled") stop.Cancel();
            if (mode == "revoked-after-write") channel.AfterWrite = () => current = false;
            if (mode == "cancelled-after-write") channel.AfterWrite = stop.Cancel;
            bool accepted = false;
            try
            {
                await CefMigrationReviewCompletion.WriteAsync(channel, () => current, stop.Token);
                accepted = true;
            }
            catch (Exception error) when (error is UnauthorizedAccessException or OperationCanceledException) { }
            Check(accepted == (mode == "valid"), "Completion write accepted after authority loss: " + mode);
            bool expectedWrite = mode is "valid" or "revoked-after-write" or "cancelled-after-write";
            Check(expectedWrite ? channel.Written is not null && channel.Written.SequenceEqual(exact) : channel.Written is null,
                "Unexpected completion bytes: " + mode);
        }
        Console.WriteLine("PASS: exact reviewer transport completion (13 scenarios)");
    }
}
