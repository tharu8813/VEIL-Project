// SPDX-License-Identifier: MPL-2.0
using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using Veil.VolumeBroker;

// Native message-mode tests only. No installed endpoint or recovery is run.
internal static class CefRecoveryMaintenanceTransportTests
{
    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private static NamedPipeClientStream Connect(Guid fixture)
    {
        // Exact data rights; generic write would include CREATE_PIPE_INSTANCE.
        var handle = CreateFileW(@"\\.\pipe\VEIL.RecoveryMaintenance.Fixture." + fixture.ToString("N"),
            0x0012019b, 0, IntPtr.Zero, 3, 0x40120000, IntPtr.Zero);
        if (handle.IsInvalid)
        {
            int error = Marshal.GetLastWin32Error();
            handle.Dispose();
            throw new Win32Exception(error);
        }
        try { return new NamedPipeClientStream(PipeDirection.InOut, true, true, handle); }
        catch { handle.Dispose(); throw; }
    }

    internal static async Task Run()
    {
        foreach (string mode in new[] { "valid", "short", "oversized", "wrong-header", "two-messages", "cancelled" })
        {
            Guid fixture = Guid.NewGuid();
            using var server = CefRecoveryMaintenanceTransport.CreateFixture(fixture);
            bool duplicateDenied = false;
            try { using var duplicate = CefRecoveryMaintenanceTransport.CreateFixture(fixture); }
            catch (Win32Exception) { duplicateDenied = true; }
            Check(duplicateDenied, "Maintenance pipe duplicate server was admitted.");
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var waiting = server.WaitForConnectionAsync(deadline.Token);
            using var client = Connect(fixture);
            await waiting;
            client.ReadMode = PipeTransmissionMode.Message;
            byte[] valid = "VEILMNT1\u0001"u8.ToArray();
            byte[] frame = mode switch
            {
                "short" => valid[..^1],
                "oversized" => [.. valid, 0, 0],
                "wrong-header" => "WRONGHDR\u0001"u8.ToArray(),
                "two-messages" => valid[..4],
                _ => valid
            };
            using var cancelled = new CancellationTokenSource();
            if (mode == "cancelled") cancelled.Cancel();
            else
            {
                await client.WriteAsync(frame.AsMemory(), deadline.Token);
                if (mode == "two-messages")
                    await client.WriteAsync(valid.AsMemory(4), deadline.Token);
            }
            if (mode != "valid")
            {
                bool refused = false;
                try { _ = await CefRecoveryMaintenanceTransport.ReadRequestAsync(server, cancelled.Token); }
                catch (Exception error) when (error is InvalidDataException or OperationCanceledException) { refused = true; }
                Check(refused, "Malformed maintenance message admitted: " + mode);
                continue;
            }
            byte[] observed = await CefRecoveryMaintenanceTransport.ReadRequestAsync(server, deadline.Token);
            Check(observed.SequenceEqual(valid), "Exact maintenance message changed.");
            // Test the bounded reply, not the administrator policy or mutation.
            var reply = CefRecoveryMaintenanceReply.FromResult(CefRecoveryMaintenanceOperation.ExportReview, null, null);
            await CefRecoveryMaintenanceTransport.WriteReplyAsync(server, reply);
            byte[] buffer = new byte[CefRecoveryMaintenanceReply.MaximumSize + 1];
            int count = await client.ReadAsync(buffer.AsMemory(), deadline.Token);
            Check(client.IsMessageComplete && CefRecoveryMaintenanceReply.Parse(
                CefRecoveryMaintenanceOperation.ExportReview, buffer.AsSpan(0, count)).Status ==
                CefRecoveryMaintenanceStatus.Refused, "Maintenance response framing mismatch.");
        }
        Console.WriteLine("PASS: native isolated message pipe, first-instance and exact one-message framing");
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafePipeHandle CreateFileW(string path, uint access, uint share, IntPtr security,
        uint disposition, uint flags, IntPtr template);
}
