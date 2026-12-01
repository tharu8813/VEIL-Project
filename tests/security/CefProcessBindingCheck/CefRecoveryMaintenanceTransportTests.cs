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
        await ReuseServer();
        await ClientExchange();
        await ResultQueryFraming();
        CheckServerPolicy();
        CheckEvidencePublication();
        Console.WriteLine("PASS: native isolated message pipe, first-instance and exact one-message framing");
    }


    private static async Task ResultQueryFraming()
    {
        foreach (string mode in new[] { "valid", "short", "oversized", "split", "wrong-domain", "zero-challenge", "cancelled" })
        {
            Guid fixture = Guid.NewGuid();
            using var server = CefRecoveryMaintenanceTransport.CreateFixture(fixture);
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var waiting = server.WaitForConnectionAsync(deadline.Token);
            using var client = Connect(fixture);
            await waiting;
            client.ReadMode = PipeTransmissionMode.Message;
            byte[] valid = new byte[CefMigrationCompletionResultQuery.Size];
            "VEILMFQ1"u8.CopyTo(valid);
            valid.AsSpan(8).Fill(1);
            byte[] frame = mode switch
            {
                "short" => valid[..^1],
                "oversized" => [..valid, 0, 0],
                "split" => valid[..4],
                _ => valid.ToArray()
            };
            if (mode == "wrong-domain") frame[0] ^= 1;
            if (mode == "zero-challenge") frame.AsSpan(8, 32).Clear();
            using var cancelled = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
            if (mode == "cancelled") cancelled.Cancel();
            else
            {
                await client.WriteAsync(frame.AsMemory(), deadline.Token);
                if (mode == "split") await client.WriteAsync(valid.AsMemory(4), deadline.Token);
            }
            try
            {
                var query = await CefRecoveryMaintenanceTransport.ReadResultQueryAsync(server, cancelled.Token);
                Check(mode == "valid" && query.CopyRecord().SequenceEqual(valid), "Invalid result query admitted: " + mode);
            }
            catch (Exception error) when (error is InvalidDataException or OperationCanceledException)
            {
                Check(mode != "valid", "Valid result query rejected.");
            }
        }
        Console.WriteLine("PASS: native exact result query framing (7 scenarios)");
    }

    private static async Task ReuseServer()
    {
        Guid fixture = Guid.NewGuid();
        using var server = CefRecoveryMaintenanceTransport.CreateFixture(fixture);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        for (int attempt = 0; attempt < 2; attempt++)
        {
            var waiting = server.WaitForConnectionAsync(deadline.Token);
            using (var client = Connect(fixture))
            {
                await waiting;
                client.ReadMode = PipeTransmissionMode.Message;
                int checks = 0;
                var exchange = CefRecoveryMaintenanceClient.ExchangeFixtureAsync(client,
                    CefRecoveryMaintenanceOperation.Finalize, () =>
                    {
                        Check(server.IsConnected, "Server released identity before client check.");
                        checks++;
                    }, deadline.Token);
                _ = await CefRecoveryMaintenanceTransport.ReadRequestAsync(server, deadline.Token);
                await CefRecoveryMaintenanceTransport.WriteReplyAsync(server,
                    CefRecoveryMaintenanceReply.FromResult(CefRecoveryMaintenanceOperation.Finalize,
                        null, CefLibraryRecoveryFinalizationResult.Finalized));
                var peerClose = CefRecoveryMaintenanceTransport.AwaitClientCloseAsync(server, deadline.Token);
                var result = await exchange;
                Check(checks == 2 && result.Reply?.Status == CefRecoveryMaintenanceStatus.Finalized,
                    "Retained maintenance reply identity unavailable.");
                // A second message is discarded; no dispatch or second reply.
                if (attempt == 1)
                    await client.WriteAsync("VEILMNT1\u0002"u8.ToArray(), deadline.Token);
                else client.Dispose();
                await peerClose.WaitAsync(TimeSpan.FromSeconds(6));
            }
            server.Disconnect();
        }
        Console.WriteLine("PASS: retained server identity and two distinct one-request connections");
    }

    private static async Task ClientExchange()
    {
        foreach (string mode in new[] { "success", "before-send", "after-send", "malformed", "lost-response" })
        {
            Guid fixture = Guid.NewGuid();
            using var server = CefRecoveryMaintenanceTransport.CreateFixture(fixture);
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var waiting = server.WaitForConnectionAsync(deadline.Token);
            using var client = Connect(fixture);
            await waiting;
            client.ReadMode = PipeTransmissionMode.Message;
            int checks = 0;
            var exchange = CefRecoveryMaintenanceClient.ExchangeFixtureAsync(client,
                CefRecoveryMaintenanceOperation.Finalize, () =>
                {
                    checks++;
                    if (mode == "before-send" || (mode == "after-send" && checks == 2))
                        throw new UnauthorizedAccessException("Synthetic server identity change.");
                }, deadline.Token);
            if (mode != "before-send")
            {
                byte[] request = await CefRecoveryMaintenanceTransport.ReadRequestAsync(server, deadline.Token);
                Check(CefRecoveryMaintenanceRequest.Parse(request) == CefRecoveryMaintenanceOperation.Finalize,
                    "Client request changed.");
                if (mode == "lost-response") server.Dispose();
                else if (mode == "malformed")
                    await server.WriteAsync(new byte[9], deadline.Token);
                else
                    await CefRecoveryMaintenanceTransport.WriteReplyAsync(server,
                        CefRecoveryMaintenanceReply.FromResult(CefRecoveryMaintenanceOperation.Finalize, null,
                            CefLibraryRecoveryFinalizationResult.Finalized));
            }
            var result = await exchange;
            Check(result.RequestAttempted == (mode != "before-send") &&
                (mode == "success" ? result.Reply?.Status == CefRecoveryMaintenanceStatus.Finalized : result.Reply is null),
                "Client exchange did not preserve send boundary: " + mode);
            Check(checks == (mode is "success" or "after-send" ? 2 : 1),
                "Client server verification boundary changed: " + mode);
        }
    }

    private static void CheckServerPolicy()
    {
        string path = @"C:\Program Files\VEIL\Broker\Veil.VolumeBroker.exe";
        var identity = new ClientIdentity(123, 0, "S-1-5-18", path, 456);
        var observation = new CefProcessTokenObservation(identity, 0x4000, false, false, true, 1);
        var snapshot = new CefRuntimeTokenSnapshot(observation, 1, 2, 3);
        CefRecoveryMaintenanceServerLease.RequireSystem(identity, snapshot, 123, path);
        foreach (var changed in new[] {
            identity with { ProcessId = 124 }, identity with { SessionId = 1 },
            identity with { UserSid = "S-1-5-32-544" }, identity with { ImagePath = path + ".fake" } })
        {
            bool rejected = false;
            try { CefRecoveryMaintenanceServerLease.RequireSystem(changed,
                snapshot with { Token = observation with { Identity = changed } }, 123, path); }
            catch (UnauthorizedAccessException) { rejected = true; }
            Check(rejected, "Fake maintenance service was admitted.");
        }
    }

    private static void CheckEvidencePublication()
    {
        string directory = Path.Combine(Path.GetTempPath(), "veil-review-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            var export = CefLibraryRecoveryReviewExport.Create(new CefLibraryRecoveryEvidence(Guid.NewGuid(),
                CefLibraryRecoveryDisposition.ArmedAnchored,
                System.Security.Cryptography.SHA256.HashData("fixture"u8)), "registration"u8);
            string path = CefRecoveryMaintenanceCommand.PublishFixture(directory, export, () => { });
            byte[] original = File.ReadAllBytes(path);
            Check(original.SequenceEqual(export.CopyRecord()), "Published review changed.");
            bool duplicateDenied = false;
            try { _ = CefRecoveryMaintenanceCommand.PublishFixture(directory, export, () => { }); }
            catch (IOException) { duplicateDenied = true; }
            Check(duplicateDenied && File.ReadAllBytes(path).SequenceEqual(original), "Review evidence overwritten.");
        }
        finally { Directory.Delete(directory, true); }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafePipeHandle CreateFileW(string path, uint access, uint share, IntPtr security,
        uint disposition, uint flags, IntPtr template);
}
