// SPDX-License-Identifier: MPL-2.0
using System.ComponentModel;
using System.IO.Pipes;
using Veil.Shared;
using Veil.VolumeBroker;

internal static class CefMigrationAdministratorTransportTests
{
    private static void Check(bool value, string message)
    {
        if (!value) throw new InvalidOperationException(message);
    }

    internal static async Task Run()
    {
        var request = CefMigrationWireRequest.Create(Guid.NewGuid(), Guid.NewGuid(), 0, 0, new byte[92], [1]);
        byte[] frame = CefMigrationAdministratorRequest.Encode(request);
        foreach (string mode in new[] { "short", "oversized", "split", "wrong-domain", "cancelled" })
        {
            Guid id = Guid.NewGuid();
            using var server = CefRecoveryMaintenanceTransport.CreateAdministratorFixture(id);
            bool duplicateDenied = false;
            try { using var duplicate = CefRecoveryMaintenanceTransport.CreateAdministratorFixture(id); }
            catch (Win32Exception) { duplicateDenied = true; }
            Check(duplicateDenied, "Duplicate administrator endpoint");
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var wait = server.WaitForConnectionAsync(deadline.Token);
            using var client = CefRecoveryMaintenanceClient.ConnectAdministratorFixture(id);
            await wait;
            using var cancel = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
            if (mode == "cancelled") cancel.Cancel();
            else
            {
                byte[] input = mode switch
                {
                    "short" => frame[..^1],
                    "oversized" => [.. frame, 0],
                    "split" => frame[..8],
                    _ => frame.Select((b, i) => i == 0 ? (byte)0 : b).ToArray()
                };
                await client.WriteAsync(input.AsMemory(), deadline.Token);
                if (mode == "split") await client.WriteAsync(frame.AsMemory(8), deadline.Token);
            }
            bool rejected = false;
            try { _ = await CefMigrationAdministratorTransport.ReadRequestAsync(server, cancel.Token); }
            catch (Exception error) when (error is InvalidDataException or OperationCanceledException) { rejected = true; }
            Check(rejected, "Malformed administrator request admitted: " + mode);
        }

        foreach (string mode in new[] { "published", "refused", "uncertain", "before-send", "after-send", "lost", "foreign" })
        {
            Guid id = Guid.NewGuid();
            using var server = CefRecoveryMaintenanceTransport.CreateAdministratorFixture(id);
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var wait = server.WaitForConnectionAsync(deadline.Token);
            using var client = CefRecoveryMaintenanceClient.ConnectAdministratorFixture(id);
            await wait;
            int checks = 0;
            var exchange = CefMigrationAdministratorTransport.ExchangeFixtureAsync(client, request, () =>
            {
                checks++;
                if (mode == "before-send" || (mode == "after-send" && checks == 2))
                    throw new UnauthorizedAccessException("Synthetic service identity changed");
            }, deadline.Token);
            if (mode != "before-send")
            {
                byte[] received = await CefMigrationAdministratorTransport.ReadRequestAsync(server, deadline.Token);
                Check(received.SequenceEqual(frame), "Administrator request bytes changed");
                if (mode == "lost") server.Dispose();
                else
                {
                    var replyRequest = mode == "foreign" ?
                        CefMigrationWireRequest.Create(Guid.NewGuid(), request.StoreId, 0, 0, new byte[92], [1]) : request;
                    var status = mode switch
                    {
                        "refused" => CefMigrationApprovalPublicationResult.Refused,
                        "uncertain" => CefMigrationApprovalPublicationResult.PublicationUncertain,
                        _ => CefMigrationApprovalPublicationResult.Published
                    };
                    await CefMigrationAdministratorTransport.WriteReceiptAsync(server, replyRequest, status);
                }
            }
            var result = await exchange;
            Check(result.RequestAttempted == (mode != "before-send"), "Send boundary: " + mode);
            Check(result.OutcomeUncertain == (mode is "uncertain" or "after-send" or "lost" or "foreign"),
                "Incorrect uncertainty: " + mode);
            Check(result.Receipt == (mode switch
            {
                "published" => (CefMigrationApprovalPublicationResult?)CefMigrationApprovalPublicationResult.Published,
                "refused" => CefMigrationApprovalPublicationResult.Refused,
                "uncertain" => CefMigrationApprovalPublicationResult.PublicationUncertain,
                _ => null
            }), "Incorrect receipt: " + mode);
            Check(checks == (mode is "published" or "refused" or "uncertain" or "after-send" ? 2 : 1),
                "Service check count: " + mode);
        }
        Console.WriteLine("PASS: administrator isolated native message transport (12 scenarios)");
    }
}
